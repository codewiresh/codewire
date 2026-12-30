//! Zero-scratch streaming OCI pull and confined image-disk unpack for the
//! disposable Phase 1 hosted `standard` pull+unpack KVM VM
//! (`docs/dev/STANDARD-ARBITRARY-OCI-IMAGES.md`).
//!
//! Runs exclusively inside KVM (invoked via `cw __guest-oci-pull`). Resolves an
//! arbitrary OCI image reference through the guest's `cw-egress` network path,
//! enforces tight hosted compressed/unpacked/layer/timeout bounds, streams
//! layer 0 directly from HTTP into `StreamingImageDiskUnpacker` while
//! downloading upcoming layers concurrently in memory (bounded by guest RAM
//! budget), and verifies compressed SHA-256 + uncompressed diff-ID + confined
//! tar safety with zero scratch disk I/O.

use std::io;
use std::net::SocketAddrV4;
use std::path::Path;
use std::time::Duration;

#[path = "streaming_pull/erofs.rs"]
mod erofs;
#[path = "streaming_pull/pipeline.rs"]
mod pipeline;

pub use erofs::{ErofsPullOptions, ErofsUploadTarget};

use codewire_vmm_guest_probe::image_disk::BuildId;
use codewire_vmm_guest_probe::oci_unpack::{
    OciUnpackError, OciUnpackLimits, StreamingImageDiskUnpacker,
};
use codewire_vmm_guest_probe::{LayerEncoding, SetupArchitecture, Sha256Value};
use futures::StreamExt as _;
use oci_spec::image::{ImageIndex, ImageManifest};
use reqwest::header::{
    ACCEPT, AUTHORIZATION, CONTENT_LENGTH, HeaderValue, LOCATION, WWW_AUTHENTICATE,
};
use reqwest::{Client, Response, StatusCode};
use sha2::{Digest as _, Sha256};
use thiserror::Error;
use url::Url;
use zeroize::Zeroizing;

use super::registry::{
    AnonymousTokenResponse, BLOB_ATTEMPTS, BearerChallenge, BearerToken, MANIFEST_ACCEPT,
    MAXIMUM_REDIRECTS, MAXIMUM_TOKEN_RESPONSE_BYTES, bearer_challenge, bounded_response_body,
    distribution_url, parse_digest_header, registry_client_with_ca, response_media_type,
    select_platform_manifest, status_error, validate_image_configuration, validate_index,
    validate_manifest, validate_transport_url,
};
use super::{OciArchitecture, RegistryReference, RegistryReferenceError, RegistryResolverError};
use crate::supervisor_metadata::oci::{
    MAXIMUM_DOCUMENT_BYTES, ResolvedDescriptor, Sha256Digest, is_index_media_type,
    is_manifest_media_type,
};

const OCI_LAYER: &str = "application/vnd.oci.image.layer.v1.tar";
const OCI_LAYER_GZIP: &str = "application/vnd.oci.image.layer.v1.tar+gzip";
const OCI_LAYER_ZSTD: &str = "application/vnd.oci.image.layer.v1.tar+zstd";
const DOCKER_LAYER_GZIP: &str = "application/vnd.docker.image.rootfs.diff.tar.gzip";

/// Public OCI registries mirrored by the optional in-cluster pull-through
/// cache (`codewire-oci-mirror`). Private or unallowlisted registries always
/// dial upstream directly over HTTPS.
pub const MIRRORED_PUBLIC_REGISTRIES: [&str; 5] = [
    "docker.io",
    "ghcr.io",
    "quay.io",
    "gcr.io",
    "registry.k8s.io",
];

/// Default hosted arbitrary-OCI bounds (`docs/dev/STANDARD-ARBITRARY-OCI-IMAGES.md`).
pub const HOSTED_MAX_LAYERS: usize = 128;
pub const HOSTED_MAX_COMPRESSED_LAYER_BYTES: u64 = 4 * 1024 * 1024 * 1024;
pub const HOSTED_MAX_TOTAL_COMPRESSED_BYTES: u64 = 8 * 1024 * 1024 * 1024;
pub const HOSTED_DOCUMENT_TIMEOUT: Duration = Duration::from_secs(60);
pub const HOSTED_READ_TIMEOUT: Duration = Duration::from_secs(15);
pub const HOSTED_PULL_TIMEOUT: Duration = Duration::from_secs(10 * 60);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamingPullLimits {
    pub max_layers: usize,
    pub max_compressed_layer_bytes: u64,
    pub max_total_compressed_bytes: u64,
    pub unpack_limits: OciUnpackLimits,
    pub document_timeout: Duration,
    pub read_timeout: Duration,
    pub pull_timeout: Duration,
}

impl StreamingPullLimits {
    pub const HOSTED_DEFAULT: Self = Self {
        max_layers: HOSTED_MAX_LAYERS,
        max_compressed_layer_bytes: HOSTED_MAX_COMPRESSED_LAYER_BYTES,
        max_total_compressed_bytes: HOSTED_MAX_TOTAL_COMPRESSED_BYTES,
        unpack_limits: OciUnpackLimits::HOSTED_DEFAULT,
        document_timeout: HOSTED_DOCUMENT_TIMEOUT,
        read_timeout: HOSTED_READ_TIMEOUT,
        pull_timeout: HOSTED_PULL_TIMEOUT,
    };
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamingPullOutcome {
    pub canonical_reference: String,
    pub manifest_sha256: Sha256Value,
    pub image_disk_id: Sha256Value,
    pub layer_count: usize,
    pub total_compressed_bytes: u64,
    pub total_uncompressed_bytes: u64,
}

#[derive(Debug, Error)]
pub enum StreamingPullError {
    #[error(transparent)]
    Reference(#[from] RegistryReferenceError),
    #[error(transparent)]
    Registry(#[from] RegistryResolverError),
    #[error(transparent)]
    Unpack(#[from] OciUnpackError),
    #[error("OCI image has {count} layers, exceeding the limit of {limit}")]
    TooManyLayers { count: usize, limit: usize },
    #[error("OCI layer compressed size {bytes} exceeds the single-layer limit of {limit}")]
    CompressedLayerTooLarge { bytes: u64, limit: u64 },
    #[error("OCI image total compressed size {bytes} exceeds the limit of {limit}")]
    TotalCompressedTooLarge { bytes: u64, limit: u64 },
    #[error("unsupported OCI layer media type: {0}")]
    UnsupportedLayerEncoding(String),
    #[error("OCI image pull exceeded the overall timeout")]
    Timeout,
    #[error("I/O error during streaming OCI pull: {0}")]
    Io(#[from] io::Error),
}

/// Private registry authentication for `oci-pull` (#5967).
///
/// In a hosted Phase 1 VM, `secret` is only the static per-environment `cwp1_`
/// placeholder swapped by the credential broker at the front door — never a
/// real registry password or issued bearer token. Never printed in `Debug`.
#[derive(Clone)]
pub struct OciPullAuth {
    pub username: String,
    pub secret: Zeroizing<String>,
    pub extra_ca_der: Option<Vec<u8>>,
}

impl std::fmt::Debug for OciPullAuth {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OciPullAuth")
            .field("username", &self.username)
            .field("secret", &"[REDACTED]")
            .field("has_extra_ca", &self.extra_ca_der.is_some())
            .finish()
    }
}

impl OciPullAuth {
    fn basic_header_value(&self) -> Result<HeaderValue, RegistryResolverError> {
        let mut raw = Zeroizing::new(Vec::with_capacity(
            self.username.len() + 1 + self.secret.len(),
        ));
        raw.extend_from_slice(self.username.as_bytes());
        raw.push(b':');
        raw.extend_from_slice(self.secret.as_bytes());
        let encoded = Zeroizing::new(encode_base64_standard(&raw));
        HeaderValue::from_str(&format!("Basic {}", encoded.as_str()))
            .map_err(|_| RegistryResolverError::AuthenticationFailed)
    }
}

fn encode_base64_standard(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
        let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

enum RegistryAuthHeader {
    Bearer(BearerToken),
    Basic(HeaderValue),
}

impl RegistryAuthHeader {
    fn header_value(&self) -> Result<HeaderValue, RegistryResolverError> {
        match self {
            Self::Bearer(token) => token.header_value(),
            Self::Basic(value) => Ok(value.clone()),
        }
    }
}

struct PullEndpoint {
    base: Url,
    repository: String,
    via_mirror: bool,
}

struct ResolvedPullPlan {
    endpoint: PullEndpoint,
    auth_header: Option<RegistryAuthHeader>,
    manifest_digest: Sha256Digest,
    layers: Vec<ResolvedDescriptor>,
    diff_ids: Vec<Sha256Digest>,
    config_bytes: Vec<u8>,
    total_compressed: u64,
}

struct PullClient {
    client: Client,
    mirror_client: Option<Client>,
    oci_mirror_addr: Option<SocketAddrV4>,
    architecture: OciArchitecture,
    limits: StreamingPullLimits,
    base_override: Option<Url>,
    allow_plain_http: bool,
    auth: Option<OciPullAuth>,
}

impl PullClient {
    fn new(
        limits: StreamingPullLimits,
        auth: Option<OciPullAuth>,
        oci_mirror_addr: Option<SocketAddrV4>,
    ) -> Result<Self, StreamingPullError> {
        let ca_der = auth.as_ref().and_then(|a| a.extra_ca_der.as_deref());
        // Private authenticated pulls never consult the shared public mirror.
        let validated_mirror = if auth.is_none() {
            oci_mirror_addr
                .and_then(|addr| codewire_egress_policy::platform_peer(&addr.to_string()).ok())
        } else {
            None
        };
        let mirror_client = match validated_mirror {
            Some(_) => Some(registry_client_with_ca(false, limits.read_timeout, None)?),
            None => None,
        };
        Ok(Self {
            client: registry_client_with_ca(true, limits.read_timeout, ca_der)?,
            mirror_client,
            oci_mirror_addr: validated_mirror,
            architecture: OciArchitecture::native()?,
            limits,
            base_override: None,
            allow_plain_http: false,
            auth,
        })
    }

    #[cfg(test)]
    fn for_test(
        base: Url,
        architecture: OciArchitecture,
        limits: StreamingPullLimits,
    ) -> Result<Self, StreamingPullError> {
        Self::for_test_with_auth(base, architecture, limits, None)
    }

    #[cfg(test)]
    fn for_test_with_auth(
        base: Url,
        architecture: OciArchitecture,
        limits: StreamingPullLimits,
        auth: Option<OciPullAuth>,
    ) -> Result<Self, StreamingPullError> {
        Self::for_test_with_mirror(base, architecture, limits, auth, None)
    }

    #[cfg(test)]
    fn for_test_with_mirror(
        base: Url,
        architecture: OciArchitecture,
        limits: StreamingPullLimits,
        auth: Option<OciPullAuth>,
        oci_mirror_addr: Option<SocketAddrV4>,
    ) -> Result<Self, StreamingPullError> {
        let mirror = if auth.is_none() {
            oci_mirror_addr
        } else {
            None
        };
        let mirror_client = match mirror {
            Some(_) => Some(registry_client_with_ca(false, limits.read_timeout, None)?),
            None => None,
        };
        Ok(Self {
            client: registry_client_with_ca(false, limits.read_timeout, None)?,
            mirror_client,
            oci_mirror_addr: mirror,
            architecture,
            limits,
            base_override: Some(base),
            allow_plain_http: true,
            auth,
        })
    }

    fn http_client(&self, via_mirror: bool) -> &Client {
        if via_mirror {
            self.mirror_client.as_ref().unwrap_or(&self.client)
        } else {
            &self.client
        }
    }

    fn mirror_endpoint(
        &self,
        parsed: &RegistryReference,
    ) -> Result<Option<PullEndpoint>, RegistryResolverError> {
        let Some(mirror) = self.oci_mirror_addr else {
            return Ok(None);
        };
        if self.auth.is_some() || !MIRRORED_PUBLIC_REGISTRIES.contains(&parsed.registry()) {
            return Ok(None);
        }
        let base = Url::parse(&format!("http://{mirror}/"))
            .map_err(|_| RegistryResolverError::UnsafeUrl)?;
        validate_mirror_base_url(&base, mirror)?;
        Ok(Some(PullEndpoint {
            base,
            repository: format!("{}/{}", parsed.registry(), parsed.repository()),
            via_mirror: true,
        }))
    }

    #[cfg(test)]
    async fn pull_and_unpack(
        &self,
        image_ref: &str,
        image_dir: &Path,
        build_id: BuildId,
    ) -> Result<StreamingPullOutcome, StreamingPullError> {
        self.pull_and_unpack_with_erofs(image_ref, image_dir, build_id, None)
            .await
    }

    async fn pull_and_unpack_with_erofs(
        &self,
        image_ref: &str,
        image_dir: &Path,
        build_id: BuildId,
        erofs_options: Option<&ErofsPullOptions>,
    ) -> Result<StreamingPullOutcome, StreamingPullError> {
        let parsed = RegistryReference::parse_normalized(image_ref)?;
        let upstream = self.upstream_endpoint(&parsed)?;
        let plan = if let Some(mirror) = self.mirror_endpoint(&parsed)? {
            match self.resolve_plan(&parsed, mirror).await {
                Ok(plan) => plan,
                Err(error) if is_mirror_fallback_error(&error) => {
                    eprintln!(
                        "guest-oci-pull: OCI mirror unavailable for {} ({error}); falling back to direct HTTPS pull",
                        parsed.canonical()
                    );
                    self.resolve_plan(&parsed, self.upstream_endpoint(&parsed)?)
                        .await?
                }
                Err(error) => return Err(error),
            }
        } else {
            self.resolve_plan(&parsed, self.upstream_endpoint(&parsed)?)
                .await?
        };
        if let Some(erofs_opts) = erofs_options {
            match erofs::pull_and_convert_erofs_layers(
                self, &parsed, &plan, &upstream, image_dir, build_id, erofs_opts,
            )
            .await?
            {
                erofs::ErofsPullResult::Completed(outcome) => return Ok(outcome),
                erofs::ErofsPullResult::FallbackExt4 => {
                    eprintln!(
                        "guest-oci-pull: falling back to ext4 rootfs unpack for {}",
                        parsed.canonical()
                    );
                }
            }
        }
        self.unpack_plan(&parsed, plan, &upstream, image_dir, build_id)
            .await
    }

    fn upstream_endpoint(
        &self,
        parsed: &RegistryReference,
    ) -> Result<PullEndpoint, RegistryResolverError> {
        let base = match &self.base_override {
            Some(base) => base.clone(),
            None => parsed.distribution_base_url()?,
        };
        validate_transport_url(&base, self.allow_plain_http, true)?;
        Ok(PullEndpoint {
            base,
            repository: parsed.repository().to_owned(),
            via_mirror: false,
        })
    }

    async fn resolve_plan(
        &self,
        parsed: &RegistryReference,
        endpoint: PullEndpoint,
    ) -> Result<ResolvedPullPlan, StreamingPullError> {
        let manifest_url = distribution_url(
            &endpoint.base,
            &endpoint.repository,
            "manifests",
            parsed.manifest_reference(),
        )?;
        let first = self
            .send_manifest(&manifest_url, None, endpoint.via_mirror)
            .await?;
        let (response, auth_header) = if first.status() == StatusCode::UNAUTHORIZED {
            // The in-cluster public mirror serves unauthenticated pulls; never
            // exchange credentials or follow plain-HTTP auth challenges for it.
            if endpoint.via_mirror {
                return Err(RegistryResolverError::AuthenticationFailed.into());
            }
            let auth_header = self
                .resolve_unauthorized_auth(first.headers(), &endpoint.repository)
                .await?;
            let response = self
                .send_manifest(&manifest_url, Some(&auth_header), false)
                .await?;
            (response, Some(auth_header))
        } else {
            (first, None)
        };
        let mut document = self
            .admit_manifest_response(response, parsed.digest(), None)
            .await?;
        if is_index_media_type(&document.descriptor.media_type) {
            let index = ImageIndex::from_reader(document.bytes.as_slice())
                .map_err(|_| RegistryResolverError::InvalidIndex)?;
            validate_index(&index)?;
            let selected = select_platform_manifest(&index, self.architecture)?;
            let selected_url = distribution_url(
                &endpoint.base,
                &endpoint.repository,
                "manifests",
                selected.digest.as_str(),
            )?;
            let response = self
                .send_manifest(&selected_url, auth_header.as_ref(), endpoint.via_mirror)
                .await?;
            document = self
                .admit_manifest_response(response, Some(&selected.digest), Some(&selected))
                .await?;
        }
        if !is_manifest_media_type(&document.descriptor.media_type) {
            return Err(RegistryResolverError::UnsupportedMediaType.into());
        }
        let manifest = ImageManifest::from_reader(document.bytes.as_slice())
            .map_err(|_| RegistryResolverError::InvalidManifest)?;
        let (config_desc, layers) = validate_manifest(&manifest, &document.descriptor.media_type)?;
        let total_compressed = self.validate_layer_limits(&layers)?;
        let config_bytes = self
            .fetch_small_blob(&endpoint, &config_desc, auth_header.as_ref())
            .await?;
        let diff_ids = validate_image_configuration(&config_bytes, self.architecture)?;
        if diff_ids.len() != layers.len() {
            return Err(RegistryResolverError::InvalidConfiguration.into());
        }
        Ok(ResolvedPullPlan {
            endpoint,
            auth_header,
            manifest_digest: document.descriptor.digest,
            layers,
            diff_ids,
            config_bytes,
            total_compressed,
        })
    }

    fn validate_layer_limits(
        &self,
        layers: &[ResolvedDescriptor],
    ) -> Result<u64, StreamingPullError> {
        if layers.len() > self.limits.max_layers {
            return Err(StreamingPullError::TooManyLayers {
                count: layers.len(),
                limit: self.limits.max_layers,
            });
        }
        let mut total_compressed = 0_u64;
        for layer in layers {
            if layer.size > self.limits.max_compressed_layer_bytes {
                return Err(StreamingPullError::CompressedLayerTooLarge {
                    bytes: layer.size,
                    limit: self.limits.max_compressed_layer_bytes,
                });
            }
            total_compressed = total_compressed.checked_add(layer.size).ok_or(
                StreamingPullError::TotalCompressedTooLarge {
                    bytes: u64::MAX,
                    limit: self.limits.max_total_compressed_bytes,
                },
            )?;
            if total_compressed > self.limits.max_total_compressed_bytes {
                return Err(StreamingPullError::TotalCompressedTooLarge {
                    bytes: total_compressed,
                    limit: self.limits.max_total_compressed_bytes,
                });
            }
        }
        Ok(total_compressed)
    }

    async fn unpack_plan(
        &self,
        parsed: &RegistryReference,
        plan: ResolvedPullPlan,
        upstream: &PullEndpoint,
        image_dir: &Path,
        build_id: BuildId,
    ) -> Result<StreamingPullOutcome, StreamingPullError> {
        let unpacker = StreamingImageDiskUnpacker::begin(image_dir, self.limits.unpack_limits)?;
        let unpacker = pipeline::unpack_layers_pipelined(self, &plan, upstream, unpacker).await?;

        let manifest_sha256 = sha256_value(&plan.manifest_digest)?;
        let setup_arch = match self.architecture {
            OciArchitecture::Amd64 => SetupArchitecture::Amd64,
            OciArchitecture::Arm64 => SetupArchitecture::Arm64,
        };
        let total_uncompressed_bytes = unpacker.total_uncompressed_bytes();
        let image_disk_id =
            unpacker.finish(&plan.config_bytes, manifest_sha256, setup_arch, build_id)?;
        Ok(StreamingPullOutcome {
            canonical_reference: parsed.canonical(),
            manifest_sha256,
            image_disk_id,
            layer_count: plan.layers.len(),
            total_compressed_bytes: plan.total_compressed,
            total_uncompressed_bytes,
        })
    }

    async fn resolve_shared_upstream_auth(
        &self,
        upstream: &PullEndpoint,
        upstream_auth: &tokio::sync::Mutex<Option<RegistryAuthHeader>>,
        descriptor: &ResolvedDescriptor,
    ) -> Result<Option<RegistryAuthHeader>, StreamingPullError> {
        let resolved = {
            let mut guard = upstream_auth.lock().await;
            if guard.is_none() {
                let blob_url = distribution_url(
                    &upstream.base,
                    &upstream.repository,
                    "blobs",
                    descriptor.digest.as_str(),
                )?;
                let probe = self
                    .send_blob(&blob_url, None, self.limits.document_timeout, false)
                    .await?;
                if probe.status() == StatusCode::UNAUTHORIZED {
                    *guard = Some(
                        self.resolve_unauthorized_auth(probe.headers(), &upstream.repository)
                            .await?,
                    );
                }
            }
            guard.as_ref().map(|h| h.header_value()).transpose()?
        };
        Ok(resolved.map(RegistryAuthHeader::Basic))
    }

    pub(super) async fn open_layer_response_with_shared_fallback(
        &self,
        endpoint: &PullEndpoint,
        auth: Option<&RegistryAuthHeader>,
        upstream: &PullEndpoint,
        upstream_auth: &tokio::sync::Mutex<Option<RegistryAuthHeader>>,
        descriptor: &ResolvedDescriptor,
    ) -> Result<Response, StreamingPullError> {
        if !endpoint.via_mirror {
            let mut attempt = 1;
            loop {
                match self
                    .open_blob_response(endpoint, descriptor, auth, self.limits.pull_timeout)
                    .await
                {
                    Ok(response) => return Ok(response),
                    Err(RegistryResolverError::Transport) if attempt < BLOB_ATTEMPTS => {
                        attempt += 1;
                    }
                    Err(error) => return Err(error.into()),
                }
            }
        }
        match self
            .open_blob_response(endpoint, descriptor, None, self.limits.pull_timeout)
            .await
        {
            Ok(response) => Ok(response),
            Err(error) => {
                eprintln!(
                    "guest-oci-pull: OCI mirror blob {} failed ({error}); falling back to direct HTTPS pull",
                    descriptor.digest
                );
                let auth_header = self
                    .resolve_shared_upstream_auth(upstream, upstream_auth, descriptor)
                    .await?;
                let mut attempt = 1;
                loop {
                    match self
                        .open_blob_response(
                            upstream,
                            descriptor,
                            auth_header.as_ref(),
                            self.limits.pull_timeout,
                        )
                        .await
                    {
                        Ok(response) => return Ok(response),
                        Err(RegistryResolverError::Transport) if attempt < BLOB_ATTEMPTS => {
                            attempt += 1;
                        }
                        Err(error) => return Err(error.into()),
                    }
                }
            }
        }
    }

    pub(super) async fn download_layer_bytes_with_shared_fallback(
        &self,
        endpoint: &PullEndpoint,
        auth: Option<&RegistryAuthHeader>,
        upstream: &PullEndpoint,
        upstream_auth: &tokio::sync::Mutex<Option<RegistryAuthHeader>>,
        descriptor: &ResolvedDescriptor,
    ) -> Result<Vec<u8>, StreamingPullError> {
        if !endpoint.via_mirror {
            return self.download_blob_to_vec(endpoint, descriptor, auth).await;
        }
        match self
            .download_blob_vec_once(endpoint, descriptor, None)
            .await
        {
            Ok(bytes) => Ok(bytes),
            Err(error) if is_mirror_fallback_error(&error) => {
                eprintln!(
                    "guest-oci-pull: OCI mirror blob {} failed ({error}); falling back to direct HTTPS pull",
                    descriptor.digest
                );
                let auth_header = self
                    .resolve_shared_upstream_auth(upstream, upstream_auth, descriptor)
                    .await?;
                self.download_blob_to_vec(upstream, descriptor, auth_header.as_ref())
                    .await
            }
            Err(error) => Err(error),
        }
    }

    async fn send_manifest(
        &self,
        url: &Url,
        auth: Option<&RegistryAuthHeader>,
        via_mirror: bool,
    ) -> Result<Response, RegistryResolverError> {
        let mut request = self
            .http_client(via_mirror)
            .get(url.clone())
            .header(ACCEPT, MANIFEST_ACCEPT)
            .timeout(self.limits.document_timeout);
        if let Some(auth) = auth {
            request = request.header(AUTHORIZATION, auth.header_value()?);
        }
        request
            .send()
            .await
            .map_err(|_| RegistryResolverError::Transport)
    }

    async fn send_manifest_head(
        &self,
        url: &Url,
        auth: Option<&RegistryAuthHeader>,
    ) -> Result<Response, RegistryResolverError> {
        let mut request = self
            .client
            .head(url.clone())
            .header(ACCEPT, MANIFEST_ACCEPT)
            .timeout(self.limits.document_timeout);
        if let Some(auth) = auth {
            request = request.header(AUTHORIZATION, auth.header_value()?);
        }
        request
            .send()
            .await
            .map_err(|_| RegistryResolverError::Transport)
    }

    async fn resolve_unauthorized_auth(
        &self,
        headers: &reqwest::header::HeaderMap,
        repository: &str,
    ) -> Result<RegistryAuthHeader, RegistryResolverError> {
        let is_basic_challenge = headers
            .get_all(WWW_AUTHENTICATE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .any(|value| {
                value
                    .trim_start()
                    .get(..5)
                    .is_some_and(|prefix| prefix.eq_ignore_ascii_case("basic"))
            });
        if is_basic_challenge && let Some(auth) = &self.auth {
            return Ok(RegistryAuthHeader::Basic(auth.basic_header_value()?));
        }
        let challenge = bearer_challenge(headers, repository, self.allow_plain_http)?;
        let token = self.fetch_token(challenge).await?;
        Ok(RegistryAuthHeader::Bearer(token))
    }

    /// Verify that the requesting environment's own registry credential still
    /// authorizes the exact `host/repository@digest` manifest via `HEAD` before
    /// reusing any cached private-image disk (cw-security condition 3, #5967).
    /// Any error, timeout, or non-2xx refuses reuse.
    async fn verify_manifest_head(&self, image_ref: &str) -> Result<(), StreamingPullError> {
        let parsed = RegistryReference::parse_normalized(image_ref)?;
        let base = match &self.base_override {
            Some(base) => base.clone(),
            None => parsed.distribution_base_url()?,
        };
        validate_transport_url(&base, self.allow_plain_http, true)?;
        let manifest_url = distribution_url(
            &base,
            parsed.repository(),
            "manifests",
            parsed.manifest_reference(),
        )?;
        let first = self.send_manifest_head(&manifest_url, None).await?;
        let response = if first.status() == StatusCode::UNAUTHORIZED {
            let auth_header = self
                .resolve_unauthorized_auth(first.headers(), parsed.repository())
                .await?;
            self.send_manifest_head(&manifest_url, Some(&auth_header))
                .await?
        } else {
            first
        };
        if !response.status().is_success() {
            return Err(status_error(response.status()).into());
        }
        if let Some(expected_digest) = parsed.digest()
            && let Some(header_digest) = response
                .headers()
                .get("docker-content-digest")
                .map(parse_digest_header)
                .transpose()?
            && &header_digest != expected_digest
        {
            return Err(RegistryResolverError::DigestMismatch.into());
        }
        Ok(())
    }

    async fn admit_manifest_response(
        &self,
        response: Response,
        expected_digest: Option<&Sha256Digest>,
        expected_descriptor: Option<&ResolvedDescriptor>,
    ) -> Result<FetchedDocument, RegistryResolverError> {
        if response.status() != StatusCode::OK {
            return Err(status_error(response.status()));
        }
        let media_type = response_media_type(response.headers())?;
        if !is_index_media_type(&media_type) && !is_manifest_media_type(&media_type) {
            return Err(RegistryResolverError::UnsupportedMediaType);
        }
        let header_digest = response
            .headers()
            .get("docker-content-digest")
            .map(parse_digest_header)
            .transpose()?;
        let bytes = bounded_response_body(response, MAXIMUM_DOCUMENT_BYTES).await?;
        let size =
            u64::try_from(bytes.len()).map_err(|_| RegistryResolverError::DocumentTooLarge)?;
        let digest = Sha256Digest::parse(&format!("sha256:{:x}", Sha256::digest(&bytes)))?;
        if expected_digest.is_some_and(|expected| expected != &digest)
            || header_digest
                .as_ref()
                .is_some_and(|header| header != &digest)
        {
            return Err(RegistryResolverError::DigestMismatch);
        }
        if let Some(expected) = expected_descriptor
            && (expected.digest != digest
                || expected.size != size
                || expected.media_type != media_type)
        {
            return Err(RegistryResolverError::DescriptorMismatch);
        }
        Ok(FetchedDocument {
            descriptor: ResolvedDescriptor {
                media_type,
                digest,
                size,
            },
            bytes,
        })
    }

    async fn fetch_token(
        &self,
        challenge: BearerChallenge,
    ) -> Result<BearerToken, RegistryResolverError> {
        let mut url = challenge.realm;
        {
            let mut query = url.query_pairs_mut();
            if let Some(service) = challenge.service {
                query.append_pair("service", &service);
            }
            query.append_pair("scope", &challenge.scope);
        }
        let mut request = self.client.get(url).timeout(self.limits.document_timeout);
        if let Some(auth) = &self.auth {
            request = request.header(AUTHORIZATION, auth.basic_header_value()?);
        }
        let response = request
            .send()
            .await
            .map_err(|_| RegistryResolverError::Transport)?;
        if response.status() != StatusCode::OK {
            return Err(RegistryResolverError::AuthenticationFailed);
        }
        let bytes =
            Zeroizing::new(bounded_response_body(response, MAXIMUM_TOKEN_RESPONSE_BYTES).await?);
        let parsed: AnonymousTokenResponse<'_> = serde_json::from_slice(&bytes)
            .map_err(|_| RegistryResolverError::AuthenticationFailed)?;
        let token = match (parsed.token, parsed.access_token) {
            (Some(first), Some(second)) if first == second => first,
            (Some(token), None) | (None, Some(token)) => token,
            _ => return Err(RegistryResolverError::AuthenticationFailed),
        };
        BearerToken::new(token)
    }

    async fn fetch_small_blob(
        &self,
        endpoint: &PullEndpoint,
        descriptor: &ResolvedDescriptor,
        auth: Option<&RegistryAuthHeader>,
    ) -> Result<Vec<u8>, RegistryResolverError> {
        let response = self
            .open_blob_response(endpoint, descriptor, auth, self.limits.document_timeout)
            .await?;
        let bytes = bounded_response_body(response, MAXIMUM_DOCUMENT_BYTES).await?;
        if bytes.len() as u64 != descriptor.size {
            return Err(RegistryResolverError::DescriptorMismatch);
        }
        let digest = Sha256Digest::parse(&format!("sha256:{:x}", Sha256::digest(&bytes)))?;
        if digest != descriptor.digest {
            return Err(RegistryResolverError::DigestMismatch);
        }
        Ok(bytes)
    }

    async fn download_blob_to_vec(
        &self,
        endpoint: &PullEndpoint,
        descriptor: &ResolvedDescriptor,
        auth: Option<&RegistryAuthHeader>,
    ) -> Result<Vec<u8>, StreamingPullError> {
        let mut attempt = 1;
        loop {
            match self
                .download_blob_vec_once(endpoint, descriptor, auth)
                .await
            {
                Ok(bytes) => return Ok(bytes),
                Err(StreamingPullError::Registry(RegistryResolverError::Transport))
                    if attempt < BLOB_ATTEMPTS =>
                {
                    attempt += 1;
                }
                Err(error) => return Err(error),
            }
        }
    }

    async fn download_blob_vec_once(
        &self,
        endpoint: &PullEndpoint,
        descriptor: &ResolvedDescriptor,
        auth: Option<&RegistryAuthHeader>,
    ) -> Result<Vec<u8>, StreamingPullError> {
        let response = self
            .open_blob_response(endpoint, descriptor, auth, self.limits.pull_timeout)
            .await?;
        let mut stream = response.bytes_stream();
        let cap = usize::try_from(descriptor.size).unwrap_or(0);
        let mut out = Vec::with_capacity(cap);
        let mut written = 0_u64;
        let mut digest = Sha256::new();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|_| RegistryResolverError::Transport)?;
            let next_written = written
                .checked_add(chunk.len() as u64)
                .ok_or(RegistryResolverError::DescriptorMismatch)?;
            if next_written > descriptor.size {
                return Err(RegistryResolverError::DescriptorMismatch.into());
            }
            out.extend_from_slice(&chunk);
            digest.update(&chunk);
            written = next_written;
        }
        if written != descriptor.size {
            return Err(RegistryResolverError::Transport.into());
        }
        let actual = Sha256Digest::parse(&format!("sha256:{:x}", digest.finalize()))?;
        if actual != descriptor.digest {
            return Err(RegistryResolverError::DigestMismatch.into());
        }
        Ok(out)
    }

    async fn open_blob_response(
        &self,
        endpoint: &PullEndpoint,
        descriptor: &ResolvedDescriptor,
        auth: Option<&RegistryAuthHeader>,
        timeout: Duration,
    ) -> Result<Response, RegistryResolverError> {
        let mut url = distribution_url(
            &endpoint.base,
            &endpoint.repository,
            "blobs",
            descriptor.digest.as_str(),
        )?;
        let mut response = self
            .send_blob(&url, auth, timeout, endpoint.via_mirror)
            .await?;
        for _ in 0..MAXIMUM_REDIRECTS {
            if response.status().is_redirection() {
                let location = response
                    .headers()
                    .get(LOCATION)
                    .and_then(|value| value.to_str().ok())
                    .ok_or(RegistryResolverError::UnsafeRedirect)?;
                url = url
                    .join(location)
                    .map_err(|_| RegistryResolverError::UnsafeRedirect)?;
                validate_transport_url(&url, self.allow_plain_http, false)?;
                // Never forward Authorization headers or mirror plain-HTTP allowance to redirect targets.
                response = self.send_blob(&url, None, timeout, false).await?;
                continue;
            }
            break;
        }
        if response.status().is_redirection() {
            return Err(RegistryResolverError::TooManyRedirects);
        }
        if response.status() != StatusCode::OK {
            return Err(status_error(response.status()));
        }
        if let Some(length) = response
            .headers()
            .get(CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<u64>().ok())
            && length != descriptor.size
        {
            return Err(RegistryResolverError::DescriptorMismatch);
        }
        Ok(response)
    }

    async fn send_blob(
        &self,
        url: &Url,
        auth: Option<&RegistryAuthHeader>,
        timeout: Duration,
        via_mirror: bool,
    ) -> Result<Response, RegistryResolverError> {
        let mut request = self
            .http_client(via_mirror)
            .get(url.clone())
            .timeout(timeout);
        if let Some(auth) = auth {
            request = request.header(AUTHORIZATION, auth.header_value()?);
        }
        request
            .send()
            .await
            .map_err(|_| RegistryResolverError::Transport)
    }
}

struct FetchedDocument {
    descriptor: ResolvedDescriptor,
    bytes: Vec<u8>,
}

/// Pull an arbitrary OCI image reference and stream-unpack it layer by layer
/// onto `image_dir` with zero scratch disk I/O. Enforces `limits.pull_timeout`
/// end-to-end.
pub async fn pull_and_unpack_image_disk(
    image_ref: &str,
    image_dir: &Path,
    build_id: BuildId,
    limits: StreamingPullLimits,
) -> Result<StreamingPullOutcome, StreamingPullError> {
    pull_and_unpack_image_disk_with_auth(image_ref, image_dir, build_id, limits, None).await
}

/// [`pull_and_unpack_image_disk`] with optional private registry authentication
/// (#5967). In hosted Sandboxes, `auth.secret` carries only a per-environment
/// static `cwp1_` placeholder swapped at the credential front door.
pub async fn pull_and_unpack_image_disk_with_auth(
    image_ref: &str,
    image_dir: &Path,
    build_id: BuildId,
    limits: StreamingPullLimits,
    auth: Option<OciPullAuth>,
) -> Result<StreamingPullOutcome, StreamingPullError> {
    pull_and_unpack_image_disk_with_options(image_ref, image_dir, build_id, limits, auth, None)
        .await
}

/// [`pull_and_unpack_image_disk_with_auth`] with an optional in-cluster
/// pull-through OCI mirror address used strictly for unauthenticated pulls
/// from [`MIRRORED_PUBLIC_REGISTRIES`], with automatic fallback to upstream HTTPS.
pub async fn pull_and_unpack_image_disk_with_options(
    image_ref: &str,
    image_dir: &Path,
    build_id: BuildId,
    limits: StreamingPullLimits,
    auth: Option<OciPullAuth>,
    oci_mirror_addr: Option<SocketAddrV4>,
) -> Result<StreamingPullOutcome, StreamingPullError> {
    pull_and_unpack_image_disk_with_erofs(
        image_ref,
        image_dir,
        build_id,
        limits,
        auth,
        oci_mirror_addr,
        None,
    )
    .await
}

/// [`pull_and_unpack_image_disk_with_options`] with optional in-KVM per-layer
/// EROFS conversion and authenticated host upload (`For #8109`, Wave 1B 3b).
pub async fn pull_and_unpack_image_disk_with_erofs(
    image_ref: &str,
    image_dir: &Path,
    build_id: BuildId,
    limits: StreamingPullLimits,
    auth: Option<OciPullAuth>,
    oci_mirror_addr: Option<SocketAddrV4>,
    erofs_options: Option<ErofsPullOptions>,
) -> Result<StreamingPullOutcome, StreamingPullError> {
    let client = PullClient::new(limits, auth, oci_mirror_addr)?;
    tokio::time::timeout(
        limits.pull_timeout,
        client.pull_and_unpack_with_erofs(image_ref, image_dir, build_id, erofs_options.as_ref()),
    )
    .await
    .map_err(|_| StreamingPullError::Timeout)?
}

/// Perform an exact manifest `HEAD` under `auth` before reusing any cached
/// private-image disk (cw-security condition 3, #5967). Any error, timeout, or
/// non-2xx refuses reuse.
pub async fn verify_private_manifest_head(
    image_ref: &str,
    auth: OciPullAuth,
    limits: StreamingPullLimits,
) -> Result<(), StreamingPullError> {
    let client = PullClient::new(limits, Some(auth), None)?;
    tokio::time::timeout(
        limits.document_timeout,
        client.verify_manifest_head(image_ref),
    )
    .await
    .map_err(|_| StreamingPullError::Timeout)?
}

fn validate_mirror_base_url(
    url: &Url,
    pinned_mirror: SocketAddrV4,
) -> Result<(), RegistryResolverError> {
    let expected_host = pinned_mirror.ip().to_string();
    if url.scheme() != "http"
        || url.host_str() != Some(expected_host.as_str())
        || url.port() != Some(pinned_mirror.port())
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || url.path() != "/"
    {
        return Err(RegistryResolverError::UnsafeUrl);
    }
    Ok(())
}

fn is_mirror_fallback_error(error: &StreamingPullError) -> bool {
    matches!(error, StreamingPullError::Registry(_))
}

fn layer_encoding(media_type: &str) -> Result<LayerEncoding, StreamingPullError> {
    match media_type {
        OCI_LAYER => Ok(LayerEncoding::Tar),
        OCI_LAYER_GZIP | DOCKER_LAYER_GZIP => Ok(LayerEncoding::Gzip),
        OCI_LAYER_ZSTD => Ok(LayerEncoding::Zstd),
        other => Err(StreamingPullError::UnsupportedLayerEncoding(
            other.to_owned(),
        )),
    }
}

fn sha256_value(digest: &Sha256Digest) -> Result<Sha256Value, RegistryResolverError> {
    Sha256Value::parse_digest(digest.as_str()).map_err(|_| RegistryResolverError::DigestMismatch)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::Write as _;

    use flate2::Compression;
    use flate2::write::GzEncoder;
    use ruzstd::encoding::{CompressionLevel, compress_to_vec};
    use serde_json::json;
    use wiremock::matchers::{header, method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;
    use crate::supervisor_metadata::oci::{OCI_CONFIG, OCI_LAYER_GZIP, OCI_MANIFEST};

    fn tar_file(entry_path: &str, content: &[u8]) -> Vec<u8> {
        let uid = u64::from(rustix::process::getuid().as_raw());
        let gid = u64::from(rustix::process::getgid().as_raw());
        let mut builder = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_ustar();
        header.set_path(entry_path).unwrap();
        header.set_entry_type(tar::EntryType::Regular);
        header.set_mode(0o644);
        header.set_uid(uid);
        header.set_gid(gid);
        header.set_mtime(1);
        header.set_size(content.len() as u64);
        header.set_cksum();
        builder.append(&header, content).unwrap();
        builder.finish().unwrap();
        builder.into_inner().unwrap()
    }

    fn gzip(bytes: &[u8]) -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(bytes).unwrap();
        encoder.finish().unwrap()
    }

    fn sha256_str(bytes: &[u8]) -> String {
        format!("sha256:{:x}", Sha256::digest(bytes))
    }

    #[tokio::test]
    async fn streams_short_name_oci_image_with_bearer_auth_and_cleans_up_scratch() {
        let server = MockServer::start().await;
        let base = Url::parse(&format!("{}/", server.uri())).unwrap();

        let layer1_tar = tar_file("etc/os-release", b"NAME=CustomOS\n");
        let layer1_gz = gzip(&layer1_tar);
        let layer1_digest = sha256_str(&layer1_gz);
        let layer1_diff = sha256_str(&layer1_tar);

        let layer2_tar = tar_file("usr/local/bin/hello", b"#!/bin/sh\necho hi\n");
        let layer2_zst = compress_to_vec(layer2_tar.as_slice(), CompressionLevel::Fastest);
        let layer2_digest = sha256_str(&layer2_zst);
        let layer2_diff = sha256_str(&layer2_tar);

        let config = serde_json::to_vec(&json!({
            "architecture": "amd64",
            "os": "linux",
            "config": {
                "Env": ["PATH=/usr/local/bin:/usr/bin:/bin"],
                "Labels": { "sh.codewire.init": "image" }
            },
            "rootfs": {
                "type": "layers",
                "diff_ids": [layer1_diff, layer2_diff]
            }
        }))
        .unwrap();
        let config_digest = sha256_str(&config);
        let manifest = serde_json::to_vec(&json!({
            "schemaVersion": 2,
            "mediaType": OCI_MANIFEST,
            "config": {
                "mediaType": OCI_CONFIG,
                "digest": config_digest,
                "size": config.len()
            },
            "layers": [
                {
                    "mediaType": OCI_LAYER_GZIP,
                    "digest": layer1_digest,
                    "size": layer1_gz.len()
                },
                {
                    "mediaType": OCI_LAYER_ZSTD,
                    "digest": layer2_digest,
                    "size": layer2_zst.len()
                }
            ]
        }))
        .unwrap();
        let manifest_digest = sha256_str(&manifest);

        let challenge = format!(
            "Bearer realm=\"{}/token\",service=\"registry.test\",scope=\"repository:library/ubuntu:pull\"",
            server.uri()
        );
        Mock::given(method("GET"))
            .and(path("/v2/library/ubuntu/manifests/24.04"))
            .respond_with(ResponseTemplate::new(401).insert_header("www-authenticate", challenge))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/token"))
            .and(query_param("service", "registry.test"))
            .and(query_param("scope", "repository:library/ubuntu:pull"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "token": "tok-123" })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v2/library/ubuntu/manifests/24.04"))
            .and(header("authorization", "Bearer tok-123"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", OCI_MANIFEST)
                    .insert_header("docker-content-digest", manifest_digest.as_str())
                    .set_body_bytes(manifest),
            )
            .mount(&server)
            .await;
        for (digest, body) in [
            (&config_digest, config.clone()),
            (&layer1_digest, layer1_gz.clone()),
            (&layer2_digest, layer2_zst.clone()),
        ] {
            Mock::given(method("GET"))
                .and(path(format!("/v2/library/ubuntu/blobs/{digest}")))
                .and(header("authorization", "Bearer tok-123"))
                .respond_with(ResponseTemplate::new(200).set_body_bytes(body))
                .mount(&server)
                .await;
        }

        let image_dir = tempfile::tempdir().unwrap();
        let client = PullClient::for_test(
            base,
            OciArchitecture::Amd64,
            StreamingPullLimits::HOSTED_DEFAULT,
        )
        .unwrap();

        let outcome = client
            .pull_and_unpack("ubuntu:24.04", image_dir.path(), [0x55; 16])
            .await
            .unwrap();
        assert_eq!(
            outcome.canonical_reference,
            "docker.io/library/ubuntu:24.04"
        );
        assert_eq!(outcome.layer_count, 2);
        assert_eq!(
            outcome.total_compressed_bytes,
            (layer1_gz.len() + layer2_zst.len()) as u64
        );
        assert_eq!(
            fs::read_to_string(image_dir.path().join("lower/etc/os-release")).unwrap(),
            "NAME=CustomOS\n"
        );
        assert_eq!(
            fs::read_to_string(image_dir.path().join("lower/usr/local/bin/hello")).unwrap(),
            "#!/bin/sh\necho hi\n"
        );
        assert_eq!(
            fs::read(image_dir.path().join("config.json")).unwrap(),
            config
        );
        assert!(image_dir.path().join("meta.json").is_file());
        assert!(image_dir.path().join("rootfs.complete").is_file());
    }

    #[tokio::test]
    async fn rejects_image_exceeding_compressed_layer_limit_before_downloading() {
        let server = MockServer::start().await;
        let base = Url::parse(&format!("{}/", server.uri())).unwrap();

        let layer_tar = tar_file("big.bin", &vec![7_u8; 4096]);
        let layer_gz = gzip(&layer_tar);
        let layer_digest = sha256_str(&layer_gz);
        let layer_diff = sha256_str(&layer_tar);
        let config = serde_json::to_vec(&json!({
            "architecture": "amd64",
            "os": "linux",
            "rootfs": { "type": "layers", "diff_ids": [layer_diff] }
        }))
        .unwrap();
        let manifest = serde_json::to_vec(&json!({
            "schemaVersion": 2,
            "mediaType": OCI_MANIFEST,
            "config": {
                "mediaType": OCI_CONFIG,
                "digest": sha256_str(&config),
                "size": config.len()
            },
            "layers": [{
                "mediaType": OCI_LAYER_GZIP,
                "digest": layer_digest,
                "size": layer_gz.len()
            }]
        }))
        .unwrap();
        Mock::given(method("GET"))
            .and(path("/v2/library/ubuntu/manifests/latest"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", OCI_MANIFEST)
                    .insert_header("docker-content-digest", sha256_str(&manifest))
                    .set_body_bytes(manifest),
            )
            .mount(&server)
            .await;

        let mut limits = StreamingPullLimits::HOSTED_DEFAULT;
        limits.max_compressed_layer_bytes = 16;
        let client = PullClient::for_test(base, OciArchitecture::Amd64, limits).unwrap();
        let image_dir = tempfile::tempdir().unwrap();
        let err = client
            .pull_and_unpack("ubuntu", image_dir.path(), [0x11; 16])
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            StreamingPullError::CompressedLayerTooLarge { .. }
        ));
    }

    async fn mount_single_layer_image(server: &MockServer, repo_path: &str, tag: &str) {
        let layer_tar = tar_file("etc/mirror-marker", b"ok\n");
        let layer_gz = gzip(&layer_tar);
        let layer_digest = sha256_str(&layer_gz);
        let layer_diff = sha256_str(&layer_tar);
        let config = serde_json::to_vec(&json!({
            "architecture": "amd64",
            "os": "linux",
            "rootfs": { "type": "layers", "diff_ids": [layer_diff] }
        }))
        .unwrap();
        let config_digest = sha256_str(&config);
        let manifest = serde_json::to_vec(&json!({
            "schemaVersion": 2,
            "mediaType": OCI_MANIFEST,
            "config": {
                "mediaType": OCI_CONFIG,
                "digest": config_digest,
                "size": config.len()
            },
            "layers": [{
                "mediaType": OCI_LAYER_GZIP,
                "digest": layer_digest,
                "size": layer_gz.len()
            }]
        }))
        .unwrap();
        Mock::given(method("GET"))
            .and(path(format!("/v2/{repo_path}/manifests/{tag}")))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", OCI_MANIFEST)
                    .insert_header("docker-content-digest", sha256_str(&manifest))
                    .set_body_bytes(manifest),
            )
            .mount(server)
            .await;
        for (digest, body) in [(&config_digest, config), (&layer_digest, layer_gz)] {
            Mock::given(method("GET"))
                .and(path(format!("/v2/{repo_path}/blobs/{digest}")))
                .respond_with(ResponseTemplate::new(200).set_body_bytes(body))
                .mount(server)
                .await;
        }
    }

    #[tokio::test]
    async fn public_pull_uses_mirror_prefix_and_falls_back_on_mirror_failure() {
        let upstream = MockServer::start().await;
        let mirror = MockServer::start().await;
        let mirror_addr: SocketAddrV4 = match mirror.address() {
            std::net::SocketAddr::V4(v4) => *v4,
            other => panic!("expected IPv4 mock server, got {other}"),
        };
        let upstream_base = Url::parse(&format!("{}/", upstream.uri())).unwrap();

        mount_single_layer_image(&mirror, "docker.io/library/alpine", "3.21").await;
        let client = PullClient::for_test_with_mirror(
            upstream_base.clone(),
            OciArchitecture::Amd64,
            StreamingPullLimits::HOSTED_DEFAULT,
            None,
            Some(mirror_addr),
        )
        .unwrap();
        let image_dir = tempfile::tempdir().unwrap();
        let outcome = client
            .pull_and_unpack("alpine:3.21", image_dir.path(), [0x22; 16])
            .await
            .unwrap();
        assert_eq!(outcome.canonical_reference, "docker.io/library/alpine:3.21");
        assert!(upstream.received_requests().await.unwrap().is_empty());
        assert!(!mirror.received_requests().await.unwrap().is_empty());

        // When mirror returns 502, pull transparently falls back to upstream.
        let broken_mirror = MockServer::start().await;
        let broken_addr: SocketAddrV4 = match broken_mirror.address() {
            std::net::SocketAddr::V4(v4) => *v4,
            other => panic!("expected IPv4 mock server, got {other}"),
        };
        Mock::given(method("GET"))
            .and(path("/v2/docker.io/library/alpine/manifests/3.21"))
            .respond_with(ResponseTemplate::new(502))
            .mount(&broken_mirror)
            .await;
        mount_single_layer_image(&upstream, "library/alpine", "3.21").await;
        let fallback_client = PullClient::for_test_with_mirror(
            upstream_base,
            OciArchitecture::Amd64,
            StreamingPullLimits::HOSTED_DEFAULT,
            None,
            Some(broken_addr),
        )
        .unwrap();
        let fallback_dir = tempfile::tempdir().unwrap();
        let fallback_outcome = fallback_client
            .pull_and_unpack("alpine:3.21", fallback_dir.path(), [0x33; 16])
            .await
            .unwrap();
        assert_eq!(
            fallback_outcome.canonical_reference,
            "docker.io/library/alpine:3.21"
        );
        assert!(!upstream.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn private_auth_and_non_allowlisted_registries_never_use_mirror() {
        let upstream = MockServer::start().await;
        let mirror = MockServer::start().await;
        let mirror_addr: SocketAddrV4 = match mirror.address() {
            std::net::SocketAddr::V4(v4) => *v4,
            other => panic!("expected IPv4 mock server, got {other}"),
        };
        let upstream_base = Url::parse(&format!("{}/", upstream.uri())).unwrap();

        mount_single_layer_image(&upstream, "library/alpine", "3.21").await;
        let auth_client = PullClient::for_test_with_mirror(
            upstream_base.clone(),
            OciArchitecture::Amd64,
            StreamingPullLimits::HOSTED_DEFAULT,
            Some(OciPullAuth {
                username: "user".to_owned(),
                secret: Zeroizing::new("cwp1_0000000000000001".to_owned()),
                extra_ca_der: None,
            }),
            Some(mirror_addr),
        )
        .unwrap();
        let dir1 = tempfile::tempdir().unwrap();
        auth_client
            .pull_and_unpack("alpine:3.21", dir1.path(), [0x44; 16])
            .await
            .unwrap();
        assert!(mirror.received_requests().await.unwrap().is_empty());

        mount_single_layer_image(&upstream, "team/custom", "1.0").await;
        let custom_client = PullClient::for_test_with_mirror(
            upstream_base,
            OciArchitecture::Amd64,
            StreamingPullLimits::HOSTED_DEFAULT,
            None,
            Some(mirror_addr),
        )
        .unwrap();
        let dir2 = tempfile::tempdir().unwrap();
        custom_client
            .pull_and_unpack(
                "registry.example.com/team/custom:1.0",
                dir2.path(),
                [0x55; 16],
            )
            .await
            .unwrap();
        assert!(mirror.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn pipelined_multi_layer_pull_preserves_order_whiteouts_and_cleans_scratch() {
        fn tar_entries(entries: &[(&str, &[u8])]) -> Vec<u8> {
            let uid = u64::from(rustix::process::getuid().as_raw());
            let gid = u64::from(rustix::process::getgid().as_raw());
            let mut builder = tar::Builder::new(Vec::new());
            for (entry_path, content) in entries {
                let mut header = tar::Header::new_ustar();
                header.set_path(entry_path).unwrap();
                header.set_entry_type(tar::EntryType::Regular);
                header.set_mode(0o644);
                header.set_uid(uid);
                header.set_gid(gid);
                header.set_mtime(1);
                header.set_size(content.len() as u64);
                header.set_cksum();
                builder.append(&header, *content).unwrap();
            }
            builder.finish().unwrap();
            builder.into_inner().unwrap()
        }

        let server = MockServer::start().await;
        let base = Url::parse(&format!("{}/", server.uri())).unwrap();

        let layers_raw = [
            tar_entries(&[("etc/seq.txt", b"v1"), ("etc/obsolete.txt", b"gone")]),
            tar_entries(&[("etc/seq.txt", b"v2"), ("usr/bin/tool", b"bin-a")]),
            tar_entries(&[("etc/.wh.obsolete.txt", b""), ("etc/layer3.txt", b"3")]),
            tar_entries(&[("etc/seq.txt", b"v4"), ("etc/layer4.txt", b"4")]),
            tar_entries(&[("etc/seq.txt", b"v5-final")]),
        ];

        let mut layer_descs = Vec::new();
        let mut diff_ids = Vec::new();
        for (idx, raw) in layers_raw.iter().enumerate() {
            let diff_sha = format!("sha256:{}", Sha256Value::calculate(raw));
            diff_ids.push(diff_sha);
            let (media_type, compressed) = if idx % 2 == 0 {
                (OCI_LAYER_GZIP, gzip(raw))
            } else {
                (
                    OCI_LAYER_ZSTD,
                    compress_to_vec(raw.as_slice(), CompressionLevel::Fastest),
                )
            };
            let comp_sha = format!("sha256:{}", Sha256Value::calculate(&compressed));
            Mock::given(method("GET"))
                .and(path(format!("/v2/library/multi/blobs/{comp_sha}")))
                .respond_with(
                    ResponseTemplate::new(200)
                        .insert_header("content-length", compressed.len().to_string())
                        .set_body_bytes(compressed.clone()),
                )
                .mount(&server)
                .await;
            layer_descs.push(json!({
                "mediaType": media_type,
                "digest": comp_sha,
                "size": compressed.len(),
            }));
        }

        let config_bytes = serde_json::to_vec(&json!({
            "architecture": "amd64",
            "os": "linux",
            "config": { "Env": ["PATH=/usr/bin:/bin"] },
            "rootfs": { "type": "layers", "diff_ids": diff_ids }
        }))
        .unwrap();
        let config_sha = format!("sha256:{}", Sha256Value::calculate(&config_bytes));
        Mock::given(method("GET"))
            .and(path(format!("/v2/library/multi/blobs/{config_sha}")))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-length", config_bytes.len().to_string())
                    .set_body_bytes(config_bytes.clone()),
            )
            .mount(&server)
            .await;

        let manifest_bytes = serde_json::to_vec(&json!({
            "schemaVersion": 2,
            "mediaType": OCI_MANIFEST,
            "config": {
                "mediaType": OCI_CONFIG,
                "digest": config_sha,
                "size": config_bytes.len(),
            },
            "layers": layer_descs,
        }))
        .unwrap();
        let manifest_sha = format!("sha256:{}", Sha256Value::calculate(&manifest_bytes));
        Mock::given(method("GET"))
            .and(path("/v2/library/multi/manifests/latest"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", OCI_MANIFEST)
                    .insert_header("docker-content-digest", manifest_sha)
                    .set_body_bytes(manifest_bytes),
            )
            .mount(&server)
            .await;

        let image_dir = tempfile::tempdir().unwrap();
        let client = PullClient::for_test(
            base,
            OciArchitecture::Amd64,
            StreamingPullLimits::HOSTED_DEFAULT,
        )
        .unwrap();
        let outcome = client
            .pull_and_unpack("multi:latest", image_dir.path(), [0x77; 16])
            .await
            .unwrap();
        assert_eq!(outcome.layer_count, 5);
        assert_eq!(
            fs::read(image_dir.path().join("lower/etc/seq.txt")).unwrap(),
            b"v5-final"
        );
        assert!(!image_dir.path().join("lower/etc/obsolete.txt").exists());
        assert_eq!(
            fs::read(image_dir.path().join("lower/etc/layer3.txt")).unwrap(),
            b"3"
        );
        assert_eq!(
            fs::read(image_dir.path().join("lower/etc/layer4.txt")).unwrap(),
            b"4"
        );
    }

    #[tokio::test]
    async fn erofs_pull_flattens_deep_10_layer_image_to_8_blobs_and_hits_cache_on_repull() {
        use std::collections::BTreeSet;

        use codewire_vmm_guest_probe::erofs_layer::ErofsUploadKey;

        use crate::erofs_cache::{ErofsUploadReceiver, admit_erofs_layer_file};

        let server = MockServer::start().await;
        let base = Url::parse(&server.uri()).unwrap();

        let mut diff_ids = Vec::new();
        let mut layer_descs = Vec::new();
        for idx in 0..10 {
            let fname = format!("etc/layer{idx}.txt");
            let body = format!("layer-{idx}");
            let mut builder = tar::Builder::new(Vec::new());
            let mut header = tar::Header::new_gnu();
            header.set_size(body.len() as u64);
            header.set_mode(0o644);
            header.set_uid(0);
            header.set_gid(0);
            header.set_mtime(0);
            header.set_cksum();
            builder
                .append_data(&mut header, &fname, body.as_bytes())
                .unwrap();
            builder.finish().unwrap();
            let raw = builder.into_inner().unwrap();
            let diff_sha = format!("sha256:{}", Sha256Value::calculate(&raw));
            let gz = gzip(&raw);
            let comp_sha = format!("sha256:{}", Sha256Value::calculate(&gz));
            diff_ids.push(diff_sha);
            let blob_path = format!("/v2/library/deep/blobs/{comp_sha}");
            Mock::given(method("GET"))
                .and(path(blob_path))
                .respond_with(
                    ResponseTemplate::new(200)
                        .insert_header("content-length", gz.len().to_string())
                        .set_body_bytes(gz.clone()),
                )
                .mount(&server)
                .await;
            layer_descs.push(json!({
                "mediaType": OCI_LAYER_GZIP,
                "digest": comp_sha,
                "size": gz.len(),
            }));
        }

        let config_bytes = serde_json::to_vec(&json!({
            "architecture": "amd64",
            "os": "linux",
            "rootfs": { "type": "layers", "diff_ids": diff_ids },
            "config": { "Cmd": ["/bin/sh"] },
        }))
        .unwrap();
        let config_sha = format!("sha256:{}", Sha256Value::calculate(&config_bytes));
        Mock::given(method("GET"))
            .and(path(format!("/v2/library/deep/blobs/{config_sha}")))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-length", config_bytes.len().to_string())
                    .set_body_bytes(config_bytes.clone()),
            )
            .mount(&server)
            .await;

        let manifest_bytes = serde_json::to_vec(&json!({
            "schemaVersion": 2,
            "mediaType": OCI_MANIFEST,
            "config": {
                "mediaType": OCI_CONFIG,
                "digest": config_sha,
                "size": config_bytes.len(),
            },
            "layers": layer_descs,
        }))
        .unwrap();
        let manifest_sha = format!("sha256:{}", Sha256Value::calculate(&manifest_bytes));
        Mock::given(method("GET"))
            .and(path("/v2/library/deep/manifests/latest"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", OCI_MANIFEST)
                    .insert_header("docker-content-digest", manifest_sha)
                    .set_body_bytes(manifest_bytes),
            )
            .mount(&server)
            .await;

        let work = tempfile::tempdir().unwrap();
        let sock = work.path().join("vsock.sock_7787");
        let staging = work.path().join("erofs-staging");
        let key = ErofsUploadKey::derive("pull-key-1234567890", uuid::Uuid::new_v4(), 1).unwrap();
        let receiver = ErofsUploadReceiver::bind(
            sock.clone(),
            key.clone(),
            staging.clone(),
            BTreeSet::new(),
            None,
            64 * 1024 * 1024,
        )
        .unwrap();

        let image_dir = tempfile::tempdir().unwrap();
        let client = PullClient::for_test(
            base.clone(),
            OciArchitecture::Amd64,
            StreamingPullLimits::HOSTED_DEFAULT,
        )
        .unwrap();
        let opts = ErofsPullOptions {
            upload_key: key.clone(),
            cached_layers: BTreeSet::new(),
            target: ErofsUploadTarget::UnixSocket(sock.clone()),
        };
        let outcome = client
            .pull_and_unpack_with_erofs("deep:latest", image_dir.path(), [0x88; 16], Some(&opts))
            .await
            .unwrap();
        assert_eq!(outcome.layer_count, 10);

        // Host received 8 sealed opaque `.erofs` blobs (7 base + 1 flattened upper group).
        let manifest_keys = receiver.finish().await.unwrap().unwrap();
        assert_eq!(manifest_keys.len(), 8);
        for digest in &manifest_keys {
            let blob = staging.join(format!("{digest}.erofs"));
            assert!(admit_erofs_layer_file(&blob).is_ok());
        }

        // Second pull advertising all 8 cached keys produces 0 new uploads.
        let sock2 = work.path().join("vsock2.sock_7787");
        let staging2 = work.path().join("erofs-staging-2");
        let cached_set: BTreeSet<String> = manifest_keys.iter().cloned().collect();
        let receiver2 = ErofsUploadReceiver::bind(
            sock2.clone(),
            key.clone(),
            staging2.clone(),
            cached_set.clone(),
            None,
            64 * 1024 * 1024,
        )
        .unwrap();
        let image_dir2 = tempfile::tempdir().unwrap();
        let opts2 = ErofsPullOptions {
            upload_key: key,
            cached_layers: cached_set,
            target: ErofsUploadTarget::UnixSocket(sock2),
        };
        let outcome2 = client
            .pull_and_unpack_with_erofs("deep:latest", image_dir2.path(), [0x99; 16], Some(&opts2))
            .await
            .unwrap();
        assert_eq!(outcome2.total_uncompressed_bytes, 0);
        let manifest_keys2 = receiver2.finish().await.unwrap().unwrap();
        assert_eq!(manifest_keys2, manifest_keys);
        assert_eq!(fs::read_dir(&staging2).unwrap().count(), 0);
    }
}
