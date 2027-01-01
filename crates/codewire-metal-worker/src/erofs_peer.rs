//! Cluster-wide P2P `.erofs` layer cache and verified `record.json`
//! distribution over existing mTLS peer fetch (`For #9049` Slice 2B).
//!
//! Security boundary:
//! - Reuses `cw-metal-worker`'s existing peer mTLS SAN authorization
//!   (`require_peer_or_control_mtls`), bearer token auth, and pooled HTTP/2
//!   client rules (`PeerTlsConfig` / `build_peer_http_client`).
//! - The host NEVER parses or mounts any `.erofs` file. Every `<digest>.erofs`
//!   blob is treated as an opaque, read-only, 4 KiB-aligned block file whose
//!   exact SHA-256 is verified on receive before atomic `hard_link`/`rename`
//!   commit into local `erofs-layer-cache`.
//! - Any miss, timeout, auth failure, size violation, alignment violation, or
//!   SHA-256 mismatch fails closed: nothing is committed and the caller falls
//!   back to the local Phase-1 OCI pull VM.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read as _, Seek as _, SeekFrom};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use axum::body::Body;
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse as _, Response};
use bytes::Bytes;
use codewire_vmm_guest_probe::erofs_layer::{
    EROFS_BLOCK_SIZE, MAX_EROFS_LAYER_DISKS, is_valid_layer_digest,
};
use futures::StreamExt as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use tokio::io::AsyncWriteExt as _;
use uuid::Uuid;

use crate::error::WorkerError;
use crate::uffd::sha256_hex;
use crate::uffd_peer::{
    PeerEndpointUrl, PeerTlsConfig, build_peer_http_client, validate_header_value,
};

/// Comma-separated peer `cw-metal-worker` base URLs consulted for pre-converted
/// `.erofs` layers and verified `record.json` metadata before booting a local
/// Phase-1 OCI pull VM.
pub const CW_METAL_EROFS_PEER_URLS_ENV: &str = "CW_METAL_EROFS_PEER_URLS";

/// Response header carrying the content-addressed EROFS layer cache key
/// (`<digest>` of `<digest>.erofs`).
pub const EROFS_DIGEST_HEADER: &str = "x-codewire-erofs-digest";

/// Response header carrying the lowercase hex SHA-256 of the HTTP response
/// body (`.erofs` blob bytes or `record.json` response bytes).
pub const EROFS_SHA256_HEADER: &str = "x-codewire-erofs-sha256";

/// Default timeout for peer `record.json` metadata lookups.
pub const DEFAULT_PEER_EROFS_RECORD_TIMEOUT: Duration = Duration::from_secs(5);

/// Default timeout for streaming a single `.erofs` layer blob from a peer.
pub const DEFAULT_PEER_EROFS_LAYER_TIMEOUT: Duration = Duration::from_secs(60);

/// Maximum serialized `PeerErofsRecordResponse` / `record.json` payload (64 KiB).
pub const MAX_PEER_EROFS_RECORD_BYTES: usize = 64 * 1024;

/// Maximum `.erofs` layer blob size accepted over peer fetch (4 GiB).
pub const MAX_PEER_EROFS_LAYER_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// Maximum number of configured peer worker URLs to prevent unbounded fanout.
pub const MAX_PEER_EROFS_ENDPOINTS: usize = 32;

/// Maximum concurrent peer `.erofs` layer downloads during a single pull.
const MAX_CONCURRENT_PEER_LAYER_FETCHES: usize = 4;

/// Expected `CustomImageDiskRecord::format_version` (matches `IMAGE_DISK_FORMAT_VERSION`).
const EXPECTED_IMAGE_DISK_FORMAT_VERSION: u32 = 1;

/// Maximum logical `disk_bytes` recorded in `CustomImageDiskRecord` (20 GiB).
const MAX_CUSTOM_IMAGE_DISK_BYTES: u64 = 20 * 1024 * 1024 * 1024;

/// Streaming chunk size for serving `.erofs` blobs over HTTP/2 (64 KiB).
const EROFS_STREAM_CHUNK_BYTES: usize = 64 * 1024;

/// Maximum cached `(dev, ino, len) -> sha256_hex` entries on the serving peer.
const SHA256_CACHE_MAX_ENTRIES: usize = 512;

/// Parse a comma-separated list of peer worker base URLs (`CW_METAL_EROFS_PEER_URLS`),
/// deduplicating while preserving order and capping at [`MAX_PEER_EROFS_ENDPOINTS`].
pub fn parse_erofs_peer_urls(raw: Option<&str>) -> Vec<String> {
    let Some(raw) = raw else {
        return Vec::new();
    };
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for entry in raw.split(',') {
        let trimmed = entry.trim().trim_end_matches('/');
        if trimmed.is_empty() {
            continue;
        }
        if seen.insert(trimmed.to_owned()) {
            out.push(trimmed.to_owned());
            if out.len() >= MAX_PEER_EROFS_ENDPOINTS {
                break;
            }
        }
    }
    out
}

/// Wire representation of a sealed `record.json` (`CustomImageDiskRecord`)
/// served by a peer worker for an EROFS-backed custom OCI image.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerCustomImageRecord {
    pub format_version: u32,
    pub build_id: String,
    pub image_reference: String,
    pub disk_bytes: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub erofs_layers: Vec<String>,
}

impl PeerCustomImageRecord {
    pub fn validate(&self) -> Result<(), WorkerError> {
        if self.format_version != EXPECTED_IMAGE_DISK_FORMAT_VERSION
            || self.build_id.trim().is_empty()
            || self.build_id.len() > 128
            || self.image_reference.trim().is_empty()
            || self.image_reference.len() > 1024
            || self.disk_bytes == 0
            || self.disk_bytes > MAX_CUSTOM_IMAGE_DISK_BYTES
            || !self.disk_bytes.is_multiple_of(EROFS_BLOCK_SIZE)
            || self.erofs_layers.is_empty()
            || self.erofs_layers.len() > MAX_EROFS_LAYER_DISKS
            || self
                .erofs_layers
                .iter()
                .any(|digest| !is_valid_layer_digest(digest))
        {
            return Err(WorkerError::InvalidRequest(
                "invalid peer custom OCI image record".into(),
            ));
        }
        Ok(())
    }
}

/// Authenticated peer response for `GET /v1/erofs/records/{image_key}` pairing
/// the sealed `record.json` with the verified SHA-256 of every referenced
/// `<digest>.erofs` blob on disk.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerErofsRecordResponse {
    pub record: PeerCustomImageRecord,
    pub layer_sha256s: BTreeMap<String, String>,
}

impl PeerErofsRecordResponse {
    pub fn validate(&self, expected_image_ref: Option<&str>) -> Result<(), WorkerError> {
        self.record.validate()?;
        if let Some(expected_ref) = expected_image_ref
            && self.record.image_reference.trim() != expected_ref.trim()
        {
            return Err(WorkerError::Vmm(format!(
                "peer record image_reference {} does not match expected {}",
                self.record.image_reference, expected_ref
            )));
        }
        let expected_keys: BTreeSet<&str> = self
            .record
            .erofs_layers
            .iter()
            .map(String::as_str)
            .collect();
        if self.layer_sha256s.len() != expected_keys.len() {
            return Err(WorkerError::Vmm(
                "peer record layer_sha256s keys do not match erofs_layers".into(),
            ));
        }
        for key in expected_keys {
            let Some(sha) = self.layer_sha256s.get(key) else {
                return Err(WorkerError::Vmm(format!(
                    "peer record missing SHA-256 for layer {key}"
                )));
            };
            if !is_valid_layer_digest(sha) {
                return Err(WorkerError::Vmm(format!(
                    "peer record has invalid SHA-256 for layer {key}"
                )));
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct ImmutableFileKey {
    dev: u64,
    ino: u64,
    len: u64,
}

/// Verified open file descriptor and SHA-256 digest for a read-only
/// `<digest>.erofs` layer ready to stream to a peer.
pub struct VerifiedErofsLayerFile {
    pub file: File,
    pub size_bytes: u64,
    pub sha256_hex: String,
}

/// Server-side reader and bounded SHA-256 cache for serving sealed
/// `<digest>.erofs` layers and `record.json` metadata to peer workers.
#[derive(Default)]
pub struct ErofsPeerStore {
    sha256_cache: Mutex<HashMap<ImmutableFileKey, String>>,
}

impl ErofsPeerStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Open and admit `<erofs_cache_dir>/<digest>.erofs` without following
    /// symlinks, returning its verified size and SHA-256 digest with the file
    /// cursor positioned at offset 0.
    pub fn open_verified_layer(
        &self,
        erofs_cache_dir: &Path,
        digest: &str,
        max_bytes: u64,
    ) -> Result<VerifiedErofsLayerFile, WorkerError> {
        if !is_valid_layer_digest(digest) {
            return Err(WorkerError::InvalidRequest(format!(
                "invalid EROFS layer digest {digest:?}"
            )));
        }
        let path = erofs_cache_dir.join(format!("{digest}.erofs"));
        // Hold a shared flock across opening the blob and reading its required
        // `.erofs.sha256` sidecar so peer reads never race with atomic
        // promotion or eviction, releasing before any multi-GB SHA-256 stream.
        let (mut file, size_bytes, file_key, expected_sidecar_sha) = {
            #[cfg(target_os = "linux")]
            let _dir_flock =
                crate::fs_guard::acquire_shared_flock(&erofs_cache_dir.join(".promote.lock"))
                    .ok()
                    .flatten();

            let file = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
                .open(&path)
                .map_err(|err| map_open_error(&path, err))?;
            let meta = file.metadata().map_err(WorkerError::Io)?;
            validate_admitted_erofs_metadata(&meta, max_bytes)?;
            let expected_sidecar_sha =
                crate::erofs_nvme_cache::read_required_sidecar_digest(erofs_cache_dir, digest)
                    .map_err(|err| WorkerError::NotFound(err.to_string()))?;
            let size_bytes = meta.len();
            let file_key = ImmutableFileKey {
                dev: meta.dev(),
                ino: meta.ino(),
                len: size_bytes,
            };
            (file, size_bytes, file_key, expected_sidecar_sha)
        };

        let digest_hex = self.sha256_for_open_file(file_key, &mut file)?;
        if digest_hex != expected_sidecar_sha {
            self.sha256_cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&file_key);
            return Err(WorkerError::NotFound(format!(
                "EROFS layer {digest} SHA-256 mismatch against sidecar: expected {expected_sidecar_sha}, actual {digest_hex}"
            )));
        }
        file.seek(SeekFrom::Start(0)).map_err(WorkerError::Io)?;
        // Best-effort LRU mtime refresh; fails with EPERM for non-owner UIDs.
        let _ = file.set_modified(SystemTime::now());
        Ok(VerifiedErofsLayerFile {
            file,
            size_bytes,
            sha256_hex: digest_hex,
        })
    }

    /// Load and validate `<oci_images_root>/<image_key>/record.json` and
    /// verify that every referenced `<digest>.erofs` layer is admitted in
    /// `erofs_cache_dir`, returning serialized [`PeerErofsRecordResponse`]
    /// bytes and their SHA-256 hex digest.
    pub fn load_verified_record(
        &self,
        oci_images_root: &Path,
        erofs_cache_dir: &Path,
        image_key: &str,
        max_layer_bytes: u64,
    ) -> Result<(Vec<u8>, String), WorkerError> {
        if !is_valid_layer_digest(image_key) {
            return Err(WorkerError::InvalidRequest(format!(
                "invalid OCI image key {image_key:?}"
            )));
        }
        let record_path = oci_images_root.join(image_key).join("record.json");
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&record_path)
            .map_err(|err| map_open_error(&record_path, err))?;
        let meta = file.metadata().map_err(WorkerError::Io)?;
        if !meta.file_type().is_file() {
            return Err(WorkerError::NotFound(format!(
                "record.json for {image_key} is not a regular file"
            )));
        }
        if meta.permissions().mode() & 0o222 != 0 {
            return Err(WorkerError::NotFound(format!(
                "record.json for {image_key} is not sealed read-only"
            )));
        }
        if is_effective_root() && meta.uid() != 0 {
            return Err(WorkerError::NotFound(format!(
                "record.json for {image_key} owned by unexpected uid {} (expected 0)",
                meta.uid()
            )));
        }
        let max_record_u64 = u64::try_from(MAX_PEER_EROFS_RECORD_BYTES).unwrap_or(u64::MAX);
        if meta.len() == 0 || meta.len() > max_record_u64 {
            return Err(WorkerError::NotFound(format!(
                "record.json for {image_key} size {} out of bounds",
                meta.len()
            )));
        }
        let mut raw = Vec::new();
        file.take(max_record_u64)
            .read_to_end(&mut raw)
            .map_err(WorkerError::Io)?;
        let record: PeerCustomImageRecord = serde_json::from_slice(&raw)
            .map_err(|_| WorkerError::NotFound(format!("record.json for {image_key} invalid")))?;
        if record.validate().is_err() {
            return Err(WorkerError::NotFound(format!(
                "record.json for {image_key} has no valid EROFS layers"
            )));
        }

        let mut layer_sha256s = BTreeMap::new();
        for digest in &record.erofs_layers {
            if layer_sha256s.contains_key(digest) {
                continue;
            }
            let verified = self.open_verified_layer(erofs_cache_dir, digest, max_layer_bytes)?;
            layer_sha256s.insert(digest.clone(), verified.sha256_hex);
        }

        let payload = PeerErofsRecordResponse {
            record,
            layer_sha256s,
        };
        let body = serde_json::to_vec(&payload).map_err(|err| {
            WorkerError::Vmm(format!("encode peer EROFS record for {image_key}: {err}"))
        })?;
        if body.len() > MAX_PEER_EROFS_RECORD_BYTES {
            return Err(WorkerError::Vmm(format!(
                "encoded peer EROFS record for {image_key} exceeds {MAX_PEER_EROFS_RECORD_BYTES} bytes"
            )));
        }
        let body_sha256 = sha256_hex(&body);
        Ok((body, body_sha256))
    }

    fn sha256_for_open_file(
        &self,
        key: ImmutableFileKey,
        file: &mut File,
    ) -> Result<String, WorkerError> {
        {
            let cache = self
                .sha256_cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(hit) = cache.get(&key) {
                return Ok(hit.clone());
            }
        }
        let computed = hash_file_sha256(file)?;
        let mut cache = self
            .sha256_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if cache.len() >= SHA256_CACHE_MAX_ENTRIES {
            cache.clear();
        }
        cache.insert(key, computed.clone());
        Ok(computed)
    }
}

/// Build a streaming HTTP response for a verified `.erofs` layer blob without
/// buffering the entire file in memory.
pub fn build_streaming_layer_response(
    digest: &str,
    verified: VerifiedErofsLayerFile,
) -> Result<Response, WorkerError> {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    let content_len = HeaderValue::from_str(&verified.size_bytes.to_string())
        .map_err(|err| WorkerError::Vmm(format!("encode content-length header: {err}")))?;
    headers.insert(header::CONTENT_LENGTH, content_len);
    let digest_val = HeaderValue::from_str(digest)
        .map_err(|err| WorkerError::Vmm(format!("encode {EROFS_DIGEST_HEADER} header: {err}")))?;
    headers.insert(HeaderName::from_static(EROFS_DIGEST_HEADER), digest_val);
    let sha_val = HeaderValue::from_str(&verified.sha256_hex)
        .map_err(|err| WorkerError::Vmm(format!("encode {EROFS_SHA256_HEADER} header: {err}")))?;
    headers.insert(HeaderName::from_static(EROFS_SHA256_HEADER), sha_val);

    let tokio_file = tokio::fs::File::from_std(verified.file);
    let stream = futures::stream::try_unfold(
        (tokio_file, verified.size_bytes),
        |(mut file, remaining)| async move {
            use tokio::io::AsyncReadExt as _;
            if remaining == 0 {
                return Ok::<_, io::Error>(None);
            }
            let to_read = usize::try_from(remaining.min(EROFS_STREAM_CHUNK_BYTES as u64))
                .unwrap_or(EROFS_STREAM_CHUNK_BYTES);
            let mut buf = vec![0_u8; to_read];
            let n = file.read(&mut buf).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated EROFS layer while streaming",
                ));
            }
            buf.truncate(n);
            let next_remaining = remaining.saturating_sub(u64::try_from(n).unwrap_or(0));
            Ok(Some((Bytes::from(buf), (file, next_remaining))))
        },
    );
    Ok((StatusCode::OK, headers, Body::from_stream(stream)).into_response())
}

/// Outcome of fetching a single `.erofs` layer into the local cache.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PeerLayerFetchOutcome {
    AlreadyCached,
    Fetched { bytes: u64, sha256: String },
}

/// Aggregate result of pre-warming a batch of `.erofs` layers from peer workers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PeerPrewarmSummary {
    pub already_cached: usize,
    pub fetched: usize,
    pub missed: usize,
    pub bytes_fetched: u64,
}

/// Pooled HTTP/2 mTLS client for fetching verified `record.json` and
/// `<digest>.erofs` blobs from a single peer `cw-metal-worker`.
#[derive(Clone)]
pub struct HttpPeerErofsClient {
    endpoint: PeerEndpointUrl,
    auth_token: Option<Arc<String>>,
    record_timeout: Duration,
    layer_timeout: Duration,
    max_layer_bytes: u64,
    http_client: reqwest::Client,
    mtls_enabled: bool,
}

impl std::fmt::Debug for HttpPeerErofsClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpPeerErofsClient")
            .field("endpoint", &self.endpoint)
            .field(
                "auth_token",
                &self.auth_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("record_timeout", &self.record_timeout)
            .field("layer_timeout", &self.layer_timeout)
            .field("max_layer_bytes", &self.max_layer_bytes)
            .field("mtls_enabled", &self.mtls_enabled)
            .finish()
    }
}

impl HttpPeerErofsClient {
    pub fn new_with_tls(
        peer_worker_url: &str,
        auth_token: Option<Arc<String>>,
        tls: Option<&PeerTlsConfig>,
    ) -> Result<Self, WorkerError> {
        let endpoint = PeerEndpointUrl::parse(peer_worker_url)?;
        let (http_client, mtls_enabled) =
            build_peer_http_client(&endpoint, DEFAULT_PEER_EROFS_LAYER_TIMEOUT, tls)?;
        Ok(Self {
            endpoint,
            auth_token,
            record_timeout: DEFAULT_PEER_EROFS_RECORD_TIMEOUT,
            layer_timeout: DEFAULT_PEER_EROFS_LAYER_TIMEOUT,
            max_layer_bytes: MAX_PEER_EROFS_LAYER_BYTES,
            http_client,
            mtls_enabled,
        })
    }

    pub fn with_timeouts(mut self, record_timeout: Duration, layer_timeout: Duration) -> Self {
        self.record_timeout = record_timeout;
        self.layer_timeout = layer_timeout;
        self
    }

    pub fn with_max_layer_bytes(mut self, max_layer_bytes: u64) -> Self {
        self.max_layer_bytes = max_layer_bytes;
        self
    }

    pub fn peer_addr(&self) -> &str {
        self.endpoint.connect_addr()
    }

    /// Fetch and strictly verify `GET /v1/erofs/records/{image_key}` from this peer.
    pub async fn fetch_record(
        &self,
        image_key: &str,
        expected_image_ref: Option<&str>,
    ) -> Result<PeerErofsRecordResponse, WorkerError> {
        if !is_valid_layer_digest(image_key) {
            return Err(WorkerError::InvalidRequest(format!(
                "invalid OCI image key {image_key:?}"
            )));
        }
        let path = self
            .endpoint
            .path_for(&format!("/v1/erofs/records/{image_key}"));
        let url = format!("{}{path}", self.endpoint.origin());
        let mut req = self.http_client.get(&url).timeout(self.record_timeout);
        if let Some(token) = &self.auth_token {
            validate_header_value(token, "authorization")?;
            req = req.bearer_auth(token.as_str());
        }
        let mut resp = tokio::time::timeout(self.record_timeout, req.send())
            .await
            .map_err(|_| {
                WorkerError::Vmm(format!(
                    "peer EROFS record fetch {path} from {} timed out",
                    self.endpoint.connect_addr()
                ))
            })?
            .map_err(|err| {
                WorkerError::Vmm(format!(
                    "peer EROFS record fetch {path} from {} failed: {err}",
                    self.endpoint.connect_addr()
                ))
            })?;

        map_peer_status(resp.status().as_u16(), &path)?;

        let expected_sha = require_sha256_header(resp.headers(), &path)?;
        if let Some(len) = resp.content_length()
            && len > u64::try_from(MAX_PEER_EROFS_RECORD_BYTES).unwrap_or(u64::MAX)
        {
            return Err(WorkerError::Vmm(format!(
                "peer EROFS record {path} exceeded {MAX_PEER_EROFS_RECORD_BYTES} bytes"
            )));
        }
        let mut body = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|err| WorkerError::Vmm(format!("read peer EROFS record body {path}: {err}")))?
        {
            if body.len().saturating_add(chunk.len()) > MAX_PEER_EROFS_RECORD_BYTES {
                return Err(WorkerError::Vmm(format!(
                    "peer EROFS record {path} exceeded {MAX_PEER_EROFS_RECORD_BYTES} bytes"
                )));
            }
            body.extend_from_slice(&chunk);
        }

        let actual_sha = sha256_hex(&body);
        if actual_sha != expected_sha {
            return Err(WorkerError::Vmm(format!(
                "peer EROFS record {path} SHA-256 mismatch: expected {expected_sha}, got {actual_sha}"
            )));
        }
        let decoded: PeerErofsRecordResponse = serde_json::from_slice(&body)
            .map_err(|err| WorkerError::Vmm(format!("decode peer EROFS record {path}: {err}")))?;
        decoded.validate(expected_image_ref)?;
        Ok(decoded)
    }

    /// Fetch `<digest>.erofs` from this peer, verify its SHA-256 on receive,
    /// seal it read-only (`0444`), and atomically commit it into
    /// `erofs_cache_dir/<digest>.erofs` via `hard_link` (with `rename` fallback
    /// on cross-device).
    pub async fn fetch_layer_into_cache(
        &self,
        digest: &str,
        expected_sha256: Option<&str>,
        erofs_cache_dir: &Path,
        target_owner: Option<(u32, u32)>,
    ) -> Result<PeerLayerFetchOutcome, WorkerError> {
        if !is_valid_layer_digest(digest) {
            return Err(WorkerError::InvalidRequest(format!(
                "invalid EROFS layer digest {digest:?}"
            )));
        }
        if let Some(expected) = expected_sha256
            && !is_valid_layer_digest(expected)
        {
            return Err(WorkerError::InvalidRequest(format!(
                "invalid expected EROFS SHA-256 {expected:?}"
            )));
        }

        let cache_dir_for_check = erofs_cache_dir.to_path_buf();
        let digest_for_check = digest.to_owned();
        let expected_sha_for_check = expected_sha256.map(str::to_owned);
        let max_layer_bytes = self.max_layer_bytes;
        let already_cached = tokio::task::spawn_blocking(move || -> Result<bool, WorkerError> {
            let cache = crate::erofs_nvme_cache::NvmeErofsLayerCache::new(
                cache_dir_for_check.clone(),
                crate::erofs_nvme_cache::DEFAULT_NVME_EROFS_MAX_ENTRIES,
                crate::erofs_nvme_cache::DEFAULT_NVME_EROFS_MAX_BYTES,
            )
            .with_max_layer_bytes(max_layer_bytes)
            .with_strict_sidecar(true);
            if let Ok(admitted) = cache.admit_layer(&digest_for_check)
                && expected_sha_for_check
                    .as_deref()
                    .is_none_or(|exp| admitted.sha256 == exp)
            {
                return Ok(true);
            }
            fs::create_dir_all(&cache_dir_for_check).map_err(|err| {
                WorkerError::Vmm(format!(
                    "create EROFS layer cache dir {}: {err}",
                    cache_dir_for_check.display()
                ))
            })?;
            fs::set_permissions(&cache_dir_for_check, fs::Permissions::from_mode(0o755)).map_err(
                |err| {
                    WorkerError::Vmm(format!(
                        "chmod EROFS layer cache dir {}: {err}",
                        cache_dir_for_check.display()
                    ))
                },
            )?;
            Ok(false)
        })
        .await
        .map_err(|err| WorkerError::Vmm(format!("check EROFS layer cache task failed: {err}")))??;
        if already_cached {
            return Ok(PeerLayerFetchOutcome::AlreadyCached);
        }

        let path = self
            .endpoint
            .path_for(&format!("/v1/erofs/layers/{digest}"));
        let url = format!("{}{path}", self.endpoint.origin());
        let mut req = self.http_client.get(&url).timeout(self.layer_timeout);
        if let Some(token) = &self.auth_token {
            validate_header_value(token, "authorization")?;
            req = req.bearer_auth(token.as_str());
        }
        let mut resp = tokio::time::timeout(self.layer_timeout, req.send())
            .await
            .map_err(|_| {
                WorkerError::Vmm(format!(
                    "peer EROFS layer fetch {path} from {} timed out",
                    self.endpoint.connect_addr()
                ))
            })?
            .map_err(|err| {
                WorkerError::Vmm(format!(
                    "peer EROFS layer fetch {path} from {} failed: {err}",
                    self.endpoint.connect_addr()
                ))
            })?;

        map_peer_status(resp.status().as_u16(), &path)?;

        let header_sha256 = require_sha256_header(resp.headers(), &path)?;
        if let Some(expected) = expected_sha256
            && header_sha256 != expected
        {
            return Err(WorkerError::Vmm(format!(
                "peer EROFS layer {digest} header SHA-256 {header_sha256} does not match expected {expected}"
            )));
        }
        if let Some(header_digest) = resp
            .headers()
            .get(EROFS_DIGEST_HEADER)
            .and_then(|v| v.to_str().ok())
            && header_digest.trim() != digest
        {
            return Err(WorkerError::Vmm(format!(
                "peer EROFS layer response digest {header_digest:?} does not match requested {digest}"
            )));
        }
        let declared_len = resp.content_length();
        if let Some(len) = declared_len
            && (len == 0 || len > self.max_layer_bytes || !len.is_multiple_of(EROFS_BLOCK_SIZE))
        {
            return Err(WorkerError::Vmm(format!(
                "peer EROFS layer {digest} declared invalid content-length {len}"
            )));
        }

        let tmp_path = erofs_cache_dir.join(format!(".tmp-peer-{digest}-{}", Uuid::new_v4()));
        let _tmp_guard = TempFileGuard::new(tmp_path.clone());
        let mut tmp_file = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&tmp_path)
            .await
            .map_err(WorkerError::Io)?;

        let mut hasher = Sha256::new();
        let mut written: u64 = 0;
        while let Some(chunk) = tokio::time::timeout(self.layer_timeout, resp.chunk())
            .await
            .map_err(|_| {
                WorkerError::Vmm(format!(
                    "peer EROFS layer stream {path} from {} timed out",
                    self.endpoint.connect_addr()
                ))
            })?
            .map_err(|err| {
                WorkerError::Vmm(format!("read peer EROFS layer stream {path}: {err}"))
            })?
        {
            let chunk_len = u64::try_from(chunk.len()).unwrap_or(u64::MAX);
            let next_written = written.saturating_add(chunk_len);
            if next_written > self.max_layer_bytes {
                return Err(WorkerError::Vmm(format!(
                    "peer EROFS layer {digest} exceeded max size {} bytes",
                    self.max_layer_bytes
                )));
            }
            hasher.update(&chunk);
            tmp_file.write_all(&chunk).await.map_err(WorkerError::Io)?;
            written = next_written;
        }

        if written == 0 || !written.is_multiple_of(EROFS_BLOCK_SIZE) {
            return Err(WorkerError::Vmm(format!(
                "peer EROFS layer {digest} received invalid length {written} (must be positive multiple of 4096)"
            )));
        }
        if let Some(expected_len) = declared_len
            && written != expected_len
        {
            return Err(WorkerError::Vmm(format!(
                "peer EROFS layer {digest} length {written} did not match content-length {expected_len}"
            )));
        }

        let actual_sha256 = hex_digest(hasher.finalize());
        if actual_sha256 != header_sha256 {
            return Err(WorkerError::Vmm(format!(
                "peer EROFS layer {digest} SHA-256 mismatch: header {header_sha256}, actual {actual_sha256}"
            )));
        }
        if let Some(expected) = expected_sha256
            && actual_sha256 != expected
        {
            return Err(WorkerError::Vmm(format!(
                "peer EROFS layer {digest} SHA-256 mismatch: expected {expected}, actual {actual_sha256}"
            )));
        }

        tmp_file.sync_all().await.map_err(WorkerError::Io)?;
        drop(tmp_file);

        let cache_dir_for_promote = erofs_cache_dir.to_path_buf();
        let tmp_path_for_promote = tmp_path.clone();
        let digest_for_promote = digest.to_owned();
        let max_layer_bytes = self.max_layer_bytes;
        let outcome = tokio::task::spawn_blocking(move || {
            let cache = crate::erofs_nvme_cache::NvmeErofsLayerCache::new(
                cache_dir_for_promote,
                crate::erofs_nvme_cache::DEFAULT_NVME_EROFS_MAX_ENTRIES,
                crate::erofs_nvme_cache::DEFAULT_NVME_EROFS_MAX_BYTES,
            )
            .with_max_layer_bytes(max_layer_bytes)
            .with_strict_sidecar(true);
            cache.promote_staged_file(
                &tmp_path_for_promote,
                &digest_for_promote,
                Some(&actual_sha256),
                target_owner,
            )
        })
        .await
        .map_err(|err| {
            WorkerError::Vmm(format!("promote peer EROFS layer task failed: {err}"))
        })??;
        match outcome {
            crate::erofs_nvme_cache::ErofsPromoteOutcome::Promoted { bytes, sha256 } => {
                Ok(PeerLayerFetchOutcome::Fetched { bytes, sha256 })
            }
            crate::erofs_nvme_cache::ErofsPromoteOutcome::AlreadyCached { .. } => {
                Ok(PeerLayerFetchOutcome::AlreadyCached)
            }
        }
    }
}

/// Multi-peer coordinator that queries configured peer `cw-metal-worker`
/// instances for verified `record.json` metadata and pre-converted
/// `<digest>.erofs` blobs, failing closed on any miss or integrity error.
#[derive(Clone, Default)]
pub struct PeerErofsFetcher {
    clients: Vec<HttpPeerErofsClient>,
}

impl PeerErofsFetcher {
    pub fn from_clients(clients: Vec<HttpPeerErofsClient>) -> Self {
        Self { clients }
    }

    pub fn from_peer_urls(
        peer_urls: &[String],
        auth_token: Option<Arc<String>>,
        tls: Option<&PeerTlsConfig>,
    ) -> Self {
        let mut clients = Vec::new();
        for url in peer_urls.iter().take(MAX_PEER_EROFS_ENDPOINTS) {
            match HttpPeerErofsClient::new_with_tls(url, auth_token.clone(), tls) {
                Ok(client) => clients.push(client),
                Err(err) => {
                    tracing::warn!(
                        peer_url = %url,
                        error = %err,
                        "skipping invalid peer EROFS worker URL"
                    );
                }
            }
        }
        Self { clients }
    }

    pub fn is_enabled(&self) -> bool {
        !self.clients.is_empty()
    }

    /// Query configured peers for a verified `record.json` matching `image_key`
    /// and `expected_image_ref`. Returns `None` on miss or error (fail-closed).
    pub async fn fetch_record_from_peers(
        &self,
        image_key: &str,
        expected_image_ref: &str,
    ) -> Option<PeerErofsRecordResponse> {
        for client in &self.clients {
            match client
                .fetch_record(image_key, Some(expected_image_ref))
                .await
            {
                Ok(record) => {
                    tracing::debug!(
                        peer = %client.peer_addr(),
                        image_key = %&image_key[..12.min(image_key.len())],
                        layers = record.record.erofs_layers.len(),
                        "resolved verified EROFS image record from peer"
                    );
                    return Some(record);
                }
                Err(WorkerError::NotFound(_)) => continue,
                Err(err) => {
                    tracing::warn!(
                        peer = %client.peer_addr(),
                        image_key = %&image_key[..12.min(image_key.len())],
                        error = %err,
                        "peer EROFS record fetch failed; trying next peer"
                    );
                }
            }
        }
        None
    }

    /// Fetch a single `<digest>.erofs` layer from configured peers into
    /// `erofs_cache_dir`. Returns `None` if no peer serves a valid verified
    /// blob (fail-closed fallback to local pull VM).
    pub async fn fetch_layer_from_peers(
        &self,
        digest: &str,
        expected_sha256: Option<&str>,
        erofs_cache_dir: &Path,
        target_owner: Option<(u32, u32)>,
    ) -> Option<PeerLayerFetchOutcome> {
        for client in &self.clients {
            match client
                .fetch_layer_into_cache(digest, expected_sha256, erofs_cache_dir, target_owner)
                .await
            {
                Ok(outcome) => return Some(outcome),
                Err(WorkerError::NotFound(_)) => continue,
                Err(err) => {
                    tracing::warn!(
                        peer = %client.peer_addr(),
                        digest = %&digest[..12.min(digest.len())],
                        error = %err,
                        "peer EROFS layer fetch rejected or failed; trying next peer"
                    );
                }
            }
        }
        None
    }

    /// Pre-warm a set of EROFS layer digests from peers with bounded
    /// concurrency before launching a local Phase-1 OCI pull VM.
    pub async fn prewarm_layers_from_peers(
        &self,
        layer_keys: &[String],
        expected_sha256s: &BTreeMap<String, String>,
        erofs_cache_dir: &Path,
        target_owner: Option<(u32, u32)>,
    ) -> PeerPrewarmSummary {
        if self.clients.is_empty() || layer_keys.is_empty() {
            return PeerPrewarmSummary::default();
        }
        let unique_keys: Vec<String> = layer_keys
            .iter()
            .filter(|k| is_valid_layer_digest(k))
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        if unique_keys.is_empty() {
            return PeerPrewarmSummary::default();
        }

        let results: Vec<Option<PeerLayerFetchOutcome>> = futures::stream::iter(unique_keys)
            .map(|digest| {
                let expected = expected_sha256s.get(&digest).cloned();
                let cache_dir = erofs_cache_dir.to_path_buf();
                let fetcher = self.clone();
                async move {
                    fetcher
                        .fetch_layer_from_peers(
                            &digest,
                            expected.as_deref(),
                            &cache_dir,
                            target_owner,
                        )
                        .await
                }
            })
            .buffer_unordered(MAX_CONCURRENT_PEER_LAYER_FETCHES)
            .collect()
            .await;

        let mut summary = PeerPrewarmSummary::default();
        for outcome in results {
            match outcome {
                Some(PeerLayerFetchOutcome::AlreadyCached) => summary.already_cached += 1,
                Some(PeerLayerFetchOutcome::Fetched { bytes, .. }) => {
                    summary.fetched += 1;
                    summary.bytes_fetched = summary.bytes_fetched.saturating_add(bytes);
                }
                None => summary.missed += 1,
            }
        }
        summary
    }
}

struct TempFileGuard {
    path: PathBuf,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path }
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        // Best-effort cleanup of temp file (already unlinked on successful commit).
        let _ = fs::remove_file(&self.path);
    }
}

fn map_open_error(path: &Path, err: io::Error) -> WorkerError {
    if err.kind() == io::ErrorKind::NotFound || err.raw_os_error() == Some(libc::ELOOP) {
        WorkerError::NotFound(format!("EROFS cache entry not found at {}", path.display()))
    } else {
        WorkerError::Io(err)
    }
}

fn map_peer_status(status: u16, path: &str) -> Result<(), WorkerError> {
    match status {
        200..=299 => Ok(()),
        401 => Err(WorkerError::Unauthorized),
        403 => Err(WorkerError::Forbidden(format!(
            "peer denied EROFS access for {path}"
        ))),
        404 => Err(WorkerError::NotFound(path.to_owned())),
        code => Err(WorkerError::Vmm(format!(
            "peer worker returned HTTP {code} for {path}"
        ))),
    }
}

fn require_sha256_header(headers: &HeaderMap, path: &str) -> Result<String, WorkerError> {
    let raw = headers
        .get(EROFS_SHA256_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .ok_or_else(|| {
            WorkerError::Vmm(format!(
                "peer response {path} missing required {EROFS_SHA256_HEADER} header"
            ))
        })?;
    if !is_valid_layer_digest(raw) {
        return Err(WorkerError::Vmm(format!(
            "peer response {path} has invalid {EROFS_SHA256_HEADER} header {raw:?}"
        )));
    }
    Ok(raw.to_owned())
}

#[cfg(target_os = "linux")]
fn is_effective_root() -> bool {
    crate::fs_guard::is_effective_root()
}

#[cfg(not(target_os = "linux"))]
fn is_effective_root() -> bool {
    false
}

fn validate_admitted_erofs_metadata(
    meta: &fs::Metadata,
    max_bytes: u64,
) -> Result<(), WorkerError> {
    if !meta.file_type().is_file() {
        return Err(WorkerError::NotFound(
            "EROFS layer is not a regular file".into(),
        ));
    }
    if meta.permissions().mode() & 0o222 != 0 {
        return Err(WorkerError::NotFound(
            "EROFS layer is not sealed read-only".into(),
        ));
    }
    if is_effective_root() && meta.uid() != 0 {
        return Err(WorkerError::NotFound(format!(
            "EROFS layer owned by unexpected uid {} (expected 0)",
            meta.uid()
        )));
    }
    let len = meta.len();
    if len == 0 || len > max_bytes || !len.is_multiple_of(EROFS_BLOCK_SIZE) {
        return Err(WorkerError::NotFound(format!(
            "EROFS layer length {len} is invalid"
        )));
    }
    Ok(())
}

fn hash_file_sha256(file: &mut File) -> Result<String, WorkerError> {
    file.seek(SeekFrom::Start(0)).map_err(WorkerError::Io)?;
    let mut hasher = Sha256::new();
    let mut buf = [0_u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).map_err(WorkerError::Io)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex_digest(hasher.finalize()))
}

fn hex_digest(bytes: impl AsRef<[u8]>) -> String {
    let mut out = String::with_capacity(64);
    for byte in bytes.as_ref() {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
#[path = "erofs_peer_tests.rs"]
mod tests;
