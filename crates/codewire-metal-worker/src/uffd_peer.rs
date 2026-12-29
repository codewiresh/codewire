//! Peer HTTP chunk client and live UFFD paging session lifecycle for
//! `cw-metal-worker` (#8109 Milestone 3 Slice 2).
//!
//! Connects `MetalVmManager` to peer `cw-metal-worker` chunk endpoints
//! (`GET /v1/snapshots/{id}/manifest` and `GET /v1/snapshots/{id}/chunks/{idx}`)
//! without adding new HTTP client dependencies, while enforcing tenant scoping,
//! SHA-256 verification, and clean background-prefetch cancellation on VM stop,
//! destroy, or migration fence.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::error::WorkerError;
use crate::types::validate_vm_id;
use crate::uffd::{
    CHUNK_SHA256_HEADER, CachedChunkSource, ChunkManifest, ChunkSource, FaultResolution,
    HOST_PAGE_SIZE, MAX_CHUNK_BYTES, SNAPSHOT_ORG_HEADER, UffdPagerStats, probe_uffd_capability,
    sha256_hex,
};
use crate::uffd_bridge::{FatalFaultCallback, UffdBridge, UffdBridgeMode, UffdFallbackPolicy};
use crate::uffd_packed::{
    R2_CHUNK_MAGIC_V2, compress_zstd_level1, decompress_zstd_bounded, is_zero_page,
};
use crate::uffd_scheduler::DownloadScheduler;

/// Default per-request timeout for peer snapshot manifest and chunk fetches.
pub const DEFAULT_PEER_FETCH_TIMEOUT: Duration = Duration::from_secs(15);

/// Default per-VM read-through chunk cache budget (64 MiB).
pub const DEFAULT_UFFD_CACHE_BYTES: usize = 64 * 1024 * 1024;

/// Default host-wide shared UFFD RAM cache budget (256 MiB).
pub const DEFAULT_HOST_UFFD_CACHE_BYTES: usize = 256 * 1024 * 1024;

/// Header used to negotiate zero-stripped zstd-L1 (`CWUFD02`) peer chunk
/// encoding over pooled HTTP/2 peer links.
pub const CHUNK_ENCODING_HEADER: &str = "x-codewire-chunk-encoding";
/// Value of [`CHUNK_ENCODING_HEADER`] selecting `CWUFD02` peer framing.
pub const CHUNK_ENCODING_CWUFD02: &str = "cwufd02";

/// Fixed header size for `CWUFD02` peer wire frames:
/// 8B magic (`CWUFD02\0`) + 4B `logical_len` + 4B `uncompressed_len`.
const PEER_CWUFD02_HEADER_BYTES: usize = 16;

/// Maximum serialized manifest response size accepted from a peer worker (8 MiB).
const MAX_MANIFEST_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

/// Maximum raw chunk response size accepted from a peer worker (`MAX_CHUNK_BYTES` + 16 KiB headers).
const MAX_CHUNK_RESPONSE_BYTES: usize = (MAX_CHUNK_BYTES as usize) + 16 * 1024;

/// Request body for `POST /v1/vms/{vm_id}/uffd/fault`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DemandFaultRequest {
    pub guest_offset: u64,
}

/// Serializable summary of a [`FaultResolution`] returned by `POST /v1/vms/{vm_id}/uffd/fault`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FaultResolutionKind {
    CopiedChunk { chunk_index: u32, byte_len: usize },
    ZeroPage { chunk_index: u32, byte_len: usize },
    AlreadyResolved { chunk_index: u32 },
}

impl From<FaultResolution> for FaultResolutionKind {
    fn from(value: FaultResolution) -> Self {
        match value {
            FaultResolution::CopiedChunk {
                chunk_index,
                byte_len,
            } => Self::CopiedChunk {
                chunk_index,
                byte_len,
            },
            FaultResolution::ZeroPage {
                chunk_index,
                byte_len,
            } => Self::ZeroPage {
                chunk_index,
                byte_len,
            },
            FaultResolution::AlreadyResolved { chunk_index } => {
                Self::AlreadyResolved { chunk_index }
            }
        }
    }
}

/// Response body for `POST /v1/vms/{vm_id}/uffd/fault`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DemandFaultResponse {
    pub resolution: FaultResolutionKind,
    pub stats: UffdPagerStats,
}

/// Optional mTLS client configuration for worker-to-worker snapshot manifest
/// and chunk fetches over `https://`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerTlsConfig {
    pub ca_cert_path: PathBuf,
    pub client_cert_path: PathBuf,
    pub client_key_path: PathBuf,
}

/// Validated HTTP/HTTPS peer worker base URL (`http[s]://<host>[:<port>][/<prefix>]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerEndpointUrl {
    is_https: bool,
    origin: String,
    host_header: String,
    connect_addr: String,
    path_prefix: String,
}

impl PeerEndpointUrl {
    /// Parse and validate a peer worker HTTP/HTTPS base URL, rejecting control
    /// characters and non-HTTP(S) schemes.
    pub fn parse(raw: &str) -> Result<Self, WorkerError> {
        let trimmed = raw.trim().trim_end_matches('/');
        if trimmed.is_empty()
            || trimmed
                .bytes()
                .any(|b| b == b'\r' || b == b'\n' || b == 0 || b.is_ascii_whitespace())
        {
            return Err(WorkerError::InvalidRequest(
                "peer_worker_url contains disallowed whitespace or control characters".into(),
            ));
        }
        let (is_https, default_port, rest) = if let Some(rest) = trimmed.strip_prefix("https://") {
            (true, 443_u16, rest)
        } else if let Some(rest) = trimmed.strip_prefix("http://") {
            (false, 80_u16, rest)
        } else {
            return Err(WorkerError::InvalidRequest(format!(
                "peer_worker_url {trimmed:?} must use http:// or https://"
            )));
        };
        let (authority, prefix) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, ""),
        };
        if authority.is_empty() || authority.contains('@') {
            return Err(WorkerError::InvalidRequest(format!(
                "peer_worker_url {trimmed:?} has an invalid authority"
            )));
        }
        let connect_addr = if authority.starts_with('[') {
            if authority.contains("]:") {
                authority.to_owned()
            } else {
                format!("{authority}:{default_port}")
            }
        } else if authority.contains(':') {
            authority.to_owned()
        } else {
            format!("{authority}:{default_port}")
        };
        let scheme = if is_https { "https" } else { "http" };
        Ok(Self {
            is_https,
            origin: format!("{scheme}://{authority}"),
            host_header: authority.to_owned(),
            connect_addr,
            path_prefix: prefix.trim_end_matches('/').to_owned(),
        })
    }

    pub(crate) fn is_https(&self) -> bool {
        self.is_https
    }

    pub(crate) fn origin(&self) -> &str {
        &self.origin
    }

    pub(crate) fn connect_addr(&self) -> &str {
        &self.connect_addr
    }

    pub(crate) fn path_for(&self, suffix: &str) -> String {
        if self.path_prefix.is_empty() {
            suffix.to_owned()
        } else {
            format!("{}{suffix}", self.path_prefix)
        }
    }
}

/// Build a pooled HTTP/2 peer worker client enforcing fail-closed mTLS policy:
/// plaintext `http://` is rejected when `tls` is configured, and `https://`
/// requires `tls`.
pub(crate) fn build_peer_http_client(
    endpoint: &PeerEndpointUrl,
    timeout: Duration,
    tls: Option<&PeerTlsConfig>,
) -> Result<(reqwest::Client, bool), WorkerError> {
    match (endpoint.is_https(), tls) {
        (false, Some(_)) => Err(WorkerError::InvalidRequest(format!(
            "plaintext http:// peer_worker_url {:?} is forbidden when peer mTLS is enabled",
            endpoint.origin()
        ))),
        (true, None) => Err(WorkerError::InvalidRequest(format!(
            "https:// peer_worker_url {:?} requires peer mTLS configuration",
            endpoint.origin()
        ))),
        (false, None) => Ok((build_peer_plain_client(timeout)?, false)),
        (true, Some(tls)) => Ok((build_peer_mtls_client(timeout, tls)?, true)),
    }
}

/// Authenticated, tenant-scoped pooled HTTP/2 client for fetching sparse
/// snapshot manifests and verified (`CWUFD02`) RAM chunks from a peer
/// `cw-metal-worker`.
#[derive(Clone)]
pub struct HttpPeerChunkSource {
    endpoint: PeerEndpointUrl,
    auth_token: Option<Arc<String>>,
    timeout: Duration,
    http_client: reqwest::Client,
    mtls_enabled: bool,
}

impl std::fmt::Debug for HttpPeerChunkSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpPeerChunkSource")
            .field("endpoint", &self.endpoint)
            .field(
                "auth_token",
                &self.auth_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("timeout", &self.timeout)
            .field("mtls_enabled", &self.mtls_enabled)
            .finish()
    }
}

impl HttpPeerChunkSource {
    pub fn new(
        peer_worker_url: &str,
        auth_token: Option<Arc<String>>,
        timeout: Duration,
    ) -> Result<Self, WorkerError> {
        Self::new_with_tls(peer_worker_url, auth_token, timeout, None)
    }

    pub fn new_with_tls(
        peer_worker_url: &str,
        auth_token: Option<Arc<String>>,
        timeout: Duration,
        tls: Option<&PeerTlsConfig>,
    ) -> Result<Self, WorkerError> {
        let endpoint = PeerEndpointUrl::parse(peer_worker_url)?;
        let (http_client, mtls_enabled) = build_peer_http_client(&endpoint, timeout, tls)?;
        Ok(Self {
            endpoint,
            auth_token,
            timeout,
            http_client,
            mtls_enabled,
        })
    }

    /// Fetch and validate a tenant-scoped [`ChunkManifest`] from the peer worker.
    pub async fn fetch_manifest(
        &self,
        organization_id: &str,
        snapshot_id: &str,
    ) -> Result<ChunkManifest, WorkerError> {
        validate_vm_id(snapshot_id).map_err(WorkerError::InvalidRequest)?;
        validate_header_value(organization_id, SNAPSHOT_ORG_HEADER)?;
        let path = self
            .endpoint
            .path_for(&format!("/v1/snapshots/{snapshot_id}/manifest"));
        let resp = self
            .get_raw(&path, organization_id, MAX_MANIFEST_RESPONSE_BYTES, false)
            .await?;
        let manifest: ChunkManifest = serde_json::from_slice(&resp.body).map_err(|err| {
            WorkerError::Uffd(format!(
                "decode peer snapshot manifest for {snapshot_id}: {err}"
            ))
        })?;
        manifest.validate()?;
        if manifest.organization_id != organization_id || manifest.snapshot_id != snapshot_id {
            return Err(WorkerError::EpochFencingViolation(format!(
                "peer manifest identity mismatch for snapshot {snapshot_id}"
            )));
        }
        Ok(manifest)
    }

    async fn get_raw(
        &self,
        path: &str,
        organization_id: &str,
        max_bytes: usize,
        accept_cwufd02: bool,
    ) -> Result<RawHttpResponse, WorkerError> {
        tokio::time::timeout(
            self.timeout,
            self.get_raw_pooled(path, organization_id, max_bytes, accept_cwufd02),
        )
        .await
        .map_err(|_| {
            WorkerError::Uffd(format!(
                "peer chunk fetch {path} from {} timed out after {}s",
                self.endpoint.connect_addr,
                self.timeout.as_secs()
            ))
        })?
    }

    async fn get_raw_pooled(
        &self,
        path: &str,
        organization_id: &str,
        max_bytes: usize,
        accept_cwufd02: bool,
    ) -> Result<RawHttpResponse, WorkerError> {
        let url = format!("{}{path}", self.endpoint.origin);
        let mut req = self
            .http_client
            .get(&url)
            .header(SNAPSHOT_ORG_HEADER, organization_id);
        if accept_cwufd02 {
            req = req.header(CHUNK_ENCODING_HEADER, CHUNK_ENCODING_CWUFD02);
        }
        if let Some(token) = &self.auth_token {
            validate_header_value(token, "authorization")?;
            req = req.bearer_auth(token.as_str());
        }
        let resp = req.send().await.map_err(|err| {
            WorkerError::Uffd(format!(
                "peer worker request {path} to {} failed: {err}",
                self.endpoint.connect_addr
            ))
        })?;
        let status = resp.status().as_u16();
        let chunk_sha256 = resp
            .headers()
            .get(CHUNK_SHA256_HEADER)
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);
        let chunk_encoding = resp
            .headers()
            .get(CHUNK_ENCODING_HEADER)
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);
        match status {
            200..=299 => {
                let bytes = resp.bytes().await.map_err(|err| {
                    WorkerError::Uffd(format!("read peer response {path}: {err}"))
                })?;
                if bytes.len() > max_bytes {
                    return Err(WorkerError::Uffd(format!(
                        "peer response {path} exceeded {max_bytes} bytes"
                    )));
                }
                Ok(RawHttpResponse {
                    chunk_sha256,
                    chunk_encoding,
                    body: bytes.to_vec(),
                })
            }
            401 => Err(WorkerError::Unauthorized),
            403 => Err(WorkerError::EpochFencingViolation(format!(
                "peer denied tenant-scoped snapshot access for {path}"
            ))),
            404 => Err(WorkerError::NotFound(path.to_owned())),
            code => Err(WorkerError::Uffd(format!(
                "peer worker returned HTTP {code} for {path}"
            ))),
        }
    }
}

fn build_peer_plain_client(timeout: Duration) -> Result<reqwest::Client, WorkerError> {
    reqwest::Client::builder()
        .connect_timeout(timeout)
        .timeout(timeout)
        .tcp_nodelay(true)
        .pool_max_idle_per_host(16)
        .http2_adaptive_window(true)
        .build()
        .map_err(|err| WorkerError::Uffd(format!("build peer HTTP client: {err}")))
}

fn build_peer_mtls_client(
    timeout: Duration,
    tls: &PeerTlsConfig,
) -> Result<reqwest::Client, WorkerError> {
    let ca_pem = std::fs::read(&tls.ca_cert_path).map_err(|err| {
        WorkerError::Uffd(format!(
            "read peer mTLS CA cert {:?}: {err}",
            tls.ca_cert_path
        ))
    })?;
    let ca_certs = reqwest::Certificate::from_pem_bundle(&ca_pem).map_err(|err| {
        WorkerError::Uffd(format!(
            "parse peer mTLS CA bundle {:?}: {err}",
            tls.ca_cert_path
        ))
    })?;
    if ca_certs.is_empty() {
        return Err(WorkerError::Uffd(format!(
            "peer mTLS CA bundle {:?} contains no certificates",
            tls.ca_cert_path
        )));
    }
    let mut combined = std::fs::read(&tls.client_cert_path).map_err(|err| {
        WorkerError::Uffd(format!(
            "read peer mTLS client cert {:?}: {err}",
            tls.client_cert_path
        ))
    })?;
    if !combined.ends_with(b"\n") {
        combined.push(b'\n');
    }
    let key_pem = std::fs::read(&tls.client_key_path).map_err(|err| {
        WorkerError::Uffd(format!(
            "read peer mTLS client key {:?}: {err}",
            tls.client_key_path
        ))
    })?;
    combined.extend_from_slice(&key_pem);
    let identity = reqwest::Identity::from_pem(&combined).map_err(|err| {
        WorkerError::Uffd(format!(
            "parse peer mTLS client identity from {:?} and {:?}: {err}",
            tls.client_cert_path, tls.client_key_path
        ))
    })?;
    let mut builder = reqwest::Client::builder()
        .connect_timeout(timeout)
        .timeout(timeout)
        .tcp_nodelay(true)
        .pool_max_idle_per_host(16)
        .http2_adaptive_window(true)
        .tls_built_in_root_certs(false)
        .identity(identity);
    for cert in ca_certs {
        builder = builder.add_root_certificate(cert);
    }
    builder
        .build()
        .map_err(|err| WorkerError::Uffd(format!("build peer mTLS HTTP client: {err}")))
}

/// Encode a logical UFFD chunk into a zero-page-stripped zstd-L1 `CWUFD02`
/// wire frame for peer-to-peer HTTP/2 transfer.
pub fn encode_peer_chunk_cwufd02(logical_chunk: &[u8]) -> Result<Vec<u8>, WorkerError> {
    let logical_len = u32::try_from(logical_chunk.len())
        .map_err(|_| WorkerError::Uffd("peer chunk logical length exceeds u32".into()))?;
    if logical_chunk.len() > MAX_CHUNK_BYTES as usize {
        return Err(WorkerError::Uffd(format!(
            "peer chunk logical length {} exceeds MAX_CHUNK_BYTES",
            logical_chunk.len()
        )));
    }
    let packed = if !logical_chunk.is_empty() && logical_chunk.len().is_multiple_of(HOST_PAGE_SIZE)
    {
        let total_pages = logical_chunk.len() / HOST_PAGE_SIZE;
        let mut indices: Vec<u32> = Vec::new();
        for page_idx in 0..total_pages {
            let off = page_idx * HOST_PAGE_SIZE;
            if !is_zero_page(&logical_chunk[off..off + HOST_PAGE_SIZE]) {
                indices.push(u32::try_from(page_idx).unwrap_or(0));
            }
        }
        let mut out = Vec::with_capacity(4 + indices.len() * (4 + HOST_PAGE_SIZE));
        let count = u32::try_from(indices.len()).unwrap_or(0);
        out.extend_from_slice(&count.to_le_bytes());
        for &idx in &indices {
            out.extend_from_slice(&idx.to_le_bytes());
        }
        for &idx in &indices {
            let off = (idx as usize) * HOST_PAGE_SIZE;
            out.extend_from_slice(&logical_chunk[off..off + HOST_PAGE_SIZE]);
        }
        out
    } else {
        logical_chunk.to_vec()
    };

    let uncompressed_len = u32::try_from(packed.len())
        .map_err(|_| WorkerError::Uffd("peer packed chunk length exceeds u32".into()))?;
    let compressed = compress_zstd_level1(&packed);
    let mut wire = Vec::with_capacity(PEER_CWUFD02_HEADER_BYTES + compressed.len());
    wire.extend_from_slice(&R2_CHUNK_MAGIC_V2);
    wire.extend_from_slice(&logical_len.to_le_bytes());
    wire.extend_from_slice(&uncompressed_len.to_le_bytes());
    wire.extend_from_slice(&compressed);
    Ok(wire)
}

/// Decode a `CWUFD02` peer wire frame back into its full logical chunk bytes.
pub fn decode_peer_chunk_cwufd02(wire: &[u8]) -> Result<Vec<u8>, WorkerError> {
    if wire.len() < PEER_CWUFD02_HEADER_BYTES || wire[0..8] != R2_CHUNK_MAGIC_V2 {
        return Err(WorkerError::Uffd(
            "invalid CWUFD02 peer chunk header".into(),
        ));
    }
    let logical_len =
        u32::from_le_bytes(wire[8..12].try_into().expect("4-byte logical_len")) as usize;
    let uncompressed_len =
        u32::from_le_bytes(wire[12..16].try_into().expect("4-byte uncompressed_len")) as usize;
    if logical_len > MAX_CHUNK_BYTES as usize {
        return Err(WorkerError::Uffd(format!(
            "CWUFD02 peer chunk logical_len {logical_len} exceeds MAX_CHUNK_BYTES"
        )));
    }
    let max_uncompressed = if logical_len.is_multiple_of(HOST_PAGE_SIZE) {
        4 + (logical_len / HOST_PAGE_SIZE) * (4 + HOST_PAGE_SIZE)
    } else {
        logical_len
    };
    if uncompressed_len > max_uncompressed {
        return Err(WorkerError::Uffd(format!(
            "CWUFD02 peer chunk uncompressed_len {uncompressed_len} exceeds cap {max_uncompressed}"
        )));
    }
    let packed = decompress_zstd_bounded(&wire[PEER_CWUFD02_HEADER_BYTES..], uncompressed_len)?;
    if packed.len() != uncompressed_len {
        return Err(WorkerError::Uffd(format!(
            "CWUFD02 peer chunk decompressed length {} != declared {}",
            packed.len(),
            uncompressed_len
        )));
    }
    if logical_len == 0 || !logical_len.is_multiple_of(HOST_PAGE_SIZE) {
        if packed.len() != logical_len {
            return Err(WorkerError::Uffd(
                "CWUFD02 peer chunk raw length mismatch".into(),
            ));
        }
        return Ok(packed);
    }

    if packed.len() < 4 {
        return Err(WorkerError::Uffd(
            "CWUFD02 peer chunk truncated page count".into(),
        ));
    }
    let page_count =
        u32::from_le_bytes(packed[0..4].try_into().expect("4-byte page_count")) as usize;
    let total_pages = logical_len / HOST_PAGE_SIZE;
    if page_count > total_pages {
        return Err(WorkerError::Uffd(
            "CWUFD02 peer chunk page_count exceeds logical pages".into(),
        ));
    }
    let expected_packed_len = 4 + page_count * (4 + HOST_PAGE_SIZE);
    if packed.len() != expected_packed_len {
        return Err(WorkerError::Uffd(
            "CWUFD02 peer chunk payload length mismatch".into(),
        ));
    }
    let mut out = vec![0u8; logical_len];
    let pages_start = 4 + page_count * 4;
    for i in 0..page_count {
        let idx_off = 4 + i * 4;
        let page_idx = u32::from_le_bytes(
            packed[idx_off..idx_off + 4]
                .try_into()
                .expect("4-byte page index"),
        ) as usize;
        if page_idx >= total_pages {
            return Err(WorkerError::Uffd(
                "CWUFD02 peer chunk page index out of range".into(),
            ));
        }
        let src_off = pages_start + i * HOST_PAGE_SIZE;
        let dst_off = page_idx * HOST_PAGE_SIZE;
        out[dst_off..dst_off + HOST_PAGE_SIZE]
            .copy_from_slice(&packed[src_off..src_off + HOST_PAGE_SIZE]);
    }
    Ok(out)
}

#[async_trait]
impl ChunkSource for HttpPeerChunkSource {
    async fn fetch_chunk(
        &self,
        organization_id: &str,
        snapshot_id: &str,
        chunk_index: u32,
    ) -> Result<Vec<u8>, WorkerError> {
        validate_vm_id(snapshot_id).map_err(WorkerError::InvalidRequest)?;
        validate_header_value(organization_id, SNAPSHOT_ORG_HEADER)?;
        let path = self
            .endpoint
            .path_for(&format!("/v1/snapshots/{snapshot_id}/chunks/{chunk_index}"));
        let resp = self
            .get_raw(&path, organization_id, MAX_CHUNK_RESPONSE_BYTES, true)
            .await?;
        let body = if resp
            .chunk_encoding
            .as_deref()
            .is_some_and(|enc| enc.eq_ignore_ascii_case(CHUNK_ENCODING_CWUFD02))
        {
            let raw = resp.body;
            tokio::task::spawn_blocking(move || decode_peer_chunk_cwufd02(&raw))
                .await
                .map_err(|err| {
                    WorkerError::Uffd(format!("decode CWUFD02 peer chunk task failed: {err}"))
                })??
        } else {
            resp.body
        };
        if let Some(expected_sha) = resp.chunk_sha256
            && sha256_hex(&body) != expected_sha
        {
            return Err(WorkerError::Uffd(format!(
                "peer chunk header SHA-256 mismatch for {snapshot_id}:chunk:{chunk_index}"
            )));
        }
        Ok(body)
    }
}

struct RawHttpResponse {
    chunk_sha256: Option<String>,
    chunk_encoding: Option<String>,
    body: Vec<u8>,
}

pub(crate) fn validate_header_value(value: &str, name: &str) -> Result<(), WorkerError> {
    if value.trim().is_empty() || value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return Err(WorkerError::InvalidRequest(format!(
            "invalid HTTP header value for {name}"
        )));
    }
    Ok(())
}

/// Live UFFD lazy-paging session attached to a running `UffdLazyWake` VM.
///
/// Wraps [`UffdBridge`] (selecting real Linux kernel `userfaultfd` when
/// permitted by the host kernel or applying [`UffdFallbackPolicy`]), ensuring
/// clean cancellation when the VM stops, is destroyed, or is migration-fenced.
pub struct ActiveUffdSession {
    bridge: UffdBridge,
}

impl ActiveUffdSession {
    /// Start a new UFFD lazy-paging session for `manifest` backed by `upstream`,
    /// using [`UffdFallbackPolicy::InMemoryFallback`] when kernel UFFD is
    /// unavailable (e.g. unprivileged containers).
    pub fn start(
        manifest: ChunkManifest,
        upstream: Arc<dyn ChunkSource>,
        max_cached_bytes: usize,
    ) -> Result<Self, WorkerError> {
        Self::start_with_policy(
            manifest,
            upstream,
            max_cached_bytes,
            UffdFallbackPolicy::InMemoryFallback,
        )
    }

    /// Start a new UFFD lazy-paging session with an explicit
    /// [`UffdFallbackPolicy`] (`FailClosed` or `InMemoryFallback`).
    pub fn start_with_policy(
        manifest: ChunkManifest,
        upstream: Arc<dyn ChunkSource>,
        max_cached_bytes: usize,
        policy: UffdFallbackPolicy,
    ) -> Result<Self, WorkerError> {
        let bridge = UffdBridge::start(manifest, upstream, max_cached_bytes, policy, true)?;
        Ok(Self { bridge })
    }

    /// Start a new UFFD lazy-paging session backed by a pre-constructed
    /// (and optionally hot-chunk pre-warmed) [`CachedChunkSource`] with an
    /// optional [`FatalFaultCallback`] to terminate the guest fail-closed.
    pub fn start_with_cached_source(
        manifest: ChunkManifest,
        cached: Arc<CachedChunkSource>,
        policy: UffdFallbackPolicy,
        on_fatal_fault: Option<FatalFaultCallback>,
    ) -> Result<Self, WorkerError> {
        Self::start_with_cached_source_and_scheduler(manifest, cached, policy, on_fatal_fault, None)
    }

    /// Start a new UFFD lazy-paging session wired to a host-wide
    /// [`DownloadScheduler`].
    pub fn start_with_cached_source_and_scheduler(
        manifest: ChunkManifest,
        cached: Arc<CachedChunkSource>,
        policy: UffdFallbackPolicy,
        on_fatal_fault: Option<FatalFaultCallback>,
        scheduler: Option<(String, Arc<DownloadScheduler>)>,
    ) -> Result<Self, WorkerError> {
        let cap = probe_uffd_capability();
        let bridge = UffdBridge::start_with_cached_source_and_scheduler(
            manifest,
            cached,
            policy,
            true,
            cap,
            on_fatal_fault,
            scheduler,
        )?;
        Ok(Self { bridge })
    }

    /// Wrap an already-attached [`UffdBridge`] (for example, an
    /// [`UffdBridgeMode::ExternalKernelUffd`] session attached directly to
    /// Cloud Hypervisor's `vm.restore` guest RAM).
    pub fn from_bridge(bridge: UffdBridge) -> Self {
        Self { bridge }
    }

    /// Return the fatal fault error if the bridge aborted fail-closed.
    pub fn fatal_error(&self) -> Option<String> {
        self.bridge.fatal_error()
    }

    /// Active backing mode selected for this session (`KernelUffd` vs
    /// `InMemoryFallback`).
    pub fn bridge_mode(&self) -> UffdBridgeMode {
        self.bridge.mode()
    }

    /// Resolve a demand page fault at `guest_offset`.
    pub async fn handle_demand_fault(
        &self,
        guest_offset: u64,
    ) -> Result<FaultResolution, WorkerError> {
        self.bridge.handle_demand_fault(guest_offset).await
    }

    /// Snapshot current paging telemetry.
    pub fn stats(&self) -> UffdPagerStats {
        self.bridge.stats()
    }

    /// Ordered non-zero chunk IDs demand-faulted during this session (REAP).
    pub fn recorded_hot_chunks(&self) -> Vec<u32> {
        self.bridge.recorded_hot_chunks()
    }

    /// Read guest-RAM bytes populated by this session (for verification).
    pub fn read_guest_slice(&self, offset: usize, len: usize) -> Option<Vec<u8>> {
        self.bridge.read_guest_bytes(offset, len).ok()
    }

    /// Cancel and abort the background prefetch task immediately.
    pub fn cancel_and_abort(&self) {
        self.bridge.cancel_and_abort();
    }
}

impl Drop for ActiveUffdSession {
    fn drop(&mut self) {
        self.bridge.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_endpoint_url_validates_scheme_authority_and_prefix() {
        let ep = PeerEndpointUrl::parse("http://127.0.0.1:9443/").expect("valid");
        assert_eq!(ep.connect_addr, "127.0.0.1:9443");
        assert_eq!(ep.host_header, "127.0.0.1:9443");
        assert_eq!(
            ep.path_for("/v1/snapshots/snap-1/manifest"),
            "/v1/snapshots/snap-1/manifest"
        );

        let prefixed =
            PeerEndpointUrl::parse("http://worker-a.internal:9443/metal").expect("valid");
        assert_eq!(
            prefixed.path_for("/v1/snapshots/snap-1/chunks/0"),
            "/metal/v1/snapshots/snap-1/chunks/0"
        );

        let https_ep =
            PeerEndpointUrl::parse("https://worker-a.internal:9443/metal").expect("valid https");
        assert!(https_ep.is_https);
        assert_eq!(https_ep.connect_addr, "worker-a.internal:9443");
        assert_eq!(
            https_ep.path_for("/v1/snapshots/snap-1/manifest"),
            "/metal/v1/snapshots/snap-1/manifest"
        );

        assert!(PeerEndpointUrl::parse("ftp://127.0.0.1:9443").is_err());
        assert!(PeerEndpointUrl::parse("http://127.0.0.1:9443\r\nEvil: 1").is_err());
        assert!(PeerEndpointUrl::parse("http://user@127.0.0.1:9443").is_err());
        assert!(PeerEndpointUrl::parse("").is_err());

        // https:// without PeerTlsConfig fails closed.
        assert!(
            HttpPeerChunkSource::new("https://127.0.0.1:9443", None, DEFAULT_PEER_FETCH_TIMEOUT)
                .is_err()
        );
    }

    #[test]
    fn peer_cwufd02_roundtrip_strips_zero_pages_and_shrinks_payload() {
        let mut chunk = vec![0u8; 64 * 1024]; // 16 pages, only 2 non-zero
        chunk[HOST_PAGE_SIZE..HOST_PAGE_SIZE + 64].fill(0xAB);
        chunk[10 * HOST_PAGE_SIZE..10 * HOST_PAGE_SIZE + 128].fill(0xCD);

        let encoded = encode_peer_chunk_cwufd02(&chunk).expect("encode cwufd02");
        assert!(
            encoded.len() < chunk.len() / 4,
            "expected zero-stripped zstd payload to be much smaller than 64 KiB, got {}",
            encoded.len()
        );
        let decoded = decode_peer_chunk_cwufd02(&encoded).expect("decode cwufd02");
        assert_eq!(decoded, chunk);
    }

    #[test]
    fn peer_cwufd02_rejects_bad_magic_and_truncated_frames() {
        assert!(decode_peer_chunk_cwufd02(b"BADMAGIC12345678").is_err());
        assert!(decode_peer_chunk_cwufd02(b"CWUFD02\0").is_err());
    }

    #[tokio::test]
    async fn shared_chunk_cache_deduplicates_within_tenant_and_isolates_cross_tenant() {
        use crate::uffd::{ChunkDescriptor, SharedChunkCache};

        struct StaticSource(Vec<u8>);
        #[async_trait]
        impl ChunkSource for StaticSource {
            async fn fetch_chunk(
                &self,
                _organization_id: &str,
                _snapshot_id: &str,
                _chunk_index: u32,
            ) -> Result<Vec<u8>, WorkerError> {
                Ok(self.0.clone())
            }
        }

        let data = vec![0x7Eu8; 16 * 1024];
        let digest = sha256_hex(&data);
        let upstream: Arc<dyn ChunkSource> = Arc::new(StaticSource(data.clone()));

        let shared = Arc::new(SharedChunkCache::new(4 * 1024 * 1024));
        let src_a =
            CachedChunkSource::with_shared_cache(Arc::clone(&upstream), Arc::clone(&shared));
        let src_b =
            CachedChunkSource::with_shared_cache(Arc::clone(&upstream), Arc::clone(&shared));

        let desc = ChunkDescriptor {
            chunk_index: 0,
            byte_len: u32::try_from(data.len()).unwrap(),
            sha256_hex: digest,
        };

        // First fetch populates the shared host-wide RAM cache.
        let got = src_a
            .fetch_verified("org-a", "snap-1", &desc)
            .await
            .unwrap();
        assert_eq!(got.as_slice(), data.as_slice());
        assert_eq!(src_a.remote_fetches(), 1);

        // Second source for the same org + same snapshot hits shared cache (0 remote fetches).
        let hit_same = src_b
            .fetch_verified("org-a", "snap-1", &desc)
            .await
            .unwrap();
        assert_eq!(hit_same.as_slice(), data.as_slice());
        assert_eq!(src_b.remote_fetches(), 0);
        assert_eq!(src_b.cache_hits(), 1);

        // Same org + different snapshot with identical content hits digest dedup (0 remote fetches).
        let hit_dedup = src_b
            .fetch_verified("org-a", "snap-2", &desc)
            .await
            .unwrap();
        assert_eq!(hit_dedup.as_slice(), data.as_slice());
        assert_eq!(src_b.remote_fetches(), 0);
        assert_eq!(src_b.cache_hits(), 2);

        // Different org MUST NOT share cached chunks across tenant boundary.
        let miss_other_org = src_b
            .fetch_verified("org-b", "snap-1", &desc)
            .await
            .unwrap();
        assert_eq!(miss_other_org.as_slice(), data.as_slice());
        assert_eq!(src_b.remote_fetches(), 1);
    }
}
