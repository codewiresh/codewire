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
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

use crate::error::WorkerError;
use crate::types::validate_vm_id;
use crate::uffd::{
    CHUNK_SHA256_HEADER, CachedChunkSource, ChunkManifest, ChunkSource, FaultResolution,
    MAX_CHUNK_BYTES, SNAPSHOT_ORG_HEADER, UffdPagerStats, probe_uffd_capability, sha256_hex,
};
use crate::uffd_bridge::{FatalFaultCallback, UffdBridge, UffdBridgeMode, UffdFallbackPolicy};
use crate::uffd_scheduler::DownloadScheduler;

/// Default per-request timeout for peer snapshot manifest and chunk fetches.
pub const DEFAULT_PEER_FETCH_TIMEOUT: Duration = Duration::from_secs(15);

/// Default per-VM read-through chunk cache budget (64 MiB).
pub const DEFAULT_UFFD_CACHE_BYTES: usize = 64 * 1024 * 1024;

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

    fn path_for(&self, suffix: &str) -> String {
        if self.path_prefix.is_empty() {
            suffix.to_owned()
        } else {
            format!("{}{suffix}", self.path_prefix)
        }
    }
}

/// Authenticated, tenant-scoped HTTP/HTTPS client for fetching sparse snapshot
/// manifests and verified RAM chunks from a peer `cw-metal-worker`.
#[derive(Clone)]
pub struct HttpPeerChunkSource {
    endpoint: PeerEndpointUrl,
    auth_token: Option<Arc<String>>,
    timeout: Duration,
    https_client: Option<reqwest::Client>,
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
            .field("mtls_enabled", &self.https_client.is_some())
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
        let https_client = match (endpoint.is_https, tls) {
            (false, Some(_)) => {
                return Err(WorkerError::InvalidRequest(format!(
                    "plaintext http:// peer_worker_url {peer_worker_url:?} is forbidden when peer mTLS is enabled"
                )));
            }
            (true, None) => {
                return Err(WorkerError::InvalidRequest(format!(
                    "https:// peer_worker_url {peer_worker_url:?} requires peer mTLS configuration"
                )));
            }
            (false, None) => None,
            (true, Some(tls)) => Some(build_peer_mtls_client(timeout, tls)?),
        };
        Ok(Self {
            endpoint,
            auth_token,
            timeout,
            https_client,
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
            .get_raw(&path, organization_id, MAX_MANIFEST_RESPONSE_BYTES)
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
    ) -> Result<RawHttpResponse, WorkerError> {
        tokio::time::timeout(
            self.timeout,
            self.get_raw_inner(path, organization_id, max_bytes),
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

    async fn get_raw_inner(
        &self,
        path: &str,
        organization_id: &str,
        max_bytes: usize,
    ) -> Result<RawHttpResponse, WorkerError> {
        if let Some(client) = &self.https_client {
            return self
                .get_raw_https(client, path, organization_id, max_bytes)
                .await;
        }
        let mut stream = TcpStream::connect(&self.endpoint.connect_addr)
            .await
            .map_err(|err| {
                WorkerError::Uffd(format!(
                    "connect peer worker {} for {path}: {err}",
                    self.endpoint.connect_addr
                ))
            })?;

        let mut request = format!(
            "GET {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n{SNAPSHOT_ORG_HEADER}: {organization_id}\r\n",
            self.endpoint.host_header
        );
        if let Some(token) = &self.auth_token {
            validate_header_value(token, "authorization")?;
            request.push_str("Authorization: Bearer ");
            request.push_str(token);
            request.push_str("\r\n");
        }
        request.push_str("\r\n");

        stream
            .write_all(request.as_bytes())
            .await
            .map_err(|err| WorkerError::Uffd(format!("write peer request {path}: {err}")))?;
        stream
            .flush()
            .await
            .map_err(|err| WorkerError::Uffd(format!("flush peer request {path}: {err}")))?;

        let mut raw = Vec::new();
        let mut limited = stream.take(u64::try_from(max_bytes).unwrap_or(u64::MAX));
        limited
            .read_to_end(&mut raw)
            .await
            .map_err(|err| WorkerError::Uffd(format!("read peer response {path}: {err}")))?;

        let parsed = parse_http_response(&raw)?;
        match parsed.status {
            200..=299 => Ok(parsed),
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

    async fn get_raw_https(
        &self,
        client: &reqwest::Client,
        path: &str,
        organization_id: &str,
        max_bytes: usize,
    ) -> Result<RawHttpResponse, WorkerError> {
        let url = format!("{}{path}", self.endpoint.origin);
        let mut req = client
            .get(&url)
            .header(SNAPSHOT_ORG_HEADER, organization_id);
        if let Some(token) = &self.auth_token {
            validate_header_value(token, "authorization")?;
            req = req.bearer_auth(token.as_str());
        }
        let resp = req.send().await.map_err(|err| {
            WorkerError::Uffd(format!(
                "peer worker HTTPS request {path} to {} failed: {err}",
                self.endpoint.connect_addr
            ))
        })?;
        let status = resp.status().as_u16();
        let chunk_sha256 = resp
            .headers()
            .get(CHUNK_SHA256_HEADER)
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);
        match status {
            200..=299 => {
                let bytes = resp.bytes().await.map_err(|err| {
                    WorkerError::Uffd(format!("read peer HTTPS response {path}: {err}"))
                })?;
                if bytes.len() > max_bytes {
                    return Err(WorkerError::Uffd(format!(
                        "peer HTTPS response {path} exceeded {max_bytes} bytes"
                    )));
                }
                Ok(RawHttpResponse {
                    status,
                    chunk_sha256,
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
        .tls_built_in_root_certs(false)
        .identity(identity);
    for cert in ca_certs {
        builder = builder.add_root_certificate(cert);
    }
    builder
        .build()
        .map_err(|err| WorkerError::Uffd(format!("build peer mTLS HTTP client: {err}")))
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
            .get_raw(&path, organization_id, MAX_CHUNK_RESPONSE_BYTES)
            .await?;
        if let Some(expected_sha) = resp.chunk_sha256
            && sha256_hex(&resp.body) != expected_sha
        {
            return Err(WorkerError::Uffd(format!(
                "peer chunk header SHA-256 mismatch for {snapshot_id}:chunk:{chunk_index}"
            )));
        }
        Ok(resp.body)
    }
}

struct RawHttpResponse {
    status: u16,
    chunk_sha256: Option<String>,
    body: Vec<u8>,
}

fn validate_header_value(value: &str, name: &str) -> Result<(), WorkerError> {
    if value.trim().is_empty() || value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return Err(WorkerError::InvalidRequest(format!(
            "invalid HTTP header value for {name}"
        )));
    }
    Ok(())
}

fn parse_http_response(raw: &[u8]) -> Result<RawHttpResponse, WorkerError> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| WorkerError::Uffd("malformed HTTP response from peer worker".into()))?;
    let head = std::str::from_utf8(&raw[..split])
        .map_err(|_| WorkerError::Uffd("non-UTF-8 HTTP headers from peer worker".into()))?;
    let mut lines = head.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| WorkerError::Uffd("empty HTTP status line from peer worker".into()))?;
    let mut status_parts = status_line.split_whitespace();
    let _version = status_parts.next();
    let status: u16 = status_parts
        .next()
        .ok_or_else(|| WorkerError::Uffd(format!("malformed peer status line: {status_line:?}")))?
        .parse()
        .map_err(|_| WorkerError::Uffd(format!("invalid peer status code: {status_line:?}")))?;

    let mut chunk_sha256 = None;
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    for line in lines {
        if let Some((name, val)) = line.split_once(':') {
            let lower = name.trim().to_ascii_lowercase();
            let val = val.trim();
            if lower == CHUNK_SHA256_HEADER {
                chunk_sha256 = Some(val.to_owned());
            } else if lower == "content-length" {
                content_length = val.parse::<usize>().ok();
            } else if lower == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
                is_chunked = true;
            }
        }
    }

    let raw_body = &raw[split + 4..];
    let body = if is_chunked {
        decode_chunked_body(raw_body)?
    } else if let Some(len) = content_length {
        if raw_body.len() < len {
            return Err(WorkerError::Uffd(format!(
                "truncated peer response body: expected {len} bytes, got {}",
                raw_body.len()
            )));
        }
        raw_body[..len].to_vec()
    } else {
        raw_body.to_vec()
    };

    Ok(RawHttpResponse {
        status,
        chunk_sha256,
        body,
    })
}

fn decode_chunked_body(mut input: &[u8]) -> Result<Vec<u8>, WorkerError> {
    let mut out = Vec::new();
    loop {
        let crlf = input
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| WorkerError::Uffd("malformed chunked transfer framing".into()))?;
        let size_line = std::str::from_utf8(&input[..crlf])
            .map_err(|_| WorkerError::Uffd("non-UTF-8 chunk size header".into()))?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| WorkerError::Uffd(format!("invalid chunk size {size_hex:?}")))?;
        input = &input[crlf + 2..];
        if size == 0 {
            break;
        }
        let end = size
            .checked_add(2)
            .ok_or_else(|| WorkerError::Uffd("chunk size overflow".into()))?;
        if input.len() < end || &input[size..end] != b"\r\n" {
            return Err(WorkerError::Uffd("truncated chunked body segment".into()));
        }
        out.extend_from_slice(&input[..size]);
        input = &input[end..];
    }
    Ok(out)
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
    fn chunked_transfer_body_decodes_cleanly() {
        let encoded = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let decoded = decode_chunked_body(encoded).expect("decode chunked");
        assert_eq!(decoded, b"hello world");
    }

    #[test]
    fn chunked_transfer_body_refuses_overflowing_chunk_size() {
        let overflow = format!("{:x}\r\nabc", usize::MAX);
        assert!(decode_chunked_body(overflow.as_bytes()).is_err());
        let near_overflow = format!("{:x}\r\nabc", usize::MAX - 1);
        assert!(decode_chunked_body(near_overflow.as_bytes()).is_err());
    }
}
