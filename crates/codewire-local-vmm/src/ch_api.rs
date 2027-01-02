use std::collections::BTreeMap;
use std::os::fd::AsFd as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::Mutex;

use crate::linux::path::{PathError, SocketIdentity};
use crate::linux::process::ProcessIdentity;

const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(1);
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 1024 * 1024;
pub(crate) const SOCKET_POLL_INITIAL: Duration = Duration::from_micros(150);
pub(crate) const SOCKET_POLL_MAX: Duration = Duration::from_millis(5);

pub(crate) fn next_socket_poll_delay(current: Duration) -> Duration {
    (current * 2).min(SOCKET_POLL_MAX)
}

#[derive(Debug, Clone)]
pub struct ChApiClient {
    socket: PathBuf,
    connect_timeout: Duration,
    request_timeout: Duration,
    identity: SocketIdentity,
    expected_peer: Option<ProcessIdentity>,
    connection: Arc<Mutex<Option<UnixStream>>>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct VmInfo {
    pub state: Option<String>,
    #[serde(default)]
    pub memory_actual_size: Option<u64>,
    #[serde(flatten)]
    pub additional: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize)]
struct DiskAdditionProbe<'a> {
    path: &'a Path,
    readonly: bool,
    direct: bool,
    vhost_user: bool,
    id: &'static str,
    serial: &'static str,
    backing_files: bool,
    sparse: bool,
    image_type: &'static str,
}

#[derive(Debug, Clone, Serialize)]
struct TokenBucketConfig {
    size: u64,
    one_time_burst: u64,
    refill_time: u64,
}

#[derive(Debug, Clone, Serialize)]
struct RateLimiterConfig {
    bandwidth: TokenBucketConfig,
    ops: TokenBucketConfig,
}

#[derive(Debug, Clone, Serialize)]
struct HotplugDiskRequest<'a> {
    path: &'a Path,
    readonly: bool,
    direct: bool,
    num_queues: u32,
    vhost_user: bool,
    id: String,
    serial: &'a str,
    backing_files: bool,
    sparse: bool,
    image_type: &'static str,
    lock_granularity: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    rate_limiter_config: Option<RateLimiterConfig>,
}

#[derive(Debug, Clone, Serialize)]
struct RemoveDeviceRequest<'a> {
    id: &'a str,
}

#[derive(Debug, Clone, Serialize)]
struct SendMigrationRequest {
    destination_url: String,
    local: bool,
}

#[derive(Debug, Clone, Serialize)]
struct ReceiveMigrationRequest {
    receiver_url: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeniedStatus(u16);

impl DeniedStatus {
    pub fn get(self) -> u16 {
        self.0
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ChApiError {
    #[error("Cloud Hypervisor API socket path is invalid")]
    InvalidSocketPath,
    #[error("Cloud Hypervisor API connection timed out")]
    ConnectTimeout,
    #[error("connect to Cloud Hypervisor API failed")]
    Connect,
    #[error("Cloud Hypervisor API request timed out")]
    RequestTimeout,
    #[error("Cloud Hypervisor API I/O failed")]
    Io,
    #[error("Cloud Hypervisor API returned a malformed or oversized response")]
    MalformedResponse,
    #[error("{}", format_http_status_error(.endpoint, *.status, .detail))]
    HttpStatus {
        endpoint: &'static str,
        status: u16,
        detail: String,
    },
    #[error("Cloud Hypervisor API returned invalid JSON")]
    InvalidJson,
    #[error("Cloud Hypervisor unexpectedly accepted the forbidden disk probe")]
    ForbiddenDiskAccepted,
    #[error("encode Cloud Hypervisor API request failed")]
    EncodeRequest,
    #[error("Cloud Hypervisor API denial did not prove a Landlock permission failure")]
    AmbiguousDiskDenial,
    #[error("Cloud Hypervisor API peer process identity did not match")]
    PeerIdentity,
    #[error(transparent)]
    SocketIdentity(#[from] PathError),
}

impl ChApiError {
    /// This error's variant as a fixed name for a diagnostic log line.
    pub(crate) fn variant_name(&self) -> &'static str {
        match self {
            Self::InvalidSocketPath => "api_invalid_socket_path",
            Self::ConnectTimeout => "api_connect_timeout",
            Self::Connect => "api_connect",
            Self::RequestTimeout => "api_request_timeout",
            Self::Io => "api_io",
            Self::MalformedResponse => "api_malformed_response",
            Self::HttpStatus { .. } => "api_http_status",
            Self::InvalidJson => "api_invalid_json",
            Self::ForbiddenDiskAccepted => "api_forbidden_disk_accepted",
            Self::EncodeRequest => "api_encode_request",
            Self::AmbiguousDiskDenial => "api_ambiguous_disk_denial",
            Self::PeerIdentity => "api_peer_identity",
            Self::SocketIdentity(_) => "api_socket_identity",
        }
    }
}

impl ChApiClient {
    pub fn new(socket: impl Into<PathBuf>) -> Result<Self, ChApiError> {
        let socket = socket.into();
        if !socket.is_absolute() || socket.as_os_str().is_empty() {
            return Err(ChApiError::InvalidSocketPath);
        }
        let identity = SocketIdentity::capture(&socket)?;
        Ok(Self {
            socket,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            identity,
            expected_peer: None,
            connection: Arc::new(Mutex::new(None)),
        })
    }

    /// Pin every future HTTP API connection to the exact spawned Cloud
    /// Hypervisor process birth (`SO_PEERPIDFD` + `SO_PEERCRED` + start ticks)
    /// before any request bytes are written (#5602).
    #[must_use]
    pub fn with_expected_peer(mut self, peer: ProcessIdentity) -> Self {
        self.expected_peer = Some(peer);
        self
    }

    pub fn socket(&self) -> &Path {
        &self.socket
    }

    pub async fn ping(&self) -> Result<(), ChApiError> {
        self.expect_success(Method::Get, Endpoint::VmmPing, &[])
            .await
            .map(|_| ())
    }

    pub async fn info(&self) -> Result<VmInfo, ChApiError> {
        let body = self
            .expect_success(Method::Get, Endpoint::VmInfo, &[])
            .await?;
        serde_json::from_slice(&body).map_err(|_| ChApiError::InvalidJson)
    }

    pub async fn shutdown(&self) -> Result<(), ChApiError> {
        self.expect_success(Method::Put, Endpoint::VmShutdown, &[])
            .await
            .map(|_| ())
    }

    /// Shuts the VM down and ends the VMM process, which closes its disks.
    /// The process may exit before it answers.
    pub async fn shutdown_vmm(&self) -> Result<(), ChApiError> {
        self.expect_success(Method::Put, Endpoint::VmmShutdown, &[])
            .await
            .map(|_| ())
    }

    /// Stops every vCPU and drains in-flight block requests (#3046 R4).
    pub async fn pause(&self) -> Result<(), ChApiError> {
        self.expect_success(Method::Put, Endpoint::VmPause, &[])
            .await
            .map(|_| ())
    }

    pub async fn resume(&self) -> Result<(), ChApiError> {
        self.expect_success(Method::Put, Endpoint::VmResume, &[])
            .await
            .map(|_| ())
    }

    /// Writes a paused VM's configuration, device state and memory into the
    /// existing directory `destination`. Writing the memory takes about a
    /// second per few GiB, so it has its own bound.
    pub async fn snapshot(&self, destination: &Path, timeout: Duration) -> Result<(), ChApiError> {
        if !destination.is_absolute() {
            return Err(ChApiError::EncodeRequest);
        }
        let destination = destination.to_str().ok_or(ChApiError::EncodeRequest)?;
        let body = serde_json::to_vec(&serde_json::json!({
            "destination_url": format!("file://{destination}"),
        }))
        .map_err(|_| ChApiError::EncodeRequest)?;
        let response = self
            .request_within(Method::Put, Endpoint::VmSnapshot, &body, timeout)
            .await?;
        if !(200..300).contains(&response.status) {
            return Err(http_status_error(Endpoint::VmSnapshot, &response));
        }
        Ok(())
    }

    /// Streams this running VM's memory and device state to a local Unix socket
    /// (`PUT /api/v1/vm.send-migration`, `destination_url = "unix:<path>"`).
    ///
    /// Cloud Hypervisor speaks raw migration bytes without native TLS, so only
    /// a local Unix socket bridged by an in-process mTLS tunnel is admitted
    /// here—never a TCP address.
    pub async fn send_migration(
        &self,
        unix_socket: &Path,
        timeout: Duration,
    ) -> Result<(), ChApiError> {
        let destination_url = format_local_unix_migration_url(unix_socket)?;
        let body = serde_json::to_vec(&SendMigrationRequest {
            destination_url,
            local: false,
        })
        .map_err(|_| ChApiError::EncodeRequest)?;
        let response = self
            .request_within(Method::Put, Endpoint::VmSendMigration, &body, timeout)
            .await?;
        if !(200..300).contains(&response.status) {
            return Err(http_status_error(Endpoint::VmSendMigration, &response));
        }
        Ok(())
    }

    /// Instructs a target Cloud Hypervisor VMM to bind `unix_socket` and
    /// receive an incoming live migration stream
    /// (`PUT /api/v1/vm.receive-migration`, `receiver_url = "unix:<path>"`).
    ///
    /// Only a local Unix socket bridged by an in-process mTLS tunnel is
    /// admitted—never a plaintext TCP listener on a Pod IP.
    pub async fn receive_migration(
        &self,
        unix_socket: &Path,
        timeout: Duration,
    ) -> Result<(), ChApiError> {
        let receiver_url = format_local_unix_migration_url(unix_socket)?;
        let body = serde_json::to_vec(&ReceiveMigrationRequest { receiver_url })
            .map_err(|_| ChApiError::EncodeRequest)?;
        let response = self
            .request_within(Method::Put, Endpoint::VmReceiveMigration, &body, timeout)
            .await?;
        if !(200..300).contains(&response.status) {
            return Err(http_status_error(Endpoint::VmReceiveMigration, &response));
        }
        Ok(())
    }

    /// Hotplug a validated persistent volume (`CWVOL0..CWVOL3`) onto a running
    /// Cloud Hypervisor VM via `PUT /api/v1/vm.add-disk` (#8109).
    ///
    /// Fail-closed validation enforces:
    /// - `index < MAX_VOLUME_MOUNTS` (`cw-vol-{index}`),
    /// - valid serial (`CWVOL0..CWVOL3`) and container mount path,
    /// - `volume.path` is an absolute, traversal-free regular non-symlink file
    ///   strictly contained within `allowed_volumes_dir`,
    /// - `vhost_user = false`, `backing_files = false`, `image_type = "Raw"`,
    ///   `sparse = true`, `lock_granularity = "Full"`, and inline rate limiting
    ///   for writable volumes.
    pub async fn add_volume_disk(
        &self,
        volume: &crate::runner::ExtraVolumeDisk,
        index: usize,
        allowed_volumes_dir: &Path,
    ) -> Result<(), ChApiError> {
        self.add_volume_disk_with_queues(volume, index, allowed_volumes_dir, 1)
            .await
    }

    /// Hotplug a validated persistent volume (`CWVOL0..CWVOL3`) onto a running
    /// Cloud Hypervisor VM with explicit `num_queues` (`1..=4`, bounded by the
    /// VM's `boot_vcpus` so 1-vCPU warm standbys stay compatible with Cloud
    /// Hypervisor's queue-count check).
    pub async fn add_volume_disk_with_queues(
        &self,
        volume: &crate::runner::ExtraVolumeDisk,
        index: usize,
        allowed_volumes_dir: &Path,
        num_queues: u8,
    ) -> Result<(), ChApiError> {
        let body = build_hotplug_volume_disk_body_with_queues(
            volume,
            index,
            allowed_volumes_dir,
            num_queues,
        )?;
        let response = self
            .request(Method::Put, Endpoint::VmAddDisk, &body)
            .await?;
        if !(200..300).contains(&response.status) {
            let detail = sanitize_error_body(&response.body);
            eprintln!(
                "ch-api: PUT /api/v1/vm.add-disk failed status={} id=cw-vol-{index} serial={} body={detail}",
                response.status, volume.serial
            );
            return Err(ChApiError::HttpStatus {
                endpoint: Endpoint::VmAddDisk.path(),
                status: response.status,
                detail,
            });
        }
        Ok(())
    }

    /// Remove a previously hotplugged device by ID via
    /// `PUT /api/v1/vm.remove-device` (used to roll back partial multi-volume
    /// hotplug failures).
    pub async fn remove_device(&self, id: &str) -> Result<(), ChApiError> {
        if id.is_empty()
            || id.len() > 64
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(ChApiError::EncodeRequest);
        }
        let body = serde_json::to_vec(&RemoveDeviceRequest { id })
            .map_err(|_| ChApiError::EncodeRequest)?;
        let response = self
            .request(Method::Put, Endpoint::VmRemoveDevice, &body)
            .await?;
        if !(200..300).contains(&response.status) {
            return Err(http_status_error(Endpoint::VmRemoveDevice, &response));
        }
        Ok(())
    }

    /// Exercise Cloud Hypervisor's native Landlock boundary without exposing
    /// a general-purpose hotplug method. A successful response is always an
    /// error: the requested path is deliberately outside the admitted VM tree.
    pub async fn assert_disk_addition_denied(
        &self,
        outside_path: &Path,
    ) -> Result<DeniedStatus, ChApiError> {
        if !outside_path.is_absolute() {
            return Err(ChApiError::EncodeRequest);
        }
        let body = serde_json::to_vec(&DiskAdditionProbe {
            path: outside_path,
            readonly: true,
            direct: false,
            vhost_user: false,
            id: "cw-landlock-negative-probe",
            serial: "CWLANDLOCKPROBE",
            backing_files: false,
            sparse: false,
            image_type: "Raw",
        })
        .map_err(|_| ChApiError::EncodeRequest)?;
        let response = self
            .request(Method::Put, Endpoint::VmAddDisk, &body)
            .await?;
        if (200..300).contains(&response.status) {
            return Err(ChApiError::ForbiddenDiskAccepted);
        }
        if response.status != 500 || !is_permission_denial(&response.body) {
            return Err(ChApiError::AmbiguousDiskDenial);
        }
        Ok(DeniedStatus(response.status))
    }

    async fn expect_success(
        &self,
        method: Method,
        endpoint: Endpoint,
        body: &[u8],
    ) -> Result<Vec<u8>, ChApiError> {
        let response = self.request(method, endpoint, body).await?;
        if !(200..300).contains(&response.status) {
            return Err(http_status_error(endpoint, &response));
        }
        Ok(response.body)
    }

    /// Drops any pooled keep-alive Unix stream so the next request dials a
    /// fresh connection (used during in-place VMM upgrade rollback after a
    /// cancelled or failed `send-migration`).
    pub async fn reset_connection(&self) {
        let mut guard = self.connection.lock().await;
        let _ = guard.take();
    }

    async fn request(
        &self,
        method: Method,
        endpoint: Endpoint,
        body: &[u8],
    ) -> Result<HttpResponse, ChApiError> {
        self.request_within(method, endpoint, body, self.request_timeout)
            .await
    }

    async fn connect_verified(&self) -> Result<UnixStream, ChApiError> {
        self.identity.revalidate(&self.socket)?;
        let stream = tokio::time::timeout(self.connect_timeout, UnixStream::connect(&self.socket))
            .await
            .map_err(|_| ChApiError::ConnectTimeout)?
            .map_err(|_| ChApiError::Connect)?;
        if let Some(expected_peer) = &self.expected_peer {
            let _peer = crate::linux::supervisor_peer::admit_known_birth_socket(
                stream.as_fd(),
                expected_peer,
            )
            .map_err(|_| ChApiError::PeerIdentity)?;
        }
        Ok(stream)
    }

    async fn request_within(
        &self,
        method: Method,
        endpoint: Endpoint,
        body: &[u8],
        request_timeout: Duration,
    ) -> Result<HttpResponse, ChApiError> {
        if body.len() > MAX_BODY_BYTES {
            return Err(ChApiError::EncodeRequest);
        }
        let close_after = matches!(endpoint, Endpoint::VmShutdown | Endpoint::VmmShutdown);
        let request = build_request(method, endpoint, body, close_after);
        let mut guard = self.connection.lock().await;

        if let Some(mut pooled) = guard.take() {
            match exchange_once(&mut pooled, &request, request_timeout).await {
                Ok(response) => {
                    if !close_after && !response.server_close {
                        *guard = Some(pooled);
                    }
                    return Ok(response);
                }
                Err(ExchangeError::StaleConnection) => {}
                Err(ExchangeError::Fatal(err)) => return Err(err),
            }
        }

        let mut stream = self.connect_verified().await?;
        let response = exchange_once(&mut stream, &request, request_timeout)
            .await
            .map_err(ExchangeError::into_api_error)?;
        if !close_after && !response.server_close {
            *guard = Some(stream);
        }
        Ok(response)
    }
}

fn format_local_unix_migration_url(socket: &Path) -> Result<String, ChApiError> {
    use std::path::Component;
    if !socket.is_absolute() {
        return Err(ChApiError::EncodeRequest);
    }
    let mut has_normal = false;
    for component in socket.components() {
        match component {
            Component::RootDir => {}
            Component::Normal(_) => has_normal = true,
            Component::CurDir | Component::ParentDir | Component::Prefix(_) => {
                return Err(ChApiError::EncodeRequest);
            }
        }
    }
    if !has_normal {
        return Err(ChApiError::EncodeRequest);
    }
    let text = socket.to_str().ok_or(ChApiError::EncodeRequest)?;
    // Linux `sockaddr_un.sun_path` is 108 bytes including NUL terminator.
    if text.len() >= 108
        || text
            .bytes()
            .any(|b| b == b',' || b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(ChApiError::EncodeRequest);
    }
    Ok(format!("unix:{text}"))
}

fn is_permission_denial(body: &[u8]) -> bool {
    serde_json::from_slice::<Vec<String>>(body)
        .ok()
        .is_some_and(|messages| {
            messages.iter().any(|message| {
                let message = message.to_ascii_lowercase();
                message.contains("permission denied") || message.contains("operation not permitted")
            })
        })
}

const MAX_LOGGED_ERROR_BODY_BYTES: usize = 256;

fn http_status_error(endpoint: Endpoint, response: &HttpResponse) -> ChApiError {
    ChApiError::HttpStatus {
        endpoint: endpoint.path(),
        status: response.status,
        detail: sanitize_error_body(&response.body),
    }
}

fn format_http_status_error(endpoint: &str, status: u16, detail: &str) -> String {
    if detail.is_empty() || detail == "(empty)" {
        format!("Cloud Hypervisor API {endpoint} returned HTTP status {status}")
    } else {
        format!("Cloud Hypervisor API {endpoint} returned HTTP status {status}: {detail}")
    }
}

/// Produce a bounded, single-line, control-character-free summary of a Cloud
/// Hypervisor HTTP error response body for operator diagnostics.
fn sanitize_error_body(body: &[u8]) -> String {
    let prefix = &body[..body.len().min(MAX_LOGGED_ERROR_BODY_BYTES)];
    let raw = String::from_utf8_lossy(prefix);
    let mut out = String::with_capacity(raw.len());
    let mut prev_space = true;
    for ch in raw.chars() {
        if ch.is_control() || ch.is_whitespace() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }
    let trimmed = out.trim();
    if trimmed.is_empty() {
        return "(empty)".to_owned();
    }
    if body.len() > MAX_LOGGED_ERROR_BODY_BYTES {
        format!("{trimmed}...")
    } else {
        trimmed.to_owned()
    }
}

/// Validates and serializes a Cloud Hypervisor `PUT /api/v1/vm.add-disk`
/// payload for a persistent volume, enforcing strict containment under
/// `allowed_volumes_dir` and rejecting symlinks, traversal, or invalid serials.
#[cfg(test)]
pub(crate) fn build_hotplug_volume_disk_body(
    volume: &crate::runner::ExtraVolumeDisk,
    index: usize,
    allowed_volumes_dir: &Path,
) -> Result<Vec<u8>, ChApiError> {
    build_hotplug_volume_disk_body_with_queues(volume, index, allowed_volumes_dir, 1)
}

pub(crate) fn build_hotplug_volume_disk_body_with_queues(
    volume: &crate::runner::ExtraVolumeDisk,
    index: usize,
    allowed_volumes_dir: &Path,
    num_queues: u8,
) -> Result<Vec<u8>, ChApiError> {
    use std::path::Component;

    if num_queues == 0 || num_queues > crate::cloud_hypervisor::MAX_VIRTIO_BLK_QUEUES {
        return Err(ChApiError::EncodeRequest);
    }
    if index >= codewire_vmm_guest_probe::volumes::MAX_VOLUME_MOUNTS {
        return Err(ChApiError::EncodeRequest);
    }
    if !codewire_vmm_guest_probe::volumes::is_valid_volume_serial(&volume.serial) {
        return Err(ChApiError::EncodeRequest);
    }
    if codewire_vmm_guest_probe::volumes::validate_volume_mount_path(&volume.mount_path).is_err() {
        return Err(ChApiError::EncodeRequest);
    }
    let has_safe_components = |p: &Path| {
        p.is_absolute()
            && !p.components().any(|c| {
                matches!(
                    c,
                    Component::ParentDir | Component::CurDir | Component::Prefix(_)
                )
            })
    };
    if !has_safe_components(allowed_volumes_dir)
        || !has_safe_components(&volume.path)
        || !volume.path.starts_with(allowed_volumes_dir)
        || volume.path == allowed_volumes_dir
    {
        return Err(ChApiError::EncodeRequest);
    }
    if crate::artifact::validate_parameter_path(&volume.path).is_err() {
        return Err(ChApiError::EncodeRequest);
    }
    // Fail closed if the volume path is a symlink or non-regular file.
    if let Ok(meta) = std::fs::symlink_metadata(&volume.path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(ChApiError::EncodeRequest);
    }

    let rate_limiter_config = if volume.read_only {
        None
    } else {
        Some(RateLimiterConfig {
            bandwidth: TokenBucketConfig {
                size: 1_200 * 1024 * 1024,
                one_time_burst: 1_200 * 1024 * 1024,
                refill_time: 1_000,
            },
            ops: TokenBucketConfig {
                size: 10_000,
                one_time_burst: 10_000,
                refill_time: 1_000,
            },
        })
    };

    serde_json::to_vec(&HotplugDiskRequest {
        path: &volume.path,
        readonly: volume.read_only,
        direct: volume.direct,
        num_queues: u32::from(num_queues),
        vhost_user: false,
        id: format!("cw-vol-{index}"),
        serial: &volume.serial,
        backing_files: false,
        sparse: true,
        image_type: "Raw",
        lock_granularity: "Full",
        rate_limiter_config,
    })
    .map_err(|_| ChApiError::EncodeRequest)
}

#[derive(Debug, Clone, Copy)]
enum Method {
    Get,
    Put,
}

impl Method {
    fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Put => "PUT",
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum Endpoint {
    VmmPing,
    VmmShutdown,
    VmInfo,
    VmShutdown,
    VmAddDisk,
    VmRemoveDevice,
    VmPause,
    VmResume,
    VmSnapshot,
    VmSendMigration,
    VmReceiveMigration,
}

impl Endpoint {
    fn path(self) -> &'static str {
        match self {
            Self::VmmPing => "/api/v1/vmm.ping",
            Self::VmmShutdown => "/api/v1/vmm.shutdown",
            Self::VmInfo => "/api/v1/vm.info",
            Self::VmShutdown => "/api/v1/vm.shutdown",
            Self::VmAddDisk => "/api/v1/vm.add-disk",
            Self::VmRemoveDevice => "/api/v1/vm.remove-device",
            Self::VmPause => "/api/v1/vm.pause",
            Self::VmResume => "/api/v1/vm.resume",
            Self::VmSnapshot => "/api/v1/vm.snapshot",
            Self::VmSendMigration => "/api/v1/vm.send-migration",
            Self::VmReceiveMigration => "/api/v1/vm.receive-migration",
        }
    }
}

enum ExchangeError {
    StaleConnection,
    Fatal(ChApiError),
}

impl ExchangeError {
    fn into_api_error(self) -> ChApiError {
        match self {
            Self::StaleConnection => ChApiError::Io,
            Self::Fatal(err) => err,
        }
    }
}

async fn exchange_once(
    stream: &mut UnixStream,
    request: &[u8],
    request_timeout: Duration,
) -> Result<HttpResponse, ExchangeError> {
    tokio::time::timeout(request_timeout, async {
        stream
            .write_all(request)
            .await
            .map_err(|_| ExchangeError::StaleConnection)?;
        stream
            .flush()
            .await
            .map_err(|_| ExchangeError::StaleConnection)?;
        read_response(stream).await
    })
    .await
    .map_err(|_| ExchangeError::Fatal(ChApiError::RequestTimeout))?
}

fn build_request(method: Method, endpoint: Endpoint, body: &[u8], close: bool) -> Vec<u8> {
    let connection = if close { "close" } else { "keep-alive" };
    let mut request = format!(
        "{} {} HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: {connection}\r\n\r\n",
        method.as_str(),
        endpoint.path(),
        body.len()
    )
    .into_bytes();
    request.extend_from_slice(body);
    request
}

struct HttpResponse {
    status: u16,
    body: Vec<u8>,
    server_close: bool,
}

async fn read_response(stream: &mut UnixStream) -> Result<HttpResponse, ExchangeError> {
    let mut received = Vec::<u8>::with_capacity(256);
    let mut chunk = [0_u8; 2048];
    let header_end = loop {
        if let Some(pos) = received.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if received.len() >= MAX_HEADER_BYTES {
            return Err(ExchangeError::Fatal(ChApiError::MalformedResponse));
        }
        let max_read = (MAX_HEADER_BYTES - received.len()).min(chunk.len());
        let count = stream.read(&mut chunk[..max_read]).await.map_err(|_| {
            if received.is_empty() {
                ExchangeError::StaleConnection
            } else {
                ExchangeError::Fatal(ChApiError::Io)
            }
        })?;
        if count == 0 {
            return Err(if received.is_empty() {
                ExchangeError::StaleConnection
            } else {
                ExchangeError::Fatal(ChApiError::MalformedResponse)
            });
        }
        received.extend_from_slice(&chunk[..count]);
    };

    let header = std::str::from_utf8(&received[..header_end])
        .map_err(|_| ExchangeError::Fatal(ChApiError::MalformedResponse))?;
    let mut lines = header[..header.len() - 4].split("\r\n");
    let status_line = lines
        .next()
        .ok_or(ExchangeError::Fatal(ChApiError::MalformedResponse))?;
    let mut status_parts = status_line.split_ascii_whitespace();
    if status_parts.next() != Some("HTTP/1.1") {
        return Err(ExchangeError::Fatal(ChApiError::MalformedResponse));
    }
    let status = status_parts
        .next()
        .and_then(|value| value.parse::<u16>().ok())
        .filter(|value| (100..=599).contains(value))
        .ok_or(ExchangeError::Fatal(ChApiError::MalformedResponse))?;

    let mut content_length = None::<usize>;
    let mut server_close = false;
    for line in lines {
        let (name, value) = line
            .split_once(':')
            .ok_or(ExchangeError::Fatal(ChApiError::MalformedResponse))?;
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(ExchangeError::Fatal(ChApiError::MalformedResponse));
        }
        if name.eq_ignore_ascii_case("connection")
            && value
                .split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("close"))
        {
            server_close = true;
        }
        if name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err(ExchangeError::Fatal(ChApiError::MalformedResponse));
            }
            let length = value
                .trim()
                .parse::<usize>()
                .ok()
                .filter(|length| *length <= MAX_BODY_BYTES)
                .ok_or(ExchangeError::Fatal(ChApiError::MalformedResponse))?;
            content_length = Some(length);
        }
    }

    let content_length = content_length.unwrap_or(0);
    let already = &received[header_end..];
    if already.len() > content_length {
        return Err(ExchangeError::Fatal(ChApiError::MalformedResponse));
    }
    let mut body = vec![0_u8; content_length];
    body[..already.len()].copy_from_slice(already);
    if already.len() < content_length {
        stream
            .read_exact(&mut body[already.len()..])
            .await
            .map_err(|_| ExchangeError::Fatal(ChApiError::MalformedResponse))?;
    }
    Ok(HttpResponse {
        status,
        body,
        server_close,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Arc;
    use tokio::net::UnixListener;
    use tokio::sync::Mutex;

    async fn fake_api(
        response: &'static [u8],
    ) -> (tempfile::TempDir, PathBuf, Arc<Mutex<Vec<u8>>>) {
        let temp = tempfile::tempdir().unwrap();
        let socket = temp.path().join("api.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();
        let captured = Arc::new(Mutex::new(Vec::new()));
        let server_captured = Arc::clone(&captured);
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut byte = [0_u8; 1];
            while !request.ends_with(b"\r\n\r\n") {
                stream.read_exact(&mut byte).await.unwrap();
                request.push(byte[0]);
            }
            let header = String::from_utf8_lossy(&request);
            let body_length = header
                .lines()
                .find_map(|line| {
                    line.strip_prefix("Content-Length: ")
                        .and_then(|value| value.parse::<usize>().ok())
                })
                .unwrap_or(0);
            let mut body = vec![0; body_length];
            stream.read_exact(&mut body).await.unwrap();
            request.extend(body);
            *server_captured.lock().await = request;
            stream.write_all(response).await.unwrap();
        });
        (temp, socket, captured)
    }

    #[tokio::test]
    async fn typed_info_is_bounded_and_decoded() {
        let body = br#"{"state":"Running","memory_actual_size":536870912}"#;
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            String::from_utf8_lossy(body)
        );
        let (_temp, socket, captured) =
            fake_api(Box::leak(response.into_bytes().into_boxed_slice())).await;
        let info = ChApiClient::new(socket).unwrap().info().await.unwrap();
        assert_eq!(info.state.as_deref(), Some("Running"));
        assert_eq!(info.memory_actual_size, Some(536_870_912));
        let request = captured.lock().await;
        assert!(request.starts_with(b"GET /api/v1/vm.info HTTP/1.1\r\n"));
    }

    #[tokio::test]
    async fn checkpoint_calls_use_their_endpoints() {
        for (call, path) in [
            ("pause", "vm.pause"),
            ("resume", "vm.resume"),
            ("snapshot", "vm.snapshot"),
        ] {
            let (_temp, socket, captured) =
                fake_api(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n").await;
            let client = ChApiClient::new(socket).unwrap();
            match call {
                "pause" => client.pause().await.unwrap(),
                "resume" => client.resume().await.unwrap(),
                _ => client
                    .snapshot(
                        Path::new("/vm/checkpoints/out-1/vmm"),
                        Duration::from_secs(5),
                    )
                    .await
                    .unwrap(),
            }
            let request = String::from_utf8(captured.lock().await.clone()).unwrap();
            assert!(
                request.starts_with(&format!("PUT /api/v1/{path} HTTP/1.1\r\n")),
                "{request}"
            );
            if call == "snapshot" {
                assert!(
                    request.ends_with(r#"{"destination_url":"file:///vm/checkpoints/out-1/vmm"}"#),
                    "{request}"
                );
            }
        }
        let (_temp, socket, _) =
            fake_api(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 2\r\n\r\n[]").await;
        let err = ChApiClient::new(socket).unwrap().pause().await.unwrap_err();
        assert!(matches!(
            err,
            ChApiError::HttpStatus {
                endpoint: "/api/v1/vm.pause",
                status: 500,
                ..
            }
        ));
        assert!(
            err.to_string()
                .contains("Cloud Hypervisor API /api/v1/vm.pause returned HTTP status 500: []"),
            "unexpected pause error display: {err}"
        );
        let (_temp, socket, _) =
            fake_api(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n").await;
        assert!(matches!(
            ChApiClient::new(socket)
                .unwrap()
                .snapshot(Path::new("relative"), Duration::from_secs(1))
                .await,
            Err(ChApiError::EncodeRequest)
        ));
    }

    #[tokio::test]
    async fn live_migration_calls_use_local_unix_sockets_and_exact_endpoints() {
        let (_temp, socket, captured) =
            fake_api(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n").await;
        ChApiClient::new(socket)
            .unwrap()
            .send_migration(
                Path::new("/state/runtime/vms/1/checkpoints/migrate-send.sock"),
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        let request = String::from_utf8(captured.lock().await.clone()).unwrap();
        assert!(
            request.starts_with("PUT /api/v1/vm.send-migration HTTP/1.1\r\n"),
            "{request}"
        );
        assert!(
            request.ends_with(
                r#"{"destination_url":"unix:/state/runtime/vms/1/checkpoints/migrate-send.sock","local":false}"#
            ),
            "{request}"
        );

        let (_temp, socket, captured) =
            fake_api(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n").await;
        ChApiClient::new(socket)
            .unwrap()
            .receive_migration(
                Path::new("/state/runtime/vms/1/checkpoints/migrate-recv.sock"),
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        let request = String::from_utf8(captured.lock().await.clone()).unwrap();
        assert!(
            request.starts_with("PUT /api/v1/vm.receive-migration HTTP/1.1\r\n"),
            "{request}"
        );
        assert!(
            request.ends_with(
                r#"{"receiver_url":"unix:/state/runtime/vms/1/checkpoints/migrate-recv.sock"}"#
            ),
            "{request}"
        );

        let (_temp, socket, _) =
            fake_api(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 2\r\n\r\n[]").await;
        let err = ChApiClient::new(socket)
            .unwrap()
            .send_migration(Path::new("/tmp/mig.sock"), Duration::from_secs(1))
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            ChApiError::HttpStatus {
                endpoint: "/api/v1/vm.send-migration",
                status: 500,
                ..
            }
        ));

        let (_temp, socket, _) =
            fake_api(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n").await;
        let client = ChApiClient::new(socket).unwrap();
        for invalid in [
            Path::new("relative.sock"),
            Path::new("/tmp/../escape.sock"),
            Path::new("/tmp/with,comma.sock"),
            Path::new("/tmp/with space.sock"),
            Path::new("/"),
        ] {
            assert!(
                matches!(
                    client.send_migration(invalid, Duration::from_secs(1)).await,
                    Err(ChApiError::EncodeRequest)
                ),
                "send_migration should reject {}",
                invalid.display()
            );
            assert!(
                matches!(
                    client
                        .receive_migration(invalid, Duration::from_secs(1))
                        .await,
                    Err(ChApiError::EncodeRequest)
                ),
                "receive_migration should reject {}",
                invalid.display()
            );
        }
    }

    #[tokio::test]
    async fn disk_probe_treats_non_success_as_required_denial() {
        let (_temp, socket, captured) =
            fake_api(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 75\r\n\r\n[\"The disk could not be added to the VM\",\"Permission denied (os error 13)\"]")
                .await;
        let status = ChApiClient::new(socket)
            .unwrap()
            .assert_disk_addition_denied(Path::new("/outside/private.img"))
            .await
            .unwrap();
        assert_eq!(status.get(), 500);
        let request = captured.lock().await;
        assert!(request.starts_with(b"PUT /api/v1/vm.add-disk HTTP/1.1\r\n"));
        assert!(String::from_utf8_lossy(&request).contains("cw-landlock-negative-probe"));
    }

    #[tokio::test]
    async fn disk_probe_fails_if_cloud_hypervisor_accepts_it() {
        let (_temp, socket, _) =
            fake_api(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n").await;
        assert!(matches!(
            ChApiClient::new(socket)
                .unwrap()
                .assert_disk_addition_denied(Path::new("/outside/private.img"))
                .await,
            Err(ChApiError::ForbiddenDiskAccepted)
        ));
    }

    #[tokio::test]
    async fn validation_and_routing_failures_are_not_landlock_evidence() {
        for status in [400, 404] {
            let response = format!("HTTP/1.1 {status} Failure\r\nContent-Length: 2\r\n\r\n[]");
            let (_temp, socket, _) =
                fake_api(Box::leak(response.into_bytes().into_boxed_slice())).await;
            assert!(matches!(
                ChApiClient::new(socket)
                    .unwrap()
                    .assert_disk_addition_denied(Path::new("/outside/private.img"))
                    .await,
                Err(ChApiError::AmbiguousDiskDenial)
            ));
        }
    }

    #[tokio::test]
    async fn oversized_body_is_rejected_without_allocation() {
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            MAX_BODY_BYTES + 1
        );
        let (_temp, socket, _) =
            fake_api(Box::leak(response.into_bytes().into_boxed_slice())).await;
        assert!(matches!(
            ChApiClient::new(socket).unwrap().ping().await,
            Err(ChApiError::MalformedResponse)
        ));
    }

    #[tokio::test]
    async fn expected_peer_admits_matching_process_and_refuses_impostor_before_sending() {
        let (_temp, socket, captured) =
            fake_api(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}").await;
        let current = ProcessIdentity::capture(std::process::id()).unwrap();
        ChApiClient::new(socket)
            .unwrap()
            .with_expected_peer(current.clone())
            .ping()
            .await
            .unwrap();
        assert!(
            captured
                .lock()
                .await
                .starts_with(b"GET /api/v1/vmm.ping HTTP/1.1\r\n")
        );

        let temp = tempfile::tempdir().unwrap();
        let socket = temp.path().join("api.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut byte = [0_u8; 1];
            stream.read(&mut byte).await.unwrap()
        });
        let mut forged = current;
        forged.start_time_ticks = forged.start_time_ticks.wrapping_add(1);
        assert!(matches!(
            ChApiClient::new(socket)
                .unwrap()
                .with_expected_peer(forged)
                .ping()
                .await,
            Err(ChApiError::PeerIdentity)
        ));
        assert_eq!(server.await.unwrap(), 0);
    }

    #[tokio::test]
    async fn client_reuses_keepalive_uds_and_recovers_from_idle_close() {
        let temp = tempfile::tempdir().unwrap();
        let socket = temp.path().join("api.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();

        let server = tokio::spawn(async move {
            let mut accepts = 0_usize;
            // Connection 1 handles two sequential keep-alive requests, then closes.
            let (mut conn1, _) = listener.accept().await.unwrap();
            accepts += 1;
            for resp in [
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}".as_slice(),
                b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n".as_slice(),
            ] {
                let mut req = Vec::new();
                let mut byte = [0_u8; 1];
                while !req.ends_with(b"\r\n\r\n") {
                    conn1.read_exact(&mut byte).await.unwrap();
                    req.push(byte[0]);
                }
                assert!(String::from_utf8_lossy(&req).contains("Connection: keep-alive\r\n"));
                conn1.write_all(resp).await.unwrap();
                conn1.flush().await.unwrap();
            }
            drop(conn1);

            // Connection 2 is opened automatically after conn1 closed while idle.
            let (mut conn2, _) = listener.accept().await.unwrap();
            accepts += 1;
            let mut req = Vec::new();
            let mut byte = [0_u8; 1];
            while !req.ends_with(b"\r\n\r\n") {
                conn2.read_exact(&mut byte).await.unwrap();
                req.push(byte[0]);
            }
            assert!(String::from_utf8_lossy(&req).contains("Connection: close\r\n"));
            conn2
                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
            accepts
        });

        let client = ChApiClient::new(socket).unwrap();
        client.ping().await.unwrap();
        client.pause().await.unwrap();
        // Server dropped conn1; shutdown_vmm must transparently reconnect.
        client.shutdown_vmm().await.unwrap();
        assert_eq!(server.await.unwrap(), 2);
    }

    #[tokio::test]
    async fn add_volume_disk_sends_validated_put_request_with_rate_limiter() {
        let (_dir, socket, captured) =
            fake_api(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}").await;
        let vol_root = tempfile::tempdir().unwrap();
        let volumes_dir = vol_root.path().join("volumes");
        std::fs::create_dir_all(&volumes_dir).unwrap();
        let vol_file = volumes_dir.join("vol-1.raw");
        std::fs::write(&vol_file, b"ext4").unwrap();

        let volume = crate::runner::ExtraVolumeDisk {
            path: vol_file.clone(),
            serial: "CWVOL0".into(),
            mount_path: "/mnt/data".into(),
            read_only: false,
            direct: true,
        };
        ChApiClient::new(socket)
            .unwrap()
            .add_volume_disk(&volume, 0, &volumes_dir)
            .await
            .unwrap();

        let request = captured.lock().await;
        assert!(request.starts_with(b"PUT /api/v1/vm.add-disk HTTP/1.1\r\n"));
        let body_start = request.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        let body: serde_json::Value = serde_json::from_slice(&request[body_start..]).unwrap();
        assert_eq!(body["path"], vol_file.to_str().unwrap());
        assert_eq!(body["id"], "cw-vol-0");
        assert_eq!(body["serial"], "CWVOL0");
        assert_eq!(body["readonly"], false);
        assert_eq!(body["direct"], true);
        assert_eq!(body["num_queues"], 1);
        assert_eq!(body["vhost_user"], false);
        assert_eq!(body["backing_files"], false);
        assert_eq!(body["sparse"], true);
        assert_eq!(body["image_type"], "Raw");
        assert_eq!(body["lock_granularity"], "Full");
        assert!(body.get("rate_limiter_config").is_some());

        // Multi-queue hotplug disk encodes explicit num_queues (up to 4) and
        // rejects 0 or >4.
        let mq_bytes =
            build_hotplug_volume_disk_body_with_queues(&volume, 0, &volumes_dir, 4).unwrap();
        let mq_body: serde_json::Value = serde_json::from_slice(&mq_bytes).unwrap();
        assert_eq!(mq_body["num_queues"], 4);
        assert!(build_hotplug_volume_disk_body_with_queues(&volume, 0, &volumes_dir, 0).is_err());
        assert!(build_hotplug_volume_disk_body_with_queues(&volume, 0, &volumes_dir, 5).is_err());

        // Read-only volume omits rate_limiter_config.
        let mut ro_vol = volume;
        ro_vol.read_only = true;
        let ro_bytes = build_hotplug_volume_disk_body(&ro_vol, 1, &volumes_dir).unwrap();
        let ro_body: serde_json::Value = serde_json::from_slice(&ro_bytes).unwrap();
        assert_eq!(ro_body["id"], "cw-vol-1");
        assert_eq!(ro_body["readonly"], true);
        assert_eq!(ro_body["num_queues"], 1);
        assert!(ro_body.get("rate_limiter_config").is_none());
    }

    #[test]
    fn add_volume_disk_rejects_escape_symlink_bad_serial_and_bad_index() {
        let root = tempfile::tempdir().unwrap();
        let volumes_dir = root.path().join("volumes");
        std::fs::create_dir_all(&volumes_dir).unwrap();
        let good_file = volumes_dir.join("vol-a.raw");
        std::fs::write(&good_file, b"ok").unwrap();
        let outside_file = root.path().join("outside.raw");
        std::fs::write(&outside_file, b"no").unwrap();
        let symlink_file = volumes_dir.join("vol-link.raw");
        std::os::unix::fs::symlink(&outside_file, &symlink_file).unwrap();

        let make = |path: PathBuf, serial: &str, mount_path: &str| crate::runner::ExtraVolumeDisk {
            path,
            serial: serial.into(),
            mount_path: mount_path.into(),
            read_only: false,
            direct: true,
        };

        assert!(
            build_hotplug_volume_disk_body(
                &make(outside_file, "CWVOL0", "/mnt/a"),
                0,
                &volumes_dir
            )
            .is_err()
        );
        assert!(
            build_hotplug_volume_disk_body(
                &make(symlink_file, "CWVOL0", "/mnt/a"),
                0,
                &volumes_dir
            )
            .is_err()
        );
        assert!(
            build_hotplug_volume_disk_body(
                &make(volumes_dir.join("../outside.raw"), "CWVOL0", "/mnt/a"),
                0,
                &volumes_dir
            )
            .is_err()
        );
        assert!(
            build_hotplug_volume_disk_body(
                &make(good_file.clone(), "CWSTATE1", "/mnt/a"),
                0,
                &volumes_dir
            )
            .is_err()
        );
        assert!(
            build_hotplug_volume_disk_body(
                &make(good_file.clone(), "CWVOL0", "/etc"),
                0,
                &volumes_dir
            )
            .is_err()
        );
        assert!(
            build_hotplug_volume_disk_body(&make(good_file, "CWVOL0", "/mnt/a"), 4, &volumes_dir)
                .is_err()
        );
    }

    #[tokio::test]
    async fn remove_device_sends_put_request_and_rejects_invalid_id() {
        let (_dir, socket, captured) =
            fake_api(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n").await;
        let client = ChApiClient::new(socket).unwrap();
        assert!(matches!(
            client.remove_device("bad/id").await,
            Err(ChApiError::EncodeRequest)
        ));
        client.remove_device("cw-vol-0").await.unwrap();
        let request = captured.lock().await;
        assert!(request.starts_with(b"PUT /api/v1/vm.remove-device HTTP/1.1\r\n"));
        assert!(String::from_utf8_lossy(&request).contains("\"id\":\"cw-vol-0\""));
    }

    #[test]
    fn sanitize_error_body_strips_controls_collapses_whitespace_and_bounds_length() {
        assert_eq!(sanitize_error_body(b""), "(empty)");
        assert_eq!(sanitize_error_body(b"  \r\n\t\x00  "), "(empty)");
        assert_eq!(
            sanitize_error_body(b"[\"Error adding disk:\\n\\tPermission denied (os error 13)\"]"),
            "[\"Error adding disk:\\n\\tPermission denied (os error 13)\"]"
        );
        assert_eq!(
            sanitize_error_body(b"line1\n\r\tline2\x1b[31mred"),
            "line1 line2 [31mred"
        );
        let oversized = vec![b'a'; MAX_LOGGED_ERROR_BODY_BYTES + 32];
        let sanitized = sanitize_error_body(&oversized);
        assert!(sanitized.ends_with("..."));
        assert_eq!(sanitized.len(), MAX_LOGGED_ERROR_BODY_BYTES + 3);
    }

    #[tokio::test]
    async fn add_volume_disk_returns_http_status_on_server_500() {
        let body = br#"["Failed to add disk: permission denied"]"#;
        let response = format!(
            "HTTP/1.1 500 Internal Server Error\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            std::str::from_utf8(body).unwrap()
        );
        let (_dir, socket, _captured) = fake_api(response.into_bytes().leak()).await;
        let vol_root = tempfile::tempdir().unwrap();
        let volumes_dir = vol_root.path().join("volumes");
        std::fs::create_dir_all(&volumes_dir).unwrap();
        let vol_file = volumes_dir.join("vol-err.raw");
        std::fs::write(&vol_file, b"ext4").unwrap();

        let volume = crate::runner::ExtraVolumeDisk {
            path: vol_file,
            serial: "CWVOL0".into(),
            mount_path: "/mnt/data".into(),
            read_only: false,
            direct: true,
        };
        let err = ChApiClient::new(socket)
            .unwrap()
            .add_volume_disk(&volume, 0, &volumes_dir)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            ChApiError::HttpStatus {
                endpoint: "/api/v1/vm.add-disk",
                status: 500,
                ..
            }
        ));
        let rendered = err.to_string();
        assert!(
            rendered.contains("/api/v1/vm.add-disk")
                && rendered.contains("HTTP status 500")
                && rendered.contains("Failed to add disk: permission denied"),
            "non-2xx Cloud Hypervisor error must include sanitized body, got: {rendered}"
        );
    }

    #[tokio::test]
    async fn non_2xx_error_includes_sanitized_body_and_strips_controls() {
        let body = b"Error booting VM:\n\tResource temporarily unavailable\x1b[31m (os error 11)";
        let response = format!(
            "HTTP/1.1 500 Internal Server Error\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        let mut raw = response.into_bytes();
        raw.extend_from_slice(body);
        let (_dir, socket, _captured) = fake_api(raw.leak()).await;
        let err = ChApiClient::new(socket).unwrap().ping().await.unwrap_err();
        let rendered = err.to_string();
        assert!(
            rendered.contains("/api/v1/vmm.ping")
                && rendered.contains("HTTP status 500")
                && rendered.contains(
                    "Error booting VM: Resource temporarily unavailable [31m (os error 11)"
                ),
            "expected sanitized error body in Display, got: {rendered}"
        );
        assert!(
            !rendered.chars().any(char::is_control),
            "sanitized error must not contain control chars: {rendered:?}"
        );
    }
}
