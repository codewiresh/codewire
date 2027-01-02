//! Minimal HTTP/1.1-over-Unix-domain-socket client for the Cloud Hypervisor
//! `v55.0` REST API (`ch.sock`) used by `cw-metal-worker` (#8109).
//!
//! Covers lifecycle pause/resume/shutdown and live migration
//! (`PUT /api/v1/vm.receive-migration`, `PUT /api/v1/vm.send-migration`)
//! without pulling in extra HTTP client dependencies.

use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::UnixStream;

use crate::error::WorkerError;

/// Default timeout for control calls (`vm.pause`, `vm.resume`, `vm.shutdown`).
pub const DEFAULT_CH_API_TIMEOUT: Duration = Duration::from_secs(10);

/// Default timeout for live-migration stream setup and transfer calls.
pub const DEFAULT_CH_MIGRATION_TIMEOUT: Duration = Duration::from_secs(120);

/// Maximum response body read from Cloud Hypervisor's local API socket.
const MAX_CH_RESPONSE_BYTES: usize = 64 * 1024;

/// Initial and ceiling backoff intervals when waiting for `ch.sock` readiness.
const SOCKET_POLL_INITIAL: Duration = Duration::from_micros(150);
const SOCKET_POLL_MAX: Duration = Duration::from_millis(5);

fn next_socket_poll_delay(current: Duration) -> Duration {
    (current * 2).min(SOCKET_POLL_MAX)
}

/// Maximum number of idle keep-alive UDS connections retained across VMs.
const MAX_POOLED_CONNECTIONS: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SocketInode {
    dev: u64,
    ino: u64,
}

impl SocketInode {
    fn from_path(path: &Path) -> Option<Self> {
        let meta = std::fs::metadata(path).ok()?;
        Some(Self {
            dev: meta.dev(),
            ino: meta.ino(),
        })
    }
}

struct PooledStream {
    inode: Option<SocketInode>,
    stream: UnixStream,
}

fn connection_pool() -> &'static Mutex<HashMap<PathBuf, PooledStream>> {
    static POOL: OnceLock<Mutex<HashMap<PathBuf, PooledStream>>> = OnceLock::new();
    POOL.get_or_init(|| Mutex::new(HashMap::new()))
}

fn take_pooled_stream(api_socket: &Path) -> Option<UnixStream> {
    let entry = connection_pool()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .remove(api_socket)?;
    let current = SocketInode::from_path(api_socket);
    if entry.inode.is_some() && entry.inode == current {
        Some(entry.stream)
    } else {
        None
    }
}

fn store_pooled_stream(api_socket: &Path, stream: UnixStream) {
    let inode = SocketInode::from_path(api_socket);
    let mut pool = connection_pool()
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    if pool.len() >= MAX_POOLED_CONNECTIONS
        && !pool.contains_key(api_socket)
        && let Some(evict_key) = pool.keys().next().cloned()
    {
        pool.remove(&evict_key);
    }
    pool.insert(api_socket.to_path_buf(), PooledStream { inode, stream });
}

fn evict_pooled_stream(api_socket: &Path) {
    connection_pool()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .remove(api_socket);
}

/// Stream kind carried inside a multiplexed mTLS HTTP/2 migration URL
/// (`cwmig-h2://<ip>:<port>/ram/<migration_id>` or `/disk/<migration_id>`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MigrationMuxKind {
    Ram,
    Disk,
}

impl MigrationMuxKind {
    pub const fn as_path_segment(self) -> &'static str {
        match self {
            Self::Ram => "ram",
            Self::Disk => "disk",
        }
    }

    pub fn parse_segment(raw: &str) -> Option<Self> {
        match raw {
            "ram" => Some(Self::Ram),
            "disk" => Some(Self::Disk),
            _ => None,
        }
    }
}

/// Validated transport endpoint passed to Cloud Hypervisor's
/// `vm.receive-migration` (`receiver_url`) and `vm.send-migration`
/// (`destination_url`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MigrationTransportUrl {
    /// Local Unix domain socket (`unix:<abs_path>`), typically bridged across
    /// nodes by an encrypted WireGuard/mTLS tunnel.
    UnixSocket(PathBuf),
    /// Direct TCP socket (`tcp:<ip>:<port>`) on an encrypted node overlay.
    Tcp(SocketAddr),
    /// Authenticated AES-256-GCM worker-to-worker migration stream tunnel
    /// (`cwmig://<ip>:<port>`), bridged to local Cloud Hypervisor Unix sockets.
    EncryptedTunnel(SocketAddr),
    /// Multiplexed mTLS HTTP/2 worker-to-worker migration stream
    /// (`cwmig-h2://<ip>:<port>/(ram|disk)/<migration_id>`), preserving
    /// per-migration AES-256-GCM + AAD framing inside the H2 stream.
    MuxedH2 {
        addr: SocketAddr,
        kind: MigrationMuxKind,
        migration_id: String,
    },
}

fn validate_mux_migration_id(raw: &str) -> Result<&str, WorkerError> {
    if raw.is_empty() || raw.len() > 128 {
        return Err(WorkerError::InvalidRequest(
            "cwmig-h2:// migration_id must be 1..=128 characters".into(),
        ));
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        || raw == "."
        || raw == ".."
    {
        return Err(WorkerError::InvalidRequest(format!(
            "invalid cwmig-h2:// migration_id {raw:?}"
        )));
    }
    Ok(raw)
}

impl MigrationTransportUrl {
    /// Parse and validate a `unix:<abs_path>`, `tcp:<ip>:<port>`,
    /// `cwmig://<ip>:<port>`, or `cwmig-h2://<ip>:<port>/(ram|disk)/<migration_id>`
    /// transport URL.
    pub fn parse(raw: &str) -> Result<Self, WorkerError> {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed.contains('\r')
            || trimmed.contains('\n')
            || trimmed.contains('\0')
        {
            return Err(WorkerError::InvalidRequest(
                "migration transport URL contains disallowed control characters".into(),
            ));
        }
        if let Some(path_str) = trimmed.strip_prefix("unix:") {
            let path = PathBuf::from(path_str);
            if !path.is_absolute() {
                return Err(WorkerError::InvalidRequest(format!(
                    "unix migration transport path must be absolute: {path_str:?}"
                )));
            }
            return Ok(Self::UnixSocket(path));
        }
        if let Some(addr_str) = trimmed.strip_prefix("tcp:") {
            let addr: SocketAddr = addr_str.parse().map_err(|err| {
                WorkerError::InvalidRequest(format!(
                    "invalid tcp migration transport address {addr_str:?}: {err}"
                ))
            })?;
            return Ok(Self::Tcp(addr));
        }
        if let Some(rest) = trimmed.strip_prefix("cwmig-h2://") {
            let (addr_str, path_str) = rest.split_once('/').ok_or_else(|| {
                WorkerError::InvalidRequest(format!(
                    "cwmig-h2:// URL {trimmed:?} must include /(ram|disk)/<migration_id>"
                ))
            })?;
            let addr: SocketAddr = addr_str.parse().map_err(|err| {
                WorkerError::InvalidRequest(format!(
                    "invalid cwmig-h2:// migration mux address {addr_str:?}: {err}"
                ))
            })?;
            let (kind_str, mig_id_str) = path_str.split_once('/').ok_or_else(|| {
                WorkerError::InvalidRequest(format!(
                    "cwmig-h2:// URL {trimmed:?} must include /(ram|disk)/<migration_id>"
                ))
            })?;
            if mig_id_str.contains('/') {
                return Err(WorkerError::InvalidRequest(format!(
                    "cwmig-h2:// URL {trimmed:?} has unexpected trailing path segments"
                )));
            }
            let kind = MigrationMuxKind::parse_segment(kind_str).ok_or_else(|| {
                WorkerError::InvalidRequest(format!(
                    "invalid cwmig-h2:// stream kind {kind_str:?}; expected ram or disk"
                ))
            })?;
            let migration_id = validate_mux_migration_id(mig_id_str)?.to_owned();
            return Ok(Self::MuxedH2 {
                addr,
                kind,
                migration_id,
            });
        }
        if let Some(addr_str) = trimmed.strip_prefix("cwmig://") {
            let addr: SocketAddr = addr_str.parse().map_err(|err| {
                WorkerError::InvalidRequest(format!(
                    "invalid cwmig:// migration tunnel address {addr_str:?}: {err}"
                ))
            })?;
            return Ok(Self::EncryptedTunnel(addr));
        }
        Err(WorkerError::InvalidRequest(format!(
            "unsupported migration transport URL scheme {trimmed:?}; expected unix:, tcp:, cwmig://, or cwmig-h2://"
        )))
    }

    pub fn to_ch_url(&self) -> String {
        match self {
            Self::UnixSocket(path) => format!("unix:{}", path.display()),
            Self::Tcp(addr) => format!("tcp:{addr}"),
            Self::EncryptedTunnel(addr) => format!("cwmig://{addr}"),
            Self::MuxedH2 {
                addr,
                kind,
                migration_id,
            } => format!(
                "cwmig-h2://{addr}/{}/{migration_id}",
                kind.as_path_segment()
            ),
        }
    }
}

impl fmt::Display for MigrationTransportUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_ch_url())
    }
}

#[derive(Serialize)]
struct ReceiveMigrationPayload {
    receiver_url: String,
}

#[derive(Serialize)]
struct SendMigrationPayload {
    destination_url: String,
    local: bool,
}

#[derive(Serialize)]
struct SnapshotPayload {
    destination_url: String,
}

/// Guest-memory restore strategy passed to Cloud Hypervisor `PUT /api/v1/vm.restore`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum MemoryRestoreMode {
    Copy,
    CopyOnWrite,
    OnDemand,
    ExternalUffd,
}

#[derive(Serialize)]
struct RestorePayload {
    source_url: String,
    prefault: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    memory_restore_mode: Option<MemoryRestoreMode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    uffd_socket: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    resume: Option<bool>,
}

#[derive(Serialize)]
struct ResizePayload {
    #[serde(skip_serializing_if = "Option::is_none")]
    desired_vcpus: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    desired_ram: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    desired_balloon: Option<u64>,
}

#[derive(Serialize)]
struct ResizeDiskPayload<'a> {
    id: &'a str,
    desired_size: u64,
}

fn validate_absolute_path(path: &Path, label: &str) -> Result<String, WorkerError> {
    if !path.is_absolute() {
        return Err(WorkerError::InvalidRequest(format!(
            "{label} path must be absolute: {}",
            path.display()
        )));
    }
    let raw = path
        .to_str()
        .ok_or_else(|| WorkerError::InvalidRequest(format!("{label} path must be valid UTF-8")))?;
    if raw.contains('\r') || raw.contains('\n') || raw.contains('\0') {
        return Err(WorkerError::InvalidRequest(format!(
            "{label} path contains disallowed control characters"
        )));
    }
    Ok(raw.to_owned())
}

fn validate_file_url_path(path: &Path, label: &str) -> Result<String, WorkerError> {
    let raw = validate_absolute_path(path, label)?;
    Ok(format!("file://{raw}"))
}

pub use codewire_metal_types::ch_api::VmCounters;

/// Read virtio-net and virtio-block device counters from a running Cloud
/// Hypervisor VMM (`GET /api/v1/vm.counters`).
pub async fn vm_counters(api_socket: &Path) -> Result<VmCounters, WorkerError> {
    let body = get_json(api_socket, "/api/v1/vm.counters", DEFAULT_CH_API_TIMEOUT).await?;
    VmCounters::from_ch_json(&body)
}

/// Pause a running Cloud Hypervisor VMM (`PUT /api/v1/vm.pause`).
pub async fn vm_pause(api_socket: &Path) -> Result<(), WorkerError> {
    put_json(api_socket, "/api/v1/vm.pause", None, DEFAULT_CH_API_TIMEOUT).await
}

/// Resume a paused Cloud Hypervisor VMM (`PUT /api/v1/vm.resume`).
pub async fn vm_resume(api_socket: &Path) -> Result<(), WorkerError> {
    put_json(
        api_socket,
        "/api/v1/vm.resume",
        None,
        DEFAULT_CH_API_TIMEOUT,
    )
    .await
}

/// Gracefully shut down a Cloud Hypervisor VM (`PUT /api/v1/vm.shutdown`).
pub async fn vm_shutdown(api_socket: &Path) -> Result<(), WorkerError> {
    vm_shutdown_with_timeout(api_socket, DEFAULT_CH_API_TIMEOUT).await
}

/// Gracefully shut down a Cloud Hypervisor VM (`PUT /api/v1/vm.shutdown`) with
/// a caller-supplied timeout.
pub async fn vm_shutdown_with_timeout(
    api_socket: &Path,
    timeout: Duration,
) -> Result<(), WorkerError> {
    put_json(api_socket, "/api/v1/vm.shutdown", None, timeout).await
}

/// Gracefully shut down the Cloud Hypervisor VMM process itself
/// (`PUT /api/v1/vmm.shutdown`).
///
/// Preferred over `SIGKILL` when `cw-metal-worker` runs without `CAP_KILL`
/// and each VMM has dropped to a unique unprivileged UID/GID.
pub async fn vmm_shutdown(api_socket: &Path) -> Result<(), WorkerError> {
    vmm_shutdown_with_timeout(api_socket, DEFAULT_CH_API_TIMEOUT).await
}

/// Gracefully shut down the Cloud Hypervisor VMM process
/// (`PUT /api/v1/vmm.shutdown`) with a caller-supplied timeout.
pub async fn vmm_shutdown_with_timeout(
    api_socket: &Path,
    timeout: Duration,
) -> Result<(), WorkerError> {
    put_json(api_socket, "/api/v1/vmm.shutdown", None, timeout).await
}

/// Put a target Cloud Hypervisor VMM into live-migration receive mode
/// (`PUT /api/v1/vm.receive-migration`).
pub async fn vm_receive_migration(
    api_socket: &Path,
    receiver_url: &MigrationTransportUrl,
    timeout: Duration,
) -> Result<(), WorkerError> {
    if matches!(
        receiver_url,
        MigrationTransportUrl::EncryptedTunnel(_) | MigrationTransportUrl::MuxedH2 { .. }
    ) {
        return Err(WorkerError::InvalidRequest(
            "cwmig:// and cwmig-h2:// tunnel URLs must be bridged to a local unix: socket before calling Cloud Hypervisor".into(),
        ));
    }
    let body = serde_json::to_vec(&ReceiveMigrationPayload {
        receiver_url: receiver_url.to_ch_url(),
    })
    .map_err(|err| WorkerError::Migration(format!("encode vm.receive-migration: {err}")))?;
    put_json(
        api_socket,
        "/api/v1/vm.receive-migration",
        Some(&body),
        timeout,
    )
    .await
}

/// Stream a running source Cloud Hypervisor VMM's state and sparse memory to
/// `destination_url` (`PUT /api/v1/vm.send-migration`).
pub async fn vm_send_migration(
    api_socket: &Path,
    destination_url: &MigrationTransportUrl,
    local: bool,
    timeout: Duration,
) -> Result<(), WorkerError> {
    if matches!(
        destination_url,
        MigrationTransportUrl::EncryptedTunnel(_) | MigrationTransportUrl::MuxedH2 { .. }
    ) {
        return Err(WorkerError::InvalidRequest(
            "cwmig:// and cwmig-h2:// tunnel URLs must be bridged to a local unix: socket before calling Cloud Hypervisor".into(),
        ));
    }
    let body = serde_json::to_vec(&SendMigrationPayload {
        destination_url: destination_url.to_ch_url(),
        local,
    })
    .map_err(|err| WorkerError::Migration(format!("encode vm.send-migration: {err}")))?;
    put_json(
        api_socket,
        "/api/v1/vm.send-migration",
        Some(&body),
        timeout,
    )
    .await
}

/// Snapshot a paused Cloud Hypervisor VMM to `destination_dir`
/// (`PUT /api/v1/vm.snapshot`).
pub async fn vm_snapshot(
    api_socket: &Path,
    destination_dir: &Path,
    timeout: Duration,
) -> Result<(), WorkerError> {
    let destination_url = validate_file_url_path(destination_dir, "vm.snapshot destination")?;
    let body = serde_json::to_vec(&SnapshotPayload { destination_url })
        .map_err(|err| WorkerError::Vmm(format!("encode vm.snapshot: {err}")))?;
    put_json(api_socket, "/api/v1/vm.snapshot", Some(&body), timeout).await
}

/// Restore a Cloud Hypervisor VMM from `source_dir` (`PUT /api/v1/vm.restore`),
/// typically with `prefault = false` for `MAP_PRIVATE` CoW forks and UFFD lazy
/// wakes.
pub async fn vm_restore(
    api_socket: &Path,
    source_dir: &Path,
    prefault: bool,
    timeout: Duration,
) -> Result<(), WorkerError> {
    let source_url = validate_file_url_path(source_dir, "vm.restore source")?;
    let body = serde_json::to_vec(&RestorePayload {
        source_url,
        prefault,
        memory_restore_mode: None,
        uffd_socket: None,
        resume: None,
    })
    .map_err(|err| WorkerError::Vmm(format!("encode vm.restore: {err}")))?;
    put_json(api_socket, "/api/v1/vm.restore", Some(&body), timeout).await
}

/// Restore a Cloud Hypervisor VMM from `source_dir` using fail-closed
/// `MAP_PRIVATE` copy-on-write (`PUT /api/v1/vm.restore` with
/// `memory_restore_mode = "CopyOnWrite"`, `prefault = false`).
pub async fn vm_restore_cow(
    api_socket: &Path,
    source_dir: &Path,
    resume: bool,
    timeout: Duration,
) -> Result<(), WorkerError> {
    let source_url = validate_file_url_path(source_dir, "vm.restore source")?;
    let body = serde_json::to_vec(&RestorePayload {
        source_url,
        prefault: false,
        memory_restore_mode: Some(MemoryRestoreMode::CopyOnWrite),
        uffd_socket: None,
        resume: Some(resume),
    })
    .map_err(|err| WorkerError::Vmm(format!("encode vm.restore (CopyOnWrite): {err}")))?;
    put_json(api_socket, "/api/v1/vm.restore", Some(&body), timeout).await
}

/// Restore a bare confined Cloud Hypervisor VMM from `source_dir` with guest
/// RAM lazily backed by `cw-metal-worker`'s external `UffdBridge` over
/// `uffd_socket` (`PUT /api/v1/vm.restore` with
/// `memory_restore_mode = "ExternalUffd"`, `prefault = false`).
pub async fn vm_restore_with_uffd(
    api_socket: &Path,
    source_dir: &Path,
    uffd_socket: &Path,
    resume: bool,
    timeout: Duration,
) -> Result<(), WorkerError> {
    let source_url = validate_file_url_path(source_dir, "vm.restore source")?;
    let uffd_socket_str = validate_absolute_path(uffd_socket, "vm.restore uffd_socket")?;
    let body = serde_json::to_vec(&RestorePayload {
        source_url,
        prefault: false,
        memory_restore_mode: Some(MemoryRestoreMode::ExternalUffd),
        uffd_socket: Some(uffd_socket_str),
        resume: Some(resume),
    })
    .map_err(|err| WorkerError::Vmm(format!("encode vm.restore (ExternalUffd): {err}")))?;
    put_json(api_socket, "/api/v1/vm.restore", Some(&body), timeout).await
}

/// Wait until Cloud Hypervisor's API socket (`ch.sock`) accepts connections,
/// using fast exponential backoff (`150µs`..`5ms`) and seeding the established
/// stream into the keep-alive pool for the first API call.
pub async fn wait_for_api_socket(api_socket: &Path, timeout: Duration) -> Result<(), WorkerError> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut delay = SOCKET_POLL_INITIAL;
    loop {
        if let Ok(stream) = UnixStream::connect(api_socket).await {
            store_pooled_stream(api_socket, stream);
            return Ok(());
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err(WorkerError::Vmm(format!(
                "Cloud Hypervisor API socket {} did not become ready within {}ms",
                api_socket.display(),
                timeout.as_millis()
            )));
        }
        tokio::time::sleep(delay.min(deadline - now)).await;
        delay = next_socket_poll_delay(delay);
    }
}

/// Probe and cache whether `binary` advertises `--restore ...,ready_fd=<fd>`
/// support in its `--help` output so rolling upgrades against older Cloud
/// Hypervisor binaries remain seamless.
pub fn binary_supports_restore_ready_fd(binary: &Path) -> bool {
    static CACHE: OnceLock<Mutex<HashMap<PathBuf, bool>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let key = binary.to_path_buf();
    if let Some(&supported) = cache
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(&key)
    {
        return supported;
    }
    let supported = std::process::Command::new(binary)
        .arg("--help")
        .stdin(std::process::Stdio::null())
        .output()
        .is_ok_and(|out| {
            out.status.success()
                && (String::from_utf8_lossy(&out.stdout).contains("ready_fd=")
                    || String::from_utf8_lossy(&out.stderr).contains("ready_fd="))
        });
    cache
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(key, supported);
    supported
}

/// Create a non-blocking, close-on-exec readiness pipe `(read_end, write_end)`
/// for Cloud Hypervisor's `--restore ...,ready_fd=<fd>` direct wakeup path.
#[cfg(target_os = "linux")]
pub fn create_restore_ready_pipe()
-> Result<(std::os::fd::OwnedFd, std::os::fd::OwnedFd), WorkerError> {
    use std::os::fd::FromRawFd as _;
    let mut fds = [-1_i32; 2];
    // SAFETY: `fds` points to a valid 2-element `c_int` array; `pipe2` initializes
    // both descriptors on success with `O_CLOEXEC`.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(WorkerError::Io(std::io::Error::last_os_error()));
    }
    // Set O_NONBLOCK only on the parent read end so the child's blocking write
    // of 8 bytes never fails with EAGAIN.
    // SAFETY: `fds[0]` is a valid open pipe descriptor just created above.
    if unsafe { libc::fcntl(fds[0], libc::F_SETFL, libc::O_NONBLOCK) } == -1 {
        let err = std::io::Error::last_os_error();
        // SAFETY: both descriptors are valid and not yet wrapped in OwnedFd.
        unsafe {
            libc::close(fds[0]);
            libc::close(fds[1]);
        }
        return Err(WorkerError::Io(err));
    }
    // SAFETY: `pipe2` returned two newly-owned, distinct file descriptors.
    let read_fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(fds[0]) };
    // SAFETY: `pipe2` returned two newly-owned, distinct file descriptors.
    let write_fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(fds[1]) };
    Ok((read_fd, write_fd))
}

/// Wait for Cloud Hypervisor to write the 8-byte `1u64` readiness signal to
/// `ready_fd` after `--restore` finishes, waking immediately on completion or
/// failing immediately on premature EOF if the VMM exits early.
#[cfg(target_os = "linux")]
pub async fn wait_for_ready_fd(
    read_fd: std::os::fd::OwnedFd,
    timeout: Duration,
) -> Result<(), WorkerError> {
    use std::os::fd::AsRawFd as _;
    // SAFETY: `read_fd` is an exclusively owned, live, non-blocking pipe
    // descriptor whose lifetime is owned by `AsyncFd` until deregistration.
    let async_fd = unsafe { tokio::io::unix::AsyncFd::register(read_fd) }
        .map_err(|err| WorkerError::Io(std::io::Error::other(err.to_string())))?;
    let wait = async {
        let mut buf = [0_u8; 8];
        let mut filled = 0_usize;
        while filled < buf.len() {
            let mut guard = async_fd.readable().await.map_err(WorkerError::Io)?;
            let res = guard.try_io(|inner| {
                // SAFETY: `inner.as_raw_fd()` is a live non-blocking pipe read fd
                // and `buf[filled..]` is a valid mutable byte slice.
                let rc = unsafe {
                    libc::read(
                        inner.as_raw_fd(),
                        buf[filled..].as_mut_ptr().cast(),
                        buf.len() - filled,
                    )
                };
                if rc < 0 {
                    Err(std::io::Error::last_os_error())
                } else {
                    Ok(rc.cast_unsigned())
                }
            });
            match res {
                Ok(Ok(0)) => {
                    return Err(WorkerError::Vmm(
                        "Cloud Hypervisor exited before signaling restore readiness on ready_fd"
                            .into(),
                    ));
                }
                Ok(Ok(n)) => filled += n,
                Ok(Err(err)) => return Err(WorkerError::Io(err)),
                Err(_would_block) => continue,
            }
        }
        if u64::from_ne_bytes(buf) == 0 {
            return Err(WorkerError::Vmm(
                "Cloud Hypervisor signaled zero readiness value on ready_fd".into(),
            ));
        }
        Ok(())
    };
    tokio::time::timeout(timeout, wait).await.map_err(|_| {
        WorkerError::Vmm(format!(
            "Cloud Hypervisor did not signal restore readiness within {}ms",
            timeout.as_millis()
        ))
    })?
}

/// Subset of Cloud Hypervisor's `GET /api/v1/vm.info` payload used to verify
/// live `virtio-mem` hotplug convergence (`memory_actual_size`) on universal
/// warm-pool claims (#9041).
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
pub struct VmInfoSummary {
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub memory_actual_size: Option<u64>,
}

/// Query Cloud Hypervisor `GET /api/v1/vm.info` for live VM state and actual
/// plugged guest memory size.
pub async fn vm_info(api_socket: &Path, timeout: Duration) -> Result<VmInfoSummary, WorkerError> {
    let (info, _) = vm_info_with_peer_uid(api_socket, timeout).await?;
    Ok(info)
}

/// Query Cloud Hypervisor `GET /api/v1/vm.info` and return both the decoded
/// summary and the kernel-authenticated `SO_PEERCRED` peer UID of the live
/// Cloud Hypervisor process serving `api_socket` (on Linux).
pub async fn vm_info_with_peer_uid(
    api_socket: &Path,
    timeout: Duration,
) -> Result<(VmInfoSummary, Option<u32>), WorkerError> {
    let (body, peer_uid) = get_json_with_peer_uid(api_socket, "/api/v1/vm.info", timeout).await?;
    let info = serde_json::from_slice(&body)
        .map_err(|err| WorkerError::Vmm(format!("decode vm.info JSON: {err}")))?;
    Ok((info, peer_uid))
}

/// Poll `GET /api/v1/vm.info` until `memory_actual_size >= min_ram_bytes`,
/// confirming that the guest kernel's `virtio_mem` driver has plugged and
/// auto-onlined the hotplugged RAM blocks before returning `Ready` (#9041).
pub async fn wait_for_memory_actual_size(
    api_socket: &Path,
    min_ram_bytes: u64,
    timeout: Duration,
) -> Result<u64, WorkerError> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut delay = Duration::from_millis(2);
    let mut last_actual: Option<u64> = None;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(WorkerError::Vmm(format!(
                "guest virtio-mem did not converge to {} bytes within {}ms (last memory_actual_size={last_actual:?})",
                min_ram_bytes,
                timeout.as_millis()
            )));
        }
        let info = vm_info(api_socket, remaining.min(DEFAULT_CH_API_TIMEOUT)).await?;
        last_actual = info.memory_actual_size;
        if let Some(actual) = info.memory_actual_size
            && actual >= min_ram_bytes
        {
            return Ok(actual);
        }
        let sleep_for = delay.min(deadline.saturating_duration_since(tokio::time::Instant::now()));
        if sleep_for.is_zero() {
            return Err(WorkerError::Vmm(format!(
                "guest virtio-mem did not converge to {} bytes within {}ms (last memory_actual_size={last_actual:?})",
                min_ram_bytes,
                timeout.as_millis()
            )));
        }
        tokio::time::sleep(sleep_for).await;
        delay = (delay * 2).min(Duration::from_millis(25));
    }
}

/// Resize a running Cloud Hypervisor VMM's vCPUs and/or guest RAM in place
/// (`PUT /api/v1/vm.resize`).
pub async fn vm_resize(
    api_socket: &Path,
    desired_vcpus: Option<u8>,
    desired_ram_bytes: Option<u64>,
    timeout: Duration,
) -> Result<(), WorkerError> {
    if desired_vcpus.is_none() && desired_ram_bytes.is_none() {
        return Err(WorkerError::InvalidRequest(
            "vm.resize requires desired_vcpus and/or desired_ram".into(),
        ));
    }
    let body = serde_json::to_vec(&ResizePayload {
        desired_vcpus,
        desired_ram: desired_ram_bytes,
        desired_balloon: None,
    })
    .map_err(|err| WorkerError::Vmm(format!("encode vm.resize: {err}")))?;
    put_json(api_socket, "/api/v1/vm.resize", Some(&body), timeout).await
}

/// Adjust a running Cloud Hypervisor VMM's `virtio-balloon` target size in
/// place (`PUT /api/v1/vm.resize` with `desired_balloon`).
pub async fn vm_resize_balloon(
    api_socket: &Path,
    desired_balloon_bytes: u64,
    timeout: Duration,
) -> Result<(), WorkerError> {
    let body = serde_json::to_vec(&ResizePayload {
        desired_vcpus: None,
        desired_ram: None,
        desired_balloon: Some(desired_balloon_bytes),
    })
    .map_err(|err| WorkerError::Vmm(format!("encode vm.resize balloon: {err}")))?;
    put_json(api_socket, "/api/v1/vm.resize", Some(&body), timeout).await
}

/// Resize a virtio-blk disk attached to a running Cloud Hypervisor VMM
/// (`PUT /api/v1/vm.resize-disk`).
pub async fn vm_resize_disk(
    api_socket: &Path,
    disk_id: &str,
    new_size_bytes: u64,
    timeout: Duration,
) -> Result<(), WorkerError> {
    if disk_id.trim().is_empty() || new_size_bytes == 0 {
        return Err(WorkerError::InvalidRequest(
            "vm.resize-disk requires a non-empty disk id and positive size".into(),
        ));
    }
    let body = serde_json::to_vec(&ResizeDiskPayload {
        id: disk_id,
        desired_size: new_size_bytes,
    })
    .map_err(|err| WorkerError::Vmm(format!("encode vm.resize-disk: {err}")))?;
    put_json(api_socket, "/api/v1/vm.resize-disk", Some(&body), timeout).await
}

async fn get_json(
    api_socket: &Path,
    path: &str,
    timeout: Duration,
) -> Result<Vec<u8>, WorkerError> {
    let (body, _) = get_json_with_peer_uid(api_socket, path, timeout).await?;
    Ok(body)
}

async fn get_json_with_peer_uid(
    api_socket: &Path,
    path: &str,
    timeout: Duration,
) -> Result<(Vec<u8>, Option<u32>), WorkerError> {
    tokio::time::timeout(timeout, send_http_inner(api_socket, "GET", path, None))
        .await
        .map_err(|_| {
            WorkerError::Vmm(format!(
                "Cloud Hypervisor API GET {path} on {} timed out after {}s",
                api_socket.display(),
                timeout.as_secs()
            ))
        })?
}

async fn put_json(
    api_socket: &Path,
    path: &str,
    body: Option<&[u8]>,
    timeout: Duration,
) -> Result<(), WorkerError> {
    tokio::time::timeout(timeout, send_http_inner(api_socket, "PUT", path, body))
        .await
        .map_err(|_| {
            WorkerError::Vmm(format!(
                "Cloud Hypervisor API {path} on {} timed out after {}s",
                api_socket.display(),
                timeout.as_secs()
            ))
        })??;
    Ok(())
}

async fn send_http_inner(
    api_socket: &Path,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
) -> Result<(Vec<u8>, Option<u32>), WorkerError> {
    let close_after = matches!(path, "/api/v1/vm.shutdown" | "/api/v1/vmm.shutdown");
    let connection_hdr = if close_after { "close" } else { "keep-alive" };

    let payload = body.unwrap_or(&[]);
    let mut request = Vec::with_capacity(192 + payload.len());
    request.extend_from_slice(
        format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: {connection_hdr}\r\nContent-Length: {}\r\n",
            payload.len()
        )
        .as_bytes(),
    );
    if !payload.is_empty() {
        request.extend_from_slice(b"Content-Type: application/json\r\n");
    }
    request.extend_from_slice(b"\r\n");
    request.extend_from_slice(payload);

    // Try a pooled keep-alive stream first; only retry on a fresh UDS
    // connection when the pooled stream failed before any response bytes
    // arrived (stale idle-close), never after partial response bytes.
    let (raw, reusable, stream) = if let Some(mut pooled) = take_pooled_stream(api_socket) {
        match exchange_http(&mut pooled, api_socket, path, &request).await {
            Ok((raw, reusable)) => (raw, reusable, pooled),
            Err(ExchangeError::StaleConnection(_)) => {
                let mut fresh = connect_ch_socket(api_socket).await?;
                let (raw, reusable) = exchange_http(&mut fresh, api_socket, path, &request)
                    .await
                    .map_err(ExchangeError::into_worker_error)?;
                (raw, reusable, fresh)
            }
            Err(ExchangeError::Fatal(err)) => return Err(err),
        }
    } else {
        let mut fresh = connect_ch_socket(api_socket).await?;
        let (raw, reusable) = exchange_http(&mut fresh, api_socket, path, &request)
            .await
            .map_err(ExchangeError::into_worker_error)?;
        (raw, reusable, fresh)
    };

    #[cfg(target_os = "linux")]
    let peer_uid = stream.peer_cred().ok().map(|cred| cred.uid());
    #[cfg(not(target_os = "linux"))]
    let peer_uid = None;

    if close_after {
        evict_pooled_stream(api_socket);
        drop(stream);
    } else if reusable {
        store_pooled_stream(api_socket, stream);
    }

    let status = parse_http_status(&raw)?;
    if (200..300).contains(&status) {
        let body = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .map_or(&[][..], |idx| &raw[idx + 4..]);
        return Ok((body.to_vec(), peer_uid));
    }
    let body_preview = extract_body_preview(&raw);
    Err(WorkerError::Vmm(format!(
        "Cloud Hypervisor API {path} returned HTTP {status}: {body_preview}"
    )))
}

enum ExchangeError {
    StaleConnection(WorkerError),
    Fatal(WorkerError),
}

impl ExchangeError {
    fn into_worker_error(self) -> WorkerError {
        match self {
            Self::StaleConnection(err) | Self::Fatal(err) => err,
        }
    }
}

async fn connect_ch_socket(api_socket: &Path) -> Result<UnixStream, WorkerError> {
    UnixStream::connect(api_socket).await.map_err(|err| {
        WorkerError::Vmm(format!(
            "connect Cloud Hypervisor socket {}: {err}",
            api_socket.display()
        ))
    })
}

async fn exchange_http(
    stream: &mut UnixStream,
    api_socket: &Path,
    path: &str,
    request: &[u8],
) -> Result<(Vec<u8>, bool), ExchangeError> {
    stream.write_all(request).await.map_err(|err| {
        ExchangeError::StaleConnection(WorkerError::Vmm(format!(
            "write Cloud Hypervisor API {path} on {}: {err}",
            api_socket.display()
        )))
    })?;
    stream.flush().await.map_err(|err| {
        ExchangeError::StaleConnection(WorkerError::Vmm(format!(
            "flush Cloud Hypervisor API {path} on {}: {err}",
            api_socket.display()
        )))
    })?;
    read_http_response(stream, api_socket, path).await
}

/// Read a single HTTP/1.1 response from Cloud Hypervisor's `micro_http` UDS
/// server without waiting for EOF on persistent keep-alive connections.
/// Returns `(raw_response, keep_alive_reusable)`.
async fn read_http_response(
    stream: &mut UnixStream,
    api_socket: &Path,
    path: &str,
) -> Result<(Vec<u8>, bool), ExchangeError> {
    let mut raw = Vec::with_capacity(256);
    let mut buf = [0_u8; 4096];
    let mut header_end: Option<usize> = None;
    let mut expected_total: Option<usize> = None;
    let mut server_requested_close = false;
    let mut saw_eof = false;

    loop {
        if let Some(target) = expected_total
            && raw.len() >= target
        {
            raw.truncate(target);
            break;
        }
        if raw.len() >= MAX_CH_RESPONSE_BYTES {
            break;
        }
        let max_read = (MAX_CH_RESPONSE_BYTES - raw.len()).min(buf.len());
        let n = stream.read(&mut buf[..max_read]).await.map_err(|err| {
            let worker_err = WorkerError::Vmm(format!(
                "read Cloud Hypervisor API {path} response on {}: {err}",
                api_socket.display()
            ));
            if raw.is_empty() {
                ExchangeError::StaleConnection(worker_err)
            } else {
                ExchangeError::Fatal(worker_err)
            }
        })?;
        if n == 0 {
            if raw.is_empty() {
                return Err(ExchangeError::StaleConnection(WorkerError::Vmm(format!(
                    "Cloud Hypervisor API {path} closed connection before response on {}",
                    api_socket.display()
                ))));
            }
            saw_eof = true;
            break;
        }
        raw.extend_from_slice(&buf[..n]);

        if header_end.is_none()
            && let Some(idx) = raw.windows(4).position(|w| w == b"\r\n\r\n")
        {
            let body_start = idx + 4;
            header_end = Some(body_start);
            let status = parse_http_status(&raw[..idx]).map_err(ExchangeError::Fatal)?;
            server_requested_close = has_connection_close(&raw[..idx]);
            if (100..200).contains(&status) || status == 204 || status == 304 {
                expected_total = Some(body_start);
            } else if let Some(content_len) =
                parse_content_length(&raw[..idx]).map_err(ExchangeError::Fatal)?
            {
                let total = body_start.saturating_add(content_len);
                expected_total = Some(total.min(MAX_CH_RESPONSE_BYTES));
            }
        }
    }

    let reusable = !saw_eof
        && !server_requested_close
        && expected_total
            .is_some_and(|target| raw.len() == target && target < MAX_CH_RESPONSE_BYTES);
    Ok((raw, reusable))
}

fn has_connection_close(headers: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(headers) else {
        return true;
    };
    text.split("\r\n").skip(1).any(|line| {
        line.split_once(':').is_some_and(|(name, value)| {
            name.trim().eq_ignore_ascii_case("connection")
                && value
                    .split(',')
                    .any(|token| token.trim().eq_ignore_ascii_case("close"))
        })
    })
}

fn parse_content_length(headers: &[u8]) -> Result<Option<usize>, WorkerError> {
    let text = std::str::from_utf8(headers)
        .map_err(|_| WorkerError::Vmm("non-UTF-8 Cloud Hypervisor HTTP response headers".into()))?;
    for line in text.split("\r\n").skip(1) {
        if let Some((name, value)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("content-length")
        {
            let len = value.trim().parse::<usize>().map_err(|_| {
                WorkerError::Vmm(format!(
                    "invalid Cloud Hypervisor Content-Length header: {value:?}"
                ))
            })?;
            return Ok(Some(len));
        }
    }
    Ok(None)
}

fn parse_http_status(raw: &[u8]) -> Result<u16, WorkerError> {
    let header_end = raw
        .windows(2)
        .position(|w| w == b"\r\n")
        .unwrap_or(raw.len());
    let status_line = std::str::from_utf8(&raw[..header_end])
        .map_err(|_| WorkerError::Vmm("non-UTF-8 Cloud Hypervisor HTTP status line".into()))?;
    let mut parts = status_line.split_whitespace();
    let _version = parts.next();
    let code_str = parts.next().ok_or_else(|| {
        WorkerError::Vmm(format!(
            "malformed Cloud Hypervisor HTTP status line: {status_line:?}"
        ))
    })?;
    code_str.parse::<u16>().map_err(|_| {
        WorkerError::Vmm(format!(
            "invalid Cloud Hypervisor HTTP status code: {code_str:?}"
        ))
    })
}

fn extract_body_preview(raw: &[u8]) -> String {
    let body = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map_or(&[][..], |idx| &raw[idx + 4..]);
    let prefix = &body[..body.len().min(256)];
    let raw_str = String::from_utf8_lossy(prefix);
    let mut out = String::with_capacity(raw_str.len());
    let mut prev_space = true;
    for ch in raw_str.chars() {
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
        String::new()
    } else if body.len() > 256 {
        format!("{trimmed}...")
    } else {
        trimmed.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use tokio::net::UnixListener;

    use super::*;

    #[test]
    fn transport_url_validates_unix_and_tcp_schemes() {
        let unix = MigrationTransportUrl::parse("unix:/var/lib/cw-metal-worker/vm-1/rx.sock")
            .expect("parse unix url");
        assert_eq!(
            unix.to_ch_url(),
            "unix:/var/lib/cw-metal-worker/vm-1/rx.sock"
        );

        let tcp = MigrationTransportUrl::parse("tcp:10.240.0.2:49152").expect("parse tcp url");
        assert_eq!(tcp.to_ch_url(), "tcp:10.240.0.2:49152");

        assert!(MigrationTransportUrl::parse("unix:relative/path.sock").is_err());
        assert!(MigrationTransportUrl::parse("http://127.0.0.1:8080").is_err());
        assert!(MigrationTransportUrl::parse("unix:/tmp/a\r\nb").is_err());
    }

    #[tokio::test]
    async fn ch_api_client_sends_valid_http_over_uds_for_pause_resume_and_migration() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock_path = dir.path().join("ch.sock");
        let listener = UnixListener::bind(&sock_path).expect("bind mock ch.sock");

        let server = tokio::spawn(async move {
            let mut captured = Vec::new();
            for _ in 0..4 {
                let (mut conn, _) = listener.accept().await.expect("accept");
                let mut buf = vec![0_u8; 4096];
                let n = conn.read(&mut buf).await.expect("read request");
                captured.push(String::from_utf8_lossy(&buf[..n]).into_owned());
                conn.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                    .await
                    .expect("write response");
            }
            captured
        });

        vm_pause(&sock_path).await.expect("vm_pause");
        vm_resume(&sock_path).await.expect("vm_resume");
        let rx_url = MigrationTransportUrl::UnixSocket(dir.path().join("rx.sock"));
        vm_receive_migration(&sock_path, &rx_url, Duration::from_secs(5))
            .await
            .expect("vm_receive_migration");
        vm_send_migration(&sock_path, &rx_url, false, Duration::from_secs(5))
            .await
            .expect("vm_send_migration");

        let requests = server.await.expect("join mock server");
        assert!(requests[0].starts_with("PUT /api/v1/vm.pause HTTP/1.1\r\n"));
        assert!(requests[1].starts_with("PUT /api/v1/vm.resume HTTP/1.1\r\n"));
        assert!(requests[2].starts_with("PUT /api/v1/vm.receive-migration HTTP/1.1\r\n"));
        assert!(requests[2].contains("\"receiver_url\":\"unix:"));
        assert!(requests[3].starts_with("PUT /api/v1/vm.send-migration HTTP/1.1\r\n"));
        assert!(requests[3].contains("\"destination_url\":\"unix:"));
        assert!(requests[3].contains("\"local\":false"));
    }

    #[tokio::test]
    async fn ch_api_client_surfaces_non_2xx_error_status() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock_path = dir.path().join("ch-err.sock");
        let listener = UnixListener::bind(&sock_path).expect("bind mock ch.sock");

        tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.expect("accept");
            let mut buf = vec![0_u8; 1024];
            let _ = conn.read(&mut buf).await;
            let _ = conn
                .write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 16\r\n\r\nmigration failed")
                .await;
        });

        let err = vm_pause(&sock_path)
            .await
            .expect_err("500 response must fail");
        assert!(err.to_string().contains("HTTP 500"));
        assert!(err.to_string().contains("migration failed"));
    }

    #[tokio::test]
    async fn ch_api_client_supports_vm_snapshot_and_vm_restore_with_path_validation() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock_path = dir.path().join("ch-snap.sock");
        let listener = UnixListener::bind(&sock_path).expect("bind mock ch.sock");

        let server = tokio::spawn(async move {
            let mut captured = Vec::new();
            for _ in 0..2 {
                let (mut conn, _) = listener.accept().await.expect("accept");
                let mut buf = vec![0_u8; 4096];
                let n = conn.read(&mut buf).await.expect("read request");
                captured.push(String::from_utf8_lossy(&buf[..n]).into_owned());
                conn.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                    .await
                    .expect("write response");
            }
            captured
        });

        let snap_dir = dir.path().join("snap-1");
        vm_snapshot(&sock_path, &snap_dir, Duration::from_secs(5))
            .await
            .expect("vm_snapshot");
        vm_restore(&sock_path, &snap_dir, false, Duration::from_secs(5))
            .await
            .expect("vm_restore");

        let requests = server.await.expect("join mock server");
        assert!(requests[0].starts_with("PUT /api/v1/vm.snapshot HTTP/1.1\r\n"));
        assert!(requests[0].contains("\"destination_url\":\"file://"));
        assert!(requests[1].starts_with("PUT /api/v1/vm.restore HTTP/1.1\r\n"));
        assert!(requests[1].contains("\"source_url\":\"file://"));
        assert!(requests[1].contains("\"prefault\":false"));

        // Relative paths and control characters must be refused before socket I/O.
        assert!(
            vm_restore(
                &sock_path,
                Path::new("relative/snap"),
                false,
                Duration::from_secs(1)
            )
            .await
            .is_err()
        );
        assert!(
            vm_snapshot(
                &sock_path,
                Path::new("/tmp/snap\r\nbad"),
                Duration::from_secs(1)
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn ch_api_client_supports_vm_restore_cow_with_copyonwrite_mode() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock_path = dir.path().join("ch-cow.sock");
        let listener = UnixListener::bind(&sock_path).expect("bind mock ch.sock");

        let server = tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.expect("accept");
            let mut buf = vec![0_u8; 4096];
            let n = conn.read(&mut buf).await.expect("read request");
            conn.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                .await
                .expect("write response");
            String::from_utf8_lossy(&buf[..n]).into_owned()
        });

        let snap_dir = dir.path().join("snap-cow");
        vm_restore_cow(&sock_path, &snap_dir, true, Duration::from_secs(5))
            .await
            .expect("vm_restore_cow");

        let req = server.await.expect("join mock server");
        assert!(req.starts_with("PUT /api/v1/vm.restore HTTP/1.1\r\n"));
        assert!(req.contains("\"prefault\":false"));
        assert!(req.contains("\"memory_restore_mode\":\"CopyOnWrite\""));
        assert!(req.contains("\"resume\":true"));
        assert!(!req.contains("\"memory_restore_mode\":\"Copy\""));
    }

    #[tokio::test]
    async fn ch_api_client_supports_vm_restore_with_external_uffd_and_validates_paths() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock_path = dir.path().join("ch-uffd.sock");
        let listener = UnixListener::bind(&sock_path).expect("bind mock ch.sock");

        let server = tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.expect("accept");
            let mut buf = vec![0_u8; 4096];
            let n = conn.read(&mut buf).await.expect("read request");
            conn.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                .await
                .expect("write response");
            String::from_utf8_lossy(&buf[..n]).into_owned()
        });

        let snap_dir = dir.path().join("snap-uffd");
        let uffd_sock = dir.path().join("uffd.sock");
        vm_restore_with_uffd(
            &sock_path,
            &snap_dir,
            &uffd_sock,
            true,
            Duration::from_secs(5),
        )
        .await
        .expect("vm_restore_with_uffd");

        let req = server.await.expect("join mock server");
        assert!(req.starts_with("PUT /api/v1/vm.restore HTTP/1.1\r\n"));
        assert!(req.contains("\"source_url\":\"file://"));
        assert!(req.contains("\"prefault\":false"));
        assert!(req.contains("\"memory_restore_mode\":\"ExternalUffd\""));
        assert!(req.contains("\"uffd_socket\":\""));
        assert!(req.contains("\"resume\":true"));

        // Relative or control-character uffd_socket must be refused before socket I/O.
        assert!(
            vm_restore_with_uffd(
                &sock_path,
                &snap_dir,
                Path::new("relative/uffd.sock"),
                true,
                Duration::from_secs(1),
            )
            .await
            .is_err()
        );
        assert!(
            vm_restore_with_uffd(
                &sock_path,
                &snap_dir,
                Path::new("/tmp/uffd\r\n.sock"),
                true,
                Duration::from_secs(1),
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn ch_api_client_reuses_keepalive_uds_and_closes_on_shutdown() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock_path = dir.path().join("ch-keepalive.sock");
        let listener = UnixListener::bind(&sock_path).expect("bind mock ch.sock");

        // Simulate Cloud Hypervisor's micro_http keep-alive behavior: handle
        // multiple sequential HTTP/1.1 requests on a single accepted UDS
        // connection until shutdown closes it, then accept a fresh connection
        // for the next call.
        let server = tokio::spawn(async move {
            let mut accepts = 0_usize;
            // Connection 1: vm.pause -> vm.resume -> vmm.shutdown (3 requests on 1 UDS).
            let (mut conn1, _) = listener.accept().await.expect("accept conn1");
            accepts += 1;
            let conn1_responses = [
                b"HTTP/1.1 204 No Content\r\nServer: Cloud Hypervisor API\r\n\r\n".as_slice(),
                b"HTTP/1.1 200 OK\r\nServer: Cloud Hypervisor API\r\nContent-Length: 2\r\n\r\n{}"
                    .as_slice(),
                b"HTTP/1.1 204 No Content\r\nServer: Cloud Hypervisor API\r\n\r\n".as_slice(),
            ];
            for resp in conn1_responses {
                let mut buf = vec![0_u8; 4096];
                let n = conn1.read(&mut buf).await.expect("read request on conn1");
                assert!(n > 0, "expected request bytes on persistent UDS");
                conn1.write_all(resp).await.expect("write response");
                conn1.flush().await.expect("flush response");
            }
            // Connection 2: after vmm.shutdown evicted the pooled stream, the
            // next call opens a new UDS connection.
            let (mut conn2, _) = listener.accept().await.expect("accept conn2");
            accepts += 1;
            let mut buf = vec![0_u8; 4096];
            let n = conn2.read(&mut buf).await.expect("read request on conn2");
            assert!(n > 0);
            conn2
                .write_all(
                    b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 16\r\n\r\nmigration failed",
                )
                .await
                .expect("write 500 response");
            conn2.flush().await.expect("flush 500 response");
            (accepts, conn1, conn2)
        });

        tokio::time::timeout(Duration::from_secs(2), vm_pause(&sock_path))
            .await
            .expect("204 keep-alive must not block on EOF")
            .expect("vm_pause 204");

        tokio::time::timeout(Duration::from_secs(2), vm_resume(&sock_path))
            .await
            .expect("200 Content-Length keep-alive must not block on EOF")
            .expect("vm_resume 200");

        tokio::time::timeout(Duration::from_secs(2), vmm_shutdown(&sock_path))
            .await
            .expect("vmm.shutdown 204 keep-alive must not block on EOF")
            .expect("vmm_shutdown 204");

        let err = tokio::time::timeout(Duration::from_secs(2), vm_shutdown(&sock_path))
            .await
            .expect("500 Content-Length keep-alive must not block on EOF")
            .expect_err("500 response must fail");
        assert!(err.to_string().contains("HTTP 500"));
        assert!(err.to_string().contains("migration failed"));

        let (accepts, _conn1, _conn2) = server.await.expect("join mock server");
        assert_eq!(
            accepts, 2,
            "pause, resume, and vmm.shutdown should share 1 UDS; post-shutdown call opens 2nd"
        );
    }

    #[tokio::test]
    async fn ch_api_wait_for_api_socket_wakes_with_fast_backoff_and_seeds_pool() {
        let mut delay = SOCKET_POLL_INITIAL;
        let mut schedule = Vec::new();
        for _ in 0..7 {
            schedule.push(delay);
            delay = next_socket_poll_delay(delay);
        }
        assert_eq!(
            schedule,
            vec![
                Duration::from_micros(150),
                Duration::from_micros(300),
                Duration::from_micros(600),
                Duration::from_micros(1_200),
                Duration::from_micros(2_400),
                Duration::from_micros(4_800),
                Duration::from_millis(5),
            ]
        );
        assert_eq!(
            next_socket_poll_delay(Duration::from_millis(5)),
            SOCKET_POLL_MAX
        );

        let dir = tempfile::tempdir().expect("tempdir");
        let sock_path = dir.path().join("ch-ready.sock");
        let bind_path = sock_path.clone();

        let server = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(1)).await;
            let listener = UnixListener::bind(&bind_path).expect("bind delayed ch.sock");
            let (mut conn, _) = listener.accept().await.expect("accept seeded conn");
            let mut buf = vec![0_u8; 4096];
            let n = conn.read(&mut buf).await.expect("read request");
            assert!(n > 0);
            conn.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                .await
                .expect("write response");
            conn.flush().await.expect("flush response");
        });

        wait_for_api_socket(&sock_path, Duration::from_secs(1))
            .await
            .expect("wait_for_api_socket");
        // The seeded stream from wait_for_api_socket handles vm_pause directly
        // without a second accept().
        vm_pause(&sock_path)
            .await
            .expect("vm_pause on seeded stream");
        server.await.expect("join mock server");
    }

    #[tokio::test]
    async fn ch_api_does_not_replay_pooled_request_after_partial_response_bytes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock_path = dir.path().join("ch-no-replay.sock");
        let listener = UnixListener::bind(&sock_path).expect("bind mock ch.sock");

        let accepts = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let accepts_server = std::sync::Arc::clone(&accepts);
        let server = tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.expect("accept conn1");
            accepts_server.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let mut buf = vec![0_u8; 4096];
            // Request 1 succeeds and populates the keep-alive pool.
            let n = conn.read(&mut buf).await.expect("read req1");
            assert!(n > 0);
            conn.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                .await
                .expect("write resp1");
            conn.flush().await.expect("flush resp1");

            // Request 2 arrives on the pooled stream; write malformed/partial
            // response bytes and close. Client must fail without replaying.
            let n = conn.read(&mut buf).await.expect("read req2");
            assert!(n > 0);
            conn.write_all(b"NOT_HTTP\r\n\r\n")
                .await
                .expect("write partial/malformed resp2");
            conn.flush().await.expect("flush resp2");
            drop(conn);

            // Confirm no second connection is attempted.
            let extra = tokio::time::timeout(Duration::from_millis(50), listener.accept()).await;
            if extra.is_ok() {
                accepts_server.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        });

        vm_pause(&sock_path).await.expect("req1 seeds pool");
        let err = vm_resume(&sock_path)
            .await
            .expect_err("malformed response after bytes must fail without replay");
        assert!(
            err.to_string()
                .contains("invalid Cloud Hypervisor HTTP status")
                || err
                    .to_string()
                    .contains("malformed Cloud Hypervisor HTTP status")
        );
        server.await.expect("join mock server");
        assert_eq!(
            accepts.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "must not open a second connection or replay after partial response bytes"
        );
    }

    #[tokio::test]
    async fn ch_api_client_polls_and_aggregates_vm_counters() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock_path = dir.path().join("ch-counters.sock");
        let listener = UnixListener::bind(&sock_path).expect("bind mock ch.sock");

        let payload = br#"{"net0":{"rx_bytes":1024,"tx_bytes":2048,"rx_frames":10,"tx_frames":12},"net1":{"rx_bytes":512,"tx_bytes":256},"disk0":{"read_bytes":8192,"write_bytes":4096,"read_ops":4,"write_ops":2}}"#;
        let server = tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.expect("accept");
            let mut buf = vec![0_u8; 4096];
            let n = conn.read(&mut buf).await.expect("read request");
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                payload.len()
            );
            conn.write_all(resp.as_bytes())
                .await
                .expect("write headers");
            conn.write_all(payload).await.expect("write body");
            req
        });

        let counters = vm_counters(&sock_path).await.expect("vm_counters");
        let req = server.await.expect("join mock server");
        assert!(req.starts_with("GET /api/v1/vm.counters HTTP/1.1\r\n"));
        assert_eq!(counters.net_rx_bytes, 1536);
        assert_eq!(counters.net_tx_bytes, 2304);
        assert_eq!(counters.net_rx_frames, 10);
        assert_eq!(counters.net_tx_frames, 12);
        assert_eq!(counters.block_read_bytes, 8192);
        assert_eq!(counters.block_write_bytes, 4096);
        assert_eq!(counters.block_read_ops, 4);
        assert_eq!(counters.block_write_ops, 2);
    }

    #[tokio::test]
    async fn ch_api_client_decodes_vm_counters_with_device_type_and_latency_fields() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock_path = dir.path().join("ch-counters-real.sock");
        let listener = UnixListener::bind(&sock_path).expect("bind mock ch.sock");

        // Mirrors Cloud Hypervisor's real `GET /api/v1/vm.counters` response,
        // which includes string metadata (`device_type`) and latency fields.
        let payload = br#"{"cw-image":{"device_type":"block","read_bytes":257283072,"read_ops":982,"read_latency_min":9,"read_latency_avg":363,"read_latency_max":9736,"write_bytes":0,"write_ops":0},"cw-state":{"device_type":"block","read_bytes":414720,"read_ops":102,"write_bytes":210456576,"write_ops":497,"write_latency_min":13,"write_latency_avg":1245,"write_latency_max":21587},"net0":{"device_type":"net","rx_bytes":4096,"tx_bytes":8192,"rx_frames":16,"tx_frames":32}}"#;
        let server = tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.expect("accept");
            let mut buf = vec![0_u8; 4096];
            let _ = conn.read(&mut buf).await.expect("read request");
            let resp = format!(
                "HTTP/1.1 200 \r\nServer: Cloud Hypervisor API\r\nConnection: keep-alive\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                payload.len()
            );
            conn.write_all(resp.as_bytes())
                .await
                .expect("write headers");
            conn.write_all(payload).await.expect("write body");
            conn.flush().await.expect("flush body");
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let counters = tokio::time::timeout(Duration::from_secs(2), vm_counters(&sock_path))
            .await
            .expect("vm_counters must not block on keep-alive")
            .expect("vm_counters should decode device_type metadata");
        server.abort();

        assert_eq!(counters.block_read_bytes, 257_283_072 + 414_720);
        assert_eq!(counters.block_write_bytes, 210_456_576);
        assert_eq!(counters.block_read_ops, 982 + 102);
        assert_eq!(counters.block_write_ops, 497);
        assert_eq!(counters.net_rx_bytes, 4096);
        assert_eq!(counters.net_tx_bytes, 8192);
        assert_eq!(counters.net_rx_frames, 16);
        assert_eq!(counters.net_tx_frames, 32);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn ch_api_wait_for_ready_fd_wakes_on_signal_and_fails_on_eof() {
        use std::os::fd::AsRawFd as _;

        let (read_fd, write_fd) = create_restore_ready_pipe().expect("create ready pipe");
        let writer = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(5)).await;
            let signal = 1_u64.to_ne_bytes();
            // SAFETY: `write_fd` is a live pipe write end and `signal` is 8 initialized bytes.
            let rc =
                unsafe { libc::write(write_fd.as_raw_fd(), signal.as_ptr().cast(), signal.len()) };
            assert_eq!(rc, 8);
        });
        wait_for_ready_fd(read_fd, Duration::from_secs(1))
            .await
            .expect("wait_for_ready_fd should wake on 1u64");
        writer.await.expect("writer task");

        let (read_eof, write_eof) = create_restore_ready_pipe().expect("create eof pipe");
        drop(write_eof);
        let err = wait_for_ready_fd(read_eof, Duration::from_secs(1))
            .await
            .expect_err("premature EOF must fail immediately");
        assert!(
            err.to_string().contains("ready_fd"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn ch_api_non_2xx_error_includes_sanitized_body_without_control_chars() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock_path = dir.path().join("ch-err-sanitize.sock");
        let listener = UnixListener::bind(&sock_path).expect("bind mock ch.sock");

        let payload =
            b"Error adding disk:\n\tResource temporarily unavailable\x1b[31m (os error 11)";
        let server = tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.expect("accept");
            let mut buf = vec![0_u8; 4096];
            let _ = conn.read(&mut buf).await.expect("read request");
            let resp = format!(
                "HTTP/1.1 500 Internal Server Error\r\nContent-Length: {}\r\n\r\n",
                payload.len()
            );
            conn.write_all(resp.as_bytes())
                .await
                .expect("write headers");
            conn.write_all(payload).await.expect("write body");
            conn.flush().await.expect("flush body");
        });

        let err = vm_pause(&sock_path)
            .await
            .expect_err("HTTP 500 must fail with sanitized body");
        server.await.expect("server");
        let rendered = err.to_string();
        assert!(
            rendered.contains("/api/v1/vm.pause returned HTTP 500:")
                && rendered.contains(
                    "Error adding disk: Resource temporarily unavailable [31m (os error 11)"
                ),
            "unexpected sanitized CH API error: {rendered}"
        );
        assert!(
            !rendered.chars().any(char::is_control),
            "sanitized error must contain no control characters: {rendered:?}"
        );
    }
}
