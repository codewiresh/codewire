//! Same-node in-place Cloud Hypervisor VMM binary upgrades (#8109 Pillar 3).
//!
//! Upgrades a running `MAP_PRIVATE` (`shared=off`) Cloud Hypervisor VMM process
//! in place on the same host with ~16–32 ms guest pause, zero disk copy, zero
//! spare nodes, and zero VM deaths by streaming sparse pagemap RAM + device
//! state over a local Unix socket (`checkpoints/upgrade-rx.sock`) inside the
//! VM's existing `cw-metal-vmm-shim` empty network namespace and UID/GID.
//!
//! Key invariants proven by Pre-Flight #2:
//! 1. `upgrade-rx.sock` lives under `checkpoints/` (already Landlock-admitted
//!    on CH v1 via `--landlock-rules path=<checkpoints>,access=rw`), and CH v2
//!    is launched via [`CommandSpec::receive_migration`] with explicit
//!    `--landlock` and `--seccomp true`.
//! 2. Before `vm.send-migration`, `vsock.sock` is atomically renamed to
//!    `vsock.sock.v1-bak` so CH v2 binds a fresh `vsock.sock` without
//!    `EADDRINUSE` HTTP 500; the backup is unlinked after CH v2 commits, and
//!    atomically renamed back to `vsock.sock` on any failure, timeout, or CH v2
//!    crash so CH v1 resumes cleanly with zero state loss.
//! 3. `ExitClass::NetworkWorkerFailure` is suppressed on [`RunningVm`] across
//!    the cutover window while the old `__native-network-worker` disconnects
//!    from CH v1's vsock muxer and a fresh `__native-network-worker` respawns
//!    and reattaches onto CH v2's `vsock.sock:7775`.

use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use codewire_vmm_guest_probe::NetworkKey;
use sha2::{Digest as _, Sha256};

use super::live_migration::{wait_for_api_socket_at, wait_for_vsock_socket};
use super::{
    ChApiClient, ExitClass, LiveProcess, NetworkStackLaunch, NetworkWorkerMode,
    PERSISTED_STATE_SCHEMA_VERSION, PersistedVmState, RunnerError, RunningVm, START_TIMEOUT,
    Signal, StartupOwnership, VmPhase, set_socket_private, spawn_cloud_hypervisor,
    spawn_network_stack_processes,
};
use crate::cloud_hypervisor::CommandSpec;
use crate::host::path::PrivateRoot;

/// Local Unix socket filename inside Landlock-admitted `checkpoints/` used to
/// stream CH v1 -> CH v2 live-migration bytes on the same node.
pub const UPGRADE_RX_SOCKET_NAME: &str = "upgrade-rx.sock";

/// Temporary API socket filename inside `api_dir` bound by CH v2 while CH v1
/// still serves `api.sock`; atomically renamed onto `api.sock` on commit.
pub const UPGRADE_API_SOCKET_NAME: &str = "upgrade-api.sock";

/// Suffix appended to `vsock.sock` during atomic pre-migration rename so CH v2
/// can bind a fresh `vsock.sock` without `EADDRINUSE` and rollback can restore
/// CH v1's socket inode atomically.
pub const VSOCK_BACKUP_SUFFIX: &str = ".v1-bak";

const DEFAULT_TRANSFER_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_NETWORK_REATTACH_TIMEOUT: Duration = Duration::from_secs(15);
const V2_RX_BIND_POLL_TIMEOUT: Duration = Duration::from_secs(5);
const V1_SHUTDOWN_WAIT_TIMEOUT: Duration = Duration::from_millis(500);
const V1_ROLLBACK_RESUME_TIMEOUT: Duration = Duration::from_secs(3);
const NETWORK_REATTACH_ATTEMPT_LIMIT: usize = 8;
const NETWORK_REATTACH_RETRY_DELAY: Duration = Duration::from_millis(25);
const LINUX_SUN_PATH_BYTES: usize = 108;

/// Computes `<checkpoints_dir>/upgrade-rx.sock`.
pub fn upgrade_rx_socket_path(checkpoints_dir: &Path) -> PathBuf {
    checkpoints_dir.join(UPGRADE_RX_SOCKET_NAME)
}

/// Computes `<api_dir>/upgrade-api.sock`.
pub fn upgrade_api_socket_path(api_dir: &Path) -> PathBuf {
    api_dir.join(UPGRADE_API_SOCKET_NAME)
}

/// Computes `<vsock_socket>.v1-bak` in the same directory as `vsock_socket` so
/// both backup and rollback renames remain atomic single-syscall operations.
pub fn vsock_backup_path(vsock_socket: &Path) -> PathBuf {
    let mut raw: OsString = vsock_socket.as_os_str().to_owned();
    raw.push(VSOCK_BACKUP_SUFFIX);
    PathBuf::from(raw)
}

/// Parameters controlling a same-node in-place Cloud Hypervisor VMM upgrade.
#[derive(Clone, Debug)]
pub struct VmmUpgradeOptions {
    /// Absolute path to the target `cloud-hypervisor` binary.
    pub new_vmm_binary: PathBuf,
    /// Optional SHA-256 hex digest of `new_vmm_binary` for post-upgrade
    /// checkpoint/hibernate metadata.
    pub new_vmm_sha256: Option<String>,
    /// Bounded timeout for `vm.receive-migration` + `vm.send-migration` + v2
    /// resume.
    pub transfer_timeout: Duration,
    /// Bounded timeout for respawning and reattaching `__native-network-worker`
    /// onto CH v2's `vsock.sock:7775`.
    pub network_reattach_timeout: Duration,
}

impl VmmUpgradeOptions {
    pub fn new(new_vmm_binary: PathBuf) -> Self {
        Self {
            new_vmm_binary,
            new_vmm_sha256: None,
            transfer_timeout: DEFAULT_TRANSFER_TIMEOUT,
            network_reattach_timeout: DEFAULT_NETWORK_REATTACH_TIMEOUT,
        }
    }
}

/// Telemetry and updated process identity returned after a successful
/// same-node in-place Cloud Hypervisor VMM upgrade.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VmmUpgradeReport {
    pub old_pid: u32,
    pub new_pid: u32,
    pub api_socket: PathBuf,
    pub vsock_socket: PathBuf,
    pub new_vmm_sha256: Option<String>,
    pub transfer_ms: u64,
    pub cutover_ms: u64,
    pub network_reattach_ms: u64,
    pub total_ms: u64,
    pub network_worker_respawned: bool,
}

/// Typed errors for same-node in-place Cloud Hypervisor VMM upgrades.
#[derive(Debug, thiserror::Error)]
pub enum VmmUpgradeError {
    #[error("VM is not running and cannot be upgraded in place")]
    VmNotRunning,
    #[error("invalid target VMM binary: {0}")]
    InvalidBinary(String),
    #[error("upgrade Unix socket path exceeds Linux sun_path limit: {0}")]
    SocketPathTooLong(PathBuf),
    #[error("failed to prepare upgrade directory or sockets: {0}")]
    Preparation(String),
    #[error("failed to launch or initialize target CH v2 (rolled_back={rolled_back}): {detail}")]
    SpawnV2Failed { detail: String, rolled_back: bool },
    #[error("CH v1 -> v2 live migration failed (rolled_back={rolled_back}): {detail}")]
    MigrationFailed { detail: String, rolled_back: bool },
    #[error("CH v1 -> v2 upgrade timed out during {phase} (rolled_back={rolled_back})")]
    Timeout {
        phase: &'static str,
        rolled_back: bool,
    },
    #[error("CH v2 commit failed (rolled_back={rolled_back}): {detail}")]
    CommitFailed { detail: String, rolled_back: bool },
    #[error("CH v2 committed but failed to reattach network worker: {0}")]
    NetworkReattachFailed(#[source] RunnerError),
    #[error("upgrade failed ({original}) and rollback also failed ({rollback})")]
    RollbackFailed { original: String, rollback: String },
}

/// RAII guard that suppresses `ExitClass::NetworkWorkerFailure` on
/// [`RunningVm`] across an in-place VMM upgrade and always restores normal
/// failure detection on drop.
struct NetworkWorkerExitSuppressionGuard {
    flag: Arc<AtomicBool>,
}

impl NetworkWorkerExitSuppressionGuard {
    fn arm(flag: &Arc<AtomicBool>) -> Self {
        flag.store(true, Ordering::Release);
        Self {
            flag: Arc::clone(flag),
        }
    }
}

impl Drop for NetworkWorkerExitSuppressionGuard {
    fn drop(&mut self) {
        self.flag.store(false, Ordering::Release);
    }
}

#[derive(Clone)]
struct SavedNetworkWorkerConfig {
    executable: PathBuf,
    mode: NetworkWorkerMode,
    mesh_credential_roots: Option<(PathBuf, PathBuf)>,
}

fn validate_target_vmm_binary(
    path: &Path,
    expected_sha256: Option<&str>,
) -> Result<(PathBuf, String), VmmUpgradeError> {
    if !path.is_absolute() {
        return Err(VmmUpgradeError::InvalidBinary(format!(
            "path must be absolute: {}",
            path.display()
        )));
    }
    let mut has_normal = false;
    for component in path.components() {
        match component {
            Component::RootDir => {}
            Component::Normal(_) => has_normal = true,
            Component::CurDir | Component::ParentDir | Component::Prefix(_) => {
                return Err(VmmUpgradeError::InvalidBinary(format!(
                    "path must be normalized without relative segments: {}",
                    path.display()
                )));
            }
        }
    }
    if !has_normal {
        return Err(VmmUpgradeError::InvalidBinary(format!(
            "path has no filename: {}",
            path.display()
        )));
    }
    let sym_meta = fs::symlink_metadata(path).map_err(|err| {
        VmmUpgradeError::InvalidBinary(format!("cannot lstat {}: {err}", path.display()))
    })?;
    if sym_meta.file_type().is_symlink() {
        return Err(VmmUpgradeError::InvalidBinary(format!(
            "symlinks are forbidden for target VMM binary: {}",
            path.display()
        )));
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|err| {
            VmmUpgradeError::InvalidBinary(format!(
                "cannot open {} with O_NOFOLLOW: {err}",
                path.display()
            ))
        })?;
    let meta = file.metadata().map_err(|err| {
        VmmUpgradeError::InvalidBinary(format!("cannot fstat {}: {err}", path.display()))
    })?;
    if !meta.is_file() {
        return Err(VmmUpgradeError::InvalidBinary(format!(
            "not a regular file: {}",
            path.display()
        )));
    }
    if meta.permissions().mode() & 0o111 == 0 {
        return Err(VmmUpgradeError::InvalidBinary(format!(
            "not executable: {}",
            path.display()
        )));
    }
    let mut hasher = Sha256::new();
    std::io::copy(&mut file, &mut hasher).map_err(|err| {
        VmmUpgradeError::InvalidBinary(format!("failed to hash {}: {err}", path.display()))
    })?;
    let actual_sha256 = format!("{:x}", hasher.finalize());

    if let Some(expected) = expected_sha256 {
        if expected.len() != 64
            || !expected
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(VmmUpgradeError::InvalidBinary(format!(
                "expected SHA-256 must be 64 lowercase hex characters: {expected:?}"
            )));
        }
        if actual_sha256 != expected {
            return Err(VmmUpgradeError::InvalidBinary(format!(
                "SHA-256 mismatch for {}: expected {expected}, actual {actual_sha256}",
                path.display()
            )));
        }
    }

    Ok((path.to_path_buf(), actual_sha256))
}

fn check_socket_path_len(path: &Path) -> Result<(), VmmUpgradeError> {
    if path.as_os_str().as_bytes().len() >= LINUX_SUN_PATH_BYTES {
        return Err(VmmUpgradeError::SocketPathTooLong(path.to_path_buf()));
    }
    Ok(())
}

impl RunningVm {
    /// Returns whether `ExitClass::NetworkWorkerFailure` is currently
    /// suppressed for an in-place VMM upgrade.
    pub fn is_network_worker_exit_suppressed(&self) -> bool {
        self.suppress_network_worker_exit.load(Ordering::Acquire)
    }

    /// Sets network-worker exit suppression explicitly (for supervisors or
    /// tests coordinating external cutover verification).
    pub fn set_network_worker_exit_suppressed(&self, suppressed: bool) {
        self.suppress_network_worker_exit
            .store(suppressed, Ordering::Release);
    }

    /// Upgrades this running Cloud Hypervisor VMM in place on the same host
    /// (`CH v1 -> CH v2`) via sparse `MAP_PRIVATE` local `unix:` live
    /// migration under `checkpoints/upgrade-rx.sock` (#8109 Pillar 3).
    ///
    /// On any failure, timeout, or CH v2 crash before commit, terminates CH v2,
    /// atomically restores `vsock.sock` from `vsock.sock.v1-bak`, resumes CH v1
    /// if paused, and repairs `__native-network-worker` if it disconnected so
    /// the VM continues running on CH v1 with zero state loss.
    pub async fn upgrade_vmm_in_place(
        &mut self,
        options: VmmUpgradeOptions,
    ) -> Result<VmmUpgradeReport, VmmUpgradeError> {
        let total_started = Instant::now();
        if options.transfer_timeout.is_zero() || options.network_reattach_timeout.is_zero() {
            return Err(VmmUpgradeError::Preparation(
                "upgrade timeouts must be non-zero".to_owned(),
            ));
        }

        let (new_binary, verified_vmm_sha256) =
            validate_target_vmm_binary(&options.new_vmm_binary, options.new_vmm_sha256.as_deref())?;

        match self.try_exit() {
            Ok(ExitClass::StillRunning) => {}
            _ => return Err(VmmUpgradeError::VmNotRunning),
        }

        // Verify checkpoints/ exists and stays private (Landlock-admitted on CH v1).
        PrivateRoot::open(&self.paths.checkpoints_dir).map_err(|err| {
            VmmUpgradeError::Preparation(format!(
                "checkpoints dir {} is not a valid private root: {err}",
                self.paths.checkpoints_dir.display()
            ))
        })?;
        PrivateRoot::open(&self.paths.api_dir).map_err(|err| {
            VmmUpgradeError::Preparation(format!(
                "api dir {} is not a valid private root: {err}",
                self.paths.api_dir.display()
            ))
        })?;

        let upgrade_rx_sock = upgrade_rx_socket_path(&self.paths.checkpoints_dir);
        let v2_api_sock = upgrade_api_socket_path(&self.paths.api_dir);
        let vsock_path = self.paths.vsock_socket.clone();
        let vsock_backup = vsock_backup_path(&vsock_path);
        check_socket_path_len(&upgrade_rx_sock)?;
        check_socket_path_len(&v2_api_sock)?;

        if !vsock_path.exists() {
            return Err(VmmUpgradeError::Preparation(format!(
                "active vsock socket missing before upgrade: {}",
                vsock_path.display()
            )));
        }

        // Verify CH v1 is responsive before starting any mutation.
        let v1_info =
            self.api.info().await.map_err(|err| {
                VmmUpgradeError::Preparation(format!("CH v1 vm.info failed: {err}"))
            })?;
        if v1_info.state.as_deref() == Some("Paused") {
            return Err(VmmUpgradeError::Preparation(
                "cannot upgrade paused VMM in place; wake VM first".to_owned(),
            ));
        }

        // Capture network worker respawn spec before arming suppression.
        let saved_network_worker = self
            .network_worker
            .as_ref()
            .map(|w| SavedNetworkWorkerConfig {
                executable: w.executable.clone(),
                mode: w.mode,
                mesh_credential_roots: w.mesh_credential_roots.clone(),
            });

        // Pre-Flight #2 Finding (3): suppress ExitClass::NetworkWorkerFailure
        // across the entire CH v1 -> CH v2 cutover and reattach window.
        let _suppress_guard =
            NetworkWorkerExitSuppressionGuard::arm(&self.suppress_network_worker_exit);

        // Pre-Flight #2 Finding (1): build CH v2 receive_migration command with
        // explicit `--landlock` and `--seccomp true`.
        let v2_command =
            CommandSpec::receive_migration(new_binary.clone(), &v2_api_sock).map_err(|err| {
                VmmUpgradeError::SpawnV2Failed {
                    detail: format!("invalid CH v2 receive_migration CLI: {err}"),
                    rolled_back: true,
                }
            })?;

        // Clean stale temporary upgrade sockets before spawning CH v2.
        let _ = fs::remove_file(&upgrade_rx_sock);
        let _ = fs::remove_file(&v2_api_sock);
        if vsock_backup.exists() {
            // Only safe to unlink a stale backup because we verified active
            // `vsock_path` exists above.
            let _ = fs::remove_file(&vsock_backup);
        }

        // Spawn CH v2 inside the exact same empty netns / UID / cgroup via the
        // VM's existing `cw-metal-vmm-shim` (or local child in local tests).
        let (mut v2_startup, v2_api) = match self
            .spawn_v2_receiver(&v2_command, &v2_api_sock, START_TIMEOUT)
            .await
        {
            Ok(ready) => ready,
            Err(detail) => {
                let _ = fs::remove_file(&v2_api_sock);
                let _ = fs::remove_file(&upgrade_rx_sock);
                return Err(VmmUpgradeError::SpawnV2Failed {
                    detail,
                    rolled_back: true,
                });
            }
        };

        // Pre-Flight #2 Finding (2): atomic rename(vsock.sock, vsock.sock.v1-bak)
        // before send-migration so CH v2 binds fresh vsock.sock cleanly without
        // hitting EADDRINUSE HTTP 500.
        if let Err(err) = fs::rename(&vsock_path, &vsock_backup) {
            let _ = v2_startup.terminate_admitted().await;
            let _ = fs::remove_file(&v2_api_sock);
            let _ = fs::remove_file(&upgrade_rx_sock);
            return Err(VmmUpgradeError::Preparation(format!(
                "atomic rename {} -> {} failed: {err}",
                vsock_path.display(),
                vsock_backup.display()
            )));
        }

        // Execute CH v2 receive-migration + CH v1 send-migration over
        // `checkpoints/upgrade-rx.sock` with bounded timeout and rollback.
        let transfer_started = Instant::now();
        let transfer_result = run_migration_transfer(
            &self.api,
            &v2_api,
            v2_startup.process(),
            &upgrade_rx_sock,
            options.transfer_timeout,
        )
        .await;
        let transfer_ms = u64::try_from(transfer_started.elapsed().as_millis()).unwrap_or(u64::MAX);

        if let Err(err) = transfer_result {
            return Err(self
                .rollback_failed_upgrade(
                    v2_startup,
                    &v2_api_sock,
                    &upgrade_rx_sock,
                    &vsock_path,
                    &vsock_backup,
                    saved_network_worker.as_ref(),
                    options.network_reattach_timeout,
                    err,
                )
                .await);
        }

        // Ensure CH v2 is running and its fresh `vsock.sock` is bound and
        // authenticated to CH v2's process birth before committing.
        let cutover_started = Instant::now();
        let v2_hybrid = match finalize_v2_activation(
            &v2_api,
            &self.paths,
            v2_startup.process(),
            self.request.daemon_vsock_port,
            options.transfer_timeout,
        )
        .await
        {
            Ok(hybrid) => hybrid,
            Err(detail) => {
                return Err(self
                    .rollback_failed_upgrade(
                        v2_startup,
                        &v2_api_sock,
                        &upgrade_rx_sock,
                        &vsock_path,
                        &vsock_backup,
                        saved_network_worker.as_ref(),
                        options.network_reattach_timeout,
                        UpgradeStageFailure::Commit(detail),
                    )
                    .await);
            }
        };

        // Commit point: CH v2 is running with active guest RAM, disks, and
        // fresh `vsock.sock`. Unlink `vsock.sock.v1-bak` and `upgrade-rx.sock`
        // (Finding 2), shut down CH v1 cleanly, and atomically move CH v2's
        // API socket onto `self.paths.api_socket`.
        let _ = fs::remove_file(&vsock_backup);
        let _ = fs::remove_file(&upgrade_rx_sock);

        let old_pid = self.process.identity().pid;
        let (v2_child, v2_process) = v2_startup.disarm();
        let new_pid = v2_process.identity().pid;

        // Shut down CH v1 VMM process (never `vm.shutdown`, which would send
        // ACPI poweroff to the guest).
        let _ = self.api.shutdown_vmm().await;
        reap_old_v1_vmm(&mut self.child, &self.process).await;

        // Atomically replace `api.sock` with CH v2's bound listening socket so
        // external control callers (`VmmHandle.api_socket`) keep talking to
        // `paths.api_socket` without path drift.
        if let Err(err) = fs::rename(&v2_api_sock, &self.paths.api_socket) {
            return Err(VmmUpgradeError::CommitFailed {
                detail: format!(
                    "rename CH v2 API socket {} -> {} failed: {err}",
                    v2_api_sock.display(),
                    self.paths.api_socket.display()
                ),
                rolled_back: false,
            });
        }
        let committed_api_identity = set_socket_private(&self.paths.api_socket).map_err(|err| {
            VmmUpgradeError::CommitFailed {
                detail: format!("secure committed CH v2 API socket: {err}"),
                rolled_back: false,
            }
        })?;
        let committed_api = ChApiClient::new(&self.paths.api_socket)
            .map_err(|err| VmmUpgradeError::CommitFailed {
                detail: format!("open committed CH v2 API client: {err}"),
                rolled_back: false,
            })?
            .with_expected_peer(v2_process.identity().clone());
        committed_api
            .ping()
            .await
            .map_err(|err| VmmUpgradeError::CommitFailed {
                detail: format!("committed CH v2 vmm.ping failed: {err}"),
                rolled_back: false,
            })?;

        let committed_vsock_identity =
            set_socket_private(&self.paths.vsock_socket).map_err(|err| {
                VmmUpgradeError::CommitFailed {
                    detail: format!("secure committed CH v2 vsock socket: {err}"),
                    rolled_back: false,
                }
            })?;

        self.child = v2_child;
        self.process = v2_process;
        self.api = committed_api;
        self.hybrid = v2_hybrid;

        let persisted = PersistedVmState {
            schema_version: PERSISTED_STATE_SCHEMA_VERSION,
            vm_id: self.request.vm_id,
            generation: self.request.generation,
            intercept: !self.request.intercepts.is_empty(),
            vsock_cid: self.request.vsock_cid,
            daemon_vsock_port: self.request.daemon_vsock_port,
            phase: VmPhase::Running,
            process: self.process.identity().clone(),
            state_disk: self.state_disk.clone(),
            docker_disk: self.docker_disk.clone(),
            root_generation: Some(self.request.root_generation.clone()),
            root_disk: self.root_disk.clone(),
            unified_disk: self.request.unified_disk,
            cw_runtime_disk: self.cw_runtime_disk.clone(),
            cw_runtime_moved_from_generation: self.request.cw_runtime_moved_from_generation.clone(),
            api_socket: Some(committed_api_identity),
            vsock_socket: Some(committed_vsock_identity),
        };
        persisted
            .write_atomic(&self.paths.state_file)
            .map_err(|err| VmmUpgradeError::CommitFailed {
                detail: format!("persist upgraded CH v2 VM state: {err}"),
                rolled_back: false,
            })?;
        let cutover_ms = u64::try_from(cutover_started.elapsed().as_millis()).unwrap_or(u64::MAX);

        // Pre-Flight #2 Finding (3): stop the disconnected CH v1
        // `__native-network-worker` and respawn/reattach a fresh worker onto
        // CH v2's `vsock.sock:7775` while `NetworkWorkerFailure` is suppressed.
        let mut network_worker_respawned = false;
        let net_started = Instant::now();
        if let Some(net_cfg) = saved_network_worker {
            self.reattach_network_worker_for_current_vmm(
                &net_cfg,
                options.network_reattach_timeout,
            )
            .await
            .map_err(VmmUpgradeError::NetworkReattachFailed)?;
            network_worker_respawned = true;
        }
        let network_reattach_ms = if network_worker_respawned {
            u64::try_from(net_started.elapsed().as_millis()).unwrap_or(u64::MAX)
        } else {
            0
        };
        let total_ms = u64::try_from(total_started.elapsed().as_millis()).unwrap_or(u64::MAX);

        Ok(VmmUpgradeReport {
            old_pid,
            new_pid,
            api_socket: self.paths.api_socket.clone(),
            vsock_socket: self.paths.vsock_socket.clone(),
            new_vmm_sha256: Some(verified_vmm_sha256),
            transfer_ms,
            cutover_ms,
            network_reattach_ms,
            total_ms,
            network_worker_respawned,
        })
    }

    async fn spawn_v2_receiver(
        &self,
        command: &CommandSpec,
        v2_api_sock: &Path,
        timeout: Duration,
    ) -> Result<(StartupOwnership, ChApiClient), String> {
        let vmm = spawn_cloud_hypervisor(
            command,
            &self.paths.vm_dir,
            self.isolate_vmm_netns,
            self.vmm_netns_launcher.as_deref(),
        )
        .map_err(|err| format!("spawn CH v2 failed: {err}"))?;
        let mut startup = StartupOwnership::new(vmm);
        let pid = startup
            .child_mut()
            .id()
            .ok_or_else(|| "spawned CH v2 has no PID".to_owned())?;
        let process = match LiveProcess::capture_child(pid, command.program()) {
            Ok(process) => process,
            Err(err) => {
                let _ = startup.terminate_unadmitted(pid).await;
                return Err(format!("capture CH v2 process identity failed: {err}"));
            }
        };
        startup.admit(process);

        let api = match wait_for_api_socket_at(v2_api_sock, startup.process(), timeout).await {
            Ok(api) => api,
            Err(err) => {
                let _ = startup.terminate_admitted().await;
                return Err(format!("CH v2 API socket readiness failed: {err}"));
            }
        };
        if let Err(err) = api.ping().await {
            let _ = startup.terminate_admitted().await;
            return Err(format!("CH v2 vmm.ping failed: {err}"));
        }
        Ok((startup, api))
    }

    #[allow(clippy::too_many_arguments)]
    async fn rollback_failed_upgrade(
        &mut self,
        mut v2_startup: StartupOwnership,
        v2_api_sock: &Path,
        upgrade_rx_sock: &Path,
        vsock_path: &Path,
        vsock_backup: &Path,
        saved_network_worker: Option<&SavedNetworkWorkerConfig>,
        network_reattach_timeout: Duration,
        failure: UpgradeStageFailure,
    ) -> VmmUpgradeError {
        // 1. Kill & reap CH v2 immediately so it releases upgrade-rx.sock,
        //    vsock.sock, and any disk descriptors.
        let _ = v2_startup.terminate_admitted().await;
        let _ = fs::remove_file(v2_api_sock);
        let _ = fs::remove_file(upgrade_rx_sock);

        // 2. Atomically rename `vsock.sock.v1-bak` back onto `vsock.sock`,
        //    atomically replacing any partial socket CH v2 may have created.
        let mut rollback_errors = Vec::new();
        if vsock_backup.exists()
            && let Err(err) = fs::rename(vsock_backup, vsock_path)
        {
            rollback_errors.push(format!(
                "restore vsock backup {} -> {} failed: {err}",
                vsock_backup.display(),
                vsock_path.display()
            ));
        }

        // 3. Reset CH v1's pooled HTTP connection and resume CH v1 if it
        //    paused before the migration aborted.
        self.api.reset_connection().await;
        if let Err(err) = ensure_v1_resumed(&self.api, &self.process).await {
            rollback_errors.push(err);
        }

        // 4. If `__native-network-worker` exited during the aborted attempt,
        //    respawn and reattach it onto CH v1's restored `vsock.sock:7775`.
        if let Some(net_cfg) = saved_network_worker
            && self.is_network_worker_dead()
            && let Err(err) = self
                .reattach_network_worker_for_current_vmm(net_cfg, network_reattach_timeout)
                .await
        {
            rollback_errors.push(format!(
                "reattach network worker to rolled-back CH v1 failed: {err}"
            ));
        }

        if !rollback_errors.is_empty() {
            return VmmUpgradeError::RollbackFailed {
                original: failure.describe(),
                rollback: rollback_errors.join("; "),
            };
        }

        match failure {
            UpgradeStageFailure::Timeout(phase) => VmmUpgradeError::Timeout {
                phase,
                rolled_back: true,
            },
            UpgradeStageFailure::Migration(detail) => VmmUpgradeError::MigrationFailed {
                detail,
                rolled_back: true,
            },
            UpgradeStageFailure::Commit(detail) => VmmUpgradeError::CommitFailed {
                detail,
                rolled_back: true,
            },
        }
    }

    fn is_network_worker_dead(&mut self) -> bool {
        let Some(worker) = self.network_worker.as_mut() else {
            return false;
        };
        if !matches!(worker.child.try_wait(), Ok(None)) {
            return true;
        }
        if let Some(broker) = worker.broker.as_mut()
            && !matches!(broker.child.try_wait(), Ok(None))
        {
            return true;
        }
        false
    }

    async fn reattach_network_worker_for_current_vmm(
        &mut self,
        cfg: &SavedNetworkWorkerConfig,
        timeout: Duration,
    ) -> Result<(), RunnerError> {
        // Stop and reap any previous (likely already exited) network worker +
        // egress broker cleanly before binding the replacement stack.
        let _ = self.stop_network_worker().await;

        // Re-reserve published host ports if any were bound before stop.
        if !self.host_ports.is_empty() && self.host_port_listeners.is_empty() {
            self.host_port_listeners = super::reserve_host_ports(&self.host_ports)?;
        }

        let deadline = tokio::time::Instant::now() + timeout;
        let mesh_roots = cfg
            .mesh_credential_roots
            .as_ref()
            .map(|(mesh, platform)| (mesh.as_path(), platform.as_path()));
        let mut attempts = 0_usize;
        loop {
            if let Some(status) = self.child.try_wait().map_err(|_| RunnerError::Wait)? {
                return Err(super::vmm_start_exit(
                    status,
                    RunnerError::ExitedDuringStart,
                ));
            }
            let key = NetworkKey::derive(
                self.token.as_str(),
                self.request.vm_id,
                self.request.generation,
            )
            .map_err(|_| RunnerError::InvalidNetworkWorker)?;
            let launch = NetworkStackLaunch {
                executable: &cfg.executable,
                working_directory: &self.paths.vm_dir,
                hybrid: &self.hybrid,
                vm_id: self.request.vm_id,
                generation: self.request.generation,
                deadline,
                mesh: self.request.mesh.as_ref(),
                mesh_credential_roots: mesh_roots,
                policy: &self.request.network_policy,
                udp_peers: &self.request.udp_peers,
                intercepts: self.request.intercepts.clone(),
                hosted_broker_network: self.hosted_egress
                    == Some(codewire_vmm_guest_probe::hosted_control::HostedEgressMode::Broker),
            };
            match spawn_network_stack_processes(&launch, key, cfg.mode).await {
                Ok(worker) => {
                    self.finish_attached_network_worker(
                        worker,
                        &cfg.executable,
                        deadline,
                        mesh_roots,
                        cfg.mode,
                    )
                    .await?;
                    return Ok(());
                }
                Err(error) => {
                    attempts += 1;
                    if attempts >= NETWORK_REATTACH_ATTEMPT_LIMIT
                        || tokio::time::Instant::now() >= deadline
                    {
                        return Err(error);
                    }
                    tokio::time::sleep(NETWORK_REATTACH_RETRY_DELAY).await;
                }
            }
        }
    }
}

enum UpgradeStageFailure {
    Timeout(&'static str),
    Migration(String),
    Commit(String),
}

impl UpgradeStageFailure {
    fn describe(&self) -> String {
        match self {
            Self::Timeout(phase) => format!("timed out during {phase}"),
            Self::Migration(detail) => detail.clone(),
            Self::Commit(detail) => detail.clone(),
        }
    }
}

async fn run_migration_transfer(
    v1_api: &ChApiClient,
    v2_api: &ChApiClient,
    v2_process: &LiveProcess,
    upgrade_rx_sock: &Path,
    timeout: Duration,
) -> Result<(), UpgradeStageFailure> {
    let deadline = tokio::time::Instant::now() + timeout;
    let recv_fut = v2_api.receive_migration(upgrade_rx_sock, timeout);
    tokio::pin!(recv_fut);

    // Wait for CH v2 to bind `checkpoints/upgrade-rx.sock` before asking CH v1
    // to connect, failing fast if CH v2 rejects receive-migration or crashes.
    let bind_deadline = std::cmp::min(
        deadline,
        tokio::time::Instant::now() + V2_RX_BIND_POLL_TIMEOUT,
    );
    let mut poll_delay = crate::ch_api::SOCKET_POLL_INITIAL;
    loop {
        if upgrade_rx_sock.exists() {
            break;
        }
        if matches!(v2_process.is_exited(), Ok(true)) {
            return Err(UpgradeStageFailure::Migration(
                "CH v2 exited before binding checkpoints/upgrade-rx.sock".to_owned(),
            ));
        }
        let now = tokio::time::Instant::now();
        if now >= bind_deadline {
            return Err(UpgradeStageFailure::Timeout("bind_upgrade_rx_socket"));
        }
        tokio::select! {
            res = &mut recv_fut => {
                return match res {
                    Ok(()) => Err(UpgradeStageFailure::Migration(
                        "CH v2 vm.receive-migration returned before send-migration started".to_owned(),
                    )),
                    Err(err) => Err(UpgradeStageFailure::Migration(format!(
                        "CH v2 vm.receive-migration failed before socket bind: {err}"
                    ))),
                };
            }
            () = tokio::time::sleep(poll_delay.min(bind_deadline - now)) => {
                poll_delay = crate::ch_api::next_socket_poll_delay(poll_delay);
            }
        }
    }

    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    if remaining.is_zero() {
        return Err(UpgradeStageFailure::Timeout("send_receive_migration"));
    }

    let send_fut = v1_api.send_migration(upgrade_rx_sock, remaining);
    let is_timeout = |err: &crate::ch_api::ChApiError| {
        matches!(
            err,
            crate::ch_api::ChApiError::RequestTimeout | crate::ch_api::ChApiError::ConnectTimeout
        )
    };
    match tokio::time::timeout(remaining, async { tokio::join!(recv_fut, send_fut) }).await {
        Ok((Ok(()), Ok(()))) => Ok(()),
        Ok((Err(recv_err), Ok(()))) if is_timeout(&recv_err) => {
            Err(UpgradeStageFailure::Timeout("send_receive_migration"))
        }
        Ok((Ok(()), Err(send_err))) if is_timeout(&send_err) => {
            Err(UpgradeStageFailure::Timeout("send_receive_migration"))
        }
        Ok((Err(recv_err), Err(send_err))) if is_timeout(&recv_err) || is_timeout(&send_err) => {
            Err(UpgradeStageFailure::Timeout("send_receive_migration"))
        }
        Ok((Err(recv_err), Ok(()))) => Err(UpgradeStageFailure::Migration(format!(
            "CH v2 receive-migration failed: {recv_err}"
        ))),
        Ok((Ok(()), Err(send_err))) => Err(UpgradeStageFailure::Migration(format!(
            "CH v1 send-migration failed: {send_err}"
        ))),
        Ok((Err(recv_err), Err(send_err))) => Err(UpgradeStageFailure::Migration(format!(
            "CH v1 send-migration ({send_err}) and CH v2 receive-migration ({recv_err}) failed"
        ))),
        Err(_) => Err(UpgradeStageFailure::Timeout("send_receive_migration")),
    }
}

async fn finalize_v2_activation(
    v2_api: &ChApiClient,
    paths: &super::VmPaths,
    v2_process: &LiveProcess,
    daemon_vsock_port: u32,
    timeout: Duration,
) -> Result<super::HybridVsockTarget, String> {
    let info = v2_api
        .info()
        .await
        .map_err(|err| format!("CH v2 vm.info after receive-migration failed: {err}"))?;
    if info.state.as_deref() == Some("Paused") {
        v2_api
            .resume()
            .await
            .map_err(|err| format!("CH v2 vm.resume after receive-migration failed: {err}"))?;
    }
    wait_for_vsock_socket(
        paths,
        v2_process,
        daemon_vsock_port,
        timeout.min(START_TIMEOUT),
    )
    .await
    .map_err(|err| format!("CH v2 fresh vsock.sock readiness failed: {err}"))
}

async fn reap_old_v1_vmm(child: &mut super::VmmChild, process: &LiveProcess) {
    if tokio::time::timeout(V1_SHUTDOWN_WAIT_TIMEOUT, child.wait())
        .await
        .is_ok()
    {
        return;
    }
    let _ = process.signal(Signal::TERM);
    if tokio::time::timeout(V1_SHUTDOWN_WAIT_TIMEOUT, child.wait())
        .await
        .is_ok()
    {
        return;
    }
    let _ = process.signal(Signal::KILL);
    let _ = child.start_kill();
    let _ = tokio::time::timeout(V1_SHUTDOWN_WAIT_TIMEOUT, child.wait()).await;
}

async fn ensure_v1_resumed(v1_api: &ChApiClient, v1_process: &LiveProcess) -> Result<(), String> {
    if matches!(v1_process.is_exited(), Ok(true)) {
        return Err("CH v1 exited during aborted upgrade".to_owned());
    }
    let deadline = tokio::time::Instant::now() + V1_ROLLBACK_RESUME_TIMEOUT;
    loop {
        match v1_api.info().await {
            Ok(info) => {
                if info.state.as_deref() == Some("Paused") {
                    v1_api
                        .resume()
                        .await
                        .map_err(|err| format!("CH v1 vm.resume during rollback failed: {err}"))?;
                }
                return Ok(());
            }
            Err(err) => {
                v1_api.reset_connection().await;
                if tokio::time::Instant::now() >= deadline {
                    return Err(format!(
                        "CH v1 did not recover on API socket during rollback: {err}"
                    ));
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }
    }
}

/// Attaches an already-spawned VMM process into a supervised [`RunningVm`] for
/// end-to-end in-place VMM upgrade contract tests without requiring `/dev/kvm`.
#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub async fn attach_live_vmm_for_upgrade_contract_test(
    state_root: &Path,
    vm_id: uuid::Uuid,
    generation: u64,
    daemon_vsock_port: u32,
    token: String,
    v1_program: &Path,
    v1_child: tokio::process::Child,
    state_disk_bytes: u64,
) -> Result<RunningVm, RunnerError> {
    let private_root = PrivateRoot::open(state_root)?;
    let paths = super::VmPaths::create(&private_root, vm_id)?;
    let lock = paths.lock()?;
    let pid = v1_child
        .id()
        .ok_or_else(|| RunnerError::Spawn(std::io::Error::other("v1 child has no PID")))?;
    let process = LiveProcess::capture_child(pid, v1_program)?;
    let api = wait_for_api_socket_at(&paths.api_socket, &process, START_TIMEOUT).await?;
    api.ping().await?;
    let hybrid = wait_for_vsock_socket(&paths, &process, daemon_vsock_port, START_TIMEOUT).await?;
    let api_identity = set_socket_private(&paths.api_socket)?;
    let vsock_identity = set_socket_private(&paths.vsock_socket)?;

    if !paths.state_disk.exists() {
        let file = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&paths.state_disk)
            .map_err(|err| RunnerError::Io {
                path: paths.state_disk.clone(),
                source: err,
            })?;
        file.set_len(state_disk_bytes.max(super::MINIMUM_STATE_DISK_BYTES))
            .map_err(|err| RunnerError::Io {
                path: paths.state_disk.clone(),
                source: err,
            })?;
    }
    let disk_meta = fs::metadata(&paths.state_disk).map_err(|err| RunnerError::Io {
        path: paths.state_disk.clone(),
        source: err,
    })?;
    let state_disk_identity = crate::state::StateDiskIdentity {
        file: crate::host::path::FileIdentity::from_metadata(&disk_meta),
        filesystem_uuid: uuid::Uuid::new_v4(),
    };

    let request = super::CreateVmRequest {
        vm_id,
        generation,
        vcpus: 2,
        memory_mib: 512,
        state_disk_bytes: state_disk_bytes.max(super::MINIMUM_STATE_DISK_BYTES),
        docker_disk_bytes: None,
        root_generation: "0".repeat(64),
        root_disk_bytes: super::MINIMUM_STATE_DISK_BYTES,
        unified_disk: true,
        vsock_cid: 32,
        daemon_vsock_port,
        network_policy: codewire_egress_policy::CompiledPolicy::open(),
        host_ports: Vec::new(),
        direct_shares: Vec::new(),
        setup: None,
        mesh: None,
        skill_snapshot_sha256: None,
        environment_projection_sha256: None,
        managed_credential_clients: Default::default(),
        cw_runtime_catalog_generation: None,
        cw_runtime_moved_from_generation: None,
        image_disk: None,
        udp_peers: Vec::new(),
        intercepts: Default::default(),
        bound_secrets: Default::default(),
        credential_placeholders: Default::default(),
        sandbox_server_url: None,
        checkpoint: None,
        state_disk_block_device: None,
        nested_kvm: false,
        extra_volumes: Vec::new(),
        erofs_layer_disks: Vec::new(),
    };

    let persisted = PersistedVmState {
        schema_version: PERSISTED_STATE_SCHEMA_VERSION,
        vm_id,
        generation,
        intercept: false,
        vsock_cid: 32,
        daemon_vsock_port,
        phase: VmPhase::Running,
        process: process.identity().clone(),
        state_disk: state_disk_identity.clone(),
        docker_disk: None,
        root_generation: Some("0".repeat(64)),
        root_disk: None,
        unified_disk: true,
        cw_runtime_disk: None,
        cw_runtime_moved_from_generation: None,
        api_socket: Some(api_identity),
        vsock_socket: Some(vsock_identity),
    };
    persisted.write_atomic(&paths.state_file)?;

    Ok(RunningVm {
        front_door: None,
        stage_times: super::GuestStageTimes::default(),
        host_ports: Vec::new(),
        request,
        paths,
        state_disk: state_disk_identity,
        docker_disk: None,
        root_disk: None,
        setup_disk: None,
        cw_runtime_disk: None,
        direct_shares: Vec::new(),
        token: zeroize::Zeroizing::new(token),
        child: super::VmmChild::local(v1_child),
        process,
        api,
        hybrid,
        network_worker: None,
        host_port_listeners: Vec::new(),
        wake_hook: None,
        restored: None,
        hosted_egress: None,
        isolate_vmm_netns: false,
        vmm_netns_launcher: None,
        suppress_network_worker_exit: Arc::new(AtomicBool::new(false)),
        _lock: lock,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upgrade_socket_paths_place_rx_in_checkpoints_and_backup_beside_vsock() {
        let checkpoints = Path::new("/run/cw/vm-1/checkpoints");
        let api_dir = Path::new("/run/cw/vm-1/api");
        let vsock = Path::new("/run/cw/vm-1/vsock/vsock.sock");

        assert_eq!(
            upgrade_rx_socket_path(checkpoints),
            PathBuf::from("/run/cw/vm-1/checkpoints/upgrade-rx.sock")
        );
        assert_eq!(
            upgrade_api_socket_path(api_dir),
            PathBuf::from("/run/cw/vm-1/api/upgrade-api.sock")
        );
        assert_eq!(
            vsock_backup_path(vsock),
            PathBuf::from("/run/cw/vm-1/vsock/vsock.sock.v1-bak")
        );
    }

    #[test]
    fn receive_migration_command_spec_passes_landlock_and_validates() {
        let spec = CommandSpec::receive_migration(
            PathBuf::from("/opt/codewire/runtime/artifacts/cloud-hypervisor"),
            Path::new("/run/cw/vm-1/api/upgrade-api.sock"),
        )
        .expect("receive_migration CommandSpec should validate");
        let args: Vec<String> = spec
            .arguments()
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(
            args.iter().any(|a| a == "--landlock"),
            "missing --landlock: {args:?}"
        );
        assert!(
            args.windows(2)
                .any(|w| w[0] == "--seccomp" && w[1] == "true"),
            "missing --seccomp true: {args:?}"
        );
        assert!(
            args.windows(2)
                .any(|w| w[0] == "--api-socket" && w[1] == "path=/run/cw/vm-1/api/upgrade-api.sock"),
            "missing --api-socket: {args:?}"
        );
    }

    #[test]
    fn suppression_guard_arms_and_clears_on_drop() {
        let flag = Arc::new(AtomicBool::new(false));
        assert!(!flag.load(Ordering::Acquire));
        {
            let _guard = NetworkWorkerExitSuppressionGuard::arm(&flag);
            assert!(flag.load(Ordering::Acquire));
        }
        assert!(!flag.load(Ordering::Acquire));
    }

    #[test]
    fn validate_target_vmm_binary_rejects_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let real_bin = dir.path().join("cloud-hypervisor");
        fs::write(&real_bin, b"fake-ch-binary").unwrap();
        fs::set_permissions(&real_bin, fs::Permissions::from_mode(0o755)).unwrap();

        let link_bin = dir.path().join("cloud-hypervisor-link");
        std::os::unix::fs::symlink(&real_bin, &link_bin).unwrap();

        let (validated, sha) =
            validate_target_vmm_binary(&real_bin, None).expect("regular executable must pass");
        assert_eq!(validated, real_bin);
        assert_eq!(sha.len(), 64);

        let err = validate_target_vmm_binary(&link_bin, None)
            .expect_err("symlink target VMM binary must be rejected");
        assert!(
            matches!(err, VmmUpgradeError::InvalidBinary(_)),
            "expected InvalidBinary for symlink, got: {err:?}"
        );
    }

    #[test]
    fn validate_target_vmm_binary_verifies_sha256_and_rejects_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("cloud-hypervisor");
        let payload = b"cloud-hypervisor-v2-bytes";
        fs::write(&bin, payload).unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();

        let expected_sha = format!("{:x}", Sha256::digest(payload));
        let (_, verified) = validate_target_vmm_binary(&bin, Some(&expected_sha))
            .expect("matching SHA-256 must pass");
        assert_eq!(verified, expected_sha);

        let wrong_sha = "0".repeat(64);
        assert_ne!(wrong_sha, expected_sha);
        let mismatch = validate_target_vmm_binary(&bin, Some(&wrong_sha))
            .expect_err("mismatched SHA-256 must fail closed");
        assert!(
            matches!(mismatch, VmmUpgradeError::InvalidBinary(_)),
            "expected InvalidBinary on SHA-256 mismatch, got: {mismatch:?}"
        );

        let malformed = validate_target_vmm_binary(&bin, Some("not-a-sha256"))
            .expect_err("malformed SHA-256 must fail closed");
        assert!(
            matches!(malformed, VmmUpgradeError::InvalidBinary(_)),
            "expected InvalidBinary on malformed SHA-256, got: {malformed:?}"
        );
    }
}
