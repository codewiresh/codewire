//! Paired unprivileged supervisor + pre-isolated VMM netns launcher spawning
//! for `cw-metal-worker` (#8109, #8574).
//!
//! Each hosted-guest VM needs two Linux network namespaces:
//! - the Pod network namespace for `__metal-hosted-supervisor` and its
//!   `__native-network-worker` (which dials allowlisted platform peers), and
//! - a fresh empty per-VM network namespace for Cloud Hypervisor (blocking
//!   Pod loopback, the worker control API, cluster IPs, and sibling VM
//!   abstract Unix sockets).
//!
//! Because Talos SELinux (`pod_t`) denies `unshare(CLONE_NEWUSER)` with
//! `EACCES` while `cw-metal-worker` holds `CAP_SYS_ADMIN` and can call
//! `unshare(CLONE_NEWNET)`, this module spawns a companion unprivileged
//! `__metal-vmm-launcher` that enters its empty netns *before* dropping all
//! capabilities to `(uid, gid)`.

use std::collections::HashMap;
use std::io;
use std::os::fd::{AsRawFd as _, RawFd};
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::oneshot;

use crate::cgroup::{CgroupHandle, CgroupManager};
use crate::error::WorkerError;
use crate::holder_client::{HolderBridge, HolderVmMetadata};
use crate::vm_logs::VmLogBuffer;
use crate::vmm::{AbortedLaunchTeardownError, AbortedLaunchTeardownResult};

/// Internal argv sentinel for the synchronous, zero-Tokio pre-isolated VMM
/// netns launcher process spawned by `cw-metal-worker`.
pub const VMM_NETNS_LAUNCHER_ARG: &str = "__metal-vmm-launcher";

/// Optional environment variable overriding the standalone lean (<1 MB)
/// zero-Tokio per-VM netns shim binary (`cw-metal-vmm-shim`).
pub const VMM_SHIM_BINARY_ENV: &str = "CW_METAL_VMM_SHIM_BINARY";

/// Default sibling binary name for the standalone lean (<1 MB) zero-Tokio
/// per-VM netns launcher shim.
pub const VMM_SHIM_BINARY_NAME: &str = "cw-metal-vmm-shim";

/// Resolve the standalone `cw-metal-vmm-shim` binary if configured via
/// [`VMM_SHIM_BINARY_ENV`] or installed alongside `current_exe`, falling back
/// to `current_exe` when the standalone binary is absent (e.g. unit test
/// binaries).
pub(crate) fn resolve_vmm_shim_binary(current_exe: &Path) -> (std::path::PathBuf, bool) {
    if let Ok(raw) = std::env::var(VMM_SHIM_BINARY_ENV) {
        let candidate = std::path::PathBuf::from(raw.trim());
        if !candidate.as_os_str().is_empty() && candidate.is_file() {
            return (candidate, true);
        }
    }
    if let Some(dir) = current_exe.parent() {
        let sibling = dir.join(VMM_SHIM_BINARY_NAME);
        if sibling.is_file() {
            return (sibling, true);
        }
    }
    (current_exe.to_path_buf(), false)
}

/// Maximum wait for the launcher to exit after its paired supervisor exits
/// (closing the launcher's control channel triggers immediate exit).
const LAUNCHER_REAP_TIMEOUT: Duration = Duration::from_secs(2);

/// Shared per-`vm_id` registry of completion handles for uncommitted
/// `SupervisorChild` teardowns triggered by mid-`launch()` future cancellation.
///
/// `ProvisioningGuard::drop` drains these receivers and only releases
/// `VolumeStore` locks or recycles UID slots when every receiver explicitly
/// confirms `Ok(())` (VMM stopped), preventing collisions with a live VMM when
/// holder teardown fails or times out.
pub(crate) type AbortedLaunchTeardownMap =
    Arc<Mutex<HashMap<String, Vec<oneshot::Receiver<AbortedLaunchTeardownResult>>>>>;

/// Record an unconfirmed synchronous teardown failure in `registry` so
/// `ProvisioningGuard::drop` retains the `VolumeStore` lock and quarantines
/// the VM's UID slot rather than assuming the dying VMM has exited.
pub(crate) fn record_unconfirmed_aborted_teardown(
    registry: &AbortedLaunchTeardownMap,
    vm_id: &str,
    reason: String,
) {
    let (tx, rx) = oneshot::channel();
    let _ = tx.send(Err(AbortedLaunchTeardownError::HolderTeardownFailed {
        holder_vm_id: vm_id.to_owned(),
        reason,
    }));
    registry
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .entry(vm_id.to_owned())
        .or_default()
        .push(rx);
}

/// Returns `true` when `registry` already contains an aborted/unconfirmed
/// teardown entry for `vm_id`.
pub(crate) fn has_aborted_teardown(registry: &AbortedLaunchTeardownMap, vm_id: &str) -> bool {
    registry
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(vm_id)
        .is_some_and(|list| !list.is_empty())
}

/// Standby resources that must be cleaned up if a claimed warm standby's
/// `launch()` future is cancelled before commit or explicit teardown.
pub(crate) struct StandbyAbortedCleanup {
    pub(crate) engine_root: PathBuf,
    pub(crate) uid_slot: crate::uid_pool::UidSlot,
    pub(crate) uid_pool: Arc<crate::uid_pool::UidPool>,
    pub(crate) standby_cgroup: Option<CgroupHandle>,
    pub(crate) cgroups: Option<Arc<dyn CgroupManager>>,
    pub(crate) staged_volumes_guard:
        Option<crate::hosted_guest_volumes::StagedWarmAttachVolumesGuard>,
}

pub(crate) struct AbortedLaunchBinding {
    vm_id: String,
    registry: AbortedLaunchTeardownMap,
    standby_cleanup: Option<StandbyAbortedCleanup>,
}

enum SupervisorProcess {
    Direct {
        supervisor: Box<Child>,
        vmm_launcher: Box<Child>,
    },
    #[cfg(target_os = "linux")]
    Holder {
        holder: Arc<HolderBridge>,
        holder_vm_id: String,
        metadata: HolderVmMetadata,
    },
}

/// Paired unprivileged per-VM supervisor and its companion pre-isolated VMM
/// netns launcher process, either directly owned by `cw-metal-worker` or
/// supervised across restarts by `cw-metal-holder`.
pub(crate) struct SupervisorChild {
    process: Option<SupervisorProcess>,
    pub(crate) stdin: Option<ChildStdin>,
    pub(crate) stdout: Option<ChildStdout>,
    log_buffer: Arc<VmLogBuffer>,
    _stderr_drain: Option<tokio::task::JoinHandle<()>>,
    /// Armed while this child represents an uncommitted launch so early `?`
    /// returns or async future cancellation (e.g. HTTP client disconnect on
    /// `POST /v1/vms?sync_live_restore=true`) tear down the spawned process
    /// group before `ProvisioningGuard` releases the worker shard slot.
    /// Disarmed once committed into `ActiveHostedVm` (so graceful worker
    /// shutdown never tears down live holder-owned VMs) or explicitly stopped.
    teardown_on_drop: bool,
    /// Optional per-`vm_id` registration populated during `VmmBackend::launch`
    /// so `Drop` can signal `ProvisioningGuard::drop` once async VMM teardown
    /// has actually exited and released any open volume fds / `flock`s.
    aborted_launch_binding: Option<AbortedLaunchBinding>,
}

fn wait_direct_child_sync(child: &mut Child, timeout: Duration) -> Result<(), String> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return Ok(()),
            Err(err) => return Err(format!("try_wait failed: {err}")),
            Ok(None) if std::time::Instant::now() >= deadline => {
                return Err(format!("child did not exit within {timeout:?}"));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(5)),
        }
    }
}

async fn teardown_process_async(process: SupervisorProcess) -> (bool, AbortedLaunchTeardownResult) {
    match process {
        SupervisorProcess::Direct {
            mut supervisor,
            mut vmm_launcher,
        } => {
            // Best-effort SIGKILL of both processes before bounded reap.
            let _ = supervisor.start_kill();
            let _ = vmm_launcher.start_kill();
            let sup_res = tokio::time::timeout(LAUNCHER_REAP_TIMEOUT, supervisor.wait()).await;
            let launch_res = tokio::time::timeout(LAUNCHER_REAP_TIMEOUT, vmm_launcher.wait()).await;
            let result = match (sup_res, launch_res) {
                (Ok(Ok(_)), Ok(Ok(_))) => Ok(()),
                (Err(_), _) => Err(AbortedLaunchTeardownError::DirectChildReapFailed {
                    reason: format!("supervisor did not exit within {LAUNCHER_REAP_TIMEOUT:?}"),
                }),
                (Ok(Err(err)), _) => Err(AbortedLaunchTeardownError::DirectChildReapFailed {
                    reason: format!("supervisor wait failed: {err}"),
                }),
                (_, Err(_)) => Err(AbortedLaunchTeardownError::DirectChildReapFailed {
                    reason: format!("vmm launcher did not exit within {LAUNCHER_REAP_TIMEOUT:?}"),
                }),
                (_, Ok(Err(err))) => Err(AbortedLaunchTeardownError::DirectChildReapFailed {
                    reason: format!("vmm launcher wait failed: {err}"),
                }),
            };
            (false, result)
        }
        #[cfg(target_os = "linux")]
        SupervisorProcess::Holder {
            holder,
            holder_vm_id,
            ..
        } => {
            let result = match holder
                .teardown_vm_async(holder_vm_id.clone(), Some(0))
                .await
            {
                Ok(_) => Ok(()),
                Err(err) => {
                    tracing::error!(
                        vm_id = %holder_vm_id,
                        error = %err,
                        "background holder TeardownVm failed on uncommitted SupervisorChild drop; retaining volume lock and quarantining UID slot"
                    );
                    Err(AbortedLaunchTeardownError::HolderTeardownFailed {
                        holder_vm_id,
                        reason: err.to_string(),
                    })
                }
            };
            (true, result)
        }
    }
}

fn teardown_process_sync(process: SupervisorProcess) -> (bool, AbortedLaunchTeardownResult) {
    match process {
        SupervisorProcess::Direct {
            mut supervisor,
            mut vmm_launcher,
        } => {
            // Synchronous fallback when no Tokio runtime is active: kill
            // and reap both processes before returning to ProvisioningGuard.
            let _ = supervisor.start_kill();
            let _ = vmm_launcher.start_kill();
            let sup_res = wait_direct_child_sync(&mut supervisor, LAUNCHER_REAP_TIMEOUT);
            let launch_res = wait_direct_child_sync(&mut vmm_launcher, LAUNCHER_REAP_TIMEOUT);
            let result = match (sup_res, launch_res) {
                (Ok(()), Ok(())) => Ok(()),
                (Err(reason), _) => Err(AbortedLaunchTeardownError::DirectChildReapFailed {
                    reason: format!("supervisor: {reason}"),
                }),
                (_, Err(reason)) => Err(AbortedLaunchTeardownError::DirectChildReapFailed {
                    reason: format!("vmm launcher: {reason}"),
                }),
            };
            (false, result)
        }
        #[cfg(target_os = "linux")]
        SupervisorProcess::Holder {
            holder,
            holder_vm_id,
            ..
        } => {
            let result = match holder.teardown_vm(&holder_vm_id, Some(0)) {
                Ok(_) => Ok(()),
                Err(err) => {
                    tracing::error!(
                        vm_id = %holder_vm_id,
                        error = %err,
                        "synchronous holder TeardownVm failed on uncommitted SupervisorChild drop; retaining volume lock and quarantining UID slot"
                    );
                    Err(AbortedLaunchTeardownError::HolderTeardownFailed {
                        holder_vm_id,
                        reason: err.to_string(),
                    })
                }
            };
            (true, result)
        }
    }
}

impl Drop for SupervisorChild {
    fn drop(&mut self) {
        if !self.teardown_on_drop {
            return;
        }
        let mut process = self.process.take();
        let Some(uid_socket_base) = process.as_ref().map(|proc| match proc {
            SupervisorProcess::Direct { .. } => std::env::temp_dir(),
            #[cfg(target_os = "linux")]
            SupervisorProcess::Holder { holder, .. } => holder
                .shared_uid_socket_base_dir()
                .unwrap_or_else(std::env::temp_dir),
        }) else {
            return;
        };
        let mut binding = self.aborted_launch_binding.take();
        let mut deferred_teardown = false;
        if let Ok(rt) = tokio::runtime::Handle::try_current()
            && let Some(process) = process.take()
        {
            deferred_teardown = true;
            let (done_tx, done_rx) = oneshot::channel();
            let standby_cleanup = if let Some(binding) = binding.take() {
                binding
                    .registry
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .entry(binding.vm_id)
                    .or_default()
                    .push(done_rx);
                binding.standby_cleanup
            } else {
                None
            };
            let uid_socket_base_bg = uid_socket_base.clone();
            rt.spawn(async move {
                let (is_holder, mut teardown_result) = teardown_process_async(process).await;
                let child_stopped = teardown_result.is_ok();
                if let Some(cleanup) = standby_cleanup {
                    let cgroup_result = if !is_holder
                        && let (Some(cg), Some(mgr)) = (cleanup.standby_cgroup, cleanup.cgroups)
                    {
                        let cg_path = cg.path.clone();
                        let uid = cleanup.uid_slot.uid;
                        tokio::task::spawn_blocking(move || match mgr.destroy(&cg) {
                            Ok(()) => Ok(()),
                            Err(err) => {
                                tracing::error!(
                                    uid,
                                    cgroup = %cg_path.display(),
                                    error = %err,
                                    "standby cgroup teardown failed during aborted-launch drop; quarantining warm-pool UID slot"
                                );
                                Err(AbortedLaunchTeardownError::StandbyCgroupFailed {
                                    cgroup_path: cg_path.display().to_string(),
                                    reason: err.to_string(),
                                })
                            }
                        })
                        .await
                        .unwrap_or_else(|err| {
                            Err(AbortedLaunchTeardownError::StandbyCgroupFailed {
                                cgroup_path: String::from("<unknown>"),
                                reason: format!("standby cgroup teardown task panicked: {err}"),
                            })
                        })
                    } else {
                        Ok(())
                    };
                    let cgroup_destroyed = cgroup_result.is_ok();
                    if teardown_result.is_ok()
                        && let Err(err) = cgroup_result
                    {
                        teardown_result = Err(err);
                    }
                    if child_stopped {
                        if let Some(guard) = cleanup.staged_volumes_guard {
                            guard.rollback_now();
                        }
                    } else if let Some(guard) = cleanup.staged_volumes_guard {
                        guard.disarm();
                    }
                    if child_stopped && cgroup_destroyed {
                        let owner_uid = cleanup.uid_slot.uid;
                        let engine_root = cleanup.engine_root;
                        // Best-effort removal of ephemeral standby runtime directory and UID socket root.
                        let _ = tokio::task::spawn_blocking(move || {
                            let _ = std::fs::remove_dir_all(&engine_root);
                            let _ = std::fs::remove_dir_all(
                                uid_socket_base_bg.join(format!("cw-{owner_uid}")),
                            );
                        })
                        .await;
                        cleanup.uid_pool.release(cleanup.uid_slot);
                    } else {
                        cleanup.uid_pool.quarantine(cleanup.uid_slot);
                    }
                }
                // Receiver may already have been dropped if no ProvisioningGuard awaited it.
                let _ = done_tx.send(teardown_result);
            });
        }
        if !deferred_teardown && let Some(process) = process.take() {
            let (is_holder, mut teardown_result) = teardown_process_sync(process);
            let child_stopped = teardown_result.is_ok();
            let standby_cleanup = binding.as_mut().and_then(|b| b.standby_cleanup.take());
            if let Some(cleanup) = standby_cleanup {
                let cgroup_result = if !is_holder
                    && let (Some(cg), Some(mgr)) = (cleanup.standby_cgroup, cleanup.cgroups)
                {
                    let cg_path = cg.path.clone();
                    mgr.destroy(&cg).map_err(|err| {
                        AbortedLaunchTeardownError::StandbyCgroupFailed {
                            cgroup_path: cg_path.display().to_string(),
                            reason: err.to_string(),
                        }
                    })
                } else {
                    Ok(())
                };
                let cgroup_destroyed = cgroup_result.is_ok();
                if teardown_result.is_ok()
                    && let Err(err) = cgroup_result
                {
                    teardown_result = Err(err);
                }
                if child_stopped {
                    if let Some(guard) = cleanup.staged_volumes_guard {
                        guard.rollback_now();
                    }
                } else if let Some(guard) = cleanup.staged_volumes_guard {
                    guard.disarm();
                }
                if child_stopped && cgroup_destroyed {
                    // Best-effort cleanup of ephemeral standby runtime directory and UID socket root.
                    let _ = std::fs::remove_dir_all(&cleanup.engine_root);
                    let _ = std::fs::remove_dir_all(
                        uid_socket_base.join(format!("cw-{}", cleanup.uid_slot.uid)),
                    );
                    cleanup.uid_pool.release(cleanup.uid_slot);
                } else {
                    cleanup.uid_pool.quarantine(cleanup.uid_slot);
                }
            }
            if let Some(binding) = binding.take() {
                let (done_tx, done_rx) = oneshot::channel();
                // Pre-populate the receiver so synchronous ProvisioningGuard::drop observes
                // the exact teardown outcome without a Tokio runtime.
                let _ = done_tx.send(teardown_result);
                binding
                    .registry
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .entry(binding.vm_id)
                    .or_default()
                    .push(done_rx);
            }
        }
    }
}

impl SupervisorChild {
    /// Register this uncommitted supervisor with `registry` under `vm_id` so
    /// mid-`launch()` future cancellation defers `ProvisioningGuard::drop`'s
    /// `VolumeStore` release until async VMM teardown finishes, and cleans up
    /// any claimed warm-standby resources (`engine_root`, `standby_cgroup`,
    /// `uid_slot`) without leaking them.
    pub(crate) fn bind_aborted_launch_teardown(
        &mut self,
        vm_id: String,
        registry: AbortedLaunchTeardownMap,
        standby_cleanup: Option<StandbyAbortedCleanup>,
    ) {
        self.aborted_launch_binding = Some(AbortedLaunchBinding {
            vm_id,
            registry,
            standby_cleanup,
        });
    }

    /// Attach an armed warm-attach volume rollback guard to this uncommitted
    /// standby so future cancellation unlinks/re-owns volumes strictly AFTER
    /// the standby VMM has exited (`child_stopped`).
    pub(crate) fn set_standby_volumes_guard(
        &mut self,
        guard: crate::hosted_guest_volumes::StagedWarmAttachVolumesGuard,
    ) {
        if let Some(cleanup) = self
            .aborted_launch_binding
            .as_mut()
            .and_then(|binding| binding.standby_cleanup.as_mut())
        {
            cleanup.staged_volumes_guard = Some(guard);
        }
    }

    /// Take the armed warm-attach volume rollback guard out of this standby's
    /// aborted-launch cleanup (for explicit teardown or disarm on commit).
    pub(crate) fn take_standby_volumes_guard(
        &mut self,
    ) -> Option<crate::hosted_guest_volumes::StagedWarmAttachVolumesGuard> {
        self.aborted_launch_binding
            .as_mut()
            .and_then(|binding| binding.standby_cleanup.as_mut())
            .and_then(|cleanup| cleanup.staged_volumes_guard.take())
    }

    /// Disarm automatic drop teardown once this supervisor is committed into a
    /// live VM entry (which must survive graceful `cw-metal-worker` restart in
    /// holder mode) or explicitly stopped.
    pub(crate) fn disarm_drop_teardown(&mut self) {
        self.teardown_on_drop = false;
        if let Some(guard) = self.take_standby_volumes_guard() {
            guard.disarm();
        }
        self.aborted_launch_binding = None;
    }

    pub(crate) fn log_buffer(&self) -> Arc<VmLogBuffer> {
        Arc::clone(&self.log_buffer)
    }

    pub(crate) fn id(&self) -> Option<u32> {
        match self.process.as_ref()? {
            SupervisorProcess::Direct { supervisor, .. } => supervisor.id(),
            #[cfg(target_os = "linux")]
            SupervisorProcess::Holder { metadata, .. } => Some(metadata.supervisor_pid),
        }
    }

    pub(crate) fn vmm_launcher_pid(&self) -> Option<u32> {
        match self.process.as_ref()? {
            SupervisorProcess::Direct { vmm_launcher, .. } => vmm_launcher.id(),
            #[cfg(target_os = "linux")]
            SupervisorProcess::Holder { metadata, .. } => metadata.launcher_pid,
        }
    }

    pub(crate) fn holder_metadata(&self) -> Option<HolderVmMetadata> {
        match self.process.as_ref()? {
            SupervisorProcess::Direct { .. } => None,
            #[cfg(target_os = "linux")]
            SupervisorProcess::Holder { metadata, .. } => Some(metadata.clone()),
        }
    }

    pub(crate) fn holder_uid_socket_base(&self) -> Option<PathBuf> {
        match self.process.as_ref()? {
            SupervisorProcess::Direct { .. } => None,
            #[cfg(target_os = "linux")]
            SupervisorProcess::Holder { holder, .. } => holder.shared_uid_socket_base_dir(),
        }
    }

    pub(crate) fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        let Some(process) = self.process.as_mut() else {
            return Ok(None);
        };
        match process {
            SupervisorProcess::Direct {
                supervisor,
                vmm_launcher,
            } => {
                if let Some(status) = supervisor.try_wait()? {
                    return Ok(Some(status));
                }
                // If the companion VMM netns launcher died while the supervisor is
                // still alive, treat the standby/supervisor as unhealthy so it is
                // discarded and replaced instead of failing on claim.
                if let Some(status) = vmm_launcher.try_wait()? {
                    return Ok(Some(status));
                }
                Ok(None)
            }
            #[cfg(target_os = "linux")]
            SupervisorProcess::Holder {
                holder,
                holder_vm_id,
                ..
            } => {
                use std::os::unix::process::ExitStatusExt as _;
                match holder.vm_status(holder_vm_id) {
                    Ok(status) if !status.alive => Ok(Some(ExitStatus::from_raw(0))),
                    Ok(_) => Ok(None),
                    Err(err) => {
                        tracing::warn!(
                            vm_id = %holder_vm_id,
                            error = %err,
                            "holder VmStatus failed during SupervisorChild::try_wait"
                        );
                        Ok(None)
                    }
                }
            }
        }
    }

    pub(crate) async fn wait(&mut self) -> io::Result<ExitStatus> {
        self.teardown_on_drop = false;
        self.aborted_launch_binding = None;
        let Some(process) = self.process.as_mut() else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "supervisor child already torn down",
            ));
        };
        match process {
            SupervisorProcess::Direct {
                supervisor,
                vmm_launcher,
            } => {
                let status = supervisor.wait().await;
                reap_launcher(vmm_launcher).await;
                status
            }
            #[cfg(target_os = "linux")]
            SupervisorProcess::Holder {
                holder,
                holder_vm_id,
                ..
            } => {
                use std::os::unix::process::ExitStatusExt as _;
                // Ensure the holder-owned process group is torn down when the
                // caller awaits termination after an early boot failure, and
                // propagate holder teardown errors so callers fail closed.
                holder
                    .teardown_vm_async(holder_vm_id.clone(), Some(2_000))
                    .await
                    .map_err(|err| {
                        io::Error::other(format!(
                            "holder TeardownVm failed for {holder_vm_id}: {err}"
                        ))
                    })?;
                Ok(ExitStatus::from_raw(0))
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn from_test_children(mut supervisor: Child, vmm_launcher: Child) -> Self {
        let stdin = supervisor.stdin.take();
        let stdout = supervisor.stdout.take();
        let log_buffer = Arc::new(VmLogBuffer::new());
        let stderr_drain = supervisor
            .stderr
            .take()
            .map(|stderr| crate::vm_logs::spawn_stderr_drain(stderr, Arc::clone(&log_buffer)));
        Self {
            process: Some(SupervisorProcess::Direct {
                supervisor: Box::new(supervisor),
                vmm_launcher: Box::new(vmm_launcher),
            }),
            stdin,
            stdout,
            log_buffer,
            _stderr_drain: stderr_drain,
            teardown_on_drop: false,
            aborted_launch_binding: None,
        }
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn from_holder_for_test(
        holder: Arc<HolderBridge>,
        holder_vm_id: String,
        metadata: HolderVmMetadata,
        stdin: Option<ChildStdin>,
        stdout: Option<ChildStdout>,
    ) -> Self {
        Self {
            process: Some(SupervisorProcess::Holder {
                holder,
                holder_vm_id,
                metadata,
            }),
            stdin,
            stdout,
            log_buffer: Arc::new(VmLogBuffer::new()),
            _stderr_drain: None,
            teardown_on_drop: false,
            aborted_launch_binding: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn arm_drop_teardown_for_test(&mut self) {
        self.teardown_on_drop = true;
    }
}

/// Parameters for spawning a hosted-guest supervisor + netns launcher pair
/// through `cw-metal-holder` so the VM survives `cw-metal-worker` restarts.
#[cfg(target_os = "linux")]
pub(crate) struct HolderSupervisorSpawnSpec<'a> {
    pub(crate) holder: &'a Arc<HolderBridge>,
    pub(crate) holder_vm_id: &'a str,
    pub(crate) role: codewire_metal_holder::protocol::VmRole,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) working_dir: &'a Path,
    pub(crate) cgroup_limits: Option<codewire_metal_holder::protocol::CgroupLimits>,
    pub(crate) vsock_api_socket_path: Option<PathBuf>,
    pub(crate) runtime_artifact_sha256: Option<String>,
    pub(crate) image_disk_build_id: Option<String>,
    pub(crate) staged_binaries: Option<&'a crate::runtime_cache::StagedWorkerBinaries>,
}

/// Build the environment variables passed to a holder-spawned
/// `__metal-hosted-supervisor` process.
#[cfg(target_os = "linux")]
pub(crate) fn build_holder_supervisor_env(holder_socket_path: &Path) -> Vec<(String, String)> {
    let mut env = vec![(
        "CW_METAL_SUPERVISOR_SURVIVE_STDIN_EOF".to_owned(),
        "1".to_owned(),
    )];
    if let Some(socket_base) = crate::holder_client::holder_uid_socket_base_dir(holder_socket_path)
    {
        env.push((
            codewire_local_vmm::socket_dir::SOCKET_BASE_DIR_ENV.to_owned(),
            socket_base.to_string_lossy().into_owned(),
        ));
    }
    env
}

/// Ensure `<holder_socket_dir>/s` exists as a non-symlink directory with
/// `0o1777` (root sticky) or `0o700` (non-root private) before spawning a
/// holder-backed supervisor, and ensure `<holder_socket_dir>` is traversable
/// (`o+x`) by unprivileged per-VM UIDs when running as root.
#[cfg(target_os = "linux")]
pub(crate) fn ensure_shared_uid_socket_base_dir(base_dir: &Path) -> Result<(), WorkerError> {
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};

    let open_dir_nofollow = |path: &Path, label: &str| -> Result<std::fs::File, WorkerError> {
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .map_err(|err| WorkerError::Vmm(format!("open {label} {}: {err}", path.display())))
    };

    let is_root = crate::fs_guard::is_effective_root();
    if is_root && let Some(parent) = base_dir.parent() {
        let parent_file = open_dir_nofollow(parent, "holder socket parent")?;
        let parent_meta = parent_file.metadata().map_err(|err| {
            WorkerError::Vmm(format!(
                "stat holder socket parent {}: {err}",
                parent.display()
            ))
        })?;
        let current_mode = parent_meta.mode() & 0o7777;
        if current_mode & 0o001 == 0 {
            parent_file
                .set_permissions(std::fs::Permissions::from_mode(current_mode | 0o011))
                .map_err(|err| {
                    WorkerError::Vmm(format!(
                        "chmod holder socket parent {}: {err}",
                        parent.display()
                    ))
                })?;
        }
    }
    match std::fs::create_dir(base_dir) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
        Err(err) => {
            return Err(WorkerError::Vmm(format!(
                "create shared holder socket base {}: {err}",
                base_dir.display()
            )));
        }
    }
    let base_file = open_dir_nofollow(base_dir, "shared holder socket base")?;
    let target_mode = if is_root { 0o1777 } else { 0o700 };
    base_file
        .set_permissions(std::fs::Permissions::from_mode(target_mode))
        .map_err(|err| {
            WorkerError::Vmm(format!(
                "chmod shared holder socket base {}: {err}",
                base_dir.display()
            ))
        })?;
    Ok(())
}

/// Spawn a paired `__metal-hosted-supervisor` + `__metal-vmm-launcher` inside
/// `cw-metal-holder` and immediately re-attach its stdio pipes via `SCM_RIGHTS`.
#[cfg(target_os = "linux")]
pub(crate) fn spawn_holder_supervisor(
    spec: HolderSupervisorSpawnSpec<'_>,
) -> Result<SupervisorChild, WorkerError> {
    use codewire_metal_holder::protocol::{HolderCapability, ProcessSpec, SpawnVmRequest};

    let use_staged = spec.staged_binaries.is_some()
        && spec
            .holder
            .supports_capability(HolderCapability::RuntimeCacheExec);
    let (exe, launcher_exe, is_standalone_shim) =
        if use_staged && let Some(staged) = spec.staged_binaries {
            match &staged.vmm_shim_binary {
                Some(shim) => (staged.worker_binary.clone(), shim.clone(), true),
                None => (
                    staged.worker_binary.clone(),
                    staged.worker_binary.clone(),
                    false,
                ),
            }
        } else {
            let current = std::env::current_exe()
                .map_err(|err| WorkerError::Vmm(format!("resolve current_exe: {err}")))?;
            let (shim, standalone) = resolve_vmm_shim_binary(&current);
            (current, shim, standalone)
        };
    let launcher_args = if is_standalone_shim {
        Vec::new()
    } else {
        vec![VMM_NETNS_LAUNCHER_ARG.to_owned()]
    };
    let is_root = crate::fs_guard::is_effective_root();
    let (target_uid, target_gid) = if is_root {
        (Some(spec.uid), Some(spec.gid))
    } else {
        (None, None)
    };
    if let Some(socket_base) = spec.holder.shared_uid_socket_base_dir() {
        ensure_shared_uid_socket_base_dir(&socket_base)?;
    }

    let req = SpawnVmRequest {
        vm_id: spec.holder_vm_id.to_owned(),
        role: spec.role,
        supervisor: ProcessSpec {
            program: exe,
            args: vec![crate::hosted_guest::HOSTED_SUPERVISOR_ARG.to_owned()],
            env: build_holder_supervisor_env(spec.holder.socket_path()),
            working_dir: spec.working_dir.to_path_buf(),
            uid: target_uid,
            gid: target_gid,
        },
        launcher: Some(ProcessSpec {
            program: launcher_exe,
            args: launcher_args,
            env: Vec::new(),
            working_dir: spec.working_dir.to_path_buf(),
            uid: target_uid,
            gid: target_gid,
        }),
        cgroup_limits: spec.cgroup_limits,
        direct_udp_port: None,
        vsock_api_socket_path: spec.vsock_api_socket_path,
        capture_stdio: true,
        pipe_stdin: true,
        launcher_fd_env_var: Some(codewire_local_vmm::VMM_NETNS_LAUNCHER_FD_ENV.to_owned()),
        launcher_isolate_netns: true,
        runtime_artifact_sha256: spec.runtime_artifact_sha256,
        image_disk_build_id: spec.image_disk_build_id,
    };

    let resp = spec.holder.spawn_vm(req)?;
    let reattached = match spec.holder.reattach_fds(spec.holder_vm_id) {
        Ok(fds) => fds,
        Err(err) => {
            // Best-effort teardown so a failed FD reattach does not leak the spawned VM.
            let _ = spec.holder.teardown_vm(spec.holder_vm_id, Some(1_000));
            return Err(err);
        }
    };

    let stdin = reattached
        .supervisor_stdin
        .map(|fd| {
            ChildStdin::from_std(std::process::ChildStdin::from(fd))
                .map_err(|err| WorkerError::Vmm(format!("attach holder supervisor stdin: {err}")))
        })
        .transpose()?;
    let stdout = reattached
        .supervisor_stdout
        .map(|fd| {
            ChildStdout::from_std(std::process::ChildStdout::from(fd))
                .map_err(|err| WorkerError::Vmm(format!("attach holder supervisor stdout: {err}")))
        })
        .transpose()?;
    let log_buffer = Arc::new(VmLogBuffer::new());
    let stderr_drain = reattached
        .supervisor_stderr
        .and_then(|fd| crate::vm_logs::spawn_owned_fd_drain(fd, Arc::clone(&log_buffer)));

    let metadata = HolderVmMetadata {
        holder_vm_id: Some(spec.holder_vm_id.to_owned()),
        holder_vm_token: resp.holder_vm_token,
        supervisor_pid: resp.supervisor_pid,
        supervisor_start_ticks: resp.supervisor_start_ticks,
        launcher_pid: resp.launcher_pid,
        launcher_start_ticks: resp.launcher_start_ticks,
        cgroup_path: resp.cgroup_path,
    };

    Ok(SupervisorChild {
        process: Some(SupervisorProcess::Holder {
            holder: Arc::clone(spec.holder),
            holder_vm_id: spec.holder_vm_id.to_owned(),
            metadata,
        }),
        stdin,
        stdout,
        log_buffer,
        _stderr_drain: stderr_drain,
        teardown_on_drop: true,
        aborted_launch_binding: None,
    })
}

/// Entrypoint for `cw-metal-worker __metal-vmm-launcher <control_fd>`.
///
/// Invoked synchronously in `main()` before Tokio starts so the launcher runs
/// as a single-threaded, zero-runtime process inside its isolated empty netns.
pub fn run_vmm_netns_launcher_from_args() -> anyhow::Result<()> {
    let raw_fd = std::env::args()
        .nth(2)
        .ok_or_else(|| anyhow::anyhow!("missing VMM netns launcher control fd argument"))?;
    let control_fd: RawFd = raw_fd.trim().parse().map_err(|err| {
        anyhow::anyhow!("invalid VMM netns launcher control fd {raw_fd:?}: {err}")
    })?;
    codewire_local_vmm::run_vmm_netns_launcher_from_fd(control_fd)
        .map_err(|err| anyhow::anyhow!("VMM netns launcher loop failed: {err}"))
}

/// Spawn a paired unprivileged `__metal-hosted-supervisor` (in the Pod netns)
/// and its companion `__metal-vmm-launcher` (in a fresh empty per-VM netns
/// entered via `unshare(CLONE_NEWNET)` prior to dropping privileges).
pub(crate) fn spawn_unprivileged_supervisor(
    uid: u32,
    gid: u32,
    cgroup_path: Option<&Path>,
) -> Result<SupervisorChild, WorkerError> {
    let identity =
        codewire_confinement::metal_vmm::MetalVmmIdentity::new(uid, gid).map_err(|err| {
            WorkerError::Vmm(format!("invalid supervisor UID/GID {uid}:{gid}: {err}"))
        })?;
    let cgroup_procs_file = match cgroup_path {
        Some(cg_dir) => crate::cgroup::open_cgroup_procs_for_pre_exec(cg_dir)?,
        None => None,
    };
    let cgroup_procs_raw_fd = cgroup_procs_file.as_ref().map(|f| f.as_raw_fd());

    let (supervisor_fd, launcher_fd) = codewire_local_vmm::create_vmm_netns_launcher_socketpair()
        .map_err(|err| {
        WorkerError::Vmm(format!("create VMM netns launcher socketpair: {err}"))
    })?;
    let supervisor_raw_fd = supervisor_fd.as_raw_fd();
    let launcher_raw_fd = launcher_fd.as_raw_fd();

    let exe = std::env::current_exe()
        .map_err(|err| WorkerError::Vmm(format!("resolve current_exe: {err}")))?;
    // SAFETY: `getpid` has no preconditions and cannot fail on Linux.
    let expected_parent_pid = unsafe { libc::getpid() };
    let unprivileged_netns = codewire_local_vmm::PreparedVmmNetnsIsolation::prepare();

    let (launcher_exe, is_standalone_shim) = resolve_vmm_shim_binary(&exe);
    let mut launcher_cmd = Command::new(&launcher_exe);
    if !is_standalone_shim {
        launcher_cmd.arg(VMM_NETNS_LAUNCHER_ARG);
    }
    launcher_cmd
        .arg(launcher_raw_fd.to_string())
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .kill_on_drop(true);
    // SAFETY: `pre_exec` invokes only async-signal-safe syscalls on stack
    // values: `prctl`, `getppid`, cgroup `write`, `unshare(CLONE_NEWNET)`,
    // `drop_to_unprivileged_identity`, `close_range(CLOEXEC)`, and `fcntl`.
    // Because `launcher_raw_fd` was created in the parent before `Command::spawn`,
    // clearing `FD_CLOEXEC` on `launcher_raw_fd` after `close_range(CLOEXEC)`
    // inherits only that descriptor without colliding with Rust's spawn error pipe.
    unsafe {
        launcher_cmd.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::getppid() != expected_parent_pid {
                return Err(io::Error::from_raw_os_error(libc::ECHILD));
            }
            if let Some(cg_fd) = cgroup_procs_raw_fd {
                crate::cgroup::write_self_to_cgroup_procs_fd(cg_fd)?;
                let _ = libc::close(cg_fd);
            }
            let was_root = libc::geteuid() == 0;
            if was_root && libc::unshare(libc::CLONE_NEWNET) != 0 {
                return Err(io::Error::last_os_error());
            }
            codewire_confinement::metal_vmm::drop_to_unprivileged_identity(identity)?;
            if !was_root {
                unprivileged_netns.enter_in_pre_exec()?;
            }
            if libc::syscall(
                libc::SYS_close_range,
                3_u32,
                u32::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            ) != 0
            {
                return Err(io::Error::last_os_error());
            }
            if libc::fcntl(launcher_raw_fd, libc::F_SETFD, 0) == -1 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut vmm_launcher = launcher_cmd
        .spawn()
        .map_err(|err| WorkerError::Vmm(format!("spawn VMM netns launcher: {err}")))?;
    drop(launcher_fd);

    let mut sup_cmd = Command::new(&exe);
    sup_cmd
        .arg(crate::hosted_guest::HOSTED_SUPERVISOR_ARG)
        .env_clear()
        .env(
            codewire_local_vmm::VMM_NETNS_LAUNCHER_FD_ENV,
            supervisor_raw_fd.to_string(),
        )
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    // SAFETY: same async-signal-safe `pre_exec` invariants as above; attaches
    // the supervisor to the per-VM cgroup v2 slice before dropping privileges
    // and passes only `supervisor_raw_fd` across `exec`.
    unsafe {
        sup_cmd.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::getppid() != expected_parent_pid {
                return Err(io::Error::from_raw_os_error(libc::ECHILD));
            }
            if let Some(cg_fd) = cgroup_procs_raw_fd {
                crate::cgroup::write_self_to_cgroup_procs_fd(cg_fd)?;
                let _ = libc::close(cg_fd);
            }
            codewire_confinement::metal_vmm::drop_to_unprivileged_identity(identity)?;
            if libc::syscall(
                libc::SYS_close_range,
                3_u32,
                u32::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            ) != 0
            {
                return Err(io::Error::last_os_error());
            }
            if libc::fcntl(supervisor_raw_fd, libc::F_SETFD, 0) == -1 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut supervisor = match sup_cmd.spawn() {
        Ok(child) => child,
        Err(err) => {
            let _ = vmm_launcher.start_kill();
            drop(supervisor_fd);
            drop(cgroup_procs_file);
            return Err(WorkerError::Vmm(format!("spawn hosted supervisor: {err}")));
        }
    };
    drop(supervisor_fd);
    drop(cgroup_procs_file);

    let stdin = supervisor.stdin.take();
    let stdout = supervisor.stdout.take();
    let log_buffer = Arc::new(VmLogBuffer::new());
    let stderr_drain = supervisor
        .stderr
        .take()
        .map(|stderr| crate::vm_logs::spawn_stderr_drain(stderr, Arc::clone(&log_buffer)));
    Ok(SupervisorChild {
        process: Some(SupervisorProcess::Direct {
            supervisor: Box::new(supervisor),
            vmm_launcher: Box::new(vmm_launcher),
        }),
        stdin,
        stdout,
        log_buffer,
        _stderr_drain: stderr_drain,
        teardown_on_drop: true,
        aborted_launch_binding: None,
    })
}

pub(crate) async fn stop_supervisor_child_with_timeout(
    mut child: SupervisorChild,
    timeout: Duration,
) -> bool {
    child.disarm_drop_teardown();
    let Some(mut process) = child.process.take() else {
        return true;
    };
    match &mut process {
        SupervisorProcess::Direct {
            supervisor,
            vmm_launcher,
        } => {
            if !matches!(supervisor.try_wait(), Ok(Some(_))) {
                if let Some(pid) = supervisor.id() {
                    crate::vmm_teardown::send_sigterm_to_pid(pid);
                }
                if tokio::time::timeout(timeout, supervisor.wait())
                    .await
                    .is_err()
                {
                    // Fallback to SIGKILL only after graceful SIGTERM timed out;
                    // bound the final reap so a stuck process cannot hang teardown.
                    let _ = supervisor.kill().await;
                    let _ = tokio::time::timeout(LAUNCHER_REAP_TIMEOUT, supervisor.wait()).await;
                }
            }
            reap_launcher(vmm_launcher).await;
            true
        }
        #[cfg(target_os = "linux")]
        SupervisorProcess::Holder {
            holder,
            holder_vm_id,
            ..
        } => {
            let grace_ms = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX);
            match holder
                .teardown_vm_async(holder_vm_id.clone(), Some(grace_ms))
                .await
            {
                Ok(_) => true,
                Err(err) => {
                    tracing::warn!(
                        vm_id = %holder_vm_id,
                        error = %err,
                        "holder TeardownVm failed while stopping hosted supervisor"
                    );
                    false
                }
            }
        }
    }
}

async fn reap_launcher(launcher: &mut Child) {
    if tokio::time::timeout(LAUNCHER_REAP_TIMEOUT, launcher.wait())
        .await
        .is_err()
    {
        // Fallback to SIGKILL with bounded reap so teardown never hangs.
        let _ = launcher.kill().await;
        let _ = tokio::time::timeout(LAUNCHER_REAP_TIMEOUT, launcher.wait()).await;
    }
}

/// Whether a post-systemd golden snapshot (or a warm standby restored from one)
/// can safely serve a claim. A golden snapshot's `prebooted_claim_uid` is baked
/// into its memory image and shared by every clone restored from it, so it may
/// only be used when the caller supplies a `SignedInlineBinding` that rotates
/// the guest daemon to the tenant's unique `claim_uid`.
pub(crate) fn can_use_shared_prebooted_uid(
    prebooted_claim_uid: Option<&str>,
    has_inline_binding: bool,
) -> bool {
    prebooted_claim_uid.is_none() || has_inline_binding
}

/// Select the `claim_uid` sent to `activate_standby` and notify
/// `on_claim_uid_selected` only when a pre-booted standby's UID must be
/// adopted before tenant tokens enter the guest. Pre-handover standbys
/// (`prebooted_claim_uid == None`) receive the tenant's own `claim_uid`.
pub(crate) fn select_standby_activate_claim_uid<'a>(
    prebooted_claim_uid: Option<&'a str>,
    tenant_claim_uid: &'a str,
    has_inline_binding: bool,
    on_claim_uid_selected: Option<&crate::vmm::ClaimUidSelectedCallback>,
) -> &'a str {
    match (prebooted_claim_uid, has_inline_binding) {
        (Some(standby_uid), false) => {
            if let Some(cb) = on_claim_uid_selected {
                cb(standby_uid);
            }
            standby_uid
        }
        _ => tenant_claim_uid,
    }
}

/// Resolve the post-activation `claim_uid_override`: only a pre-booted standby
/// whose guest daemon did not complete inline binding adopts its standby UID.
pub(crate) fn finalize_standby_claim_uid_override(
    prebooted_claim_uid: Option<String>,
    inline_bound: bool,
    on_claim_uid_selected: Option<&crate::vmm::ClaimUidSelectedCallback>,
) -> Option<String> {
    if inline_bound {
        return None;
    }
    let standby_uid = prebooted_claim_uid?;
    if let Some(cb) = on_claim_uid_selected {
        cb(&standby_uid);
    }
    Some(standby_uid)
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    #[test]
    fn standby_claim_uid_selection_covers_prebooted_and_pre_handover_modes() {
        let recorded = Arc::new(Mutex::new(Vec::<String>::new()));
        let rec = Arc::clone(&recorded);
        let cb: crate::vmm::ClaimUidSelectedCallback = Arc::new(move |uid| {
            rec.lock().unwrap().push(uid.to_owned());
        });

        // Pre-handover standby (fallback on older initramfs): always uses tenant claim_uid.
        assert_eq!(
            select_standby_activate_claim_uid(None, "tenant-uid", false, Some(&cb)),
            "tenant-uid"
        );
        assert_eq!(
            select_standby_activate_claim_uid(None, "tenant-uid", true, Some(&cb)),
            "tenant-uid"
        );
        assert!(recorded.lock().unwrap().is_empty());
        assert_eq!(
            finalize_standby_claim_uid_override(None, false, Some(&cb)),
            None
        );
        assert!(recorded.lock().unwrap().is_empty());

        // Pre-booted standby without inline binding: adopts standby_uid up front and on finalize.
        assert_eq!(
            select_standby_activate_claim_uid(Some("standby-uid"), "tenant-uid", false, Some(&cb)),
            "standby-uid"
        );
        assert_eq!(
            finalize_standby_claim_uid_override(Some("standby-uid".into()), false, Some(&cb)),
            Some("standby-uid".into())
        );
        assert_eq!(
            *recorded.lock().unwrap(),
            vec!["standby-uid".to_owned(), "standby-uid".to_owned()]
        );

        // Pre-booted standby with inline binding: sends tenant_uid; keeps tenant_uid if inline_bound.
        recorded.lock().unwrap().clear();
        assert_eq!(
            select_standby_activate_claim_uid(Some("standby-uid"), "tenant-uid", true, Some(&cb)),
            "tenant-uid"
        );
        assert!(recorded.lock().unwrap().is_empty());
        assert_eq!(
            finalize_standby_claim_uid_override(Some("standby-uid".into()), true, Some(&cb)),
            None
        );
        assert!(recorded.lock().unwrap().is_empty());

        // Pre-booted standby with inline binding fallback (`inline_bound == false`): adopts standby_uid.
        assert_eq!(
            finalize_standby_claim_uid_override(Some("standby-uid".into()), false, Some(&cb)),
            Some("standby-uid".into())
        );
        assert_eq!(*recorded.lock().unwrap(), vec!["standby-uid".to_owned()]);
    }

    #[test]
    fn can_use_shared_prebooted_uid_requires_inline_binding_for_post_systemd_golden() {
        // Pre-handover golden snapshot (no prebooted_claim_uid) is safe with or without inline_binding.
        assert!(can_use_shared_prebooted_uid(None, false));
        assert!(can_use_shared_prebooted_uid(None, true));

        // Post-systemd golden snapshot (shared prebooted_claim_uid) requires inline_binding so
        // concurrent/fallback creates never collide on the same pod_uid (BoundElsewhere).
        assert!(!can_use_shared_prebooted_uid(
            Some("06f1fb58-d731-4a2d-9b11-a92e5024ef02"),
            false
        ));
        assert!(can_use_shared_prebooted_uid(
            Some("06f1fb58-d731-4a2d-9b11-a92e5024ef02"),
            true
        ));
    }

    #[tokio::test]
    async fn stop_supervisor_child_gracefully_sigterms_before_sigkill_and_bounds_hang() {
        let dir = tempfile::tempdir().expect("tempdir");
        let term_marker = dir.path().join("sup-saw-term");
        let ready_marker = dir.path().join("sup-ready");

        let supervisor = Command::new("sh")
            .arg("-c")
            .arg("trap 'echo term > \"$1\"; exit 0' TERM; touch \"$2\"; while :; do sleep 0.05; done")
            .arg("sh")
            .arg(&term_marker)
            .arg(&ready_marker)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn graceful supervisor");
        let vmm_launcher = Command::new("sh")
            .arg("-c")
            .arg("exit 0")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn launcher");

        for _ in 0..50 {
            if ready_marker.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(ready_marker.exists(), "supervisor did not arm TERM trap");

        let child = SupervisorChild {
            process: Some(SupervisorProcess::Direct {
                supervisor: Box::new(supervisor),
                vmm_launcher: Box::new(vmm_launcher),
            }),
            stdin: None,
            stdout: None,
            log_buffer: Arc::new(VmLogBuffer::new()),
            _stderr_drain: None,
            teardown_on_drop: false,
            aborted_launch_binding: None,
        };
        stop_supervisor_child_with_timeout(child, Duration::from_secs(2)).await;
        assert!(
            term_marker.exists(),
            "supervisor must receive graceful SIGTERM before SIGKILL"
        );

        // Now verify a TERM-ignoring supervisor is bounded by timeout and SIGKILLed.
        let ignore_ready = dir.path().join("ignore-ready");
        let stubborn = Command::new("sh")
            .arg("-c")
            .arg("trap '' TERM; touch \"$1\"; while :; do sleep 0.05; done")
            .arg("sh")
            .arg(&ignore_ready)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn stubborn supervisor");
        let launcher2 = Command::new("sh")
            .arg("-c")
            .arg("exit 0")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn launcher2");

        for _ in 0..50 {
            if ignore_ready.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            ignore_ready.exists(),
            "stubborn supervisor did not arm trap"
        );

        let started = std::time::Instant::now();
        let stubborn_child = SupervisorChild {
            process: Some(SupervisorProcess::Direct {
                supervisor: Box::new(stubborn),
                vmm_launcher: Box::new(launcher2),
            }),
            stdin: None,
            stdout: None,
            log_buffer: Arc::new(VmLogBuffer::new()),
            _stderr_drain: None,
            teardown_on_drop: false,
            aborted_launch_binding: None,
        };
        stop_supervisor_child_with_timeout(stubborn_child, Duration::from_millis(200)).await;
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "stubborn supervisor must fall back to SIGKILL without hanging"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn dropping_uncommitted_holder_supervisor_tears_down_vm_so_retry_succeeds() {
        use codewire_metal_holder::peer_auth::PeerAuthPolicy;
        use codewire_metal_holder::protocol::{ProcessSpec, SpawnVmRequest, VmRole};
        use codewire_metal_holder::server::linux::{HolderConfig, HolderServer};

        let dir = tempfile::tempdir().expect("tempdir");
        let sock_path = dir.path().join("holder.sock");
        let mut server = HolderServer::bind(HolderConfig {
            socket_path: sock_path.clone(),
            cgroup_root: None,
            peer_auth: PeerAuthPolicy {
                required_uid: None,
                required_selinux_context: None,
            },
        })
        .expect("bind holder server");
        let shutdown = server.shutdown_handle().expect("shutdown handle");
        let server_thread = std::thread::spawn(move || {
            let _ = server.run();
        });

        let holder = Arc::new(HolderBridge::connect(sock_path).expect("connect holder"));
        let make_req = |vm_id: &str| SpawnVmRequest {
            vm_id: vm_id.to_owned(),
            role: VmRole::Workload,
            supervisor: ProcessSpec {
                program: PathBuf::from("/bin/sh"),
                args: vec!["-c".to_owned(), "sleep 30".to_owned()],
                env: Vec::new(),
                working_dir: dir.path().to_path_buf(),
                uid: None,
                gid: None,
            },
            launcher: None,
            cgroup_limits: None,
            direct_udp_port: None,
            vsock_api_socket_path: None,
            capture_stdio: false,
            pipe_stdin: false,
            launcher_fd_env_var: None,
            launcher_isolate_netns: false,
            runtime_artifact_sha256: None,
            image_disk_build_id: None,
        };

        let vm_id = "sandbox-fork-cancel-1";
        let resp = holder
            .spawn_vm(make_req(vm_id))
            .expect("initial holder spawn");
        assert_eq!(
            holder.adopt_inventory().expect("inventory").vms.len(),
            1,
            "holder must track newly spawned VM"
        );

        let uncommitted = SupervisorChild {
            process: Some(SupervisorProcess::Holder {
                holder: Arc::clone(&holder),
                holder_vm_id: vm_id.to_owned(),
                metadata: HolderVmMetadata {
                    holder_vm_id: Some(vm_id.to_owned()),
                    holder_vm_token: resp.holder_vm_token,
                    supervisor_pid: resp.supervisor_pid,
                    supervisor_start_ticks: resp.supervisor_start_ticks,
                    launcher_pid: resp.launcher_pid,
                    launcher_start_ticks: resp.launcher_start_ticks,
                    cgroup_path: resp.cgroup_path,
                },
            }),
            stdin: None,
            stdout: None,
            log_buffer: Arc::new(VmLogBuffer::new()),
            _stderr_drain: None,
            teardown_on_drop: true,
            aborted_launch_binding: None,
        };

        // Simulating HTTP cancellation / early `?` return mid-launch: dropping
        // the uncommitted SupervisorChild must tear down the holder VM synchronously.
        drop(uncommitted);
        assert!(
            holder
                .adopt_inventory()
                .expect("inventory after drop")
                .vms
                .is_empty(),
            "dropping uncommitted holder supervisor must tear down VM in holder"
        );

        // An immediate retry for the exact same vm_id must succeed without
        // hitting HolderError::VmAlreadyExists.
        let retry_resp = holder
            .spawn_vm(make_req(vm_id))
            .expect("retry spawn for same vm_id after drop rollback must succeed");
        let mut committed = SupervisorChild {
            process: Some(SupervisorProcess::Holder {
                holder: Arc::clone(&holder),
                holder_vm_id: vm_id.to_owned(),
                metadata: HolderVmMetadata {
                    holder_vm_id: Some(vm_id.to_owned()),
                    holder_vm_token: retry_resp.holder_vm_token,
                    supervisor_pid: retry_resp.supervisor_pid,
                    supervisor_start_ticks: retry_resp.supervisor_start_ticks,
                    launcher_pid: retry_resp.launcher_pid,
                    launcher_start_ticks: retry_resp.launcher_start_ticks,
                    cgroup_path: retry_resp.cgroup_path,
                },
            }),
            stdin: None,
            stdout: None,
            log_buffer: Arc::new(VmLogBuffer::new()),
            _stderr_drain: None,
            teardown_on_drop: true,
            aborted_launch_binding: None,
        };

        // Once committed (disarmed), dropping during graceful worker restart
        // must preserve the live VM inside cw-metal-holder.
        committed.disarm_drop_teardown();
        drop(committed);
        assert_eq!(
            holder
                .adopt_inventory()
                .expect("inventory after disarmed drop")
                .vms
                .len(),
            1,
            "committed holder supervisor must survive worker drop"
        );

        holder.teardown_vm(vm_id, Some(0)).expect("cleanup live vm");
        shutdown.trigger().expect("shutdown holder");
        server_thread.join().expect("join holder thread");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn holder_supervisor_child_try_wait_and_tokio_drop_offload_teardown() {
        use codewire_metal_holder::peer_auth::PeerAuthPolicy;
        use codewire_metal_holder::protocol::{ProcessSpec, SpawnVmRequest, VmRole};
        use codewire_metal_holder::server::linux::{HolderConfig, HolderServer};

        let dir = tempfile::tempdir().expect("tempdir");
        let sock_path = dir.path().join("holder.sock");
        let mut server = HolderServer::bind(HolderConfig {
            socket_path: sock_path.clone(),
            cgroup_root: None,
            peer_auth: PeerAuthPolicy {
                required_uid: None,
                required_selinux_context: None,
            },
        })
        .expect("bind holder server");
        let shutdown = server.shutdown_handle().expect("shutdown handle");
        let server_thread = std::thread::spawn(move || {
            let _ = server.run();
        });

        let holder = Arc::new(HolderBridge::connect(sock_path).expect("connect holder"));
        let vm_id = "sandbox-tokio-drop-1";
        let resp = holder
            .spawn_vm(SpawnVmRequest {
                vm_id: vm_id.to_owned(),
                role: VmRole::Workload,
                supervisor: ProcessSpec {
                    program: PathBuf::from("/bin/sleep"),
                    args: vec!["30".to_owned()],
                    env: Vec::new(),
                    working_dir: dir.path().to_path_buf(),
                    uid: None,
                    gid: None,
                },
                launcher: None,
                cgroup_limits: None,
                direct_udp_port: None,
                vsock_api_socket_path: None,
                capture_stdio: false,
                pipe_stdin: false,
                launcher_fd_env_var: None,
                launcher_isolate_netns: false,
                runtime_artifact_sha256: None,
                image_disk_build_id: None,
            })
            .expect("spawn holder vm");

        let mut child = SupervisorChild {
            process: Some(SupervisorProcess::Holder {
                holder: Arc::clone(&holder),
                holder_vm_id: vm_id.to_owned(),
                metadata: HolderVmMetadata {
                    holder_vm_id: Some(vm_id.to_owned()),
                    holder_vm_token: resp.holder_vm_token,
                    supervisor_pid: resp.supervisor_pid,
                    supervisor_start_ticks: resp.supervisor_start_ticks,
                    launcher_pid: resp.launcher_pid,
                    launcher_start_ticks: resp.launcher_start_ticks,
                    cgroup_path: resp.cgroup_path,
                },
            }),
            stdin: None,
            stdout: None,
            log_buffer: Arc::new(VmLogBuffer::new()),
            _stderr_drain: None,
            teardown_on_drop: true,
            aborted_launch_binding: None,
        };

        // `try_wait` must delegate liveness to cw-metal-holder and report None while alive.
        assert!(
            child.try_wait().expect("try_wait").is_none(),
            "live holder supervisor must report try_wait() == None"
        );

        // Dropping inside a Tokio runtime offloads TeardownVm via spawn_blocking.
        drop(child);
        let mut torn_down = false;
        for _ in 0..100 {
            if holder
                .adopt_inventory_async()
                .await
                .expect("inventory")
                .vms
                .is_empty()
            {
                torn_down = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            torn_down,
            "offloaded Tokio Drop must tear down uncommitted holder VM asynchronously"
        );

        shutdown.trigger().expect("shutdown holder");
        server_thread.join().expect("join holder thread");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn dropping_bound_direct_supervisor_child_waits_for_exit_before_signaling_aborted_teardown()
     {
        let dir = tempfile::tempdir().expect("tempdir");
        let vol_file = dir.path().join("vol.raw");
        std::fs::write(&vol_file, b"volume-bytes").expect("write vol");
        let ready_marker = dir.path().join("locked");

        let supervisor = Command::new("sh")
            .arg("-c")
            .arg("exec 9<>\"$1\" && flock -x 9 && touch \"$2\" && exec sleep 30")
            .arg("sh")
            .arg(&vol_file)
            .arg(&ready_marker)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn flock-holding direct supervisor");
        let vmm_launcher = Command::new("sh")
            .arg("-c")
            .arg("sleep 30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn direct launcher");

        for _ in 0..100 {
            if ready_marker.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(ready_marker.exists(), "direct child did not acquire flock");

        let probe = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&vol_file)
            .expect("open vol file");
        assert!(
            probe.try_lock().is_err(),
            "direct child must hold exclusive flock before drop"
        );

        let registry: AbortedLaunchTeardownMap = Arc::default();
        let mut child = SupervisorChild::from_test_children(supervisor, vmm_launcher);
        child.arm_drop_teardown_for_test();
        child.bind_aborted_launch_teardown(
            "vm-direct-cancel".to_owned(),
            Arc::clone(&registry),
            None,
        );

        drop(child);

        let receivers = registry
            .lock()
            .unwrap()
            .remove("vm-direct-cancel")
            .expect("aborted launch teardown must be registered on drop");
        assert_eq!(receivers.len(), 1);
        for rx in receivers {
            let outcome = tokio::time::timeout(Duration::from_secs(3), rx)
                .await
                .expect("aborted teardown must complete within timeout")
                .expect("aborted teardown sender must report outcome");
            assert_eq!(outcome, Ok(()));
        }

        // The direct child must already have exited and released its flock when
        // the aborted-launch teardown signal fires.
        probe
            .try_lock()
            .expect("volume flock must already be released once aborted teardown signals");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn dropping_bound_standby_supervisor_child_cleans_up_engine_root_cgroup_and_uid_slot() {
        let dir = tempfile::tempdir().expect("tempdir");
        let engine_root = dir.path().join("r/w0-standby-cancel");
        std::fs::create_dir_all(&engine_root).expect("create engine_root");
        std::fs::write(engine_root.join("state.raw"), b"standby-state").expect("write state");

        let uid_pool = Arc::new(crate::uid_pool::UidPool::new(240_000, 1).expect("uid pool"));
        let uid_slot = uid_pool
            .allocate()
            .expect("allocate single standby uid slot");
        assert!(
            uid_pool.allocate().is_err(),
            "single standby uid slot must be exhausted while claimed"
        );

        let cgroups: Arc<dyn CgroupManager> =
            Arc::new(crate::cgroup::InMemoryCgroupManager::default());
        let standby_cgroup = cgroups
            .create(
                "standby-cancel-cg",
                crate::types::VmResources {
                    vcpus: 1,
                    memory_mib: 1_024,
                    disk_gib: 32,
                },
            )
            .expect("create standby cgroup");

        let supervisor = Command::new("sh")
            .arg("-c")
            .arg("sleep 30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn standby supervisor");
        let vmm_launcher = Command::new("sh")
            .arg("-c")
            .arg("sleep 30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn standby launcher");

        let registry: AbortedLaunchTeardownMap = Arc::default();
        let mut child = SupervisorChild::from_test_children(supervisor, vmm_launcher);
        child.arm_drop_teardown_for_test();
        child.bind_aborted_launch_teardown(
            "vm-standby-cancel".to_owned(),
            Arc::clone(&registry),
            Some(StandbyAbortedCleanup {
                engine_root: engine_root.clone(),
                uid_slot,
                uid_pool: Arc::clone(&uid_pool),
                standby_cgroup: Some(standby_cgroup),
                cgroups: Some(Arc::clone(&cgroups)),
                staged_volumes_guard: None,
            }),
        );

        drop(child);

        let receivers = registry
            .lock()
            .unwrap()
            .remove("vm-standby-cancel")
            .expect("aborted teardown registered");
        for rx in receivers {
            let outcome = tokio::time::timeout(Duration::from_secs(3), rx)
                .await
                .expect("standby teardown completes within timeout")
                .expect("standby teardown sender reports outcome");
            assert_eq!(outcome, Ok(()));
        }

        assert!(
            !engine_root.exists(),
            "aborted standby engine_root must be removed on mid-launch cancel"
        );
        let reallocated = uid_pool
            .allocate()
            .expect("standby uid_slot must be released back to pool on clean teardown");
        assert_eq!(reallocated.uid, uid_slot.uid);
        uid_pool.release(reallocated);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn dropping_bound_holder_supervisor_child_propagates_teardown_error_when_holder_unreachable()
     {
        let dir = tempfile::tempdir().expect("tempdir");
        let engine_root = dir.path().join("r/w0-holder-fail");
        std::fs::create_dir_all(&engine_root).expect("create engine_root");

        let uid_pool = Arc::new(crate::uid_pool::UidPool::new(241_000, 1).expect("uid pool"));
        let uid_slot = uid_pool
            .allocate()
            .expect("allocate single standby uid slot");

        // Point HolderBridge at a nonexistent socket so TeardownVm fails deterministically.
        let bridge = Arc::new(HolderBridge::for_test(
            dir.path().join("missing-holder.sock"),
        ));
        let registry: AbortedLaunchTeardownMap = Arc::default();
        let mut child = SupervisorChild::from_holder_for_test(
            bridge,
            "holder-vm-fail".to_owned(),
            HolderVmMetadata {
                holder_vm_id: Some("holder-vm-fail".to_owned()),
                holder_vm_token: "tok-fail".to_owned(),
                supervisor_pid: 42_001,
                supervisor_start_ticks: 1,
                launcher_pid: None,
                launcher_start_ticks: None,
                cgroup_path: None,
            },
            None,
            None,
        );
        child.arm_drop_teardown_for_test();
        child.bind_aborted_launch_teardown(
            "vm-holder-fail".to_owned(),
            Arc::clone(&registry),
            Some(StandbyAbortedCleanup {
                engine_root: engine_root.clone(),
                uid_slot,
                uid_pool: Arc::clone(&uid_pool),
                standby_cgroup: None,
                cgroups: None,
                staged_volumes_guard: None,
            }),
        );

        drop(child);

        let receivers = registry
            .lock()
            .unwrap()
            .remove("vm-holder-fail")
            .expect("aborted holder teardown must be registered on drop");
        assert_eq!(receivers.len(), 1);
        for rx in receivers {
            let outcome = tokio::time::timeout(Duration::from_secs(3), rx)
                .await
                .expect("failed holder teardown must resolve promptly")
                .expect("sender must report explicit error rather than closing silently");
            assert!(
                matches!(
                    outcome,
                    Err(AbortedLaunchTeardownError::HolderTeardownFailed { ref holder_vm_id, .. })
                        if holder_vm_id == "holder-vm-fail"
                ),
                "expected HolderTeardownFailed, got {outcome:?}"
            );
        }

        assert!(
            uid_pool.allocate().is_err(),
            "standby uid_slot must remain quarantined when holder TeardownVm fails"
        );
        assert!(
            engine_root.exists(),
            "standby engine_root must not be removed while holder VMM stop is unconfirmed"
        );
    }
}
