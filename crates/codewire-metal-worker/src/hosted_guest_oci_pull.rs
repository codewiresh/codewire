//! Warm single-use Phase 1 OCI pull VM pool (Wave 1B 4a, #8109).
//!
//! Parks at most 1 pre-booted, zero-secret Phase 1 pull VM with a pre-assigned
//! sparse staging `image.raw` disk (running under a dedicated non-tenant pull
//! UID). Claiming it consumes the parked handle (enforcing single-use) and
//! immediately triggers an asynchronous replacement boot in the background.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::sync::Notify;

use crate::error::WorkerError;
use crate::hosted_guest_launcher::{SupervisorChild, stop_supervisor_child_with_timeout};

/// Env opt-out for parking 1 pre-booted zero-secret Phase 1 Pull VM (enabled
/// by default; set to `0`, `false`, `no`, or `off` to disable).
pub const CW_METAL_WARM_PULL_VM_ENABLED_ENV: &str = "CW_METAL_WARM_PULL_VM_ENABLED";

/// Env opt-out for in-KVM per-layer `.erofs` caching + guest overlayfs on
/// custom OCI images (Wave 1B 3b, `For #8109`; enabled by default, set to
/// `0`, `false`, `no`, or `off` to force legacy ext4 `/image/lower` unpack).
pub const CW_METAL_EROFS_LAYERS_ENABLED_ENV: &str = "CW_METAL_EROFS_LAYERS_ENABLED";

pub(crate) const WARM_PULL_VM_VCPUS: u32 = 2;
pub(crate) const WARM_PULL_VM_MEMORY_MIB: u32 = 1024;
pub(crate) const WARM_PULL_VM_RETRY_BACKOFF: Duration = Duration::from_secs(5);

pub(crate) fn parse_warm_pull_vm_enabled(raw: Option<&str>) -> bool {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => true,
        Some(v) => !matches!(
            v.to_ascii_lowercase().as_str(),
            "0" | "false" | "no" | "off"
        ),
    }
}

pub(crate) fn parse_erofs_layers_enabled(raw: Option<&str>) -> bool {
    parse_warm_pull_vm_enabled(raw)
}

/// Verify, seal (`chown target_owner`, `chmod 0444`), and atomically move any
/// newly uploaded opaque `<digest>.erofs` layer blobs out of
/// `staged_out_dir/erofs-layers` into `shared_erofs_cache_dir`, then remove
/// the staging subdirectory so `seal_oci_cache_dir_for_publish` sees only
/// `image.raw` and `record.json`.
///
/// The host never parses or mounts any `.erofs` file; it verifies only file
/// type (regular, no symlink, `nlink == 1`), digest filename, read-only mode,
/// and 4 KiB block alignment.
pub(crate) fn promote_staged_erofs_layers(
    staged_out_dir: &Path,
    shared_erofs_cache_dir: &Path,
    target_owner: Option<(u32, u32)>,
) -> Result<usize, WorkerError> {
    let staged_layers_dir =
        staged_out_dir.join(codewire_local_vmm::erofs_cache::STAGED_EROFS_LAYERS_DIR);
    if !staged_layers_dir.exists() {
        return Ok(0);
    }

    let (_dir_fd, seen) = crate::fs_guard::seal_dir_tree_fd(
        &staged_layers_dir,
        target_owner,
        0o700,
        0o444,
        false,
        None,
    )?;

    fs::create_dir_all(shared_erofs_cache_dir).map_err(|err| {
        WorkerError::Vmm(format!(
            "create shared EROFS layer cache dir {}: {err}",
            shared_erofs_cache_dir.display()
        ))
    })?;
    fs::set_permissions(shared_erofs_cache_dir, fs::Permissions::from_mode(0o755)).map_err(
        |err| {
            WorkerError::Vmm(format!(
                "chmod shared EROFS layer cache dir {}: {err}",
                shared_erofs_cache_dir.display()
            ))
        },
    )?;

    let mut promoted = 0usize;
    for filename in seen {
        let Some(digest) = filename.strip_suffix(".erofs") else {
            return Err(WorkerError::Vmm(format!(
                "unexpected non-erofs entry in staged erofs-layers: {filename}"
            )));
        };
        if !codewire_vmm_guest_probe::erofs_layer::is_valid_layer_digest(digest) {
            return Err(WorkerError::Vmm(format!(
                "invalid EROFS layer filename in staged erofs-layers: {filename}"
            )));
        }
        let src = staged_layers_dir.join(&filename);
        codewire_local_vmm::erofs_cache::admit_erofs_layer_file(&src).map_err(|err| {
            WorkerError::Vmm(format!(
                "staged EROFS layer {} failed admission: {err}",
                src.display()
            ))
        })?;
        let dst = shared_erofs_cache_dir.join(&filename);
        // Atomic write-once promotion: `hard_link` fails with `AlreadyExists` if
        // a concurrent pull already promoted this exact digest, guaranteeing zero
        // overwrite or corruption of live read-only `.erofs` blobs.
        match fs::hard_link(&src, &dst) {
            Ok(()) => {
                // Best-effort cleanup of staging link; parent staging dir is removed below.
                let _ = fs::remove_file(&src);
                codewire_local_vmm::erofs_cache::touch_erofs_layer_file(&dst);
                promoted += 1;
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                // Another pull already promoted this digest; discard duplicate safely.
                let _ = fs::remove_file(&src);
                codewire_local_vmm::erofs_cache::touch_erofs_layer_file(&dst);
            }
            Err(err) if err.kind() == std::io::ErrorKind::CrossesDevices => {
                if dst.exists() {
                    let _ = fs::remove_file(&src);
                    codewire_local_vmm::erofs_cache::touch_erofs_layer_file(&dst);
                } else {
                    fs::rename(&src, &dst).map_err(|rename_err| {
                        WorkerError::Vmm(format!(
                            "promote EROFS layer {} -> {}: {rename_err}",
                            src.display(),
                            dst.display()
                        ))
                    })?;
                    codewire_local_vmm::erofs_cache::touch_erofs_layer_file(&dst);
                    promoted += 1;
                }
            }
            Err(err) => {
                return Err(WorkerError::Vmm(format!(
                    "promote EROFS layer {} -> {}: {err}",
                    src.display(),
                    dst.display()
                )));
            }
        }
    }

    fs::remove_dir_all(&staged_layers_dir).map_err(|err| {
        WorkerError::Vmm(format!(
            "remove staged erofs-layers dir {}: {err}",
            staged_layers_dir.display()
        ))
    })?;
    Ok(promoted)
}

/// A parked, zero-secret, single-use Phase 1 pull supervisor child ready to
/// accept one `HostedSupervisorPullActivate` command on stdin.
pub(crate) struct ParkedPullVm {
    pub(crate) child: SupervisorChild,
    pub(crate) stdout: BufReader<tokio::process::ChildStdout>,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) seq: u64,
    pub(crate) engine_root: PathBuf,
    pub(crate) helper_cgroup: Option<crate::fs_guard::EphemeralHelperCgroup>,
    pub(crate) pid: u32,
}

/// Result of attempting to claim the single parked warm Phase-1 OCI pull VM.
pub(crate) enum WarmPullClaim {
    /// A live, healthy parked pull VM was claimed for single-use execution.
    Ready(ParkedPullVm),
    /// A parked entry existed, but its supervisor or netns launcher had
    /// already exited; caller must tear it down and fall back to a cold pull.
    Unhealthy(ParkedPullVm),
    /// No parked pull VM was ready (slot empty, disabled, or shutting down).
    Empty,
}

/// Failure from exchanging a pull command with a Phase-1 OCI pull supervisor.
#[derive(Debug)]
pub(crate) enum PullExchangeError {
    /// A claimed warm standby died before or during activation; caller must
    /// clean up its staging dir and fall back to a fresh cold Phase-1 pull VM.
    StandbyUnhealthy(String),
    /// Non-fallback failure (cold pull error or malformed reply).
    Fatal(WorkerError),
}

/// Single-slot warm pool for a pre-booted Phase 1 OCI pull VM.
pub(crate) struct WarmPullVmState {
    enabled: bool,
    shutting_down: AtomicBool,
    parked: Mutex<Option<ParkedPullVm>>,
    refill_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
    refill_notify: Notify,
}

impl WarmPullVmState {
    pub(crate) fn new(enabled: bool) -> Self {
        Self {
            enabled,
            shutting_down: AtomicBool::new(false),
            parked: Mutex::new(None),
            refill_task: Mutex::new(None),
            refill_notify: Notify::new(),
        }
    }

    pub(crate) fn set_refill_task(&self, handle: tokio::task::JoinHandle<()>) {
        if let Some(prev) = self
            .refill_task
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .replace(handle)
        {
            prev.abort();
        }
    }

    pub(crate) fn take_refill_task(&self) -> Option<tokio::task::JoinHandle<()>> {
        self.refill_task
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }

    pub(crate) fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub(crate) fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::Acquire)
    }

    pub(crate) fn has_parked(&self) -> bool {
        self.parked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some()
    }

    /// Claim the parked single-use pull VM if one is ready and healthy,
    /// immediately signalling the background refiller to boot an async
    /// replacement (unless disabled or shutting down).
    pub(crate) fn claim_healthy(&self) -> WarmPullClaim {
        let taken = self
            .parked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if self.enabled && !self.is_shutting_down() {
            self.refill_notify.notify_one();
        }
        match taken {
            None => WarmPullClaim::Empty,
            Some(mut candidate) => match candidate.child.try_wait() {
                Ok(None) => WarmPullClaim::Ready(candidate),
                Ok(Some(_)) | Err(_) => WarmPullClaim::Unhealthy(candidate),
            },
        }
    }

    /// Install a freshly pre-booted pull VM into the single slot, returning
    /// any displaced entry (or the new VM itself if disabled or shutting down)
    /// so the caller can stop it cleanly.
    pub(crate) fn install_parked(&self, vm: ParkedPullVm) -> Option<ParkedPullVm> {
        let mut slot = self.parked.lock().unwrap_or_else(PoisonError::into_inner);
        if !self.enabled || self.is_shutting_down() {
            return Some(vm);
        }
        slot.replace(vm)
    }

    /// Mark the warm pull pool as shutting down, wake any waiting refiller
    /// loop so it exits cleanly, and return any currently parked pull VM for
    /// synchronous teardown.
    pub(crate) fn shutdown(&self) -> Option<ParkedPullVm> {
        let mut slot = self.parked.lock().unwrap_or_else(PoisonError::into_inner);
        self.shutting_down.store(true, Ordering::Release);
        let taken = slot.take();
        drop(slot);
        self.refill_notify.notify_waiters();
        taken
    }

    pub(crate) async fn wait_for_refill_signal(&self) {
        let notified = self.refill_notify.notified();
        if self.is_shutting_down() {
            return;
        }
        notified.await;
    }

    /// Shut down the warm pull pool cleanly: signal the background refiller to
    /// stop, synchronously tear down any parked pull VM, wait for the refill
    /// task to finish (aborting if a pre-boot exceeds `stop_timeout`), and
    /// sweep any late entry.
    pub(crate) async fn shutdown_and_drain(&self, stop_timeout: Duration) {
        if let Some(parked) = self.shutdown() {
            stop_parked_pull_vm_sync(parked, stop_timeout).await;
        }
        if let Some(mut handle) = self.take_refill_task()
            && tokio::time::timeout(stop_timeout, &mut handle)
                .await
                .is_err()
        {
            handle.abort();
            let _ = handle.await;
        }
        if let Some(late) = self.shutdown() {
            stop_parked_pull_vm_sync(late, stop_timeout).await;
        }
    }
}

/// Synchronously stop a parked pull VM, drain its ephemeral helper cgroup, and
/// remove its `engine_root` directory (used on worker shutdown and tests).
pub(crate) async fn stop_parked_pull_vm_sync(mut parked: ParkedPullVm, timeout: Duration) {
    stop_supervisor_child_with_timeout(parked.child, timeout).await;
    if let Some(cg) = parked.helper_cgroup.take() {
        cg.kill_and_drain(Duration::from_secs(2));
    }
    // Engine root may already have been removed if boot failed early.
    let _ = fs::remove_dir_all(&parked.engine_root);
}

/// Asynchronously stop a displaced or stale parked pull VM off the request
/// path while still reaping its process, helper cgroup, and `engine_root`.
pub(crate) async fn stop_parked_pull_vm_async(parked: ParkedPullVm, timeout: Duration) {
    crate::vmm_teardown::spawn_background_teardown(async move {
        stop_parked_pull_vm_sync(parked, timeout).await;
    });
}

/// Send one newline-delimited JSON command to a Phase-1 OCI pull supervisor
/// and read its single JSON reply line, reaping or stopping the child on
/// every exit path.
pub(crate) async fn exchange_pull_supervisor_command(
    mut child: SupervisorChild,
    reader: Option<BufReader<tokio::process::ChildStdout>>,
    req_line: &str,
    is_warm: bool,
    stop_timeout: Duration,
) -> Result<String, PullExchangeError> {
    if let Some(mut stdin) = child.stdin.take() {
        if let Err(err) = stdin.write_all(req_line.as_bytes()).await {
            stop_supervisor_child_with_timeout(child, stop_timeout).await;
            return Err(if is_warm {
                PullExchangeError::StandbyUnhealthy(format!(
                    "write warm pull_activate stdin: {err}"
                ))
            } else {
                PullExchangeError::Fatal(WorkerError::Vmm(format!(
                    "write pull_oci_image stdin: {err}"
                )))
            });
        }
        // Best-effort EOF signal on stdin; supervisor exits on broken pipe.
        let _ = stdin.shutdown().await;
    } else if is_warm {
        stop_supervisor_child_with_timeout(child, stop_timeout).await;
        return Err(PullExchangeError::StandbyUnhealthy(
            "warm pull supervisor stdin missing".into(),
        ));
    }

    let mut reader = match reader {
        Some(existing) => existing,
        None => match child.stdout.take() {
            Some(stdout) => BufReader::new(stdout),
            None => {
                stop_supervisor_child_with_timeout(child, stop_timeout).await;
                return Err(PullExchangeError::Fatal(WorkerError::Vmm(
                    "pull_oci_image stdout missing".into(),
                )));
            }
        },
    };

    let mut line = String::new();
    match reader.read_line(&mut line).await {
        Ok(0) => {
            let status = child.wait().await.ok();
            Err(if is_warm {
                PullExchangeError::StandbyUnhealthy(format!(
                    "warm pull supervisor exited before reply (status: {status:?})"
                ))
            } else {
                PullExchangeError::Fatal(WorkerError::Vmm(format!(
                    "pull_oci_image supervisor exited before reply (status: {status:?})"
                )))
            })
        }
        Ok(_) => {
            // Reap the single-use supervisor and its companion netns launcher.
            let _ = child.wait().await;
            Ok(line)
        }
        Err(err) => {
            stop_supervisor_child_with_timeout(child, stop_timeout).await;
            Err(if is_warm {
                PullExchangeError::StandbyUnhealthy(format!(
                    "read warm pull supervisor reply: {err}"
                ))
            } else {
                PullExchangeError::Fatal(WorkerError::Vmm(format!(
                    "read pull_oci_image reply: {err}"
                )))
            })
        }
    }
}

#[cfg(test)]
#[path = "hosted_guest_oci_pull_tests.rs"]
mod tests;
