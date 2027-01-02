//! Bounded same-node in-place Cloud Hypervisor VMM binary upgrades on
//! `MetalVmManager` (`POST /v1/vms/{vm_id}/upgrade-vmm`, #8109 Pillar 3).
//!
//! Enforces:
//! - Strict target binary confinement under `runtime-cache`/`runtime_root`
//!   with zero symlinks on every path component and required SHA-256 verification;
//! - Node-wide concurrency cap (`vmm_upgrade_semaphore`, default 2) so at most
//!   1–2 VMs temporarily duplicate active RSS during sparse `unix:` pre-copy;
//! - Atomic per-VM exclusion (`upgrading_vmm_ids`) reserved under the shard
//!   lock BEFORE prechecks so concurrent lifecycle mutations (`stop_vm`,
//!   `suspend_vm`, `destroy_vm`, `grow_disk`, `replace_vm`, `migrate_vm`,
//!   `resize_vm`) cannot race with an in-flight upgrade;
//! - Temporary per-VM cgroup memory headroom boost via `cw-metal-holder`
//!   `UpgradeVmm` lease (with automatic timeout rollback) or direct worker
//!   cgroup update, restored deterministically on commit, error, or timeout;
//! - Atomic `ControlManifest` update with CH v2's new PID and split-Pod-safe
//!   start ticks so worker restarts adopt CH v2 cleanly.

use std::fs::{self, File};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, PoisonError};
use std::time::Duration;

use sha2::{Digest as _, Sha256};

use crate::cgroup::CgroupHandle;
use crate::error::WorkerError;
use crate::manager::{MetalVmManager, ShardSlot};
use crate::types::{
    DEFAULT_VMM_UPGRADE_TIMEOUT_MS, MAX_VMM_UPGRADE_TIMEOUT_MS, MIN_VMM_UPGRADE_TIMEOUT_MS,
    UpgradeVmmRequest, UpgradeVmmResponse, VmPhase, VmResources, VmmBackend as VmVmmBackend,
};
use crate::vmm::{VmmHandle, VmmUpgradeSpec};

/// Extra wall-clock slack above the inner transfer timeout for supervisor
/// network-worker reattach, rollback, and IPC reply completion before the
/// worker's outer timeout fires. Strictly exceeds `UPGRADE_VMM_REPLY_SLACK`
/// (25 s), which strictly exceeds `VMM_UPGRADE_NETWORK_REATTACH_TIMEOUT` (15 s).
pub(crate) const OUTER_UPGRADE_TIMEOUT_SLACK: Duration = Duration::from_secs(35);

#[cfg(feature = "hosted-guest")]
const _: () = assert!(
    OUTER_UPGRADE_TIMEOUT_SLACK.as_millis()
        > crate::hosted_guest_sleep::UPGRADE_VMM_REPLY_SLACK.as_millis()
);

struct UpgradingVmGuard<'a> {
    manager: &'a MetalVmManager,
    vm_id: String,
}

impl Drop for UpgradingVmGuard<'_> {
    fn drop(&mut self) {
        self.manager
            .upgrading_vmm_ids
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.vm_id);
    }
}

struct UpgradePrecheck {
    handle: VmmHandle,
    vmm_backend: VmVmmBackend,
    resources: VmResources,
    cgroup: CgroupHandle,
    holder_vm_id: String,
}

fn is_valid_sha256_hex(raw: &str) -> bool {
    raw.len() == 64
        && raw
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_normalized_absolute(path: &Path) -> bool {
    if !path.is_absolute() {
        return false;
    }
    let mut has_normal = false;
    for component in path.components() {
        match component {
            Component::RootDir => {}
            Component::Normal(_) => has_normal = true,
            Component::CurDir | Component::ParentDir | Component::Prefix(_) => return false,
        }
    }
    has_normal
}

#[cfg(target_os = "linux")]
fn open_confined_executable_no_symlinks(
    root: &Path,
    rel: &Path,
    full_path: &Path,
) -> Result<File, WorkerError> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::MetadataExt as _;

    let root_fd = crate::fs_guard::open_dir_no_follow(root).map_err(|err| {
        WorkerError::InvalidRequest(format!(
            "cannot open allowed runtime root {}: {err}",
            root.display()
        ))
    })?;
    let canonical_root = fs::canonicalize(root).map_err(|err| {
        WorkerError::InvalidRequest(format!(
            "cannot canonicalize allowed runtime root {}: {err}",
            root.display()
        ))
    })?;
    if canonical_root != root {
        return Err(WorkerError::InvalidRequest(format!(
            "allowed runtime root {} contains a symlink or non-canonical component",
            root.display()
        )));
    }
    let root_named = fs::symlink_metadata(root).map_err(|err| {
        WorkerError::InvalidRequest(format!(
            "cannot stat allowed runtime root {}: {err}",
            root.display()
        ))
    })?;
    let mut root_st = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `root_st` is valid writable memory and `root_fd` is an open owned descriptor.
    if unsafe { libc::fstat(root_fd.as_raw_fd(), root_st.as_mut_ptr()) } != 0 {
        return Err(WorkerError::InvalidRequest(format!(
            "cannot fstat allowed runtime root {}: {}",
            root.display(),
            std::io::Error::last_os_error()
        )));
    }
    // SAFETY: `fstat` succeeded and initialized `root_st`.
    let root_st = unsafe { root_st.assume_init() };
    if root_st.st_dev != root_named.dev() || root_st.st_ino != root_named.ino() {
        return Err(WorkerError::InvalidRequest(format!(
            "allowed runtime root {} changed identity during admission",
            root.display()
        )));
    }
    let euid = crate::fs_guard::current_euid();
    if (root_st.st_mode & libc::S_IFMT) != libc::S_IFDIR
        || (root_st.st_uid != 0 && root_st.st_uid != euid)
        || (root_st.st_mode & 0o022) != 0
    {
        return Err(WorkerError::InvalidRequest(format!(
            "allowed runtime root {} has unsafe ownership or permissions",
            root.display()
        )));
    }

    let components: Vec<&std::ffi::OsStr> = rel
        .components()
        .map(|comp| match comp {
            Component::Normal(part) => Ok(part),
            _ => Err(WorkerError::InvalidRequest(format!(
                "target_vmm_binary {} contains disallowed path component",
                full_path.display()
            ))),
        })
        .collect::<Result<_, _>>()?;
    if components.is_empty() {
        return Err(WorkerError::InvalidRequest(format!(
            "target_vmm_binary {} must name a file inside {}",
            full_path.display(),
            root.display()
        )));
    }

    let mut cur_dir: OwnedFd = root_fd;
    for dir_part in &components[..components.len() - 1] {
        let c_part = CString::new(dir_part.as_bytes()).map_err(|_| {
            WorkerError::InvalidRequest(format!(
                "target_vmm_binary {} contains NUL byte",
                full_path.display()
            ))
        })?;
        // SAFETY: `cur_dir` is an open directory fd and `c_part` is a valid NUL-terminated name.
        let next_raw = unsafe {
            libc::openat(
                cur_dir.as_raw_fd(),
                c_part.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if next_raw < 0 {
            return Err(WorkerError::InvalidRequest(format!(
                "target_vmm_binary {} rejected at parent component {:?}: {}",
                full_path.display(),
                dir_part,
                std::io::Error::last_os_error()
            )));
        }
        // SAFETY: `next_raw` is a newly opened directory descriptor owned by this scope.
        let next_dir = unsafe { OwnedFd::from_raw_fd(next_raw) };
        let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: `st` is valid writable memory and `next_dir` is open.
        if unsafe { libc::fstat(next_dir.as_raw_fd(), st.as_mut_ptr()) } != 0 {
            return Err(WorkerError::InvalidRequest(format!(
                "cannot fstat parent directory of {}: {}",
                full_path.display(),
                std::io::Error::last_os_error()
            )));
        }
        // SAFETY: `fstat` succeeded and initialized `st`.
        let st = unsafe { st.assume_init() };
        if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR
            || (st.st_uid != 0 && st.st_uid != euid)
            || (st.st_mode & 0o022) != 0
        {
            return Err(WorkerError::InvalidRequest(format!(
                "target_vmm_binary {} parent directory has unsafe ownership or permissions",
                full_path.display()
            )));
        }
        cur_dir = next_dir;
    }

    let leaf = components[components.len() - 1];
    let c_leaf = CString::new(leaf.as_bytes()).map_err(|_| {
        WorkerError::InvalidRequest(format!(
            "target_vmm_binary {} contains NUL byte",
            full_path.display()
        ))
    })?;
    // SAFETY: `cur_dir` is an open directory fd and `c_leaf` is a valid NUL-terminated name.
    let leaf_raw = unsafe {
        libc::openat(
            cur_dir.as_raw_fd(),
            c_leaf.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if leaf_raw < 0 {
        return Err(WorkerError::InvalidRequest(format!(
            "target_vmm_binary {} cannot be opened with O_NOFOLLOW: {}",
            full_path.display(),
            std::io::Error::last_os_error()
        )));
    }
    // SAFETY: `leaf_raw` is a newly opened regular file descriptor owned by `File`.
    let file = unsafe { File::from_raw_fd(leaf_raw) };
    let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `st` is valid writable memory and `file` is open.
    if unsafe { libc::fstat(file.as_raw_fd(), st.as_mut_ptr()) } != 0 {
        return Err(WorkerError::InvalidRequest(format!(
            "cannot fstat target_vmm_binary {}: {}",
            full_path.display(),
            std::io::Error::last_os_error()
        )));
    }
    // SAFETY: `fstat` succeeded and initialized `st`.
    let st = unsafe { st.assume_init() };
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG
        || st.st_nlink != 1
        || (st.st_uid != 0 && st.st_uid != euid)
        || (st.st_mode & 0o022) != 0
        || (st.st_mode & 0o111) == 0
    {
        return Err(WorkerError::InvalidRequest(format!(
            "target_vmm_binary {} must be an executable single-link non-writable regular file",
            full_path.display()
        )));
    }
    Ok(file)
}

#[cfg(not(target_os = "linux"))]
fn open_confined_executable_no_symlinks(
    root: &Path,
    rel: &Path,
    full_path: &Path,
) -> Result<File, WorkerError> {
    let mut cur = root.to_path_buf();
    for comp in rel.components() {
        let Component::Normal(part) = comp else {
            return Err(WorkerError::InvalidRequest(format!(
                "target_vmm_binary {} contains disallowed path component",
                full_path.display()
            )));
        };
        cur.push(part);
        let meta = fs::symlink_metadata(&cur)
            .map_err(|err| WorkerError::InvalidRequest(format!("stat {}: {err}", cur.display())))?;
        if meta.file_type().is_symlink() {
            return Err(WorkerError::InvalidRequest(format!(
                "symlinks are forbidden in target_vmm_binary: {}",
                cur.display()
            )));
        }
    }
    File::open(full_path)
        .map_err(|err| WorkerError::InvalidRequest(format!("open {}: {err}", full_path.display())))
}

fn validate_target_vmm_binary_confined(
    path: &Path,
    expected_sha256: &str,
    allowed_roots: &[PathBuf],
) -> Result<(), WorkerError> {
    if !is_normalized_absolute(path) {
        return Err(WorkerError::InvalidRequest(format!(
            "target_vmm_binary must be a normalized absolute path: {}",
            path.display()
        )));
    }
    if !is_valid_sha256_hex(expected_sha256) {
        return Err(WorkerError::InvalidRequest(
            "target_vmm_sha256 must be a 64-character lowercase hex SHA-256 digest".into(),
        ));
    }

    for root in allowed_roots {
        if !is_normalized_absolute(root) {
            continue;
        }
        let Ok(rel) = path.strip_prefix(root) else {
            continue;
        };
        if rel.as_os_str().is_empty() {
            continue;
        }
        let mut file = open_confined_executable_no_symlinks(root, rel, path)?;
        let mut hasher = Sha256::new();
        std::io::copy(&mut file, &mut hasher).map_err(|err| {
            WorkerError::InvalidRequest(format!(
                "failed to hash target_vmm_binary {}: {err}",
                path.display()
            ))
        })?;
        let actual_sha256 = format!("{:x}", hasher.finalize());
        if actual_sha256 != expected_sha256 {
            return Err(WorkerError::InvalidRequest(format!(
                "target_vmm_binary SHA-256 mismatch for {}: expected {expected_sha256}, actual {actual_sha256}",
                path.display()
            )));
        }
        return Ok(());
    }

    Err(WorkerError::InvalidRequest(format!(
        "target_vmm_binary {} must reside under an allowed runtime_cache or runtime_root directory",
        path.display()
    )))
}

impl MetalVmManager {
    /// Returns `true` when `vm_id` currently has an in-place VMM upgrade in
    /// flight.
    pub(crate) fn is_upgrading_vmm(&self, vm_id: &str) -> bool {
        self.upgrading_vmm_ids
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(vm_id)
    }

    fn allowed_vmm_upgrade_roots(&self) -> Vec<PathBuf> {
        let mut roots = vec![
            self.config
                .state_root
                .join(crate::runtime_cache::RUNTIME_CACHE_DIR_NAME),
        ];
        for root in self.vmm.allowed_vmm_upgrade_roots() {
            if !roots.contains(&root) {
                roots.push(root);
            }
        }
        roots
    }

    /// Upgrade a running VM's Cloud Hypervisor VMM binary in place on this
    /// node with bounded concurrency, temporary cgroup memory headroom, and
    /// automatic rollback on timeout or error (#8109 Pillar 3).
    #[tracing::instrument(
        name = "metal_worker.upgrade_vm_vmm",
        level = "info",
        skip_all,
        fields(vm_id)
    )]
    pub async fn upgrade_vm_vmm(
        &self,
        vm_id: &str,
        req: UpgradeVmmRequest,
    ) -> Result<UpgradeVmmResponse, WorkerError> {
        let timeout_ms = req.timeout_ms.unwrap_or(DEFAULT_VMM_UPGRADE_TIMEOUT_MS);
        if !(MIN_VMM_UPGRADE_TIMEOUT_MS..=MAX_VMM_UPGRADE_TIMEOUT_MS).contains(&timeout_ms) {
            return Err(WorkerError::InvalidRequest(format!(
                "timeout_ms {timeout_ms} must be in {MIN_VMM_UPGRADE_TIMEOUT_MS}..={MAX_VMM_UPGRADE_TIMEOUT_MS}"
            )));
        }

        let target_vmm_sha256 = req
            .target_vmm_sha256
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                WorkerError::InvalidRequest(
                    "target_vmm_sha256 is required for in-place VMM upgrade".into(),
                )
            })?
            .to_owned();
        if !is_valid_sha256_hex(&target_vmm_sha256) {
            return Err(WorkerError::InvalidRequest(
                "target_vmm_sha256 must be a 64-character lowercase hex SHA-256 digest".into(),
            ));
        }

        let requested_target_vmm_binary = req.target_vmm_binary;

        // 1. Atomically reserve the per-VM `upgrading_vmm_ids` slot BEFORE
        //    prechecks while holding the shard lock (canonical lock order:
        //    `shard` -> `upgrading_vmm_ids`), eliminating both precheck-to-
        //    insert TOCTOU and concurrent lifecycle mutation races.
        let (_vm_guard, precheck) = {
            let shard = self
                .shard_for(vm_id)
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            {
                let mut in_flight = self
                    .upgrading_vmm_ids
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                if !in_flight.insert(vm_id.to_owned()) {
                    return Err(WorkerError::Conflict(format!(
                        "VM {vm_id} already has an in-place VMM upgrade in progress"
                    )));
                }
            }
            let vm_guard = UpgradingVmGuard {
                manager: self,
                vm_id: vm_id.to_owned(),
            };
            let vm = match shard.get(vm_id) {
                Some(ShardSlot::Ready(vm)) => vm,
                _ => return Err(WorkerError::NotFound(vm_id.to_owned())),
            };
            if let Some(expected_uid) = req.expected_incarnation_uid.as_deref()
                && !expected_uid.trim().is_empty()
                && vm.record.pod_uid() != expected_uid
            {
                return Err(WorkerError::InvalidStateTransition {
                    from: "replaced",
                    action: "upgrade_vmm",
                });
            }
            if vm.record.confidential {
                return Err(WorkerError::InvalidRequest(
                    "in-place VMM upgrade is forbidden for confidential SEV-SNP VMs".into(),
                ));
            }
            if !self
                .vmm
                .supports_in_place_vmm_upgrade(vm.record.vmm_backend)
            {
                return Err(WorkerError::InvalidRequest(format!(
                    "in-place VMM upgrade is not enabled for VMM backend {:?} on VM {vm_id}",
                    vm.record.vmm_backend
                )));
            }
            if vm.pending_migration.is_some() {
                return Err(WorkerError::EpochFencingViolation(format!(
                    "VM {vm_id} is migrating and cannot run in-place VMM upgrade"
                )));
            }
            if vm.stopping || vm.replacing {
                return Err(WorkerError::InvalidStateTransition {
                    from: "transitioning",
                    action: "upgrade_vmm",
                });
            }
            if vm.record.phase != VmPhase::Running {
                return Err(WorkerError::InvalidStateTransition {
                    from: vm.record.phase.as_str(),
                    action: "upgrade_vmm",
                });
            }
            let handle = vm.vmm.clone().ok_or_else(|| {
                WorkerError::Vmm(format!("running VM {vm_id} is missing its VMM handle"))
            })?;
            (
                vm_guard,
                UpgradePrecheck {
                    handle,
                    vmm_backend: vm.record.vmm_backend,
                    resources: vm.record.resources,
                    cgroup: vm.cgroup.clone(),
                    holder_vm_id: vm.effective_holder_vm_id().to_owned(),
                },
            )
        };

        let target_vmm_binary = match requested_target_vmm_binary {
            Some(path) => path,
            None => self
                .vmm
                .default_vmm_upgrade_binary_for(precheck.vmm_backend)
                .ok_or_else(|| {
                    WorkerError::InvalidRequest(format!(
                        "target_vmm_binary is required when backend has no default binary path for {:?}",
                        precheck.vmm_backend
                    ))
                })?,
        };
        let allowed_roots = self.allowed_vmm_upgrade_roots();
        validate_target_vmm_binary_confined(
            &target_vmm_binary,
            &target_vmm_sha256,
            &allowed_roots,
        )?;

        // 2. Enforce bounded node-wide concurrency cap (fail-fast when busy).
        let _permit = Arc::clone(&self.vmm_upgrade_semaphore)
            .try_acquire_owned()
            .map_err(|_| {
                WorkerError::CapacityExhausted(format!(
                    "node VMM upgrade concurrency limit reached (max {})",
                    self.vmm_upgrade_max_concurrent
                ))
            })?;

        // 3. Acquire temporary per-VM cgroup headroom (1x guest RAM) so CH v1
        //    and CH v2 can coexist during sparse pre-copy without cgroup OOM.
        let extra_memory_bytes =
            u64::from(precheck.resources.memory_mib).saturating_mul(1024 * 1024);
        let holder_lease_ms = timeout_ms
            .saturating_add(
                u64::try_from(OUTER_UPGRADE_TIMEOUT_SLACK.as_millis()).unwrap_or(35_000),
            )
            .min(codewire_metal_holder::protocol::MAX_VMM_UPGRADE_LEASE_MS);
        let mut holder_lease_acquired = false;
        let mut direct_cgroup_boosted: Option<CgroupHandle> = None;

        if let Some(holder) = self.holder.as_ref() {
            holder
                .upgrade_vmm_async(codewire_metal_holder::protocol::UpgradeVmmRequest {
                    vm_id: precheck.holder_vm_id.clone(),
                    action: codewire_metal_holder::protocol::UpgradeVmmPhase::Begin {
                        extra_memory_bytes,
                        timeout_ms: holder_lease_ms,
                        target_runtime_artifact_sha256: None,
                    },
                })
                .await?;
            holder_lease_acquired = true;
        } else {
            let boosted_resources = VmResources {
                vcpus: precheck.resources.vcpus,
                memory_mib: precheck
                    .resources
                    .memory_mib
                    .saturating_mul(2)
                    .min(1_048_576),
                disk_gib: precheck.resources.disk_gib,
            };
            let boosted = self.cgroups.update(&precheck.cgroup, boosted_resources)?;
            direct_cgroup_boosted = Some(boosted);
        }

        // 4. Execute bounded in-place VMM upgrade via VmmBackend.
        let spec = VmmUpgradeSpec {
            vmm_backend: precheck.vmm_backend,
            target_vmm_binary,
            target_vmm_sha256: target_vmm_sha256.clone(),
            timeout: Duration::from_millis(timeout_ms),
        };
        let outer_timeout =
            Duration::from_millis(timeout_ms).saturating_add(OUTER_UPGRADE_TIMEOUT_SLACK);
        let upgrade_result = tokio::time::timeout(
            outer_timeout,
            self.vmm.upgrade_vmm(vm_id, &precheck.handle, &spec),
        )
        .await;

        let outcome = match upgrade_result {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(err)) => {
                self.rollback_upgrade_headroom(
                    vm_id,
                    &precheck.holder_vm_id,
                    holder_lease_acquired,
                    direct_cgroup_boosted.as_ref(),
                    precheck.resources,
                )
                .await;
                return Err(err);
            }
            Err(_) => {
                self.rollback_upgrade_headroom(
                    vm_id,
                    &precheck.holder_vm_id,
                    holder_lease_acquired,
                    direct_cgroup_boosted.as_ref(),
                    precheck.resources,
                )
                .await;
                return Err(WorkerError::Vmm(format!(
                    "in-place VMM upgrade for VM {vm_id} timed out after {timeout_ms} ms (rolled back)"
                )));
            }
        };

        // 5. Commit holder upgrade lease / restore baseline cgroup memory
        //    limits without overwriting `HeldVm.runtime_artifact_sha256`
        //    (runtime-cache bundle digest).
        let mut holder_ch_start_ticks = None;
        if holder_lease_acquired && let Some(holder) = self.holder.as_ref() {
            match holder
                .upgrade_vmm_async(codewire_metal_holder::protocol::UpgradeVmmRequest {
                    vm_id: precheck.holder_vm_id.clone(),
                    action: codewire_metal_holder::protocol::UpgradeVmmPhase::Commit {
                        target_runtime_artifact_sha256: None,
                    },
                })
                .await
            {
                Ok(resp) => {
                    if resp.ch_pid == Some(outcome.new_pid) {
                        holder_ch_start_ticks = resp.ch_start_ticks;
                    } else {
                        tracing::warn!(
                            vm_id,
                            holder_vm_id = %precheck.holder_vm_id,
                            expected_ch_pid = outcome.new_pid,
                            observed_ch_pid = ?resp.ch_pid,
                            "holder UpgradeVmm Commit ch_pid did not match CH v2 PID; omitting ch_start_ticks"
                        );
                    }
                }
                Err(err) => {
                    tracing::warn!(
                        vm_id,
                        holder_vm_id = %precheck.holder_vm_id,
                        error = %err,
                        "holder UpgradeVmm Commit failed after CH v2 commit; issuing best-effort Rollback to restore cgroup limits"
                    );
                    let _ = holder
                        .upgrade_vmm_async(codewire_metal_holder::protocol::UpgradeVmmRequest {
                            vm_id: precheck.holder_vm_id.clone(),
                            action: codewire_metal_holder::protocol::UpgradeVmmPhase::Rollback,
                        })
                        .await;
                }
            }
        } else if let Some(boosted) = direct_cgroup_boosted.as_ref()
            && let Err(err) = self.cgroups.update(boosted, precheck.resources)
        {
            tracing::warn!(
                vm_id,
                error = %err,
                "failed to restore baseline cgroup memory limits after CH v2 commit"
            );
        }

        // 6. Update ManagedVm handle + start_ticks and persist ControlManifest.
        //    In split-Pod mode (`self.holder.is_some()`), NEVER fall back to
        //    worker-PID-ns `read_proc_start_ticks(outcome.new_pid)`.
        let new_ch_start_ticks = if self.holder.is_some() {
            holder_ch_start_ticks
        } else {
            crate::control_manifest::read_proc_start_ticks(outcome.new_pid)
        };
        let (record, manifest) = {
            let mut shard = self
                .shard_for(vm_id)
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let vm = match shard.get_mut(vm_id) {
                Some(ShardSlot::Ready(vm)) => vm,
                _ => return Err(WorkerError::NotFound(vm_id.to_owned())),
            };
            vm.vmm = Some(VmmHandle {
                pid: outcome.new_pid,
                api_socket: outcome.api_socket.clone(),
            });
            vm.ch_start_ticks = new_ch_start_ticks;
            let manifest = self.snapshot_control_manifest(vm);
            (vm.record.clone(), manifest)
        };
        self.persist_control_manifest(&manifest);

        if let Some(post_commit_error) = outcome.post_commit_error {
            return Err(WorkerError::Vmm(post_commit_error));
        }

        Ok(UpgradeVmmResponse {
            vm_id: vm_id.to_owned(),
            old_pid: outcome.old_pid,
            new_pid: outcome.new_pid,
            transfer_ms: outcome.transfer_ms,
            cutover_ms: outcome.cutover_ms,
            network_reattach_ms: outcome.network_reattach_ms,
            total_ms: outcome.total_ms,
            network_worker_respawned: outcome.network_worker_respawned,
            vmm_sha256: outcome.vmm_sha256,
            record,
        })
    }

    async fn rollback_upgrade_headroom(
        &self,
        vm_id: &str,
        holder_vm_id: &str,
        holder_lease_acquired: bool,
        direct_cgroup_boosted: Option<&CgroupHandle>,
        baseline_resources: VmResources,
    ) {
        if holder_lease_acquired && let Some(holder) = self.holder.as_ref() {
            if let Err(err) = holder
                .upgrade_vmm_async(codewire_metal_holder::protocol::UpgradeVmmRequest {
                    vm_id: holder_vm_id.to_owned(),
                    action: codewire_metal_holder::protocol::UpgradeVmmPhase::Rollback,
                })
                .await
            {
                tracing::warn!(
                    vm_id,
                    holder_vm_id,
                    error = %err,
                    "holder UpgradeVmm Rollback failed; holder lease timer will restore baseline limits"
                );
            }
        } else if let Some(boosted) = direct_cgroup_boosted
            && let Err(err) = self.cgroups.update(boosted, baseline_resources)
        {
            tracing::warn!(
                vm_id,
                error = %err,
                "failed to restore baseline cgroup memory limits during upgrade rollback"
            );
        }
    }
}

#[cfg(all(test, target_os = "linux", feature = "hosted-guest"))]
mod tests {
    use std::os::unix::fs::MetadataExt as _;
    use std::thread;

    use codewire_metal_holder::peer_auth::PeerAuthPolicy;
    use codewire_metal_holder::protocol::{ProcessSpec, SpawnVmRequest, VmRole};
    use codewire_metal_holder::server::linux::{HolderConfig, HolderServer};

    use super::*;
    use crate::holder_client::{HolderBridge, HolderVmMetadata};
    use crate::hosted_guest::counters_tests::test_hosted_backend;
    use crate::vmm::{AdoptedVmmRegistration, VmmBackend as _};

    #[tokio::test]
    async fn adopted_hosted_vm_rebuilds_live_bridge_and_handles_upgrade_and_partial_commit() {
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("holder.sock");
        let uid = fs::metadata(dir.path()).unwrap().uid();
        let mut server = HolderServer::bind(HolderConfig {
            socket_path: sock_path.clone(),
            cgroup_root: None,
            peer_auth: PeerAuthPolicy::for_uid(uid),
        })
        .expect("bind test HolderServer");
        let shutdown = server.shutdown_handle().expect("shutdown handle");
        let server_thread = thread::spawn(move || {
            let _ = server.run();
        });
        let holder = Arc::new(HolderBridge::connect(sock_path).expect("connect HolderBridge"));

        let vm_id = "vm-adopted-upgrade-1";
        let api_sock = dir.path().join("api.sock");
        let vsock_sock = dir.path().join("vsock.sock");
        let new_vsock_sock = dir.path().join("vsock-v2.sock");
        let sha = "c".repeat(64);
        let reply1 =
            serde_json::to_string(&crate::hosted_guest::HostedSupervisorReply::VmmUpgraded {
                old_pid: 4100,
                new_pid: 4200,
                api_socket: api_sock.clone(),
                vsock_socket: vsock_sock.clone(),
                transfer_ms: 12,
                cutover_ms: 3,
                network_reattach_ms: 4,
                total_ms: 19,
                network_worker_respawned: true,
                vmm_sha256: Some(sha.clone()),
            })
            .unwrap();
        let reply2 = serde_json::to_string(
            &crate::hosted_guest::HostedSupervisorReply::VmmUpgradePartialCommit {
                new_pid: 4300,
                api_socket: api_sock.clone(),
                vsock_socket: new_vsock_sock.clone(),
                vmm_sha256: Some(sha.clone()),
                message: "network reattach failed after commit".to_owned(),
            },
        )
        .unwrap();
        // Mock surviving supervisor: first command succeeds (`vmm_upgraded`),
        // second command returns `vmm_upgrade_partial_commit` (CH v2 committed,
        // post-commit network reattach failed).
        let script = format!(
            "read line1; printf '%s\\n' '{reply1}'; read line2; printf '%s\\n' '{reply2}'; sleep 5",
        );
        let spawned = holder
            .spawn_vm_async(SpawnVmRequest {
                vm_id: vm_id.to_owned(),
                role: VmRole::Workload,
                supervisor: ProcessSpec {
                    program: PathBuf::from("/bin/sh"),
                    args: vec!["-c".to_owned(), script],
                    env: Vec::new(),
                    working_dir: dir.path().to_path_buf(),
                    uid: None,
                    gid: None,
                },
                launcher: None,
                cgroup_limits: None,
                direct_udp_port: None,
                vsock_api_socket_path: None,
                capture_stdio: true,
                pipe_stdin: true,
                launcher_fd_env_var: None,
                launcher_isolate_netns: false,
                runtime_artifact_sha256: Some("1".repeat(64)),
                image_disk_build_id: None,
            })
            .await
            .expect("spawn mock supervisor via holder");

        let reattached = holder
            .reattach_fds_async(vm_id.to_owned())
            .await
            .expect("reattach supervisor FDs");
        assert!(reattached.supervisor_stdin.is_some());
        assert!(reattached.supervisor_stdout.is_some());

        let backend = test_hosted_backend(dir.path());
        // Register ONLY as an adopted VM (never in `self.vms`).
        backend.register_adopted_vm(
            vm_id,
            AdoptedVmmRegistration {
                metadata: HolderVmMetadata {
                    holder_vm_id: None,
                    holder_vm_token: spawned.holder_vm_token,
                    supervisor_pid: spawned.supervisor_pid,
                    supervisor_start_ticks: spawned.supervisor_start_ticks,
                    launcher_pid: None,
                    launcher_start_ticks: None,
                    cgroup_path: spawned.cgroup_path,
                },
                vmm_pid: 4100,
                vsock_socket: vsock_sock.clone(),
                owner_uid: 200_050,
                engine_root: None,
                supervisor_stdin: reattached.supervisor_stdin,
                supervisor_stdout: reattached.supervisor_stdout,
            },
        );

        let spec = VmmUpgradeSpec {
            vmm_backend: VmVmmBackend::CloudHypervisor,
            target_vmm_binary: dir.path().join("runtime/artifacts/cloud-hypervisor"),
            target_vmm_sha256: sha.clone(),
            timeout: Duration::from_secs(10),
        };
        let outcome = backend
            .upgrade_vmm(
                vm_id,
                &VmmHandle {
                    pid: 4100,
                    api_socket: api_sock.clone(),
                },
                &spec,
            )
            .await
            .expect("adopted VM with reattached stdin/stdout must execute upgrade_vmm");
        assert_eq!(outcome.old_pid, 4100);
        assert_eq!(outcome.new_pid, 4200);
        assert_eq!(outcome.vmm_sha256.as_deref(), Some(sha.as_str()));
        assert!(outcome.post_commit_error.is_none());

        // Second upgrade returns PartialCommit: adopted_vms vsock_socket must
        // still update to the committed CH v2 socket while carrying the error.
        let partial = backend
            .upgrade_vmm(
                vm_id,
                &VmmHandle {
                    pid: 4200,
                    api_socket: api_sock.clone(),
                },
                &spec,
            )
            .await
            .expect("partial commit returns outcome carrying post_commit_error");
        assert_eq!(partial.new_pid, 4300);
        assert_eq!(
            partial.post_commit_error.as_deref(),
            Some("network reattach failed after commit")
        );
        let (_, updated_vsock, _) = backend
            .vsock_socket(vm_id)
            .expect("adopted VM vsock_socket retained");
        assert_eq!(updated_vsock, new_vsock_sock);

        let _ = holder.teardown_vm_async(vm_id.to_owned(), Some(0)).await;
        let _ = shutdown.trigger();
        let _ = server_thread.join();
    }
}
