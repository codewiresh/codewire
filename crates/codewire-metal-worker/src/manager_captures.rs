//! Native disk/memory snapshot, checkpoint, and live-fork capture lifecycle
//! for [`MetalVmManager`] (#8549).
//!
//! Captures live under `snapshot_root/{capture_name}/` with a persisted
//! `capture-meta.json` record and use `FICLONE` reflink CoW (falling back to
//! regular copy when the filesystem does not support reflinks) to snapshot and
//! restore `disks/state.raw` plus optional Cloud Hypervisor live-checkpoint
//! artifacts (`runtime/snapshot-checkpoint/` and `checkpoints/snapshot/`).
//!
//! Fail-closed invariants:
//! - Confidential SEV-SNP VMs are never capturable or restorable from captures.
//! - Clearing (`cw __snapshot-clear --standard-vm` or `--standard-vm-live-checkpoint`)
//!   must exit 0 before a raw capture can be promoted to `kept`.
//! - Restoring a capture verifies `stage == Kept` and `organization_id` match
//!   strictly before staging any bytes into a new VM's volume root.

use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, PoisonError};

use tokio::process::Command;
use uuid::Uuid;

use crate::credentials::chown_if_root;
use crate::error::WorkerError;
use crate::manager::{ManagedVm, MetalVmManager, PreparedVmLaunch, ProvisioningGuard, ShardSlot};
use crate::types::{
    CaptureClearingState, CaptureRecord, CaptureStageKind, CaptureVolumeMode, ClearCaptureRequest,
    CreateCaptureRequest, CreateVmRequest, LaunchMode, VmPhase, VmRecord, validate_vm_id,
};
use crate::uffd_snapshot::{
    MEMORY_RANGES_FILENAME, index_sparse_memory_file, write_sealed_manifest,
};

const CAPTURE_META_FILENAME: &str = "capture-meta.json";
const CHECKPOINT_VM_ID: &str = "5ead0001-0000-4000-8000-000000000001";

/// Pluggable clearing function used by tests to exercise clearing success and
/// fail-closed failure without requiring a real `cw` binary and ext4 image.
pub type CaptureClearer =
    dyn Fn(&Path, CaptureVolumeMode) -> Result<Option<String>, String> + Send + Sync;

/// Copy a regular file (refusing symlinks on the source), using Linux `FICLONE`
/// CoW reflink when supported by the underlying filesystem and falling back to
/// an extent-preserving sparse copy.
pub(crate) fn copy_regular_reflink_or_copy(src: &Path, dst: &Path, mode: u32) -> io::Result<u64> {
    crate::disk_io::copy_regular_reflink_or_sparse(src, dst, mode, true).map(|(len, _)| len)
}

/// Like [`copy_regular_reflink_or_copy`], but skips per-file `sync_all()` for
/// ephemeral per-VM restore staging and already-sealed checkpoint reflinks.
pub(crate) fn copy_regular_reflink_or_copy_unsynced(
    src: &Path,
    dst: &Path,
    mode: u32,
) -> io::Result<u64> {
    crate::disk_io::copy_regular_reflink_or_sparse(src, dst, mode, false).map(|(len, _)| len)
}

/// Recursively copy a regular directory tree (refusing symlinks and special
/// files) using `copy_regular_reflink_or_sparse`, setting `file_mode` on each
/// copied regular file and `0o700` on each created directory.
fn copy_dir_tree_no_symlinks_with_mode_and_sync(
    src: &Path,
    dst: &Path,
    file_mode: u32,
    sync: bool,
) -> io::Result<()> {
    let meta = fs::symlink_metadata(src)?;
    if !meta.file_type().is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing non-directory {}", src.display()),
        ));
    }
    fs::create_dir_all(dst)?;
    fs::set_permissions(dst, fs::Permissions::from_mode(0o700))?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let path = entry.path();
        let entry_meta = fs::symlink_metadata(&path)?;
        let target = dst.join(entry.file_name());
        if entry_meta.file_type().is_dir() {
            copy_dir_tree_no_symlinks_with_mode_and_sync(&path, &target, file_mode, sync)?;
        } else if entry_meta.file_type().is_file() {
            if sync {
                copy_regular_reflink_or_copy(&path, &target, file_mode)?;
            } else {
                copy_regular_reflink_or_copy_unsynced(&path, &target, file_mode)?;
            }
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("refusing non-regular entry {}", path.display()),
            ));
        }
    }
    Ok(())
}

/// Recursively copy a regular directory tree without per-file `fsync()` for
/// ephemeral staging and already-synced CoW reflinks.
fn copy_dir_tree_no_symlinks_unsynced(src: &Path, dst: &Path) -> io::Result<()> {
    copy_dir_tree_no_symlinks_with_mode_and_sync(src, dst, 0o600, false)
}

/// Create each directory component of `rel` beneath `base` with `0o700`
/// permissions so `PrivateRoot::open` admits the staged tree.
///
/// Rejects symlinks fail-closed and skips redundant `chmod(2)` when an existing
/// directory is already `0o700` so callers running without `CAP_FOWNER` never
/// fail with `EPERM` on a directory already owned by a per-VM UID.
fn create_private_dir_chain(base: &Path, rel: &Path) -> io::Result<PathBuf> {
    let mut cur = base.to_path_buf();
    for component in rel.components() {
        cur.push(component);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("refusing non-directory {}", cur.display()),
                    ));
                }
                if (meta.permissions().mode() & 0o7777) != 0o700 {
                    fs::set_permissions(&cur, fs::Permissions::from_mode(0o700))?;
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                fs::create_dir(&cur)?;
                fs::set_permissions(&cur, fs::Permissions::from_mode(0o700))?;
            }
            Err(err) => return Err(err),
        }
    }
    Ok(cur)
}

/// Stage a live-checkpoint directory (`config.json`, `state.json`,
/// `memory-ranges`, plus optional metadata) into a per-VM `checkpoints/snapshot`
/// directory.
///
/// For standard (non-confidential) VMs, a sealed root-owned `0o444`
/// `memory-ranges` file verified via `O_NOFOLLOW` is hardlinked directly so
/// concurrent `MAP_PRIVATE` CoW restores share host page-cache pages with zero
/// copy, zero reflink, and zero fsync. Confidential VMs, non-`0o444` files, and
/// cross-device fallbacks copy into a private per-VM `0o400` inode. Small
/// per-VM metadata files (`config.json`, `state.json`) are always copied to
/// private `0o400` inodes.
fn stage_checkpoint_dir_for_restore(
    src: &Path,
    dst: &Path,
    allow_shared_ro_hardlink: bool,
) -> io::Result<&'static str> {
    let meta = fs::symlink_metadata(src)?;
    if !meta.file_type().is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing non-directory {}", src.display()),
        ));
    }
    fs::create_dir_all(dst)?;
    fs::set_permissions(dst, fs::Permissions::from_mode(0o700))?;
    let mut memory_mode = "none";
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let path = entry.path();
        let entry_meta = fs::symlink_metadata(&path)?;
        let file_name = entry.file_name();
        let target = dst.join(&file_name);
        if entry_meta.file_type().is_dir() {
            copy_dir_tree_no_symlinks_with_mode_and_sync(&path, &target, 0o400, false)?;
        } else if entry_meta.file_type().is_file() {
            if file_name == MEMORY_RANGES_FILENAME {
                if allow_shared_ro_hardlink
                    && crate::fs_guard::is_sealed_shared_ro_file_no_follow(&path)
                    && fs::hard_link(&path, &target).is_ok()
                {
                    memory_mode = "hardlink";
                    continue;
                }
                let (_, mode) =
                    crate::disk_io::copy_regular_reflink_or_sparse(&path, &target, 0o400, false)?;
                memory_mode = mode.as_str();
            } else {
                copy_regular_reflink_or_copy_unsynced(&path, &target, 0o400)?;
            }
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("refusing non-regular entry {}", path.display()),
            ));
        }
    }
    Ok(memory_mode)
}

fn chown_tree_if_root(path: &Path, uid: u32, gid: u32) -> Result<(), WorkerError> {
    let meta = fs::symlink_metadata(path).map_err(WorkerError::Io)?;
    if meta.file_type().is_dir() {
        for entry in fs::read_dir(path).map_err(WorkerError::Io)? {
            let entry = entry.map_err(WorkerError::Io)?;
            chown_tree_if_root(&entry.path(), uid, gid)?;
        }
    } else if meta.file_type().is_file()
        && crate::fs_guard::is_sealed_shared_ro_file_no_follow(path)
    {
        return Ok(());
    }
    chown_if_root(path, uid, gid)
}

fn seal_capture_dir_readonly(dir: &Path) -> Result<(), WorkerError> {
    #[cfg(target_os = "linux")]
    {
        crate::fs_guard::seal_dir_tree_fd_with_shared_ro_files(
            dir,
            Some((0, 0)),
            0o700,
            0o400,
            &[MEMORY_RANGES_FILENAME],
            true,
            None,
        )?;
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        fn seal_rec(path: &Path) -> Result<(), WorkerError> {
            let meta = fs::symlink_metadata(path).map_err(WorkerError::Io)?;
            if meta.file_type().is_dir() {
                for entry in fs::read_dir(path).map_err(WorkerError::Io)? {
                    let entry = entry.map_err(WorkerError::Io)?;
                    seal_rec(&entry.path())?;
                }
                chown_if_root(path, 0, 0)?;
                fs::set_permissions(path, fs::Permissions::from_mode(0o700))
                    .map_err(WorkerError::Io)?;
            } else if meta.file_type().is_file() {
                let mode = if path
                    .file_name()
                    .is_some_and(|n| n == MEMORY_RANGES_FILENAME)
                {
                    0o444
                } else {
                    0o400
                };
                chown_if_root(path, 0, 0)?;
                fs::set_permissions(path, fs::Permissions::from_mode(mode))
                    .map_err(WorkerError::Io)?;
            } else {
                return Err(WorkerError::Vmm(format!(
                    "refusing non-regular entry {}",
                    path.display()
                )));
            }
            Ok(())
        }
        seal_rec(dir)
    }
}

fn make_tree_writable(path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_dir() {
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
            if let Ok(entries) = fs::read_dir(path) {
                for entry in entries.flatten() {
                    make_tree_writable(&entry.path());
                }
            }
        } else if meta.file_type().is_file() {
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o644));
        }
    }
}

fn remove_capture_dir_if_exists(dir: &Path) -> Result<(), WorkerError> {
    if !dir.exists() {
        return Ok(());
    }
    // Atomically detach the capture directory from its live path before
    // recursive removal so background post-seal tasks (`spawn_index_capture_memory`)
    // targeting `dir` cannot race `fs::remove_dir_all` with `ENOTEMPTY`.
    let target = if let Some(parent) = dir.parent() {
        let detached = parent.join(format!(".deleting-{}", Uuid::new_v4()));
        match fs::rename(dir, &detached) {
            Ok(()) => detached,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(_) => dir.to_path_buf(),
        }
    } else {
        dir.to_path_buf()
    };
    for attempt in 0..5 {
        make_tree_writable(&target);
        match fs::remove_dir_all(&target) {
            Ok(()) => return Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::DirectoryNotEmpty && attempt < 4 => {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            Err(err) => return Err(WorkerError::Io(err)),
        }
    }
    Ok(())
}

fn read_capture_meta(dir: &Path) -> Result<CaptureRecord, WorkerError> {
    let meta_path = dir.join(CAPTURE_META_FILENAME);
    if !meta_path.is_file() {
        return Err(WorkerError::NotFound(format!(
            "capture metadata missing at {}",
            dir.display()
        )));
    }
    let bytes = fs::read(&meta_path).map_err(WorkerError::Io)?;
    serde_json::from_slice(&bytes)
        .map_err(|err| WorkerError::Vmm(format!("parse {}: {err}", meta_path.display())))
}

fn write_capture_meta(dir: &Path, record: &CaptureRecord) -> Result<(), WorkerError> {
    let tmp = dir.join(format!("{CAPTURE_META_FILENAME}.tmp"));
    let final_path = dir.join(CAPTURE_META_FILENAME);
    let bytes = serde_json::to_vec_pretty(record)
        .map_err(|err| WorkerError::Vmm(format!("serialize capture metadata: {err}")))?;
    fs::write(&tmp, bytes).map_err(WorkerError::Io)?;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o644)).map_err(WorkerError::Io)?;
    fs::rename(&tmp, &final_path).map_err(WorkerError::Io)?;
    Ok(())
}

fn capture_state_disk_rel_path() -> PathBuf {
    PathBuf::from("runtime")
        .join("vms")
        .join(CHECKPOINT_VM_ID)
        .join("disks")
        .join("state.raw")
}

fn engine_state_disk_rel_path() -> PathBuf {
    PathBuf::from("vms")
        .join(CHECKPOINT_VM_ID)
        .join("disks")
        .join("state.raw")
}

fn snapshot_checkpoint_rel_dir() -> PathBuf {
    PathBuf::from("runtime")
        .join("vms")
        .join(CHECKPOINT_VM_ID)
        .join("checkpoints")
        .join("snapshot")
}

fn engine_snapshot_checkpoint_rel_dir() -> PathBuf {
    PathBuf::from("vms")
        .join(CHECKPOINT_VM_ID)
        .join("checkpoints")
        .join("snapshot")
}

fn snapshot_record_rel_dir() -> PathBuf {
    PathBuf::from("runtime").join("snapshot-checkpoint")
}

fn engine_snapshot_record_rel_dir() -> PathBuf {
    PathBuf::from("snapshot-checkpoint")
}

fn find_source_state_disk(source_root: &Path) -> Option<PathBuf> {
    [
        source_root.join(engine_state_disk_rel_path()),
        source_root.join(capture_state_disk_rel_path()),
        source_root.join("disks").join("state.raw"),
        source_root.join("disk.raw"),
    ]
    .into_iter()
    .find(|candidate| candidate.exists())
}

fn find_capture_state_disk(capture_dir: &Path) -> Option<PathBuf> {
    [
        capture_dir.join(capture_state_disk_rel_path()),
        capture_dir.join("disks").join("state.raw"),
        capture_dir.join("disk.raw"),
    ]
    .into_iter()
    .find(|candidate| candidate.exists())
}

fn copy_vm_volume_into_capture(
    source_root: &Path,
    staging_dir: &Path,
    volume_mode: CaptureVolumeMode,
    fallback_disk_gib: u32,
) -> Result<(u64, Option<crate::disk_io::CloneMode>), WorkerError> {
    let mut size_bytes = 0u64;
    let mut clone_mode = None;

    // Stage into `runtime/vms/<POD_VM_ID>/disks/state.raw` so
    // `cw __snapshot-clear --standard-vm` and `--standard-vm-live-checkpoint`
    // operate on the exact layout they expect while reading from metal-v2's
    // `engine_root` (`vms/<POD_VM_ID>/disks/state.raw`).
    //
    // Skip per-file `fsync()` on the inline critical path: guest `Freeze`
    // already `syncfs()`ed `/state`, Cloud Hypervisor uses `O_DIRECT` on XFS,
    // `FICLONE` shares extents atomically in kernel VFS, and
    // `spawn_post_seal_durability_sync` flushes the sealed capture off-path.
    if let Some(src_disk) = find_source_state_disk(source_root) {
        let dst_rel = capture_state_disk_rel_path();
        if let Some(parent_rel) = dst_rel.parent() {
            create_private_dir_chain(staging_dir, parent_rel).map_err(WorkerError::Io)?;
        }
        let (len, mode) = crate::disk_io::copy_regular_reflink_or_sparse(
            &src_disk,
            &staging_dir.join(&dst_rel),
            0o600,
            false,
        )
        .map_err(WorkerError::Io)?;
        size_bytes = len;
        clone_mode = Some(mode);
    }

    if volume_mode == CaptureVolumeMode::StandardVmLiveCheckpoint {
        let record_src = [
            source_root.join(engine_snapshot_record_rel_dir()),
            source_root.join(snapshot_record_rel_dir()),
        ]
        .into_iter()
        .find(|candidate| candidate.is_dir());
        if let Some(record_src) = record_src {
            let record_dst_rel = snapshot_record_rel_dir();
            if let Some(parent_rel) = record_dst_rel.parent() {
                create_private_dir_chain(staging_dir, parent_rel).map_err(WorkerError::Io)?;
            }
            // Source checkpoint metadata was already written atomically by
            // `pod-runtime`; skip redundant per-file fsyncs during CoW staging.
            copy_dir_tree_no_symlinks_unsynced(&record_src, &staging_dir.join(&record_dst_rel))
                .map_err(WorkerError::Io)?;
        }
        let ckpt_src = [
            source_root.join(engine_snapshot_checkpoint_rel_dir()),
            source_root.join(snapshot_checkpoint_rel_dir()),
        ]
        .into_iter()
        .find(|candidate| candidate.is_dir());
        if let Some(ckpt_src) = ckpt_src {
            let ckpt_dst_rel = snapshot_checkpoint_rel_dir();
            if let Some(parent_rel) = ckpt_dst_rel.parent() {
                create_private_dir_chain(staging_dir, parent_rel).map_err(WorkerError::Io)?;
            }
            copy_dir_tree_no_symlinks_unsynced(&ckpt_src, &staging_dir.join(&ckpt_dst_rel))
                .map_err(WorkerError::Io)?;
        }
    }

    if size_bytes == 0 {
        size_bytes = u64::from(fallback_disk_gib.max(1)) * (1 << 30);
    }
    Ok((size_bytes, clone_mode))
}

/// Flush sealed capture artifacts (`capture-meta.json`, `state.raw`, optional
/// `memory-ranges`, and parent `snapshot_root`) to local NVMe off the inline
/// `CreateSnapshot` critical path so durability completes asynchronously while
/// the source VM is already resuming.
fn spawn_post_seal_durability_sync(capture_dir: PathBuf, snapshot_root: PathBuf) {
    let run = move || {
        let sync_if_present = |path: PathBuf| {
            if let Ok(file) = fs::File::open(&path) {
                let _ = file.sync_all();
            }
        };
        sync_if_present(capture_dir.join(CAPTURE_META_FILENAME));
        if let Some(disk) = find_capture_state_disk(&capture_dir) {
            sync_if_present(disk);
        }
        sync_if_present(
            capture_dir
                .join(snapshot_checkpoint_rel_dir())
                .join(MEMORY_RANGES_FILENAME),
        );
        sync_if_present(capture_dir);
        sync_if_present(snapshot_root);
    };
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        drop(handle.spawn_blocking(run));
    } else {
        run();
    }
}

/// Schedule background UFFD sparse-memory chunk indexing so same-node local CoW
/// snapshot captures never block waiting for multi-GiB SHA-256 hashing. Cross-node
/// UFFD and R2 consumers still succeed immediately via lazy on-demand indexing in
/// `SparseSnapshotStore::resolve_entry` if they race this background task.
fn spawn_index_capture_memory(
    disk_snapshots: Arc<crate::uffd_snapshot::SparseSnapshotStore>,
    capture_dir: PathBuf,
    organization_id: String,
    capture_name: String,
) {
    let mem_path = capture_dir
        .join(snapshot_checkpoint_rel_dir())
        .join(MEMORY_RANGES_FILENAME);
    if !fs::symlink_metadata(&mem_path).is_ok_and(|meta| meta.file_type().is_file()) {
        return;
    }
    let run = move || {
        if let Ok(manifest) = index_sparse_memory_file(
            &mem_path,
            &organization_id,
            &capture_name,
            disk_snapshots.chunk_size_bytes(),
        ) {
            // Best-effort seal + register; lazy on-demand indexing covers any race.
            let _ = write_sealed_manifest(&capture_dir, &manifest);
            let _ = disk_snapshots.register_indexed(manifest, mem_path);
        }
    };
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        drop(handle.spawn_blocking(run));
    } else {
        run();
    }
}

impl MetalVmManager {
    /// Override the capture clearing implementation (for unit tests).
    pub fn with_capture_clearer(mut self, clearer: Arc<CaptureClearer>) -> Self {
        self.capture_clearer = Some(clearer);
        self
    }

    /// Create a raw or direct-kept capture (`cw-snap-*`, `cw-ckpt-*`,
    /// `cw-fork-*`) from a metal-v2 VM's persistent volume.
    #[tracing::instrument(
        level = "info",
        skip(self, req),
        fields(
            capture_name = %req.capture_name,
            source_vm_id = %req.source_vm_id,
            stage = ?req.stage,
            volume_mode = ?req.volume_mode,
        )
    )]
    #[tracing::instrument(
        name = "metal_worker.create_capture",
        level = "debug",
        skip_all,
        fields(
            capture_name = %req.capture_name,
            source_vm_id = %req.source_vm_id,
            stage = ?req.stage,
        )
    )]
    pub async fn create_capture(
        &self,
        req: CreateCaptureRequest,
    ) -> Result<CaptureRecord, WorkerError> {
        let t_total = std::time::Instant::now();
        validate_vm_id(&req.capture_name).map_err(WorkerError::InvalidRequest)?;
        validate_vm_id(&req.source_vm_id).map_err(WorkerError::InvalidRequest)?;

        let target_dir = self.config.snapshot_root.join(&req.capture_name);
        if target_dir.join(CAPTURE_META_FILENAME).is_file() {
            let mut existing = read_capture_meta(&target_dir)?;
            if existing.organization_id != req.organization_id {
                return Err(WorkerError::EpochFencingViolation(format!(
                    "cross-tenant capture access denied for {}",
                    req.capture_name
                )));
            }
            existing.already_exists = true;
            return Ok(existing);
        }

        let (vm_state_dir, disk_gib, organization_id, vm_phase) = {
            let shard = self
                .shard_for(&req.source_vm_id)
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let vm = match shard.get(&req.source_vm_id) {
                Some(ShardSlot::Ready(vm)) => vm,
                _ => return Err(WorkerError::NotFound(req.source_vm_id.clone())),
            };
            if vm.record.confidential {
                return Err(WorkerError::InvalidRequest(
                    "capture is forbidden for confidential SEV-SNP VMs".into(),
                ));
            }
            if vm.record.organization_id != req.organization_id {
                return Err(WorkerError::EpochFencingViolation(format!(
                    "cross-tenant capture denied for VM {}",
                    req.source_vm_id
                )));
            }
            if matches!(vm.record.phase, VmPhase::Terminated | VmPhase::Creating) {
                return Err(WorkerError::InvalidStateTransition {
                    from: vm.record.phase.as_str(),
                    action: "capture",
                });
            }
            if self.is_upgrading_vmm(&req.source_vm_id) {
                return Err(WorkerError::InvalidStateTransition {
                    from: "upgrading_vmm",
                    action: "capture",
                });
            }
            (
                vm.vm_state_dir.clone(),
                vm.record.resources.disk_gib,
                vm.record.organization_id.clone(),
                vm.record.phase,
            )
        };

        if vm_phase == VmPhase::Running
            && req.volume_mode != CaptureVolumeMode::StandardVmLiveCheckpoint
            && let Err(err) = self
                .vmm
                .trim_guest_filesystems(
                    &req.source_vm_id,
                    crate::manager::GUEST_PRE_CAPTURE_TRIM_BUDGET,
                )
                .await
        {
            tracing::debug!(
                vm_id = %req.source_vm_id,
                capture_name = %req.capture_name,
                error = %err,
                "best-effort pre-capture guest fstrim skipped or failed; continuing capture"
            );
        }

        let require_tracked_state_disk =
            self.vmm.requires_existing_artifact_paths() && !self.vmm.uses_host_disk_artifact();
        let source_root = match self.vmm.vm_volume_root(&req.source_vm_id) {
            Some(root) => root,
            None if require_tracked_state_disk => {
                return Err(WorkerError::Vmm(format!(
                    "missing tracked VM volume root for {} during capture {}",
                    req.source_vm_id, req.capture_name
                )));
            }
            None => vm_state_dir,
        };

        let t_dm_thin = std::time::Instant::now();
        let dm_thin_snapshot = if let Some(pool) = &self.dm_thin
            && let Ok(src_lv) = crate::dm_thin::vm_lv_name(&req.source_vm_id)
            && pool.lv_exists(&src_lv)?
        {
            let readonly = req.stage == CaptureStageKind::Kept;
            pool.snapshot_vm(&req.source_vm_id, &req.capture_name, readonly)?;
            true
        } else {
            false
        };
        let dm_thin_ms = t_dm_thin.elapsed().as_millis();

        let snapshot_root = self.config.snapshot_root.clone();
        let node_name = self.config.node_name.clone();
        let capture_name = req.capture_name.clone();
        let source_vm_id = req.source_vm_id.clone();
        let org_id_for_stage = organization_id.clone();
        let stage = req.stage;
        let volume_mode = req.volume_mode;
        let target_dir_for_stage = target_dir.clone();
        let require_file_state_disk = require_tracked_state_disk && !dm_thin_snapshot;

        struct StagedCapture {
            record: CaptureRecord,
            clone_mode: Option<crate::disk_io::CloneMode>,
            copy_ms: u128,
            meta_ms: u128,
            seal_ms: u128,
            rename_ms: u128,
        }

        // Offload filesystem staging (`FICLONE`, metadata write, fd-based
        // read-only sealing, and atomic rename) onto the blocking pool so it
        // never stalls Tokio worker threads handling concurrent RPCs.
        let stage_res =
            tokio::task::spawn_blocking(move || -> Result<StagedCapture, WorkerError> {
                crate::manager::ensure_snapshot_root_permissions(&snapshot_root)?;
                let staging_dir =
                    snapshot_root.join(format!(".staging-{capture_name}-{}", Uuid::new_v4()));
                fs::create_dir_all(&staging_dir).map_err(WorkerError::Io)?;
                chown_if_root(&staging_dir, 0, 0)?;
                fs::set_permissions(&staging_dir, fs::Permissions::from_mode(0o700))
                    .map_err(WorkerError::Io)?;

                let t_copy = std::time::Instant::now();
                let (size_bytes, clone_mode) = match copy_vm_volume_into_capture(
                    &source_root,
                    &staging_dir,
                    volume_mode,
                    disk_gib,
                ) {
                    Ok(res) => res,
                    Err(err) => {
                        let _ = remove_capture_dir_if_exists(&staging_dir);
                        return Err(err);
                    }
                };
                if require_file_state_disk && clone_mode.is_none() {
                    let _ = remove_capture_dir_if_exists(&staging_dir);
                    return Err(WorkerError::Vmm(format!(
                        "missing source state disk under {} for capture {}",
                        source_root.display(),
                        capture_name
                    )));
                }
                let copy_ms = t_copy.elapsed().as_millis();

                let t_meta = std::time::Instant::now();
                let record = CaptureRecord {
                    capture_name: capture_name.clone(),
                    source_vm_id,
                    organization_id: org_id_for_stage,
                    node_name,
                    stage,
                    volume_mode,
                    size_bytes,
                    clearing_state: CaptureClearingState::NotStarted,
                    already_exists: false,
                    dm_thin_snapshot,
                };
                if let Err(err) = write_capture_meta(&staging_dir, &record) {
                    let _ = remove_capture_dir_if_exists(&staging_dir);
                    return Err(err);
                }
                let meta_ms = t_meta.elapsed().as_millis();

                let t_seal = std::time::Instant::now();
                if stage == CaptureStageKind::Kept
                    && let Err(err) = seal_capture_dir_readonly(&staging_dir)
                {
                    let _ = remove_capture_dir_if_exists(&staging_dir);
                    return Err(err);
                }
                let seal_ms = t_seal.elapsed().as_millis();

                let t_rename = std::time::Instant::now();
                if let Err(err) = fs::rename(&staging_dir, &target_dir_for_stage) {
                    let _ = remove_capture_dir_if_exists(&staging_dir);
                    if target_dir_for_stage.join(CAPTURE_META_FILENAME).is_file() {
                        let mut existing = read_capture_meta(&target_dir_for_stage)?;
                        existing.already_exists = true;
                        return Ok(StagedCapture {
                            record: existing,
                            clone_mode,
                            copy_ms,
                            meta_ms,
                            seal_ms,
                            rename_ms: t_rename.elapsed().as_millis(),
                        });
                    }
                    return Err(WorkerError::Io(err));
                }
                let rename_ms = t_rename.elapsed().as_millis();
                Ok(StagedCapture {
                    record,
                    clone_mode,
                    copy_ms,
                    meta_ms,
                    seal_ms,
                    rename_ms,
                })
            })
            .await
            .map_err(|err| WorkerError::Vmm(format!("capture staging task failed: {err}")))?;

        let StagedCapture {
            record,
            clone_mode,
            copy_ms,
            meta_ms,
            seal_ms,
            rename_ms,
        } = match stage_res {
            Ok(res) => res,
            Err(err) => {
                if dm_thin_snapshot && let Some(pool) = &self.dm_thin {
                    // Best-effort rollback of the freshly created thin snapshot LV.
                    let _ = pool.remove_snapshot(&req.capture_name);
                }
                return Err(err);
            }
        };

        if !record.already_exists {
            spawn_post_seal_durability_sync(target_dir.clone(), self.config.snapshot_root.clone());
        }

        if req.stage == CaptureStageKind::Kept && !record.already_exists {
            spawn_index_capture_memory(
                Arc::clone(&self.disk_snapshots),
                target_dir,
                organization_id,
                req.capture_name.clone(),
            );
        }

        tracing::info!(
            capture_name = %req.capture_name,
            stage = ?req.stage,
            volume_mode = ?req.volume_mode,
            clone_mode = clone_mode.map(crate::disk_io::CloneMode::as_str).unwrap_or("none"),
            dm_thin_snapshot,
            already_exists = record.already_exists,
            dm_thin_ms = dm_thin_ms as u64,
            copy_ms = copy_ms as u64,
            meta_ms = meta_ms as u64,
            seal_ms = seal_ms as u64,
            rename_ms = rename_ms as u64,
            total_ms = t_total.elapsed().as_millis() as u64,
            "metal-v2 capture created"
        );

        Ok(record)
    }

    /// Inspect metadata for a worker-hosted capture (`cw-snap-*`, `*-raw`, `*-clear`).
    pub fn get_capture(&self, capture_name: &str) -> Result<CaptureRecord, WorkerError> {
        validate_vm_id(capture_name).map_err(WorkerError::InvalidRequest)?;
        let dir = self.config.snapshot_root.join(capture_name);
        read_capture_meta(&dir)
    }

    /// Clone `{kept_name}-raw` into `{kept_name}-clear` and run fail-closed
    /// credential clearing (`cw __snapshot-clear`) in the background.
    pub fn start_capture_clearing(
        &self,
        kept_name: &str,
        req: ClearCaptureRequest,
    ) -> Result<CaptureRecord, WorkerError> {
        validate_vm_id(kept_name).map_err(WorkerError::InvalidRequest)?;
        let raw_name = format!("{kept_name}-raw");
        let clear_name = format!("{kept_name}-clear");
        let raw_dir = self.config.snapshot_root.join(&raw_name);
        let clear_dir = self.config.snapshot_root.join(&clear_name);

        if clear_dir.join(CAPTURE_META_FILENAME).is_file() {
            return read_capture_meta(&clear_dir);
        }
        let raw_meta = read_capture_meta(&raw_dir)?;

        let staging_dir = self
            .config
            .snapshot_root
            .join(format!(".staging-{clear_name}-{}", Uuid::new_v4()));
        // Skip per-file `fsync()` on the ephemeral clearing clone; durability
        // runs asynchronously when the cleared capture is promoted to `Kept`.
        if let Err(err) = copy_dir_tree_no_symlinks_unsynced(&raw_dir, &staging_dir) {
            let _ = remove_capture_dir_if_exists(&staging_dir);
            return Err(WorkerError::Io(err));
        }

        let dm_thin_snapshot = if raw_meta.dm_thin_snapshot
            && let Some(pool) = &self.dm_thin
        {
            let src_lv = crate::dm_thin::snapshot_lv_name(&raw_name)?;
            let dst_lv = crate::dm_thin::snapshot_lv_name(&clear_name)?;
            if !pool.lv_exists(&dst_lv)? {
                pool.clone_thin_snapshot(&src_lv, &dst_lv, false)?;
            }
            true
        } else {
            false
        };

        let clear_record = CaptureRecord {
            capture_name: clear_name.clone(),
            source_vm_id: raw_meta.source_vm_id,
            organization_id: raw_meta.organization_id,
            node_name: self.config.node_name.clone(),
            stage: CaptureStageKind::Clearing,
            volume_mode: req.volume_mode,
            size_bytes: raw_meta.size_bytes,
            clearing_state: CaptureClearingState::Pending,
            already_exists: false,
            dm_thin_snapshot,
        };
        if let Err(err) = write_capture_meta(&staging_dir, &clear_record) {
            let _ = remove_capture_dir_if_exists(&staging_dir);
            if dm_thin_snapshot && let Some(pool) = &self.dm_thin {
                // Best-effort rollback of the clearing thin snapshot LV.
                let _ = pool.remove_snapshot(&clear_name);
            }
            return Err(err);
        }
        if let Err(err) = fs::rename(&staging_dir, &clear_dir) {
            let _ = remove_capture_dir_if_exists(&staging_dir);
            if clear_dir.join(CAPTURE_META_FILENAME).is_file() {
                return read_capture_meta(&clear_dir);
            }
            if dm_thin_snapshot && let Some(pool) = &self.dm_thin {
                // Best-effort rollback of the clearing thin snapshot LV.
                let _ = pool.remove_snapshot(&clear_name);
            }
            return Err(WorkerError::Io(err));
        }

        let clearer = self.capture_clearer.clone();
        let clearing_binary = self.vmm.clearing_binary();
        let clear_dir_bg = clear_dir.clone();
        let volume_mode = req.volume_mode;
        let handle = tokio::spawn(async move {
            let outcome =
                run_clearing_job(&clear_dir_bg, volume_mode, clearer, clearing_binary).await;
            if let Ok(mut meta) = read_capture_meta(&clear_dir_bg) {
                meta.clearing_state = match outcome {
                    Ok(report) => CaptureClearingState::Succeeded { report },
                    Err(error) => CaptureClearingState::Failed { error: Some(error) },
                };
                let _ = write_capture_meta(&clear_dir_bg, &meta);
            }
        });
        self.clearing_tasks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(kept_name.to_owned(), handle);

        Ok(clear_record)
    }

    /// Wait for or cancel any in-flight clearing task for `kept_name`.
    pub async fn stop_capture_clearing(&self, kept_name: &str) -> Result<(), WorkerError> {
        validate_vm_id(kept_name).map_err(WorkerError::InvalidRequest)?;
        let handle = self
            .clearing_tasks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(kept_name);
        if let Some(handle) = handle {
            if !handle.is_finished() {
                handle.abort();
            }
            let _ = handle.await;
        }
        Ok(())
    }

    /// Promote a verified, cleared `{kept_name}-clear` capture to `{kept_name}`
    /// (`stage = Kept`), failing closed if clearing did not succeed.
    pub fn promote_capture(&self, kept_name: &str) -> Result<CaptureRecord, WorkerError> {
        validate_vm_id(kept_name).map_err(WorkerError::InvalidRequest)?;
        let kept_dir = self.config.snapshot_root.join(kept_name);
        if kept_dir.join(CAPTURE_META_FILENAME).is_file() {
            let mut existing = read_capture_meta(&kept_dir)?;
            existing.already_exists = true;
            return Ok(existing);
        }
        let clear_dir = self.config.snapshot_root.join(format!("{kept_name}-clear"));
        let clear_meta = read_capture_meta(&clear_dir)?;
        if !matches!(
            clear_meta.clearing_state,
            CaptureClearingState::Succeeded { .. }
        ) {
            return Err(WorkerError::InvalidStateTransition {
                from: "uncleared",
                action: "promote_capture",
            });
        }

        crate::manager::ensure_snapshot_root_permissions(&self.config.snapshot_root)?;
        let created_dm_thin = if clear_meta.dm_thin_snapshot
            && let Some(pool) = &self.dm_thin
        {
            let clear_name = format!("{kept_name}-clear");
            let src_lv = crate::dm_thin::snapshot_lv_name(&clear_name)?;
            let dst_lv = crate::dm_thin::snapshot_lv_name(kept_name)?;
            if !pool.lv_exists(&dst_lv)? {
                pool.clone_thin_snapshot(&src_lv, &dst_lv, true)?;
                true
            } else {
                false
            }
        } else {
            false
        };
        let mut kept_meta = clear_meta.clone();
        kept_meta.capture_name = kept_name.to_owned();
        kept_meta.stage = CaptureStageKind::Kept;
        kept_meta.already_exists = false;
        // Promote `{kept_name}-clear` into `{kept_name}` in place via atomic
        // `fs::rename` instead of copying and fsyncing the entire directory
        // tree a second time. Roll back metadata on failure.
        if let Err(err) = write_capture_meta(&clear_dir, &kept_meta) {
            if created_dm_thin && let Some(pool) = &self.dm_thin {
                // Best-effort rollback of the promoted thin snapshot LV.
                let _ = pool.remove_snapshot(kept_name);
            }
            return Err(err);
        }
        if let Err(err) = seal_capture_dir_readonly(&clear_dir) {
            let _ = write_capture_meta(&clear_dir, &clear_meta);
            if created_dm_thin && let Some(pool) = &self.dm_thin {
                // Best-effort rollback of the promoted thin snapshot LV.
                let _ = pool.remove_snapshot(kept_name);
            }
            return Err(err);
        }
        if let Err(err) = fs::rename(&clear_dir, &kept_dir) {
            if kept_dir.join(CAPTURE_META_FILENAME).is_file() {
                let mut existing = read_capture_meta(&kept_dir)?;
                // Best-effort cleanup of the losing race directory and any
                // unused thin snapshot LV created by this loser.
                let _ = remove_capture_dir_if_exists(&clear_dir);
                if created_dm_thin
                    && !existing.dm_thin_snapshot
                    && let Some(pool) = &self.dm_thin
                {
                    let _ = pool.remove_snapshot(kept_name);
                }
                existing.already_exists = true;
                return Ok(existing);
            }
            let _ = write_capture_meta(&clear_dir, &clear_meta);
            if created_dm_thin && let Some(pool) = &self.dm_thin {
                // Best-effort rollback of the promoted thin snapshot LV.
                let _ = pool.remove_snapshot(kept_name);
            }
            return Err(WorkerError::Io(err));
        }
        spawn_post_seal_durability_sync(kept_dir.clone(), self.config.snapshot_root.clone());
        spawn_index_capture_memory(
            Arc::clone(&self.disk_snapshots),
            kept_dir,
            kept_meta.organization_id.clone(),
            kept_name.to_owned(),
        );
        Ok(kept_meta)
    }

    /// Delete raw and clearing capture artifacts for `kept_name`, and also
    /// delete `{kept_name}` itself when `keep_kept` is `false`.
    #[tracing::instrument(
        name = "metal_worker.delete_capture",
        level = "debug",
        skip_all,
        fields(capture_name = kept_name, keep_kept)
    )]
    pub async fn delete_capture(
        &self,
        kept_name: &str,
        keep_kept: bool,
    ) -> Result<(), WorkerError> {
        validate_vm_id(kept_name).map_err(WorkerError::InvalidRequest)?;
        self.stop_capture_clearing(kept_name).await?;

        let raw_name = format!("{kept_name}-raw");
        let clear_name = format!("{kept_name}-clear");
        let raw_dir = self.config.snapshot_root.join(&raw_name);
        let clear_dir = self.config.snapshot_root.join(&clear_name);
        remove_capture_dir_if_exists(&raw_dir)?;
        remove_capture_dir_if_exists(&clear_dir)?;
        if let Some(pool) = &self.dm_thin {
            pool.remove_snapshot(&raw_name)?;
            pool.remove_snapshot(&clear_name)?;
        }
        if !keep_kept {
            let kept_dir = self.config.snapshot_root.join(kept_name);
            remove_capture_dir_if_exists(&kept_dir)?;
            self.disk_snapshots.remove_snapshot(kept_name);
            self.chunk_store.remove_snapshot(kept_name);
            if let Some(pool) = &self.dm_thin {
                pool.remove_snapshot(kept_name)?;
            }
        }
        Ok(())
    }

    /// Validate that `capture_name` exists, belongs strictly to
    /// `organization_id`, and is promoted to `CaptureStageKind::Kept` before
    /// cloning any `dm-thin` LV or staging capture artifacts.
    pub(crate) fn validate_capture_for_restore(
        &self,
        organization_id: &str,
        capture_name: &str,
    ) -> Result<CaptureRecord, WorkerError> {
        validate_vm_id(capture_name).map_err(WorkerError::InvalidRequest)?;
        let capture_dir = self.config.snapshot_root.join(capture_name);
        let meta = read_capture_meta(&capture_dir)?;
        if meta.organization_id != organization_id {
            return Err(WorkerError::EpochFencingViolation(format!(
                "cross-tenant capture restore denied for {capture_name}"
            )));
        }
        if meta.stage != CaptureStageKind::Kept {
            return Err(WorkerError::InvalidRequest(format!(
                "capture {capture_name} is not kept (stage={:?})",
                meta.stage
            )));
        }
        Ok(meta)
    }

    /// Seal and upload a kept capture's sparse `state.raw` disk to Cloudflare R2
    /// using an orchestration-minted single-object presigned URL and ephemeral DEK.
    #[tracing::instrument(
        name = "metal_worker.upload_capture_disk_r2",
        level = "debug",
        skip_all,
        fields(capture_name)
    )]
    pub async fn upload_capture_disk_to_r2(
        &self,
        capture_name: &str,
        req: &crate::types::UploadCaptureDiskR2Request,
    ) -> Result<crate::types::UploadCaptureDiskR2Response, WorkerError> {
        let _meta = self.validate_capture_for_restore(&req.organization_id, capture_name)?;
        let capture_dir = self.config.snapshot_root.join(capture_name);
        let src_disk = find_capture_state_disk(&capture_dir).ok_or_else(|| {
            WorkerError::NotFound(format!(
                "capture {capture_name} has no state.raw disk file to upload"
            ))
        })?;
        let parent_disk = match req.parent_capture_name.as_deref() {
            Some(parent_name) => {
                let _parent_meta =
                    self.validate_capture_for_restore(&req.organization_id, parent_name)?;
                let parent_dir = self.config.snapshot_root.join(parent_name);
                find_capture_state_disk(&parent_dir)
            }
            None => None,
        };
        crate::disk_snapshot_r2_stream::upload_capture_disk_to_r2_streaming(
            &src_disk,
            parent_disk.as_deref(),
            &self.config.node_name,
            capture_name,
            req,
        )
        .await
    }

    /// Download, decrypt, verify, and hydrate a portable R2 disk snapshot into
    /// local XFS storage under `snapshot_root/{capture_name}` as a read-only
    /// `Kept` capture. Idempotent when the kept capture already exists locally
    /// for the same organization.
    #[tracing::instrument(
        name = "metal_worker.hydrate_capture_disk_r2",
        level = "debug",
        skip_all,
        fields(capture_name)
    )]
    pub async fn hydrate_capture_disk_from_r2(
        &self,
        capture_name: &str,
        req: &crate::types::HydrateCaptureDiskR2Request,
    ) -> Result<CaptureRecord, WorkerError> {
        validate_vm_id(capture_name).map_err(WorkerError::InvalidRequest)?;
        let target_dir = self.config.snapshot_root.join(capture_name);
        if target_dir.join(CAPTURE_META_FILENAME).is_file() {
            let mut existing = read_capture_meta(&target_dir)?;
            if existing.organization_id != req.organization_id {
                return Err(WorkerError::EpochFencingViolation(format!(
                    "cross-tenant capture hydration denied for {capture_name}"
                )));
            }
            if existing.stage != CaptureStageKind::Kept {
                return Err(WorkerError::InvalidRequest(format!(
                    "existing local capture {capture_name} is not kept (stage={:?})",
                    existing.stage
                )));
            }
            existing.already_exists = true;
            return Ok(existing);
        }

        self.enforce_nvme_admission_gate("capture_hydrate", "capture disk hydration")
            .await?;

        crate::manager::ensure_snapshot_root_permissions(&self.config.snapshot_root)?;
        let staging_dir = self.config.snapshot_root.join(format!(
            ".staging-hydrate-{capture_name}-{}",
            Uuid::new_v4()
        ));
        fs::create_dir_all(&staging_dir).map_err(WorkerError::Io)?;
        chown_if_root(&staging_dir, 0, 0)?;
        fs::set_permissions(&staging_dir, fs::Permissions::from_mode(0o700))
            .map_err(WorkerError::Io)?;

        let dst_rel = capture_state_disk_rel_path();
        if let Some(parent_rel) = dst_rel.parent()
            && let Err(err) = create_private_dir_chain(&staging_dir, parent_rel)
        {
            let _ = remove_capture_dir_if_exists(&staging_dir);
            return Err(WorkerError::Io(err));
        }
        let dst_disk_path = staging_dir.join(&dst_rel);

        let parent_disk = match req.parent_capture_name.as_deref() {
            Some(parent_name) => {
                let _parent_meta =
                    self.validate_capture_for_restore(&req.organization_id, parent_name)?;
                let parent_dir = self.config.snapshot_root.join(parent_name);
                find_capture_state_disk(&parent_dir)
            }
            None => None,
        };

        let stats =
            match crate::disk_snapshot_r2_stream::download_and_hydrate_capture_disk_streaming(
                &dst_disk_path,
                parent_disk.as_deref(),
                capture_name,
                req,
            )
            .await
            {
                Ok(stats) => stats,
                Err(err) => {
                    let _ = remove_capture_dir_if_exists(&staging_dir);
                    return Err(err);
                }
            };

        let record = CaptureRecord {
            capture_name: capture_name.to_owned(),
            source_vm_id: format!("r2-hydrated-{capture_name}"),
            organization_id: req.organization_id.clone(),
            node_name: self.config.node_name.clone(),
            stage: CaptureStageKind::Kept,
            volume_mode: CaptureVolumeMode::StandardVm,
            size_bytes: stats.logical_size_bytes,
            clearing_state: CaptureClearingState::Succeeded { report: None },
            already_exists: false,
            dm_thin_snapshot: false,
        };
        if let Err(err) = write_capture_meta(&staging_dir, &record) {
            let _ = remove_capture_dir_if_exists(&staging_dir);
            return Err(err);
        }
        if let Err(err) = seal_capture_dir_readonly(&staging_dir) {
            let _ = remove_capture_dir_if_exists(&staging_dir);
            return Err(err);
        }
        if let Err(err) = fs::rename(&staging_dir, &target_dir) {
            let _ = remove_capture_dir_if_exists(&staging_dir);
            if target_dir.join(CAPTURE_META_FILENAME).is_file() {
                let mut existing = read_capture_meta(&target_dir)?;
                if existing.organization_id != req.organization_id {
                    return Err(WorkerError::EpochFencingViolation(format!(
                        "cross-tenant capture hydration denied for {capture_name}"
                    )));
                }
                existing.already_exists = true;
                return Ok(existing);
            }
            return Err(WorkerError::Io(err));
        }

        Ok(record)
    }

    /// Stage a kept capture's disk (and optional live-checkpoint files) into a
    /// new VM's volume root with strict tenant isolation and per-VM UID ownership.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn stage_capture_into_vm(
        &self,
        organization_id: &str,
        capture_name: &str,
        dest_root: &Path,
        uid: u32,
        gid: u32,
        restore_generation: Option<u64>,
        skip_state_disk: bool,
        is_confidential: bool,
    ) -> Result<(), WorkerError> {
        let t_total = std::time::Instant::now();
        let t_validate = std::time::Instant::now();
        let _meta = self.validate_capture_for_restore(organization_id, capture_name)?;
        let validate_ms = u64::try_from(t_validate.elapsed().as_millis()).unwrap_or(u64::MAX);
        let capture_dir = self.config.snapshot_root.join(capture_name);

        // Stage into metal-v2's `engine_root` layout (`vms/<POD_VM_ID>/disks/state.raw`)
        // with `0o700` private directories while still root-owned, then transfer
        // ownership of `dest_root/vms` once at the end so `create_private_dir_chain`
        // never calls `chmod(2)` on a per-VM-UID-owned directory without `CAP_FOWNER`.
        // Skip per-file `sync_all()` because staged restore inputs are ephemeral
        // one-boot artifacts discarded on crash or unlinked immediately after restore.
        let mut staged_vms_tree = false;
        let t_disk = std::time::Instant::now();
        let mut disk_clone_mode: Option<crate::disk_io::CloneMode> = None;
        if !skip_state_disk && let Some(src_disk) = find_capture_state_disk(&capture_dir) {
            let dst_rel = engine_state_disk_rel_path();
            if let Some(parent_rel) = dst_rel.parent() {
                create_private_dir_chain(dest_root, parent_rel).map_err(WorkerError::Io)?;
            }
            let (_, mode) = crate::disk_io::copy_regular_reflink_or_sparse(
                &src_disk,
                &dest_root.join(&dst_rel),
                0o600,
                false,
            )
            .map_err(WorkerError::Io)?;
            disk_clone_mode = Some(mode);
            staged_vms_tree = true;
        }
        let disk_clone_ms = u64::try_from(t_disk.elapsed().as_millis()).unwrap_or(u64::MAX);

        let mut record_ms = 0u64;
        let mut checkpoint_clone_ms = 0u64;
        let mut memory_clone_mode = "none";
        if restore_generation.is_some() {
            let t_record = std::time::Instant::now();
            let record_src = [
                capture_dir.join(snapshot_record_rel_dir()),
                capture_dir.join(engine_snapshot_record_rel_dir()),
            ]
            .into_iter()
            .find(|candidate| candidate.is_dir());
            if let Some(record_src) = record_src {
                let record_dst = dest_root.join(engine_snapshot_record_rel_dir());
                copy_dir_tree_no_symlinks_unsynced(&record_src, &record_dst)
                    .map_err(WorkerError::Io)?;
                chown_tree_if_root(&record_dst, uid, gid)?;
            }
            record_ms = u64::try_from(t_record.elapsed().as_millis()).unwrap_or(u64::MAX);

            let t_ckpt = std::time::Instant::now();
            let ckpt_src = [
                capture_dir.join(snapshot_checkpoint_rel_dir()),
                capture_dir.join(engine_snapshot_checkpoint_rel_dir()),
            ]
            .into_iter()
            .find(|candidate| candidate.is_dir());
            if let Some(ckpt_src) = ckpt_src {
                let ckpt_dst_rel = engine_snapshot_checkpoint_rel_dir();
                if let Some(parent_rel) = ckpt_dst_rel.parent() {
                    create_private_dir_chain(dest_root, parent_rel).map_err(WorkerError::Io)?;
                }
                let ckpt_dst = dest_root.join(&ckpt_dst_rel);
                memory_clone_mode =
                    stage_checkpoint_dir_for_restore(&ckpt_src, &ckpt_dst, !is_confidential)
                        .map_err(WorkerError::Io)?;
                staged_vms_tree = true;
            }
            checkpoint_clone_ms = u64::try_from(t_ckpt.elapsed().as_millis()).unwrap_or(u64::MAX);
        }

        let t_chown = std::time::Instant::now();
        if staged_vms_tree {
            chown_tree_if_root(&dest_root.join("vms"), uid, gid)?;
        }
        let chown_ms = u64::try_from(t_chown.elapsed().as_millis()).unwrap_or(u64::MAX);

        tracing::info!(
            capture_name,
            restore_live = restore_generation.is_some(),
            skip_state_disk,
            disk_clone_mode = disk_clone_mode
                .map(crate::disk_io::CloneMode::as_str)
                .unwrap_or("none"),
            memory_clone_mode,
            validate_ms,
            disk_clone_ms,
            record_ms,
            checkpoint_clone_ms,
            chown_ms,
            total_ms = u64::try_from(t_total.elapsed().as_millis()).unwrap_or(u64::MAX),
            "metal-v2 capture staged into VM"
        );

        Ok(())
    }

    /// HTTP entrypoint for `POST /v1/vms`.
    ///
    /// By default, live-checkpoint and live-fork restores
    /// (`LaunchMode::CaptureRestore` with `restore_generation: Some(_)`) return
    /// immediately in `VmPhase::Creating` and run `vmm.launch()` in the
    /// background so orchestration's `wait_with_early_bind` can insert
    /// `sandbox_workspace_bindings` before the restored guest's `BindWorkspace`
    /// and `rebind-ok` handshake completes (#8549). When `sync_live_restore` is
    /// true (the D3A inline fast path where `sandbox_workspace_bindings` was
    /// pre-committed before `POST /v1/vms`), the restore runs synchronously and
    /// returns `VmPhase::Running` with zero readiness-poll lag.
    pub async fn create_vm_for_http(
        self: &Arc<Self>,
        req: CreateVmRequest,
    ) -> Result<VmRecord, WorkerError> {
        self.create_vm_for_http_with_sync(req, false).await
    }

    pub async fn create_vm_for_http_with_sync(
        self: &Arc<Self>,
        req: CreateVmRequest,
        sync_live_restore: bool,
    ) -> Result<VmRecord, WorkerError> {
        let async_live_restore = !sync_live_restore
            && matches!(
                req.launch_mode,
                LaunchMode::CaptureRestore {
                    restore_generation: Some(_),
                    ..
                }
            );
        if !async_live_restore {
            return self.create_vm(req).await;
        }
        self.enforce_nvme_admission_gate("vm_create", "new VM placement")
            .await?;
        let manager = Arc::clone(self);
        let (prepared, guard) =
            self.prepare_create_vm(req, |vm_id| ProvisioningGuard::new(manager, vm_id))?;
        let initial_record = prepared.record.clone();
        let vm_id = initial_record.vm_id.clone();
        let mgr = Arc::clone(self);
        tokio::spawn(async move {
            if let Err(err) = mgr.finish_prepared_vm_launch(prepared, guard).await {
                tracing::warn!(
                    vm_id = %vm_id,
                    error = %err,
                    "async live-restore VM launch failed; resources rolled back"
                );
            }
        });
        Ok(initial_record)
    }

    /// Finish launching a provisioned VM, attach it to its cgroup, and promote
    /// `ShardSlot::Launching` to `ShardSlot::Ready`. On any error, `guard`
    /// rolls back every reserved resource automatically.
    pub(crate) async fn finish_prepared_vm_launch<M: std::borrow::Borrow<MetalVmManager>>(
        &self,
        prepared: PreparedVmLaunch,
        mut guard: ProvisioningGuard<M>,
    ) -> Result<VmRecord, WorkerError> {
        let PreparedVmLaunch {
            mut record,
            launch_spec,
            uid_slot,
            cgroup,
            netns,
            credentials,
            vm_state_dir,
            launch_mode,
            dedicated_cpu,
            confidential,
            direct_udp_lease,
            net_egress_generation,
        } = prepared;
        let vm_id = record.vm_id.clone();
        let is_capture_restore = matches!(launch_mode, LaunchMode::CaptureRestore { .. });
        let t_launch_total = std::time::Instant::now();

        let shard_for_cb = Arc::clone(self.shard_for(&vm_id));
        let vm_id_for_cb = vm_id.clone();
        let on_claim_uid_selected: crate::vmm::ClaimUidSelectedCallback =
            Arc::new(move |selected_uid: &str| {
                let mut shard = shard_for_cb.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(ShardSlot::Launching(vm)) = shard.get_mut(&vm_id_for_cb) {
                    vm.record.claim_uid = selected_uid.to_owned();
                }
            });
        let t_vmm_launch = std::time::Instant::now();
        let (
            crate::vmm::VmmLaunchOutcome {
                handle: vmm_handle,
                claim_uid_override,
                tokens_ack,
                inline_binding_fallback,
                adopted_cgroup,
            },
            uffd_session,
        ) = match self
            .launch_vm_with_uffd_overlap(
                &record.organization_id,
                &launch_spec,
                Some(on_claim_uid_selected),
            )
            .await
        {
            Ok(pair) => pair,
            Err(err) => {
                if is_capture_restore {
                    self.vmm.cleanup_restored_volume_root(&vm_id);
                }
                return Err(err);
            }
        };
        let vmm_launch_ms = u64::try_from(t_vmm_launch.elapsed().as_millis()).unwrap_or(u64::MAX);
        guard.launched_vmm = Some(vmm_handle.clone());
        let launched_holder_meta = self.vmm.holder_vm_metadata(&vm_id);
        guard.holder_vm_id = launched_holder_meta
            .as_ref()
            .and_then(|m| m.holder_vm_id.clone())
            .filter(|id| id != &vm_id);
        guard.uffd_session = uffd_session.clone();
        if let Some(selected_uid) = claim_uid_override {
            record.claim_uid = selected_uid;
            let _ = fs::write(vm_state_dir.join("claim.uid"), record.claim_uid.as_bytes());
        }
        record.inline_bound = tokens_ack.inline_bound;
        record.inline_interception = tokens_ack
            .inline_bound
            .then(|| launch_spec.inline_binding.as_ref().map(|b| b.interception))
            .flatten();
        record.host_public_key_openssh = tokens_ack.host_public_key_openssh;
        if tokens_ack.inline_bound {
            record.defaults_generation = tokens_ack.defaults_generation;
            record.daemon_ready = tokens_ack.daemon_ready;
            if !tokens_ack.async_access_supported {
                tracing::warn!(
                    vm_id = %vm_id,
                    environment_id = %record.environment_id,
                    "guest acked inline workspace binding without async_access_supported"
                );
            }
        } else if launch_spec.inline_binding.is_some() {
            let reason = inline_binding_fallback
                .unwrap_or(crate::manager::InlineBindingFallbackReason::GuestAckFalse);
            self.inline_binding_metrics.record_fallback(reason);
            match reason {
                crate::manager::InlineBindingFallbackReason::ColdBoot => {
                    tracing::debug!(
                        vm_id = %vm_id,
                        environment_id = %record.environment_id,
                        reason = reason.as_str(),
                        "skipped inline workspace binding on cold boot; guest will use BindWorkspace"
                    );
                }
                crate::manager::InlineBindingFallbackReason::GuestCapabilityUnsupported => {
                    tracing::warn!(
                        vm_id = %vm_id,
                        environment_id = %record.environment_id,
                        reason = reason.as_str(),
                        "skipped inline workspace binding because staged pod-runtime lacks async WorkspaceAccess capability; falling back to BindWorkspace"
                    );
                }
                _ => {
                    tracing::warn!(
                        vm_id = %vm_id,
                        environment_id = %record.environment_id,
                        reason = reason.as_str(),
                        "guest declined verified inline workspace binding; falling back to BindWorkspace"
                    );
                }
            }
        }

        // Holder-backed VMs run in `cw-metal-holder`'s PID and cgroup
        // namespaces, where the holder already enforced UID/GID privilege drop
        // and bounded per-VM cgroup v2 attachment in `pre_exec`.
        let is_holder_backed = launched_holder_meta.is_some();

        let (cgroup, adopted_standby_cgroup) = if let Some(adopted) = adopted_cgroup {
            if !is_holder_backed
                && let Some(burst_vcpus) = record.burst_vcpus
                && burst_vcpus > record.resources.vcpus
            {
                let weight = record.resources.vcpus.saturating_mul(100).clamp(1, 10_000);
                if let Err(err) = self.cgroups.set_cpu_weight(&adopted, weight) {
                    guard.rollback_launched_vmm().await;
                    let _ = self.cgroups.destroy(&adopted);
                    return Err(err);
                }
            }
            record.cgroup_path = adopted.path.display().to_string();
            let unused_cgroup = cgroup;
            guard.cgroup = Some(adopted.clone());
            if let Err(err) = self.cgroups.remove_empty(&unused_cgroup) {
                tracing::warn!(
                    vm_id = %vm_id,
                    cgroup = %unused_cgroup.path.display(),
                    error = %err,
                    "failed to remove unused pre-provisioned cgroup after adopting standby cgroup"
                );
            }
            (adopted, true)
        } else if let Some(holder_cgroup_path) = launched_holder_meta
            .as_ref()
            .and_then(|m| m.cgroup_path.clone())
        {
            let mut holder_cgroup = cgroup.clone();
            holder_cgroup.path = holder_cgroup_path;
            record.cgroup_path = holder_cgroup.path.display().to_string();
            guard.cgroup = Some(holder_cgroup.clone());
            if let Err(err) = self.cgroups.remove_empty(&cgroup) {
                tracing::warn!(
                    vm_id = %vm_id,
                    cgroup = %cgroup.path.display(),
                    error = %err,
                    "failed to remove unused pre-provisioned cgroup after adopting holder cgroup"
                );
            }
            (holder_cgroup, false)
        } else {
            (cgroup, false)
        };
        if is_holder_backed
            && let Some(burst_vcpus) = record.burst_vcpus
            && burst_vcpus > record.resources.vcpus
        {
            let weight = record.resources.vcpus.saturating_mul(100).clamp(1, 10_000);
            let _ = self.cgroups.set_cpu_weight(&cgroup, weight);
        }

        #[cfg(target_os = "linux")]
        if !is_holder_backed
            && crate::fs_guard::is_effective_root()
            && self.vmm.requires_existing_artifact_paths()
        {
            let expected_uid = self
                .vmm
                .vsock_socket(&vm_id)
                .map_or(uid_slot.uid, |(_, _, uid)| uid);
            if let Err(err) = crate::fs_guard::verify_pid_uid(vmm_handle.pid, expected_uid) {
                guard.rollback_launched_vmm().await;
                return Err(err);
            }
        }

        let t_cgroup = std::time::Instant::now();
        if !adopted_standby_cgroup && !is_holder_backed {
            if let Some(supervisor_pid) = self.vmm.supervisor_pid(&vm_id)
                && let Err(err) = self.cgroups.attach_process_tree(&cgroup, supervisor_pid)
            {
                guard.rollback_launched_vmm().await;
                return Err(err);
            }
            for aux_pid in self.vmm.auxiliary_supervisor_pids(&vm_id) {
                if let Err(err) = self.cgroups.attach_process_tree(&cgroup, aux_pid) {
                    guard.rollback_launched_vmm().await;
                    return Err(err);
                }
            }

            if let Err(err) = self.cgroups.attach_pid(&cgroup, vmm_handle.pid) {
                guard.rollback_launched_vmm().await;
                return Err(err);
            }
        }
        let cgroup_attach_ms = u64::try_from(t_cgroup.elapsed().as_millis()).unwrap_or(u64::MAX);

        if is_capture_restore {
            tracing::info!(
                vm_id = %vm_id,
                environment_id = %record.environment_id,
                restore_generation = record.restore_generation,
                inline_bound = record.inline_bound,
                daemon_ready = record.daemon_ready,
                vmm_launch_ms,
                cgroup_attach_ms,
                total_ms = u64::try_from(t_launch_total.elapsed().as_millis()).unwrap_or(u64::MAX),
                "metal-v2 capture restore VM launched"
            );
        }

        record.phase = VmPhase::Running;
        record.restore_generation = None;

        let api_proxy = self.spawn_vm_api_proxy(
            &vm_id,
            &vm_state_dir,
            &uid_slot,
            &credentials,
            confidential.is_some(),
        );
        let direct_udp = self
            .activate_vm_direct_udp_async(
                crate::manager::DirectUdpActivation {
                    vm_id: &vm_id,
                    pod_uid: record.pod_uid(),
                    vm_state_dir: &vm_state_dir,
                    uid: uid_slot.uid,
                    credentials: &credentials,
                    is_confidential: confidential.is_some(),
                },
                direct_udp_lease,
            )
            .await;
        if direct_udp.is_none() {
            record.direct_udp_endpoint = None;
        }

        if let Err(err) = self.attach_vm_net_egress_kernel_tap(&vm_id) {
            guard.rollback_launched_vmm().await;
            return Err(err);
        }

        let baseline_cpu_quota_us = cgroup.cpu_quota_us;
        let holder_meta = self.vmm.holder_vm_metadata(&vm_id);
        let supervisor_pid = holder_meta
            .as_ref()
            .map(|m| m.supervisor_pid)
            .or_else(|| self.vmm.supervisor_pid(&vm_id));
        let supervisor_start_ticks = holder_meta.as_ref().map(|m| m.supervisor_start_ticks);
        let launcher_pid = holder_meta.as_ref().and_then(|m| m.launcher_pid);
        let launcher_start_ticks = holder_meta.as_ref().and_then(|m| m.launcher_start_ticks);
        let holder_vm_id = holder_meta
            .as_ref()
            .and_then(|m| m.holder_vm_id.clone())
            .filter(|id| id != &vm_id);
        let holder_vm_token = holder_meta.as_ref().map(|m| m.holder_vm_token.clone());
        let ch_start_ticks = if let Some(meta) = holder_meta.as_ref() {
            if meta.launcher_pid.is_some() {
                // Hosted-guest VMs run Cloud Hypervisor as a child of the
                // launcher in `cw-metal-holder`'s PID namespace; query the
                // holder for CH's actual `starttime` rather than storing
                // `supervisor_start_ticks` (which belongs to the supervisor).
                if let Some(holder) = self.holder.as_ref() {
                    let holder_id = meta.effective_holder_vm_id(&vm_id).to_owned();
                    match holder.vm_status_async(holder_id).await {
                        Ok(status) if status.ch_pid == Some(vmm_handle.pid) => {
                            status.ch_start_ticks
                        }
                        _ => None,
                    }
                } else {
                    None
                }
            } else {
                // Direct `HolderVmmBackend`: Cloud Hypervisor is the supervisor.
                Some(meta.supervisor_start_ticks)
            }
        } else {
            crate::control_manifest::read_proc_start_ticks(vmm_handle.pid)
        };
        let managed = ManagedVm {
            record: record.clone(),
            uid_slot,
            cgroup,
            baseline_cpu_quota_us,
            throttled_cpu_percent: None,
            quarantined: false,
            netns,
            vmm: Some(vmm_handle),
            credentials,
            vm_state_dir,
            launch_mode,
            pending_migration: None,
            uffd_session,
            restore_generation: None,
            stopping: false,
            replacing: false,
            dedicated_cpu,
            confidential,
            direct_sleep: crate::manager_sleep::DirectSleepTracker::default(),
            api_proxy,
            direct_udp,
            balloon_target_mib: 0,
            last_fstrim_at: None,
            last_fstrim_io_sample: None,
            holder_vm_id,
            holder_vm_token,
            supervisor_pid,
            supervisor_start_ticks,
            launcher_pid,
            launcher_start_ticks,
            ch_start_ticks,
            runtime_dir_name: self.vmm.vm_volume_root(&vm_id).and_then(|root| {
                root.file_name()
                    .and_then(|name| name.to_str())
                    .map(ToOwned::to_owned)
            }),
            net_egress_generation: Some(net_egress_generation),
            #[cfg(target_os = "linux")]
            adopted_log_fds: None,
        };

        let manifest = self.snapshot_control_manifest(&managed);
        {
            let mut shard = self
                .shard_for(&vm_id)
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            shard.insert(vm_id, ShardSlot::Ready(Box::new(managed)));
        }
        self.persist_control_manifest(&manifest);
        guard.defuse();
        Ok(record)
    }
}

async fn run_clearing_job(
    clear_dir: &Path,
    volume_mode: CaptureVolumeMode,
    clearer: Option<Arc<CaptureClearer>>,
    clearing_binary: Option<PathBuf>,
) -> Result<Option<String>, String> {
    if let Some(clearer) = clearer {
        let dir = clear_dir.to_path_buf();
        return tokio::task::spawn_blocking(move || clearer(&dir, volume_mode))
            .await
            .map_err(|err| format!("clearing task panicked: {err}"))?;
    }
    let Some(cw_bin) = clearing_binary else {
        return Err("capture clearing binary is not configured".into());
    };
    let flag = match volume_mode {
        CaptureVolumeMode::StandardVm => "--standard-vm",
        CaptureVolumeMode::StandardVmLiveCheckpoint => "--standard-vm-live-checkpoint",
    };
    let output = Command::new(&cw_bin)
        .arg("__snapshot-clear")
        .arg(flag)
        .arg(clear_dir)
        .output()
        .await
        .map_err(|err| format!("spawn {} __snapshot-clear: {err}", cw_bin.display()))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "__snapshot-clear exited with {}: {}",
            output.status,
            stderr.trim()
        ));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let report = stdout
        .lines()
        .rev()
        .find(|line| !line.trim().is_empty())
        .map(|line| line.trim().to_owned());
    Ok(report)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::net::Ipv4Addr;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use async_trait::async_trait;
    use tempfile::TempDir;

    use super::*;
    use crate::cgroup::InMemoryCgroupManager;
    use crate::ch_api::MigrationTransportUrl;
    use crate::manager::{MetalVmManager, WorkerConfig};
    use crate::netns::InMemoryNetnsManager;
    use crate::types::{CreateVmRequest, LaunchMode, VmResources};
    use crate::uid_pool::UidSlot;
    use crate::vmm::{MigrationTransferStats, VmmBackend, VmmHandle, VmmLaunchSpec};

    struct CaptureTestVmm {
        volumes: Mutex<HashMap<String, PathBuf>>,
        restored_generations: Mutex<HashMap<String, Option<u64>>>,
        root: PathBuf,
    }

    impl CaptureTestVmm {
        fn new(root: PathBuf) -> Self {
            Self {
                volumes: Mutex::new(HashMap::new()),
                restored_generations: Mutex::new(HashMap::new()),
                root,
            }
        }
    }

    #[async_trait]
    impl VmmBackend for CaptureTestVmm {
        async fn launch(&self, spec: &VmmLaunchSpec) -> Result<VmmHandle, WorkerError> {
            self.restored_generations
                .lock()
                .unwrap()
                .insert(spec.vm_id.clone(), spec.restore_generation);
            let vol = self
                .volumes
                .lock()
                .unwrap()
                .entry(spec.vm_id.clone())
                .or_insert_with(|| {
                    let dir = self.root.join("hosted-vms").join(&spec.vm_id);
                    let disk = dir.join(engine_state_disk_rel_path());
                    fs::create_dir_all(disk.parent().unwrap()).unwrap();
                    fs::write(&disk, b"initial-state-disk").unwrap();
                    dir
                })
                .clone();
            assert!(vol.join(engine_state_disk_rel_path()).is_file());
            Ok(VmmHandle {
                pid: 4242,
                api_socket: spec.vm_state_dir.join("ch.sock"),
            })
        }
        async fn pause(&self, _: &str, _: &VmmHandle) -> Result<(), WorkerError> {
            Ok(())
        }
        async fn resume(&self, _: &str, _: &VmmHandle) -> Result<(), WorkerError> {
            Ok(())
        }
        async fn snapshot(&self, _: &str, _: &VmmHandle, _: &Path) -> Result<(), WorkerError> {
            Ok(())
        }
        async fn receive_migration(
            &self,
            _: &str,
            _: &VmmHandle,
            _: &MigrationTransportUrl,
        ) -> Result<(), WorkerError> {
            Ok(())
        }
        async fn send_migration(
            &self,
            _: &str,
            _: &VmmHandle,
            _: &MigrationTransportUrl,
        ) -> Result<MigrationTransferStats, WorkerError> {
            Ok(MigrationTransferStats {
                bytes_transferred: 0,
                transfer_duration_ms: 0,
                sparse_pagemap_enabled: true,
            })
        }
        async fn stop(&self, _: &str, _: &VmmHandle) -> Result<(), WorkerError> {
            Ok(())
        }
        async fn destroy(&self, _: &str, _: &VmmHandle) -> Result<(), WorkerError> {
            Ok(())
        }
        fn verify_pagemap(&self) -> Result<bool, WorkerError> {
            Ok(true)
        }
        fn requires_existing_artifact_paths(&self) -> bool {
            false
        }
        fn vm_volume_root(&self, vm_id: &str) -> Option<PathBuf> {
            self.volumes.lock().unwrap().get(vm_id).cloned()
        }
        fn prepare_restored_volume_root(
            &self,
            vm_id: &str,
            _uid_slot: &UidSlot,
        ) -> Result<Option<PathBuf>, WorkerError> {
            let dir = self.root.join("hosted-vms").join(vm_id);
            fs::create_dir_all(&dir).map_err(WorkerError::Io)?;
            self.volumes
                .lock()
                .unwrap()
                .insert(vm_id.to_owned(), dir.clone());
            Ok(Some(dir))
        }
        fn cleanup_restored_volume_root(&self, vm_id: &str) {
            if let Some(dir) = self.volumes.lock().unwrap().remove(vm_id) {
                let _ = fs::remove_dir_all(dir);
            }
        }
    }

    fn test_manager(
        dir: &TempDir,
        clearer: Option<Arc<CaptureClearer>>,
    ) -> (MetalVmManager, Arc<CaptureTestVmm>) {
        let vmm = Arc::new(CaptureTestVmm::new(dir.path().to_path_buf()));
        let cfg = WorkerConfig {
            node_name: "metal-node-test".into(),
            state_root: dir.path().join("state"),
            kernel_path: PathBuf::from("/var/lib/cw/vmlinux"),
            snapshot_root: dir.path().join("snapshots"),
            total_vcpus: 16,
            total_memory_mib: 32_768,
            max_vms: 32,
            uid_base: 200_000,
        };
        let mut mgr = MetalVmManager::new(
            cfg,
            Arc::new(InMemoryCgroupManager::default()),
            Arc::new(InMemoryNetnsManager::default()),
            Arc::clone(&vmm) as Arc<dyn VmmBackend>,
        )
        .unwrap();
        if let Some(c) = clearer {
            mgr = mgr.with_capture_clearer(c);
        }
        (mgr, vmm)
    }

    fn sample_create(vm_id: &str, org_id: &str, launch_mode: LaunchMode) -> CreateVmRequest {
        CreateVmRequest {
            vm_id: vm_id.into(),
            environment_id: format!("env-{vm_id}"),
            organization_id: org_id.into(),
            claim_uid: format!("claim-{vm_id}"),
            operation_generation: 1,
            resources: VmResources {
                vcpus: 2,
                memory_mib: 2048,
                disk_gib: 20,
            },
            launch_mode,
            daemon_token: "tok-daemon".into(),
            egress_token: "tok-egress".into(),
            sandbox_api_token: None,
            image_digest: None,
            image_ref: None,
            virtual_ip: Some(Ipv4Addr::new(100, 96, 0, 10)),
            tenant_vni: Some(42),
            migration_epoch: None,
            dedicated_cpu: false,
            inline_binding: None,
            confidential: None,
            nested_kvm: false,
            volumes: Vec::new(),
            vmm_backend: Default::default(),
        }
    }

    #[tokio::test]
    async fn capture_clear_promote_and_restore_round_trip_enforces_tenant_and_clearing_gates() {
        let dir = TempDir::new().unwrap();
        let clearer: Arc<CaptureClearer> = Arc::new(|clear_dir, mode| {
            assert_eq!(mode, CaptureVolumeMode::StandardVm);
            // `cw __snapshot-clear --standard-vm` requires the canonical
            // `runtime/vms/<POD_VM_ID>/disks/state.raw` layout.
            let state_disk = clear_dir.join(capture_state_disk_rel_path());
            assert_eq!(fs::read(&state_disk).unwrap(), b"initial-state-disk");
            // Simulate credential scrubbing mutating the copied disk.
            fs::write(&state_disk, b"cleared-state-disk").unwrap();
            Ok(Some("cleared logins=2 trees=1 ms=4".into()))
        });
        let (mgr, vmm) = test_manager(&dir, Some(clearer));

        mgr.create_vm(sample_create("sandbox-src", "org-a", LaunchMode::ColdBoot))
            .await
            .unwrap();

        // Cross-tenant capture is denied fail-closed.
        let cross_err = mgr
            .create_capture(CreateCaptureRequest {
                source_vm_id: "sandbox-src".into(),
                capture_name: "cw-snap-1-raw".into(),
                organization_id: "org-b".into(),
                stage: CaptureStageKind::Raw,
                volume_mode: CaptureVolumeMode::StandardVm,
            })
            .await
            .unwrap_err();
        assert!(matches!(cross_err, WorkerError::EpochFencingViolation(_)));

        // Raw capture succeeds and is idempotent on retry.
        let raw = mgr
            .create_capture(CreateCaptureRequest {
                source_vm_id: "sandbox-src".into(),
                capture_name: "cw-snap-1-raw".into(),
                organization_id: "org-a".into(),
                stage: CaptureStageKind::Raw,
                volume_mode: CaptureVolumeMode::StandardVm,
            })
            .await
            .unwrap();
        assert!(!raw.already_exists);
        let raw_retry = mgr
            .create_capture(CreateCaptureRequest {
                source_vm_id: "sandbox-src".into(),
                capture_name: "cw-snap-1-raw".into(),
                organization_id: "org-a".into(),
                stage: CaptureStageKind::Raw,
                volume_mode: CaptureVolumeMode::StandardVm,
            })
            .await
            .unwrap();
        assert!(raw_retry.already_exists);

        // Promoting before clearing fails closed.
        assert!(mgr.promote_capture("cw-snap-1").is_err());

        // Start clearing and wait for Succeeded.
        mgr.start_capture_clearing(
            "cw-snap-1",
            ClearCaptureRequest {
                volume_mode: CaptureVolumeMode::StandardVm,
            },
        )
        .unwrap();
        let mut cleared = false;
        for _ in 0..50 {
            let rec = mgr.get_capture("cw-snap-1-clear").unwrap();
            if matches!(rec.clearing_state, CaptureClearingState::Succeeded { .. }) {
                cleared = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(cleared, "clearing should finish with Succeeded");

        mgr.stop_capture_clearing("cw-snap-1").await.unwrap();
        let kept = mgr.promote_capture("cw-snap-1").unwrap();
        assert_eq!(kept.stage, CaptureStageKind::Kept);

        // Retain kept while deleting raw + clear.
        mgr.delete_capture("cw-snap-1", true).await.unwrap();
        assert!(mgr.get_capture("cw-snap-1-raw").is_err());
        assert!(mgr.get_capture("cw-snap-1-clear").is_err());
        assert!(mgr.get_capture("cw-snap-1").is_ok());

        // Cross-tenant restore is denied fail-closed.
        let restore_cross = mgr
            .create_vm(sample_create(
                "sandbox-evil",
                "org-b",
                LaunchMode::CaptureRestore {
                    capture_name: "cw-snap-1".into(),
                    restore_generation: None,
                },
            ))
            .await
            .unwrap_err();
        assert!(matches!(
            restore_cross,
            WorkerError::EpochFencingViolation(_)
        ));

        // Same-tenant restore stages the cleared disk into metal-v2's
        // `engine_root/vms/<POD_VM_ID>/disks/state.raw` layout with `0o700`
        // private directories and `0o600` file mode.
        mgr.create_vm(sample_create(
            "sandbox-dst",
            "org-a",
            LaunchMode::CaptureRestore {
                capture_name: "cw-snap-1".into(),
                restore_generation: None,
            },
        ))
        .await
        .unwrap();
        let dst_root = vmm.vm_volume_root("sandbox-dst").unwrap();
        let dst_disk_path = dst_root.join(engine_state_disk_rel_path());
        let dst_disk = fs::read(&dst_disk_path).unwrap();
        assert_eq!(dst_disk, b"cleared-state-disk");
        assert_eq!(
            fs::metadata(&dst_disk_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(dst_disk_path.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            vmm.restored_generations.lock().unwrap().get("sandbox-dst"),
            Some(&None)
        );

        // Full delete removes kept capture too.
        mgr.delete_capture("cw-snap-1", false).await.unwrap();
        assert!(mgr.get_capture("cw-snap-1").is_err());
    }

    #[tokio::test]
    async fn failed_clearing_refuses_promotion_fail_closed() {
        let dir = TempDir::new().unwrap();
        let failing_clearer: Arc<CaptureClearer> =
            Arc::new(|_, _| Err("simulated clearing failure".into()));
        let (mgr, _vmm) = test_manager(&dir, Some(failing_clearer));

        mgr.create_vm(sample_create("sandbox-src", "org-a", LaunchMode::ColdBoot))
            .await
            .unwrap();
        mgr.create_capture(CreateCaptureRequest {
            source_vm_id: "sandbox-src".into(),
            capture_name: "cw-snap-bad-raw".into(),
            organization_id: "org-a".into(),
            stage: CaptureStageKind::Raw,
            volume_mode: CaptureVolumeMode::StandardVm,
        })
        .await
        .unwrap();
        mgr.start_capture_clearing(
            "cw-snap-bad",
            ClearCaptureRequest {
                volume_mode: CaptureVolumeMode::StandardVm,
            },
        )
        .unwrap();
        let mut saw_failed = false;
        for _ in 0..50 {
            let rec = mgr.get_capture("cw-snap-bad-clear").unwrap();
            if matches!(rec.clearing_state, CaptureClearingState::Failed { .. }) {
                saw_failed = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(saw_failed);
        assert!(mgr.promote_capture("cw-snap-bad").is_err());
    }

    #[tokio::test]
    async fn direct_kept_live_checkpoint_stages_checkpoint_files_and_restore_generation() {
        let dir = TempDir::new().unwrap();
        let (mgr, vmm) = test_manager(&dir, None);

        mgr.create_vm(sample_create("sandbox-live", "org-a", LaunchMode::ColdBoot))
            .await
            .unwrap();
        // Source VM uses metal-v2's `engine_root` layout (no `runtime/` prefix).
        let src_root = vmm.vm_volume_root("sandbox-live").unwrap();
        fs::create_dir_all(src_root.join(engine_snapshot_record_rel_dir())).unwrap();
        fs::write(
            src_root
                .join(engine_snapshot_record_rel_dir())
                .join("generation"),
            b"7\n",
        )
        .unwrap();
        fs::create_dir_all(src_root.join(engine_snapshot_checkpoint_rel_dir())).unwrap();
        fs::write(
            src_root
                .join(engine_snapshot_checkpoint_rel_dir())
                .join("config.json"),
            b"{}",
        )
        .unwrap();

        let kept = mgr
            .create_capture(CreateCaptureRequest {
                source_vm_id: "sandbox-live".into(),
                capture_name: "cw-ckpt-live1".into(),
                organization_id: "org-a".into(),
                stage: CaptureStageKind::Kept,
                volume_mode: CaptureVolumeMode::StandardVmLiveCheckpoint,
            })
            .await
            .unwrap();
        assert_eq!(kept.stage, CaptureStageKind::Kept);

        // Kept capture stores files under `runtime/` so both
        // `cw __snapshot-clear --standard-vm-live-checkpoint` and UFFD
        // indexing find them.
        let kept_dir = dir.path().join("snapshots").join("cw-ckpt-live1");
        assert!(kept_dir.join(capture_state_disk_rel_path()).is_file());
        assert!(
            kept_dir
                .join(snapshot_record_rel_dir())
                .join("generation")
                .is_file()
        );
        assert!(
            kept_dir
                .join(snapshot_checkpoint_rel_dir())
                .join("config.json")
                .is_file()
        );

        mgr.create_vm(sample_create(
            "sandbox-live-r2",
            "org-a",
            LaunchMode::CaptureRestore {
                capture_name: "cw-ckpt-live1".into(),
                restore_generation: Some(7),
            },
        ))
        .await
        .unwrap();
        let restored_root = vmm.vm_volume_root("sandbox-live-r2").unwrap();
        assert_eq!(
            fs::read(
                restored_root
                    .join(engine_snapshot_record_rel_dir())
                    .join("generation")
            )
            .unwrap(),
            b"7\n"
        );
        let restored_cfg = restored_root
            .join(engine_snapshot_checkpoint_rel_dir())
            .join("config.json");
        assert_eq!(fs::read(&restored_cfg).unwrap(), b"{}");
        assert_eq!(
            fs::metadata(&restored_cfg).unwrap().permissions().mode() & 0o777,
            0o400
        );
        assert_eq!(
            vmm.restored_generations
                .lock()
                .unwrap()
                .get("sandbox-live-r2"),
            Some(&Some(7))
        );
    }

    #[tokio::test]
    async fn create_vm_for_http_async_live_restore_returns_creating_and_transitions_to_running() {
        use tokio::sync::Notify;

        struct BlockingRestoreVmm {
            inner: CaptureTestVmm,
            started: Arc<Notify>,
            release: Arc<Notify>,
        }

        #[async_trait::async_trait]
        impl crate::vmm::VmmBackend for BlockingRestoreVmm {
            async fn launch(
                &self,
                spec: &crate::vmm::VmmLaunchSpec,
            ) -> Result<crate::vmm::VmmHandle, WorkerError> {
                if spec.restore_generation.is_some() {
                    self.started.notify_one();
                    self.release.notified().await;
                }
                self.inner.launch(spec).await
            }

            async fn stop(
                &self,
                vm_id: &str,
                handle: &crate::vmm::VmmHandle,
            ) -> Result<(), WorkerError> {
                self.inner.stop(vm_id, handle).await
            }

            async fn destroy(
                &self,
                vm_id: &str,
                handle: &crate::vmm::VmmHandle,
            ) -> Result<(), WorkerError> {
                self.inner.destroy(vm_id, handle).await
            }

            async fn pause(
                &self,
                vm_id: &str,
                handle: &crate::vmm::VmmHandle,
            ) -> Result<(), WorkerError> {
                self.inner.pause(vm_id, handle).await
            }

            async fn resume(
                &self,
                vm_id: &str,
                handle: &crate::vmm::VmmHandle,
            ) -> Result<(), WorkerError> {
                self.inner.resume(vm_id, handle).await
            }

            async fn snapshot(
                &self,
                vm_id: &str,
                handle: &crate::vmm::VmmHandle,
                destination_dir: &Path,
            ) -> Result<(), WorkerError> {
                self.inner.snapshot(vm_id, handle, destination_dir).await
            }

            async fn receive_migration(
                &self,
                vm_id: &str,
                handle: &crate::vmm::VmmHandle,
                receiver_url: &crate::ch_api::MigrationTransportUrl,
            ) -> Result<(), WorkerError> {
                self.inner
                    .receive_migration(vm_id, handle, receiver_url)
                    .await
            }

            async fn send_migration(
                &self,
                vm_id: &str,
                handle: &crate::vmm::VmmHandle,
                destination_url: &crate::ch_api::MigrationTransportUrl,
            ) -> Result<crate::vmm::MigrationTransferStats, WorkerError> {
                self.inner
                    .send_migration(vm_id, handle, destination_url)
                    .await
            }

            fn verify_pagemap(&self) -> Result<bool, WorkerError> {
                self.inner.verify_pagemap()
            }

            fn requires_existing_artifact_paths(&self) -> bool {
                self.inner.requires_existing_artifact_paths()
            }

            fn vm_volume_root(&self, vm_id: &str) -> Option<PathBuf> {
                self.inner.vm_volume_root(vm_id)
            }

            fn prepare_restored_volume_root(
                &self,
                vm_id: &str,
                uid_slot: &crate::uid_pool::UidSlot,
            ) -> Result<Option<PathBuf>, WorkerError> {
                self.inner.prepare_restored_volume_root(vm_id, uid_slot)
            }

            fn cleanup_restored_volume_root(&self, vm_id: &str) {
                self.inner.cleanup_restored_volume_root(vm_id);
            }
        }

        let dir = TempDir::new().unwrap();
        let started = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let vmm = Arc::new(BlockingRestoreVmm {
            inner: CaptureTestVmm::new(dir.path().join("volumes")),
            started: Arc::clone(&started),
            release: Arc::clone(&release),
        });
        let cfg = crate::manager::WorkerConfig {
            node_name: "metal-async-restore".into(),
            state_root: dir.path().join("state"),
            kernel_path: PathBuf::from("/opt/codewire/vmlinux"),
            snapshot_root: dir.path().join("snapshots"),
            total_vcpus: 32,
            total_memory_mib: 65_536,
            max_vms: 64,
            uid_base: crate::uid_pool::DEFAULT_UID_BASE,
        };
        let mgr = Arc::new(
            MetalVmManager::new(
                cfg,
                Arc::new(crate::cgroup::InMemoryCgroupManager::default()),
                Arc::new(crate::netns::InMemoryNetnsManager::default()),
                vmm,
            )
            .unwrap(),
        );

        mgr.create_vm(sample_create(
            "sandbox-src-async",
            "org-a",
            LaunchMode::ColdBoot,
        ))
        .await
        .unwrap();
        mgr.create_capture(CreateCaptureRequest {
            source_vm_id: "sandbox-src-async".into(),
            capture_name: "cw-ckpt-async1".into(),
            organization_id: "org-a".into(),
            stage: CaptureStageKind::Kept,
            volume_mode: CaptureVolumeMode::StandardVmLiveCheckpoint,
        })
        .await
        .unwrap();

        let initial = mgr
            .create_vm_for_http(sample_create(
                "sandbox-src-async-r1",
                "org-a",
                LaunchMode::CaptureRestore {
                    capture_name: "cw-ckpt-async1".into(),
                    restore_generation: Some(9),
                },
            ))
            .await
            .expect("async live restore must return immediately without blocking on rebind");
        assert_eq!(initial.phase, VmPhase::Creating);
        assert_eq!(initial.restore_generation, Some(9));

        tokio::time::timeout(Duration::from_secs(5), started.notified())
            .await
            .expect("background live-restore launch must start");

        let mid = mgr.get_vm("sandbox-src-async-r1").unwrap();
        assert_eq!(mid.phase, VmPhase::Creating);
        assert_eq!(mid.restore_generation, Some(9));

        release.notify_one();

        let mut became_running = false;
        for _ in 0..100 {
            let cur = mgr.get_vm("sandbox-src-async-r1").unwrap();
            if cur.phase == VmPhase::Running {
                assert_eq!(cur.restore_generation, None);
                became_running = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            became_running,
            "async live-restore VM must converge to Running"
        );
    }

    #[test]
    fn create_private_dir_chain_is_idempotent_and_rejects_symlinks() {
        let dir = TempDir::new().unwrap();
        let rel = Path::new("vms/5ead0001-0000-4000-8000-000000000001/checkpoints");
        let created = create_private_dir_chain(dir.path(), rel).unwrap();
        assert_eq!(created, dir.path().join(rel));
        for component in [
            dir.path().join("vms"),
            dir.path().join("vms/5ead0001-0000-4000-8000-000000000001"),
            created.clone(),
        ] {
            assert_eq!(
                fs::symlink_metadata(&component)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o7777,
                0o700
            );
        }

        // Second call over existing 0o700 directories succeeds cleanly without
        // needing chmod on already-0o700 parents.
        let again = create_private_dir_chain(dir.path(), rel).unwrap();
        assert_eq!(again, created);

        // Symlinked intermediate component is rejected fail-closed.
        let outside = TempDir::new().unwrap();
        let sym_base = TempDir::new().unwrap();
        std::os::unix::fs::symlink(outside.path(), sym_base.path().join("vms")).unwrap();
        assert!(create_private_dir_chain(sym_base.path(), rel).is_err());
    }

    #[tokio::test]
    async fn stage_capture_into_vm_skips_state_disk_when_dm_thin_cloned_and_enforces_tenant_isolation()
     {
        let dir = TempDir::new().unwrap();
        let (mgr, vmm) = test_manager(&dir, None);

        mgr.create_vm(sample_create(
            "sandbox-src-stage",
            "org-a",
            LaunchMode::ColdBoot,
        ))
        .await
        .unwrap();
        let src_root = vmm.vm_volume_root("sandbox-src-stage").unwrap();
        fs::create_dir_all(src_root.join(engine_snapshot_record_rel_dir())).unwrap();
        fs::write(
            src_root
                .join(engine_snapshot_record_rel_dir())
                .join("generation"),
            b"1\n",
        )
        .unwrap();
        fs::create_dir_all(src_root.join(engine_snapshot_checkpoint_rel_dir())).unwrap();
        fs::write(
            src_root
                .join(engine_snapshot_checkpoint_rel_dir())
                .join("config.json"),
            b"{}",
        )
        .unwrap();
        mgr.create_capture(CreateCaptureRequest {
            source_vm_id: "sandbox-src-stage".into(),
            capture_name: "cw-snap-stage1".into(),
            organization_id: "org-a".into(),
            stage: CaptureStageKind::Kept,
            volume_mode: CaptureVolumeMode::StandardVmLiveCheckpoint,
        })
        .await
        .unwrap();

        // Cross-tenant staging must fail closed.
        let cross_tenant_dest = TempDir::new().unwrap();
        let err = mgr.stage_capture_into_vm(
            "org-b",
            "cw-snap-stage1",
            cross_tenant_dest.path(),
            200_001,
            200_001,
            Some(1),
            false,
            false,
        );
        assert!(matches!(err, Err(WorkerError::EpochFencingViolation(_))));
        assert!(!cross_tenant_dest.path().join("vms").exists());

        // When `skip_state_disk = true` (dm-thin LV already cloned), `state.raw`
        // is not copied while live-checkpoint files are still staged.
        let dm_thin_dest = TempDir::new().unwrap();
        mgr.stage_capture_into_vm(
            "org-a",
            "cw-snap-stage1",
            dm_thin_dest.path(),
            200_002,
            200_002,
            Some(1),
            true,
            false,
        )
        .unwrap();
        assert!(
            !dm_thin_dest
                .path()
                .join(engine_state_disk_rel_path())
                .exists()
        );
        assert!(
            dm_thin_dest
                .path()
                .join(engine_snapshot_checkpoint_rel_dir())
                .is_dir()
        );
    }

    #[tokio::test]
    async fn stage_capture_into_vm_hardlinks_sealed_memory_ranges_and_bypasses_confidential() {
        use std::os::unix::fs::MetadataExt as _;

        let dir = TempDir::new().unwrap();
        let (mgr, vmm) = test_manager(&dir, None);

        mgr.create_vm(sample_create(
            "sandbox-src-ro-mem",
            "org-a",
            LaunchMode::ColdBoot,
        ))
        .await
        .unwrap();
        let src_root = vmm.vm_volume_root("sandbox-src-ro-mem").unwrap();
        fs::create_dir_all(src_root.join(engine_snapshot_record_rel_dir())).unwrap();
        fs::write(
            src_root
                .join(engine_snapshot_record_rel_dir())
                .join("generation"),
            b"1\n",
        )
        .unwrap();
        let src_ckpt = src_root.join(engine_snapshot_checkpoint_rel_dir());
        fs::create_dir_all(&src_ckpt).unwrap();
        fs::write(src_ckpt.join("config.json"), b"{\"cpus\":1}").unwrap();
        fs::write(src_ckpt.join("state.json"), b"{\"ok\":true}").unwrap();
        fs::write(src_ckpt.join(MEMORY_RANGES_FILENAME), vec![0x5a_u8; 4096]).unwrap();

        mgr.create_capture(CreateCaptureRequest {
            source_vm_id: "sandbox-src-ro-mem".into(),
            capture_name: "cw-snap-ro-mem".into(),
            organization_id: "org-a".into(),
            stage: CaptureStageKind::Kept,
            volume_mode: CaptureVolumeMode::StandardVmLiveCheckpoint,
        })
        .await
        .unwrap();

        let cap_dir = mgr.config.snapshot_root.join("cw-snap-ro-mem");
        let cap_ckpt_dir = cap_dir.join(snapshot_checkpoint_rel_dir());
        let cap_mem = cap_ckpt_dir.join(MEMORY_RANGES_FILENAME);
        let cap_cfg = cap_ckpt_dir.join("config.json");
        let cap_state = cap_ckpt_dir.join("state.json");
        let cap_disk = cap_dir.join(capture_state_disk_rel_path());
        let cap_meta = cap_dir.join(CAPTURE_META_FILENAME);

        // snapshot_root must be 0o711 (non-listable), tenant capture dirs
        // must be 0o700, non-memory capture files must be 0o400, and only
        // memory-ranges keeps 0o444 inside the 0o700 dir for RO hardlinks.
        assert_eq!(
            fs::metadata(&mgr.config.snapshot_root).unwrap().mode() & 0o7777,
            0o711
        );
        assert_eq!(fs::metadata(&cap_dir).unwrap().mode() & 0o7777, 0o700);
        assert_eq!(fs::metadata(&cap_ckpt_dir).unwrap().mode() & 0o7777, 0o700);
        assert_eq!(fs::metadata(&cap_disk).unwrap().mode() & 0o7777, 0o400);
        assert_eq!(fs::metadata(&cap_cfg).unwrap().mode() & 0o7777, 0o400);
        assert_eq!(fs::metadata(&cap_state).unwrap().mode() & 0o7777, 0o400);
        assert_eq!(fs::metadata(&cap_meta).unwrap().mode() & 0o7777, 0o400);
        assert_eq!(fs::metadata(&cap_mem).unwrap().mode() & 0o7777, 0o444);

        // Standard (non-confidential) restore hardlinks sealed 0o444
        // `memory-ranges` directly while isolating `config.json` and `state.json`.
        let std_dest = TempDir::new().unwrap();
        mgr.stage_capture_into_vm(
            "org-a",
            "cw-snap-ro-mem",
            std_dest.path(),
            200_010,
            200_010,
            Some(1),
            false,
            false,
        )
        .unwrap();
        let std_mem = std_dest
            .path()
            .join(engine_snapshot_checkpoint_rel_dir())
            .join(MEMORY_RANGES_FILENAME);
        let std_cfg = std_dest
            .path()
            .join(engine_snapshot_checkpoint_rel_dir())
            .join("config.json");
        assert_eq!(
            fs::metadata(&cap_mem).unwrap().ino(),
            fs::metadata(&std_mem).unwrap().ino(),
            "standard capture restore must hardlink sealed 0o444 memory-ranges"
        );
        assert_eq!(fs::metadata(&std_mem).unwrap().mode() & 0o7777, 0o444);
        assert_eq!(fs::metadata(&std_mem).unwrap().nlink(), 2);
        assert_ne!(
            fs::metadata(&cap_cfg).unwrap().ino(),
            fs::metadata(&std_cfg).unwrap().ino(),
            "per-VM config.json must stay an isolated private inode"
        );
        assert_eq!(fs::metadata(&std_cfg).unwrap().mode() & 0o7777, 0o400);

        // Confidential / SEV-SNP explicitly bypasses RO hardlinking.
        let conf_dest = TempDir::new().unwrap();
        mgr.stage_capture_into_vm(
            "org-a",
            "cw-snap-ro-mem",
            conf_dest.path(),
            200_011,
            200_011,
            Some(1),
            false,
            true,
        )
        .unwrap();
        let conf_mem = conf_dest
            .path()
            .join(engine_snapshot_checkpoint_rel_dir())
            .join(MEMORY_RANGES_FILENAME);
        assert_ne!(
            fs::metadata(&cap_mem).unwrap().ino(),
            fs::metadata(&conf_mem).unwrap().ino(),
            "confidential restore must bypass shared RO hardlinking"
        );
        assert_eq!(fs::metadata(&conf_mem).unwrap().mode() & 0o7777, 0o400);
        assert_eq!(fs::metadata(&conf_mem).unwrap().nlink(), 1);
    }

    #[test]
    fn stage_checkpoint_dir_for_restore_rejects_symlinks_and_avoids_hardlinking_writable_memory() {
        use std::os::unix::fs::MetadataExt as _;

        let dir = TempDir::new().unwrap();
        let src = dir.path().join("src");
        fs::create_dir_all(&src).unwrap();
        let writable_mem = src.join(MEMORY_RANGES_FILENAME);
        fs::write(&writable_mem, vec![0x33_u8; 4096]).unwrap();
        fs::set_permissions(&writable_mem, fs::Permissions::from_mode(0o644)).unwrap();

        // Writable 0o644 memory-ranges must never be hardlinked.
        let dst = dir.path().join("dst");
        let mode = stage_checkpoint_dir_for_restore(&src, &dst, true).unwrap();
        assert_ne!(mode, "hardlink");
        let dst_mem = dst.join(MEMORY_RANGES_FILENAME);
        assert_ne!(
            fs::metadata(&writable_mem).unwrap().ino(),
            fs::metadata(&dst_mem).unwrap().ino()
        );
        assert_eq!(fs::metadata(&dst_mem).unwrap().mode() & 0o7777, 0o400);

        // Symlinked memory-ranges must be rejected fail-closed.
        let sym_src = dir.path().join("sym-src");
        fs::create_dir_all(&sym_src).unwrap();
        std::os::unix::fs::symlink(&writable_mem, sym_src.join(MEMORY_RANGES_FILENAME)).unwrap();
        let sym_dst = dir.path().join("sym-dst");
        assert!(stage_checkpoint_dir_for_restore(&sym_src, &sym_dst, true).is_err());
    }

    #[tokio::test]
    async fn suspend_and_capture_trigger_best_effort_guest_fstrim_before_pause_or_snapshot() {
        use std::sync::Mutex as StdMutex;

        struct RecordingTrimVmm {
            events: Arc<StdMutex<Vec<String>>>,
            fail_trim: bool,
        }

        #[async_trait]
        impl VmmBackend for RecordingTrimVmm {
            async fn launch(&self, spec: &VmmLaunchSpec) -> Result<VmmHandle, WorkerError> {
                Ok(VmmHandle {
                    pid: 4242,
                    api_socket: spec.vm_state_dir.join("api.sock"),
                })
            }

            async fn trim_guest_filesystems(
                &self,
                vm_id: &str,
                _budget: std::time::Duration,
            ) -> Result<(), WorkerError> {
                self.events.lock().unwrap().push(format!("trim:{vm_id}"));
                if self.fail_trim {
                    return Err(WorkerError::Vmm("simulated trim failure".into()));
                }
                Ok(())
            }

            async fn pause(&self, vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
                self.events.lock().unwrap().push(format!("pause:{vm_id}"));
                Ok(())
            }

            async fn resume(&self, _: &str, _: &VmmHandle) -> Result<(), WorkerError> {
                Ok(())
            }

            async fn snapshot(&self, _: &str, _: &VmmHandle, _: &Path) -> Result<(), WorkerError> {
                Ok(())
            }

            async fn receive_migration(
                &self,
                _: &str,
                _: &VmmHandle,
                _: &MigrationTransportUrl,
            ) -> Result<(), WorkerError> {
                Ok(())
            }

            async fn send_migration(
                &self,
                _: &str,
                _: &VmmHandle,
                _: &MigrationTransportUrl,
            ) -> Result<MigrationTransferStats, WorkerError> {
                Ok(MigrationTransferStats {
                    bytes_transferred: 0,
                    transfer_duration_ms: 0,
                    sparse_pagemap_enabled: true,
                })
            }

            async fn stop(&self, _: &str, _: &VmmHandle) -> Result<(), WorkerError> {
                Ok(())
            }

            async fn destroy(&self, _: &str, _: &VmmHandle) -> Result<(), WorkerError> {
                Ok(())
            }

            fn verify_pagemap(&self) -> Result<bool, WorkerError> {
                Ok(true)
            }

            fn requires_existing_artifact_paths(&self) -> bool {
                false
            }
        }

        let dir = TempDir::new().unwrap();
        let events = Arc::new(StdMutex::new(Vec::new()));
        let cfg = WorkerConfig {
            node_name: "metal-node-trim".into(),
            state_root: dir.path().join("state"),
            kernel_path: PathBuf::from("/var/lib/cw/vmlinux"),
            snapshot_root: dir.path().join("snapshots"),
            total_vcpus: 16,
            total_memory_mib: 32_768,
            max_vms: 32,
            uid_base: 200_000,
        };
        let mgr = MetalVmManager::new(
            cfg,
            Arc::new(crate::cgroup::InMemoryCgroupManager::default()),
            Arc::new(crate::netns::InMemoryNetnsManager::default()),
            Arc::new(RecordingTrimVmm {
                events: Arc::clone(&events),
                fail_trim: true,
            }),
        )
        .unwrap();

        mgr.create_vm(sample_create(
            "vm-trim-src",
            "org-trim",
            LaunchMode::ColdBoot,
        ))
        .await
        .unwrap();

        // Running capture invokes best-effort guest trim and still succeeds on trim error.
        mgr.create_capture(CreateCaptureRequest {
            capture_name: "cw-snap-trim-1".into(),
            source_vm_id: "vm-trim-src".into(),
            organization_id: "org-trim".into(),
            stage: CaptureStageKind::Kept,
            volume_mode: CaptureVolumeMode::StandardVm,
        })
        .await
        .unwrap();
        assert_eq!(*events.lock().unwrap(), vec!["trim:vm-trim-src"]);

        // suspend_vm invokes guest trim BEFORE pause and still succeeds on trim error.
        events.lock().unwrap().clear();
        mgr.suspend_vm("vm-trim-src").await.unwrap();
        assert_eq!(
            *events.lock().unwrap(),
            vec!["trim:vm-trim-src", "pause:vm-trim-src"]
        );

        // Capturing an already-paused VM skips guest trim.
        events.lock().unwrap().clear();
        mgr.create_capture(CreateCaptureRequest {
            capture_name: "cw-snap-trim-2".into(),
            source_vm_id: "vm-trim-src".into(),
            organization_id: "org-trim".into(),
            stage: CaptureStageKind::Kept,
            volume_mode: CaptureVolumeMode::StandardVm,
        })
        .await
        .unwrap();
        assert!(events.lock().unwrap().is_empty());
    }

    #[test]
    fn promote_capture_race_loss_cleans_up_clear_dir_and_unused_dm_thin_lv() {
        use crate::dm_thin::{
            DmThinConfig, DmThinPool, LvmBinary, LvmCommandExecutor, LvmCommandOutput,
        };
        use std::collections::HashSet;
        use std::sync::Mutex as StdMutex;

        struct RacingPromoteExecutor {
            lvs: StdMutex<HashSet<String>>,
            kept_dir: PathBuf,
            winner_dm_thin: bool,
        }

        impl LvmCommandExecutor for RacingPromoteExecutor {
            fn run(
                &self,
                binary: LvmBinary,
                args: &[String],
            ) -> Result<LvmCommandOutput, WorkerError> {
                match binary {
                    LvmBinary::Lvs => {
                        let target = args.last().cloned().unwrap_or_default();
                        let lv = target.rsplit('/').next().unwrap_or(&target);
                        let exists = self.lvs.lock().unwrap().contains(lv);
                        Ok(LvmCommandOutput {
                            status_code: if exists { 0 } else { 5 },
                            stdout: String::new(),
                            stderr: if exists {
                                String::new()
                            } else {
                                "Failed to find logical volume".into()
                            },
                        })
                    }
                    LvmBinary::LvCreate => {
                        if let Some(pos) = args.iter().position(|a| a == "-n" || a == "--name")
                            && let Some(lv) = args.get(pos + 1)
                        {
                            self.lvs.lock().unwrap().insert(lv.clone());
                            // Simulate a concurrent winner publishing `kept_dir`
                            // after our pre-check and before `fs::rename`.
                            fs::create_dir_all(&self.kept_dir).unwrap();
                            let winner_meta = CaptureRecord {
                                capture_name: self
                                    .kept_dir
                                    .file_name()
                                    .unwrap()
                                    .to_string_lossy()
                                    .into_owned(),
                                source_vm_id: "vm-race".into(),
                                organization_id: "org-race".into(),
                                node_name: "test-node".into(),
                                stage: CaptureStageKind::Kept,
                                volume_mode: CaptureVolumeMode::StandardVm,
                                clearing_state: CaptureClearingState::Succeeded { report: None },
                                size_bytes: 4096,
                                already_exists: false,
                                dm_thin_snapshot: self.winner_dm_thin,
                            };
                            write_capture_meta(&self.kept_dir, &winner_meta).unwrap();
                        }
                        Ok(LvmCommandOutput {
                            status_code: 0,
                            stdout: String::new(),
                            stderr: String::new(),
                        })
                    }
                    LvmBinary::LvRemove => {
                        let target = args.last().cloned().unwrap_or_default();
                        let lv = target.rsplit('/').next().unwrap_or(&target);
                        self.lvs.lock().unwrap().remove(lv);
                        Ok(LvmCommandOutput {
                            status_code: 0,
                            stdout: String::new(),
                            stderr: String::new(),
                        })
                    }
                    _ => Ok(LvmCommandOutput {
                        status_code: 0,
                        stdout: String::new(),
                        stderr: String::new(),
                    }),
                }
            }
        }

        for (kept_name, winner_dm_thin, expect_lv_preserved) in [
            ("cw-snap-race-rollback", false, false),
            ("cw-snap-race-keep-lv", true, true),
        ] {
            let dir = TempDir::new().unwrap();
            let cfg = WorkerConfig {
                node_name: "metal-node-race".into(),
                state_root: dir.path().join("state"),
                kernel_path: PathBuf::from("/var/lib/cw/vmlinux"),
                snapshot_root: dir.path().join("snapshots"),
                total_vcpus: 16,
                total_memory_mib: 32_768,
                max_vms: 32,
                uid_base: 200_000,
            };
            let snapshot_root = cfg.snapshot_root.clone();
            fs::create_dir_all(&snapshot_root).unwrap();
            let clear_dir = snapshot_root.join(format!("{kept_name}-clear"));
            let kept_dir = snapshot_root.join(kept_name);
            fs::create_dir_all(&clear_dir).unwrap();
            let clear_meta = CaptureRecord {
                capture_name: format!("{kept_name}-clear"),
                source_vm_id: "vm-race".into(),
                organization_id: "org-race".into(),
                node_name: "test-node".into(),
                stage: CaptureStageKind::Clearing,
                volume_mode: CaptureVolumeMode::StandardVm,
                clearing_state: CaptureClearingState::Succeeded { report: None },
                size_bytes: 4096,
                already_exists: false,
                dm_thin_snapshot: true,
            };
            write_capture_meta(&clear_dir, &clear_meta).unwrap();

            let clear_lv = crate::dm_thin::snapshot_lv_name(&format!("{kept_name}-clear")).unwrap();
            let kept_lv = crate::dm_thin::snapshot_lv_name(kept_name).unwrap();
            let exec = Arc::new(RacingPromoteExecutor {
                lvs: StdMutex::new(HashSet::from([clear_lv])),
                kept_dir: kept_dir.clone(),
                winner_dm_thin,
            });
            let pool = DmThinPool::with_executor(
                DmThinConfig::parse_pool_spec("cw-vg/thinpool").unwrap(),
                exec.clone(),
            )
            .without_host_device_permissions();

            let mgr = MetalVmManager::new(
                cfg,
                Arc::new(crate::cgroup::InMemoryCgroupManager::default()),
                Arc::new(crate::netns::InMemoryNetnsManager::default()),
                Arc::new(crate::vmm::InProcessVmmBackend::new()),
            )
            .unwrap()
            .with_dm_thin_pool(Arc::new(pool));

            let res = mgr
                .promote_capture(kept_name)
                .expect("race loss returns existing");
            assert!(res.already_exists);
            assert!(
                !clear_dir.exists(),
                "losing promote_capture race must remove leftover clear_dir"
            );
            assert_eq!(
                exec.lvs.lock().unwrap().contains(&kept_lv),
                expect_lv_preserved,
                "winner_dm_thin={winner_dm_thin} LV state mismatch"
            );
        }
    }
}
