//! Persistent volume storage backend for `cw-metal-worker`.
//!
//! Supports both:
//! - **XFS `FICLONE` sparse raw files** (`<state_root>/volumes/<volume_id>.raw`,
//!   default when `CW_METAL_DM_THIN_POOL` is unset), providing O(1) CoW forks
//!   via `ioctl(FICLONE)` and `O_DIRECT` + `io_uring` passthrough.
//! - **LVM `dm-thin` logical volumes** (`cw-vol-<volume_id>` when
//!   `CW_METAL_DM_THIN_POOL` is configured), providing O(1) CoW thin snapshots
//!   and raw block devices.
//!
//! Security invariants:
//! - Volume identifiers are strictly validated (ASCII alphanumeric, `-`, `_`,
//!   1..=64 bytes, zero path separators or traversal).
//! - At rest, file-backed volumes remain `0:0` mode `0600` under
//!   `<state_root>/volumes/` (directory mode `0711` for execute-only traverse
//!   without peer listing). On VM attach, the canonical file is verified to be
//!   a regular non-symlink file, `chmod`ded (`0400` read-only / `0600`
//!   read-write) and `chown`ed to the VM's dedicated unprivileged `(uid, gid)`
//!   slot while holding the volume lock, and passed to Cloud Hypervisor via
//!   `--disk path=...` (Landlock allowlists that exact path). On detach, data
//!   is flushed and ownership is restored to `0:0` mode `0600` before
//!   releasing the attachment entry.
//! - An in-memory single-writer attachment lock serializes ensure, attach,
//!   detach, and delete operations and rejects double-attach or
//!   delete-while-attached (`WorkerError::Conflict`) even independently of
//!   orchestration's database lock.

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use crate::credentials::chown_if_root;
use crate::disk_io::{CloneMode, copy_regular_reflink_or_sparse, disk_supports_direct_io};
use crate::dm_thin::{DmThinPool, persistent_volume_lv_name};
use crate::error::WorkerError;

/// Default persistent volume size (GiB) when omitted.
pub const DEFAULT_VOLUME_SIZE_GIB: u32 = 10;
/// Maximum persistent volume size (GiB) admitted on a worker.
pub const MAX_VOLUME_SIZE_GIB: u32 = 500;
/// Bytes per GiB.
pub const BYTES_PER_GIB: u64 = 1024 * 1024 * 1024;
/// Maximum validated volume ID length.
const MAX_VOLUME_ID_LEN: usize = 64;

pub use codewire_metal_types::volumes::{EnsureVolumeRequest, VolumeBackendKind, WorkerVolumeInfo};

/// Live attachment prepared for one VM launch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreparedVolumeAttachment {
    pub volume_id: String,
    pub serial: String,
    pub mount_path: String,
    pub read_only: bool,
    pub host_path: PathBuf,
    pub direct_io: bool,
}

#[derive(Clone, Debug)]
struct ActiveAttachment {
    vm_id: String,
    /// Canonical volume file path or dm-thin device path.
    canonical_path: PathBuf,
}

/// Validates a volume identifier used in file names and LVM LV names.
pub fn validate_volume_id(volume_id: &str) -> Result<(), WorkerError> {
    if volume_id.is_empty() || volume_id.len() > MAX_VOLUME_ID_LEN {
        return Err(WorkerError::InvalidRequest(format!(
            "volume_id must be 1..={MAX_VOLUME_ID_LEN} ASCII characters"
        )));
    }
    if !volume_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        || !volume_id
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
    {
        return Err(WorkerError::InvalidRequest(format!(
            "invalid volume_id {volume_id:?}: must start with ASCII alphanumeric and contain only [A-Za-z0-9_-]"
        )));
    }
    Ok(())
}

/// Validates requested volume size in GiB (`1..=500`).
pub fn validate_volume_size_gib(size_gib: u32) -> Result<(), WorkerError> {
    if !(1..=MAX_VOLUME_SIZE_GIB).contains(&size_gib) {
        return Err(WorkerError::InvalidRequest(format!(
            "volume size_gib {size_gib} must be in 1..={MAX_VOLUME_SIZE_GIB}"
        )));
    }
    Ok(())
}

/// Node-local persistent volume store supporting XFS `FICLONE` sparse `.raw`
/// files and optional `dm-thin` LVs.
#[derive(Clone)]
pub struct VolumeStore {
    volumes_dir: PathBuf,
    dm_thin: Option<Arc<DmThinPool>>,
    attached: Arc<Mutex<HashMap<String, ActiveAttachment>>>,
}

impl std::fmt::Debug for VolumeStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VolumeStore")
            .field("volumes_dir", &self.volumes_dir)
            .field("backend", &self.backend_kind())
            .finish()
    }
}

impl VolumeStore {
    /// Creates a new volume store rooted at `<state_root>/volumes`.
    pub fn new(state_root: &Path, dm_thin: Option<Arc<DmThinPool>>) -> Result<Self, WorkerError> {
        let volumes_dir = state_root.join("volumes");
        fs::create_dir_all(&volumes_dir).map_err(WorkerError::Io)?;
        // Execute-only traverse for non-root VM UIDs so Cloud Hypervisor can
        // open its own Landlock-allowed volume file without listing peers.
        fs::set_permissions(&volumes_dir, fs::Permissions::from_mode(0o711))
            .map_err(WorkerError::Io)?;
        Ok(Self {
            volumes_dir,
            dm_thin,
            attached: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    pub fn backend_kind(&self) -> VolumeBackendKind {
        if self.dm_thin.is_some() {
            VolumeBackendKind::DmThin
        } else {
            VolumeBackendKind::XfsRaw
        }
    }

    /// Canonical host directory holding file-backed persistent volumes
    /// (`<state_root>/volumes`, mode `0711`).
    pub fn volumes_dir(&self) -> &Path {
        &self.volumes_dir
    }

    /// Returns `true` when `vm_id` currently holds one or more attached
    /// persistent volumes.
    pub fn has_attached_volumes_for_vm(&self, vm_id: &str) -> bool {
        self.attached
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .any(|entry| entry.vm_id == vm_id)
    }

    /// Return the sorted list of persistent volume IDs currently attached to `vm_id`.
    pub fn attached_volume_ids_for_vm(&self, vm_id: &str) -> Vec<String> {
        let mut ids: Vec<String> = self
            .attached
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|(_, entry)| entry.vm_id == vm_id)
            .map(|(vol_id, _)| vol_id.clone())
            .collect();
        ids.sort();
        ids
    }

    /// Re-hydrates in-memory volume attachment ownership for a live VM adopted
    /// across worker restart from its persisted `VmControlManifest`.
    ///
    /// Restoring these entries ensures `has_attached_volumes_for_vm` returns
    /// `true` (so destroy takes the synchronous volume-teardown path), blocks
    /// concurrent double-attach to another VM, and preserves `attached_volumes`
    /// when control manifests are re-persisted.
    pub fn restore_adopted_attachments(
        &self,
        vm_id: &str,
        volume_ids: &[String],
    ) -> Result<(), WorkerError> {
        if volume_ids.is_empty() {
            return Ok(());
        }
        let mut attached = self.attached.lock().unwrap_or_else(PoisonError::into_inner);
        let mut pending: Vec<(String, PathBuf)> = Vec::with_capacity(volume_ids.len());
        for volume_id in volume_ids {
            validate_volume_id(volume_id)?;
            if let Some(existing) = attached.get(volume_id) {
                return Err(WorkerError::Conflict(format!(
                    "adopted volume {volume_id} is already attached to vm {}",
                    existing.vm_id
                )));
            }
            let canonical_path = if let Some(pool) = &self.dm_thin {
                let lv_name = persistent_volume_lv_name(volume_id)?;
                pool.lv_device_path(&lv_name)?
            } else {
                self.raw_volume_path(volume_id)?
            };
            pending.push((volume_id.clone(), canonical_path));
        }
        for (volume_id, canonical_path) in pending {
            attached.insert(
                volume_id,
                ActiveAttachment {
                    vm_id: vm_id.to_owned(),
                    canonical_path,
                },
            );
        }
        Ok(())
    }

    fn raw_volume_path(&self, volume_id: &str) -> Result<PathBuf, WorkerError> {
        validate_volume_id(volume_id)?;
        let path = self.volumes_dir.join(format!("{volume_id}.raw"));
        if !path.starts_with(&self.volumes_dir)
            || path
                .components()
                .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
        {
            return Err(WorkerError::InvalidRequest(format!(
                "derived volume path escapes volumes_dir: {}",
                path.display()
            )));
        }
        Ok(path)
    }

    fn validate_regular_non_symlink(path: &Path) -> Result<fs::Metadata, WorkerError> {
        let meta = fs::symlink_metadata(path).map_err(WorkerError::Io)?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(WorkerError::InvalidRequest(format!(
                "refusing symlink or non-regular volume file {}",
                path.display()
            )));
        }
        Ok(meta)
    }

    /// Creates a persistent volume if absent, or forks it via O(1) CoW
    /// (`FICLONE` on XFS or `lvcreate -s` on `dm-thin`) when `source_volume_id`
    /// is supplied.
    pub fn ensure_volume(
        &self,
        req: &EnsureVolumeRequest,
    ) -> Result<WorkerVolumeInfo, WorkerError> {
        let attached = self.attached.lock().unwrap_or_else(PoisonError::into_inner);
        self.ensure_volume_locked(&attached, req)
    }

    fn ensure_volume_locked(
        &self,
        attached: &HashMap<String, ActiveAttachment>,
        req: &EnsureVolumeRequest,
    ) -> Result<WorkerVolumeInfo, WorkerError> {
        validate_volume_id(&req.volume_id)?;
        validate_volume_size_gib(req.size_gib)?;
        if let Some(src) = &req.source_volume_id {
            validate_volume_id(src)?;
            if src == &req.volume_id {
                return Err(WorkerError::InvalidRequest(
                    "source_volume_id must differ from volume_id".into(),
                ));
            }
        }

        if let Some(pool) = &self.dm_thin {
            return self.ensure_dm_thin_volume_locked(attached, pool, req);
        }
        self.ensure_xfs_raw_volume_locked(attached, req)
    }

    fn ensure_xfs_raw_volume_locked(
        &self,
        attached: &HashMap<String, ActiveAttachment>,
        req: &EnsureVolumeRequest,
    ) -> Result<WorkerVolumeInfo, WorkerError> {
        let dst = self.raw_volume_path(&req.volume_id)?;
        let expected_bytes = u64::from(req.size_gib) * BYTES_PER_GIB;
        let mut clone_mode: Option<CloneMode> = None;

        let existing_meta = match fs::symlink_metadata(&dst) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err(WorkerError::InvalidRequest(format!(
                        "refusing symlink or non-regular volume file {}",
                        dst.display()
                    )));
                }
                Some(meta)
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
            Err(err) => return Err(WorkerError::Io(err)),
        };

        let meta = if let Some(meta) = existing_meta {
            meta
        } else {
            if let Some(src_id) = &req.source_volume_id {
                let src = self.raw_volume_path(src_id)?;
                match fs::symlink_metadata(&src) {
                    Ok(src_meta) => {
                        if src_meta.file_type().is_symlink() || !src_meta.file_type().is_file() {
                            return Err(WorkerError::InvalidRequest(format!(
                                "refusing symlink or non-regular source volume {}",
                                src.display()
                            )));
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        return Err(WorkerError::NotFound(format!(
                            "source volume {src_id} not found on worker"
                        )));
                    }
                    Err(err) => return Err(WorkerError::Io(err)),
                }
                let (_bytes, mode) = copy_regular_reflink_or_sparse(&src, &dst, 0o600, true)
                    .map_err(WorkerError::Io)?;
                clone_mode = Some(mode);
                let cloned_meta = Self::validate_regular_non_symlink(&dst)?;
                if expected_bytes > cloned_meta.len() {
                    let mut opts = OpenOptions::new();
                    opts.write(true);
                    #[cfg(target_os = "linux")]
                    opts.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
                    let file = opts.open(&dst).map_err(WorkerError::Io)?;
                    file.set_len(expected_bytes).map_err(WorkerError::Io)?;
                }
            } else {
                let mut opts = OpenOptions::new();
                opts.create_new(true).read(true).write(true).mode(0o600);
                #[cfg(target_os = "linux")]
                opts.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
                let file = opts.open(&dst).map_err(WorkerError::Io)?;
                file.set_len(expected_bytes).map_err(WorkerError::Io)?;
                file.sync_all().map_err(WorkerError::Io)?;
            }
            fs::set_permissions(&dst, fs::Permissions::from_mode(0o600))
                .map_err(WorkerError::Io)?;
            chown_if_root(&dst, 0, 0)?;
            Self::validate_regular_non_symlink(&dst)?
        };

        let attached_vm_id = attached.get(&req.volume_id).map(|a| a.vm_id.clone());

        Ok(WorkerVolumeInfo {
            volume_id: req.volume_id.clone(),
            backend: VolumeBackendKind::XfsRaw,
            size_bytes: meta.len(),
            allocated_bytes: meta.blocks().saturating_mul(512),
            attached_vm_id,
            clone_mode: clone_mode.map(|m| m.as_str().to_owned()),
        })
    }

    fn ensure_dm_thin_volume_locked(
        &self,
        attached: &HashMap<String, ActiveAttachment>,
        pool: &DmThinPool,
        req: &EnsureVolumeRequest,
    ) -> Result<WorkerVolumeInfo, WorkerError> {
        let lv_name = persistent_volume_lv_name(&req.volume_id)?;
        let mut clone_mode = None;

        if !pool.lv_exists(&lv_name)? {
            if let Some(src_id) = &req.source_volume_id {
                let src_lv = persistent_volume_lv_name(src_id)?;
                if !pool.lv_exists(&src_lv)? {
                    return Err(WorkerError::NotFound(format!(
                        "source volume {src_id} not found on dm-thin pool"
                    )));
                }
                pool.clone_thin_snapshot(&src_lv, &lv_name, false)?;
                clone_mode = Some("dm_thin_snapshot".to_owned());
            } else {
                pool.create_thin_lv(&lv_name, req.size_gib)?;
            }
        }

        let attached_vm_id = attached.get(&req.volume_id).map(|a| a.vm_id.clone());

        Ok(WorkerVolumeInfo {
            volume_id: req.volume_id.clone(),
            backend: VolumeBackendKind::DmThin,
            size_bytes: u64::from(req.size_gib) * BYTES_PER_GIB,
            allocated_bytes: 0,
            attached_vm_id,
            clone_mode,
        })
    }

    /// Inspects a local volume if present on this worker.
    pub fn get_volume(&self, volume_id: &str) -> Result<WorkerVolumeInfo, WorkerError> {
        validate_volume_id(volume_id)?;
        let attached = self.attached.lock().unwrap_or_else(PoisonError::into_inner);
        let attached_vm_id = attached.get(volume_id).map(|a| a.vm_id.clone());

        if let Some(pool) = &self.dm_thin {
            let lv_name = persistent_volume_lv_name(volume_id)?;
            if !pool.lv_exists(&lv_name)? {
                return Err(WorkerError::NotFound(format!(
                    "volume {volume_id} not found"
                )));
            }
            return Ok(WorkerVolumeInfo {
                volume_id: volume_id.to_owned(),
                backend: VolumeBackendKind::DmThin,
                size_bytes: 0,
                allocated_bytes: 0,
                attached_vm_id,
                clone_mode: None,
            });
        }

        let path = self.raw_volume_path(volume_id)?;
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err(WorkerError::InvalidRequest(format!(
                        "refusing symlink or non-regular volume file {}",
                        path.display()
                    )));
                }
                meta
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Err(WorkerError::NotFound(format!(
                    "volume {volume_id} not found"
                )));
            }
            Err(err) => return Err(WorkerError::Io(err)),
        };
        Ok(WorkerVolumeInfo {
            volume_id: volume_id.to_owned(),
            backend: VolumeBackendKind::XfsRaw,
            size_bytes: meta.len(),
            allocated_bytes: meta.blocks().saturating_mul(512),
            attached_vm_id,
            clone_mode: None,
        })
    }

    /// Deletes a local persistent volume if not attached to any VM, holding
    /// the attachment lock across the backing file or LV removal to prevent
    /// TOCTOU races with concurrent attaches.
    pub fn delete_volume(&self, volume_id: &str) -> Result<(), WorkerError> {
        validate_volume_id(volume_id)?;
        let attached = self.attached.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(active) = attached.get(volume_id) {
            return Err(WorkerError::Conflict(format!(
                "volume {volume_id} is currently attached to vm {}",
                active.vm_id
            )));
        }

        if let Some(pool) = &self.dm_thin {
            let lv_name = persistent_volume_lv_name(volume_id)?;
            if pool.lv_exists(&lv_name)? {
                pool.remove_lv(&lv_name)?;
            }
            return Ok(());
        }

        let path = self.raw_volume_path(volume_id)?;
        match fs::symlink_metadata(&path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err(WorkerError::InvalidRequest(format!(
                        "refusing to delete symlink or non-regular volume file {}",
                        path.display()
                    )));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(err) => return Err(WorkerError::Io(err)),
        }
        match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(WorkerError::Io(err)),
        }
    }

    /// Ensures the volume exists and attaches it exclusively to `vm_id`,
    /// holding the attachment lock across file validation, `chmod`, `chown`,
    /// and registration so no concurrent attach or delete can race with
    /// ownership changes.
    #[allow(clippy::too_many_arguments)]
    pub fn attach_for_vm(
        &self,
        vm_id: &str,
        vm_state_dir: &Path,
        slot_index: usize,
        volume_id: &str,
        organization_id: &str,
        size_gib: u32,
        serial: &str,
        mount_path: &str,
        read_only: bool,
        uid: u32,
        gid: u32,
    ) -> Result<PreparedVolumeAttachment, WorkerError> {
        validate_volume_id(volume_id)?;
        validate_volume_size_gib(size_gib)?;

        // Hold the attachment mutex across ensure, symlink validation, chmod,
        // chown, and attachment insertion so concurrent attaches or deletes
        // cannot race on file existence or ownership. Reject any volume that
        // already has an active attachment — including a retry for the same
        // `vm_id` while a previous launch's dying VMM still holds the lock.
        let mut attached = self.attached.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(existing) = attached.get(volume_id) {
            return Err(WorkerError::Conflict(format!(
                "volume {volume_id} is already attached to vm {}",
                existing.vm_id
            )));
        }

        self.ensure_volume_locked(
            &attached,
            &EnsureVolumeRequest {
                volume_id: volume_id.to_owned(),
                organization_id: organization_id.to_owned(),
                size_gib,
                source_volume_id: None,
            },
        )?;

        let (host_path, canonical_path, direct_io) = if let Some(pool) = &self.dm_thin {
            let lv_name = persistent_volume_lv_name(volume_id)?;
            let device_path = pool.lv_device_path(&lv_name)?;
            pool.apply_device_ownership_for_volume(&device_path, uid, gid)?;
            (device_path.clone(), device_path, true)
        } else {
            let _ = (vm_state_dir, slot_index);
            let canonical = self.raw_volume_path(volume_id)?;
            Self::validate_regular_non_symlink(&canonical)?;
            // Re-own to root (0:0) BEFORE `chmod` so `set_permissions` succeeds
            // without `CAP_FOWNER` even on retry/re-attach of a volume still
            // owned by a previous non-root VM UID.
            chown_if_root(&canonical, 0, 0)?;
            let mode = if read_only { 0o400 } else { 0o600 };
            fs::set_permissions(&canonical, fs::Permissions::from_mode(mode))
                .map_err(WorkerError::Io)?;
            if let Err(err) = chown_if_root(&canonical, uid, gid) {
                let _ = fs::set_permissions(&canonical, fs::Permissions::from_mode(0o600));
                return Err(err);
            }
            let direct_io = disk_supports_direct_io(&canonical);
            (canonical.clone(), canonical, direct_io)
        };

        attached.insert(
            volume_id.to_owned(),
            ActiveAttachment {
                vm_id: vm_id.to_owned(),
                canonical_path,
            },
        );

        Ok(PreparedVolumeAttachment {
            volume_id: volume_id.to_owned(),
            serial: serial.to_owned(),
            mount_path: mount_path.to_owned(),
            read_only,
            host_path,
            direct_io,
        })
    }

    /// Detaches all volumes held by `vm_id`, flushing data and restoring
    /// root-only canonical permissions (`0:0`, `0600`) before releasing the
    /// attachment entries under lock.
    pub fn detach_all_for_vm(&self, vm_id: &str) {
        let mut attached = self.attached.lock().unwrap_or_else(PoisonError::into_inner);
        let keys: Vec<String> = attached
            .iter()
            .filter(|(_, entry)| entry.vm_id == vm_id)
            .map(|(vol_id, _)| vol_id.clone())
            .collect();

        for key in keys {
            if let Some(entry) = attached.get(&key) {
                let mut open_opts = OpenOptions::new();
                open_opts.read(true);
                #[cfg(target_os = "linux")]
                open_opts.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
                if let Ok(file) = open_opts.open(&entry.canonical_path) {
                    let _ = file.sync_data();
                }
                if let Some(pool) = &self.dm_thin {
                    let _ = pool.apply_device_ownership_for_volume(&entry.canonical_path, 0, 0);
                } else if Self::validate_regular_non_symlink(&entry.canonical_path).is_ok() {
                    // Re-own to root (0:0) BEFORE `chmod` so `set_permissions`
                    // succeeds without `CAP_FOWNER`.
                    let _ = chown_if_root(&entry.canonical_path, 0, 0);
                    let _ = fs::set_permissions(
                        &entry.canonical_path,
                        fs::Permissions::from_mode(0o600),
                    );
                }
            }
            attached.remove(&key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dm_thin::{DmThinConfig, LvmBinary, LvmCommandExecutor, LvmCommandOutput};
    use std::fs::File;
    use std::sync::Mutex as StdMutex;

    #[derive(Default)]
    struct FakeLvm {
        lvs: StdMutex<Vec<String>>,
        calls: StdMutex<Vec<(LvmBinary, Vec<String>)>>,
    }

    impl LvmCommandExecutor for FakeLvm {
        fn run(&self, binary: LvmBinary, args: &[String]) -> Result<LvmCommandOutput, WorkerError> {
            self.calls.lock().unwrap().push((binary, args.to_vec()));
            match binary {
                LvmBinary::Lvs => {
                    let target = args.last().cloned().unwrap_or_default();
                    let lv = target.split('/').nth(1).unwrap_or_default().to_owned();
                    let exists = self.lvs.lock().unwrap().contains(&lv);
                    Ok(LvmCommandOutput {
                        status_code: if exists { 0 } else { 5 },
                        stdout: if exists {
                            format!("{lv}\n")
                        } else {
                            String::new()
                        },
                        stderr: String::new(),
                    })
                }
                LvmBinary::LvCreate => {
                    let idx = args
                        .iter()
                        .position(|a| a == "-n" || a == "--name")
                        .unwrap();
                    let lv = args[idx + 1].clone();
                    self.lvs.lock().unwrap().push(lv);
                    Ok(LvmCommandOutput {
                        status_code: 0,
                        stdout: String::new(),
                        stderr: String::new(),
                    })
                }
                LvmBinary::LvRemove => {
                    let target = args.last().cloned().unwrap_or_default();
                    let lv = target.split('/').nth(1).unwrap_or_default();
                    self.lvs.lock().unwrap().retain(|item| item != lv);
                    Ok(LvmCommandOutput {
                        status_code: 0,
                        stdout: String::new(),
                        stderr: String::new(),
                    })
                }
                LvmBinary::LvResize | LvmBinary::DmSetup | LvmBinary::ThinDelta => {
                    Ok(LvmCommandOutput {
                        status_code: 0,
                        stdout: String::new(),
                        stderr: String::new(),
                    })
                }
            }
        }
    }

    #[test]
    fn xfs_raw_volume_lifecycle_fork_and_single_writer_lock() {
        let tmp = tempfile::tempdir().unwrap();
        let store = VolumeStore::new(tmp.path(), None).unwrap();
        assert_eq!(store.backend_kind(), VolumeBackendKind::XfsRaw);

        let info = store
            .ensure_volume(&EnsureVolumeRequest {
                volume_id: "vol-alpha".into(),
                organization_id: "org-1".into(),
                size_gib: 1,
                source_volume_id: None,
            })
            .unwrap();
        assert_eq!(info.size_bytes, BYTES_PER_GIB);
        assert!(info.attached_vm_id.is_none());

        // Write sentinel bytes to prove persistence across attach/detach and fork.
        let vm1_dir = tmp.path().join("vm1");
        fs::create_dir_all(&vm1_dir).unwrap();
        let attached = store
            .attach_for_vm(
                "vm-1",
                &vm1_dir,
                0,
                "vol-alpha",
                "org-1",
                1,
                "CWVOL0",
                "/mnt/data",
                false,
                200_000,
                200_000,
            )
            .unwrap();
        assert_eq!(attached.host_path, tmp.path().join("volumes/vol-alpha.raw"));
        use std::io::{Seek as _, SeekFrom, Write as _};
        let mut f = OpenOptions::new()
            .write(true)
            .open(&attached.host_path)
            .unwrap();
        f.seek(SeekFrom::Start(0)).unwrap();
        f.write_all(b"PERSISTED-DATA-42").unwrap();
        f.sync_all().unwrap();
        drop(f);

        // Second VM cannot attach while vm-1 holds it; delete is also refused.
        let vm2_dir = tmp.path().join("vm2");
        fs::create_dir_all(&vm2_dir).unwrap();
        assert!(matches!(
            store.attach_for_vm(
                "vm-2",
                &vm2_dir,
                0,
                "vol-alpha",
                "org-1",
                1,
                "CWVOL0",
                "/mnt/data",
                false,
                200_001,
                200_001,
            ),
            Err(WorkerError::Conflict(_))
        ));
        assert!(matches!(
            store.delete_volume("vol-alpha"),
            Err(WorkerError::Conflict(_))
        ));

        // Detach vm-1 -> canonical file stays intact, reattach on vm-2 preserves bytes.
        store.detach_all_for_vm("vm-1");
        assert!(tmp.path().join("volumes/vol-alpha.raw").exists());

        // O(1) CoW fork preserves bytes independently.
        let forked = store
            .ensure_volume(&EnsureVolumeRequest {
                volume_id: "vol-beta".into(),
                organization_id: "org-1".into(),
                size_gib: 1,
                source_volume_id: Some("vol-alpha".into()),
            })
            .unwrap();
        assert!(forked.clone_mode.is_some());

        let attached_beta = store
            .attach_for_vm(
                "vm-2",
                &vm2_dir,
                0,
                "vol-beta",
                "org-1",
                1,
                "CWVOL0",
                "/mnt/data",
                false,
                200_001,
                200_001,
            )
            .unwrap();
        let mut read_buf = [0u8; 17];
        use std::io::Read as _;
        File::open(&attached_beta.host_path)
            .unwrap()
            .read_exact(&mut read_buf)
            .unwrap();
        assert_eq!(&read_buf, b"PERSISTED-DATA-42");

        store.detach_all_for_vm("vm-2");
        store.delete_volume("vol-alpha").unwrap();
        store.delete_volume("vol-beta").unwrap();
        assert!(matches!(
            store.get_volume("vol-alpha"),
            Err(WorkerError::NotFound(_))
        ));
    }

    #[test]
    fn dm_thin_volume_lifecycle_creates_clones_and_deletes_lvs() {
        let tmp = tempfile::tempdir().unwrap();
        let fake_lvm = Arc::new(FakeLvm::default());
        let cfg = DmThinConfig::parse_pool_spec("cw-vg/thinpool")
            .unwrap()
            .with_dev_root(tmp.path().join("dev"))
            .unwrap();
        let pool = Arc::new(
            DmThinPool::with_executor(cfg, fake_lvm.clone()).without_host_device_permissions(),
        );
        let store = VolumeStore::new(tmp.path(), Some(pool)).unwrap();
        assert_eq!(store.backend_kind(), VolumeBackendKind::DmThin);

        store
            .ensure_volume(&EnsureVolumeRequest {
                volume_id: "vol-thin-1".into(),
                organization_id: "org-1".into(),
                size_gib: 10,
                source_volume_id: None,
            })
            .unwrap();
        let fork = store
            .ensure_volume(&EnsureVolumeRequest {
                volume_id: "vol-thin-2".into(),
                organization_id: "org-1".into(),
                size_gib: 10,
                source_volume_id: Some("vol-thin-1".into()),
            })
            .unwrap();
        assert_eq!(fork.clone_mode.as_deref(), Some("dm_thin_snapshot"));

        let vm_dir = tmp.path().join("vm");
        fs::create_dir_all(&vm_dir).unwrap();
        let attached = store
            .attach_for_vm(
                "vm-1",
                &vm_dir,
                0,
                "vol-thin-1",
                "org-1",
                10,
                "CWVOL0",
                "/mnt/data",
                false,
                200_000,
                200_000,
            )
            .unwrap();
        assert!(attached.direct_io);
        assert!(attached.host_path.ends_with("cw-vg/cw-vol-vol-thin-1"));
        assert!(matches!(
            store.delete_volume("vol-thin-1"),
            Err(WorkerError::Conflict(_))
        ));

        store.detach_all_for_vm("vm-1");
        store.delete_volume("vol-thin-1").unwrap();
        store.delete_volume("vol-thin-2").unwrap();
        assert!(fake_lvm.lvs.lock().unwrap().is_empty());
    }

    #[test]
    fn xfs_raw_volume_rejects_symlinks_across_ensure_get_attach_and_delete() {
        let tmp = tempfile::tempdir().unwrap();
        let store = VolumeStore::new(tmp.path(), None).unwrap();
        let outside = tmp.path().join("outside-target");
        fs::write(&outside, b"do-not-touch").unwrap();

        let symlink_path = tmp.path().join("volumes/vol-sym.raw");
        std::os::unix::fs::symlink(&outside, &symlink_path).unwrap();

        assert!(matches!(
            store.ensure_volume(&EnsureVolumeRequest {
                volume_id: "vol-sym".into(),
                organization_id: "org-1".into(),
                size_gib: 1,
                source_volume_id: None,
            }),
            Err(WorkerError::InvalidRequest(_))
        ));
        assert!(matches!(
            store.get_volume("vol-sym"),
            Err(WorkerError::InvalidRequest(_))
        ));
        let vm_dir = tmp.path().join("vm-sym");
        fs::create_dir_all(&vm_dir).unwrap();
        assert!(matches!(
            store.attach_for_vm(
                "vm-1",
                &vm_dir,
                0,
                "vol-sym",
                "org-1",
                1,
                "CWVOL0",
                "/mnt/data",
                false,
                200_000,
                200_000,
            ),
            Err(WorkerError::InvalidRequest(_))
        ));
        assert!(matches!(
            store.delete_volume("vol-sym"),
            Err(WorkerError::InvalidRequest(_))
        ));
        assert_eq!(fs::read(&outside).unwrap(), b"do-not-touch");
    }

    #[test]
    fn restore_adopted_attachments_blocks_double_attach_and_detaches_cleanly() {
        let tmp = tempfile::tempdir().unwrap();
        let store = VolumeStore::new(tmp.path(), None).unwrap();
        store
            .ensure_volume(&EnsureVolumeRequest {
                volume_id: "vol-adopt-a".into(),
                organization_id: "org-1".into(),
                size_gib: 1,
                source_volume_id: None,
            })
            .unwrap();

        assert!(!store.has_attached_volumes_for_vm("vm-adopted"));
        store
            .restore_adopted_attachments("vm-adopted", &["vol-adopt-a".to_owned()])
            .unwrap();
        assert!(store.has_attached_volumes_for_vm("vm-adopted"));
        assert_eq!(
            store.attached_volume_ids_for_vm("vm-adopted"),
            vec!["vol-adopt-a".to_owned()]
        );

        // Concurrent attach by another VM must be rejected while adopted VM holds it.
        let vm2_dir = tmp.path().join("vm-2");
        fs::create_dir_all(&vm2_dir).unwrap();
        assert!(matches!(
            store.attach_for_vm(
                "vm-other",
                &vm2_dir,
                0,
                "vol-adopt-a",
                "org-1",
                1,
                "CWVOL0",
                "/mnt/data",
                false,
                200_000,
                200_000,
            ),
            Err(WorkerError::Conflict(_))
        ));
        // Restoring the same volume for a different adopted VM or a duplicate
        // adoption of the same VM is rejected without disturbing ownership.
        assert!(matches!(
            store.restore_adopted_attachments("vm-other", &["vol-adopt-a".to_owned()]),
            Err(WorkerError::Conflict(_))
        ));
        assert!(matches!(
            store.restore_adopted_attachments("vm-adopted", &["vol-adopt-a".to_owned()]),
            Err(WorkerError::Conflict(_))
        ));
        assert!(store.has_attached_volumes_for_vm("vm-adopted"));

        store.detach_all_for_vm("vm-adopted");
        assert!(!store.has_attached_volumes_for_vm("vm-adopted"));
        // After detach, another VM can attach cleanly.
        let attached = store
            .attach_for_vm(
                "vm-other",
                &vm2_dir,
                0,
                "vol-adopt-a",
                "org-1",
                1,
                "CWVOL0",
                "/mnt/data",
                false,
                200_000,
                200_000,
            )
            .unwrap();
        assert_eq!(attached.volume_id, "vol-adopt-a");
        store.detach_all_for_vm("vm-other");
    }

    #[test]
    fn attach_for_vm_rejects_duplicate_attach_for_same_vm_id() {
        let tmp = tempfile::tempdir().unwrap();
        let store = VolumeStore::new(tmp.path(), None).unwrap();
        let vm_dir = tmp.path().join("vm-same");
        fs::create_dir_all(&vm_dir).unwrap();

        store
            .attach_for_vm(
                "sandbox-retry",
                &vm_dir,
                0,
                "vol-retry",
                "org-1",
                1,
                "CWVOL0",
                "/mnt/data",
                false,
                200_000,
                200_000,
            )
            .expect("initial attach succeeds");

        // A retry with the exact same vm_id while the previous launch's lock is
        // still held (e.g. pending/failed async teardown) must be rejected.
        assert!(matches!(
            store.attach_for_vm(
                "sandbox-retry",
                &vm_dir,
                0,
                "vol-retry",
                "org-1",
                1,
                "CWVOL0",
                "/mnt/data",
                false,
                200_001,
                200_001,
            ),
            Err(WorkerError::Conflict(_))
        ));

        store.detach_all_for_vm("sandbox-retry");
        store
            .attach_for_vm(
                "sandbox-retry",
                &vm_dir,
                0,
                "vol-retry",
                "org-1",
                1,
                "CWVOL0",
                "/mnt/data",
                false,
                200_001,
                200_001,
            )
            .expect("re-attach succeeds once prior lock is explicitly released");
        store.detach_all_for_vm("sandbox-retry");
    }
}
