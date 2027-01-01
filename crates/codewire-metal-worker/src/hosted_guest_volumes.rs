//! Warm-attach helpers for persistent volumes on `metal-v2` warm standbys and
//! golden snapshot restores (#8109, #9197).
//!
//! Security boundary:
//! - Confidential SEV-SNP VMs and `dm-thin` block-device volumes never enter
//!   the warm `vm.add-disk` path (fail-closed fallback to `ColdBoot`).
//! - The shared `<state_root>/volumes` directory is never exposed in any VM's
//!   `--landlock-rules`. Instead, each eligible warm standby or golden-restore
//!   VM gets its own private `<engine_root>/volumes` directory (mode `0700`,
//!   owned by the VM's unique `(uid, gid)`), and each attached volume file is
//!   staged into `<engine_root>/volumes/<volume_id>.raw` via an O(1) XFS
//!   hard link sharing the same inode as `<state_root>/volumes/<volume_id>.raw`.
//! - Every canonical volume file must live strictly inside `<state_root>/volumes`
//!   (mode `0711` non-listable) and be a regular non-symlink file.
//! - When a warm standby (running under its own disjoint `standby.uid`) claims
//!   a VM with attached volumes, ownership of the staged volume inode is
//!   atomically re-assigned to `(standby.uid, standby.gid)` via `O_NOFOLLOW`
//!   `fchown`. On activation failure or teardown, staged hard links inside
//!   `<engine_root>/volumes` are unlinked synchronously (dropping `nlink` back
//!   to 1 without touching canonical volume data) and, on fallback, ownership
//!   is restored back to `(spec.uid_slot.uid, spec.uid_slot.gid)`.

use std::fs;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Component, Path, PathBuf};

use codewire_local_vmm::cloud_hypervisor::ExtraVolumeDisk;

use crate::error::WorkerError;
use crate::vmm::{VmmExtraVolume, VmmLaunchSpec};

/// Per-VM subdirectory inside `engine_root` pre-allowed in Landlock for
/// `PUT /api/v1/vm.add-disk` hot-attach of staged persistent volumes.
pub(crate) const HOTPLUG_VOLUMES_SUBDIR: &str = "volumes";

/// Returns the per-VM private hotplug volumes directory (`<engine_root>/volumes`).
pub(crate) fn vm_hotplug_volumes_dir(engine_root: &Path) -> PathBuf {
    engine_root.join(HOTPLUG_VOLUMES_SUBDIR)
}

/// Returns `true` iff `spec`'s persistent volumes are eligible for warm
/// hotplug attach via Cloud Hypervisor `PUT /api/v1/vm.add-disk` on a warm
/// standby or restored golden VM.
///
/// Fails closed (returns `false`, triggering `ColdBoot` fallback) when:
/// - `spec.extra_volumes` is empty (caller takes the normal non-volume path),
/// - `spec.confidential.is_some()` (SEV-SNP forbids persistent volumes and
///   `--landlock-rules`),
/// - `dm_thin_enabled` is `true` (`dm-thin` `/dev/<vg>/...` symlinks to
///   `/dev/dm-N` cannot be hard-linked into `<engine_root>/volumes`),
/// - `volumes_dir` is non-absolute or contains traversal components,
/// - any volume path escapes `volumes_dir`, contains traversal components,
///   has an invalid `volume_id`, or is a symlink / non-regular file.
pub(crate) fn can_warm_attach_volumes(
    spec: &VmmLaunchSpec,
    volumes_dir: &Path,
    dm_thin_enabled: bool,
) -> bool {
    if spec.extra_volumes.is_empty() || spec.confidential.is_some() || dm_thin_enabled {
        return false;
    }
    if !is_safe_absolute_dir(volumes_dir) {
        return false;
    }
    spec.extra_volumes.iter().all(|vol| {
        crate::volumes::validate_volume_id(&vol.volume_id).is_ok()
            && is_valid_warm_attach_volume_path(&vol.host_path, volumes_dir)
    })
}

/// Creates the per-VM private hotplug volumes directory (`<engine_root>/volumes`,
/// mode `0700`, owned by `uid:gid`), failing closed if the path already exists
/// or `engine_root` is unsafe.
pub(crate) fn prepare_vm_hotplug_volumes_dir(
    engine_root: &Path,
    uid: u32,
    gid: u32,
) -> Result<PathBuf, WorkerError> {
    if !is_safe_absolute_dir(engine_root) {
        return Err(WorkerError::InvalidRequest(format!(
            "refusing to prepare hotplug volumes dir inside unsafe engine_root {}",
            engine_root.display()
        )));
    }
    let hotplug_dir = vm_hotplug_volumes_dir(engine_root);
    fs::create_dir(&hotplug_dir).map_err(|err| {
        WorkerError::Vmm(format!(
            "create per-VM hotplug volumes dir {}: {err}",
            hotplug_dir.display()
        ))
    })?;
    if let Err(err) = fs::set_permissions(&hotplug_dir, fs::Permissions::from_mode(0o700)) {
        let _ = fs::remove_dir(&hotplug_dir);
        return Err(WorkerError::Vmm(format!(
            "chmod per-VM hotplug volumes dir {}: {err}",
            hotplug_dir.display()
        )));
    }
    if let Err(err) = crate::fs_guard::chown_no_follow_if_root(&hotplug_dir, uid, gid) {
        let _ = fs::remove_dir(&hotplug_dir);
        return Err(WorkerError::Vmm(format!(
            "chown per-VM hotplug volumes dir {} to {uid}:{gid}: {err}",
            hotplug_dir.display()
        )));
    }
    Ok(hotplug_dir)
}

/// Stages each persistent volume into `<engine_root>/volumes/<volume_id>.raw`
/// via an O(1) hard link and assigns inode ownership to `(uid, gid)`.
///
/// On any validation, hard-link (`EXDEV`, `EEXIST`, etc.), or `chown` error,
/// unlinks every already-staged hard link inside `<engine_root>/volumes` before
/// returning `Err` so no partial links leak.
pub(crate) fn stage_warm_attach_volumes(
    volumes: &[VmmExtraVolume],
    volumes_dir: &Path,
    engine_root: &Path,
    uid: u32,
    gid: u32,
) -> Result<Vec<ExtraVolumeDisk>, WorkerError> {
    if !is_safe_absolute_dir(volumes_dir) || !is_safe_absolute_dir(engine_root) {
        return Err(WorkerError::InvalidRequest(
            "refusing to stage warm-attach volumes with unsafe directory paths".into(),
        ));
    }
    let hotplug_dir = vm_hotplug_volumes_dir(engine_root);
    let dir_meta = fs::symlink_metadata(&hotplug_dir).map_err(|err| {
        WorkerError::Vmm(format!(
            "inspect per-VM hotplug volumes dir {}: {err}",
            hotplug_dir.display()
        ))
    })?;
    if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
        return Err(WorkerError::InvalidRequest(format!(
            "per-VM hotplug volumes path {} is not a real directory",
            hotplug_dir.display()
        )));
    }
    if crate::fs_guard::is_effective_root() && dir_meta.uid() != uid {
        return Err(WorkerError::InvalidRequest(format!(
            "per-VM hotplug volumes dir {} owner uid {} does not match expected uid {uid}",
            hotplug_dir.display(),
            dir_meta.uid()
        )));
    }

    let mut staged_paths: Vec<PathBuf> = Vec::with_capacity(volumes.len());
    let mut staged_disks: Vec<ExtraVolumeDisk> = Vec::with_capacity(volumes.len());
    for vol in volumes {
        if let Err(err) = crate::volumes::validate_volume_id(&vol.volume_id) {
            unlink_staged_paths(&staged_paths);
            return Err(err);
        }
        if !is_valid_warm_attach_volume_path(&vol.host_path, volumes_dir) {
            unlink_staged_paths(&staged_paths);
            return Err(WorkerError::InvalidRequest(format!(
                "refusing to stage volume path {} outside {}",
                vol.host_path.display(),
                volumes_dir.display()
            )));
        }
        let staged_path = hotplug_dir.join(format!("{}.raw", vol.volume_id));
        // Transfer canonical volume ownership to root (0:0) while `nlink == 1`
        // strictly BEFORE creating the per-VM hard link so `hard_link(2)`
        // succeeds under `fs.protected_hardlinks=1` when `cw-metal-worker` runs
        // as `uid=0` without `CAP_FOWNER`.
        if let Err(err) = crate::fs_guard::chown_no_follow_if_root(&vol.host_path, 0, 0) {
            unlink_staged_paths(&staged_paths);
            return Err(WorkerError::Vmm(format!(
                "chown warm-attach volume {} to 0:0 before hard-link: {err}",
                vol.host_path.display()
            )));
        }
        if let Err(err) = fs::hard_link(&vol.host_path, &staged_path) {
            unlink_staged_paths(&staged_paths);
            return Err(WorkerError::Vmm(format!(
                "hard-link warm-attach volume {} into {}: {err}",
                vol.host_path.display(),
                staged_path.display()
            )));
        }
        staged_paths.push(staged_path.clone());
        // Transfer the shared inode's ownership to `(uid, gid)` via pinned
        // `O_NOFOLLOW` fds verifying identical `(dev, ino)` and `nlink == 2`.
        if let Err(err) = crate::fs_guard::chown_no_follow_staged_hardlink_if_root(
            &vol.host_path,
            &staged_path,
            uid,
            gid,
        ) {
            unlink_staged_paths(&staged_paths);
            return Err(WorkerError::Vmm(format!(
                "chown staged warm-attach volume {} to {uid}:{gid}: {err}",
                staged_path.display()
            )));
        }
        staged_disks.push(ExtraVolumeDisk {
            path: staged_path,
            serial: vol.serial.clone(),
            mount_path: vol.mount_path.clone(),
            read_only: vol.read_only,
            direct: vol.direct_io,
        });
    }
    Ok(staged_disks)
}

fn unlink_staged_paths(paths: &[PathBuf]) {
    for path in paths {
        if let Ok(meta) = fs::symlink_metadata(path)
            && !meta.file_type().is_symlink()
            && meta.file_type().is_file()
        {
            let _ = fs::remove_file(path);
        }
    }
}

/// Synchronously unlinks every staged regular-file hard link inside
/// `<engine_root>/volumes` without following symlinks or touching canonical
/// volume files in `<state_root>/volumes`.
pub(crate) fn cleanup_staged_warm_attach_volumes(engine_root: &Path) {
    let hotplug_dir = vm_hotplug_volumes_dir(engine_root);
    let Ok(dir_meta) = fs::symlink_metadata(&hotplug_dir) else {
        return;
    };
    if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
        return;
    }
    let Ok(entries) = fs::read_dir(&hotplug_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if let Ok(meta) = fs::symlink_metadata(&path)
            && !meta.file_type().is_symlink()
            && meta.file_type().is_file()
        {
            let _ = fs::remove_file(&path);
        }
    }
}

/// Rolls back staged warm-attach volumes after a failed warm-standby or
/// golden-restore attempt: unlinks staged per-VM hard links and restores
/// canonical volume ownership back to `(restore_uid, restore_gid)` so the
/// fallback path can open each volume under its own UID.
pub(crate) fn rollback_warm_attach_volumes(
    volumes: &[VmmExtraVolume],
    volumes_dir: &Path,
    engine_root: &Path,
    restore_uid: u32,
    restore_gid: u32,
) {
    cleanup_staged_warm_attach_volumes(engine_root);
    let _ = reown_warm_attach_volumes(volumes, volumes_dir, restore_uid, restore_gid);
}

struct StagedVolumeOwnerRollback {
    volumes: Vec<VmmExtraVolume>,
    volumes_dir: PathBuf,
    restore_uid: u32,
    restore_gid: u32,
}

/// Armed RAII drop guard for staged `<engine_root>/volumes` hard links.
///
/// If an async launch or golden-restore future is cancelled or returns early
/// before the VM is registered in `HostedGuestVmmBackend`, `Drop` synchronously
/// unlinks staged hard links inside `<engine_root>/volumes` (dropping canonical
/// `st_nlink` back to `1` immediately) and optionally restores canonical volume
/// ownership back to the caller's `(uid, gid)` slot. Call [`Self::disarm`] once
/// activation succeeds and `HostedGuestVmmBackend::destroy` owns teardown.
pub(crate) struct StagedWarmAttachVolumesGuard {
    engine_root: Option<PathBuf>,
    owner_rollback: Option<StagedVolumeOwnerRollback>,
}

impl StagedWarmAttachVolumesGuard {
    /// Creates an armed guard that unlinks staged hard links inside
    /// `<engine_root>/volumes` on drop unless [`Self::disarm`] is called.
    pub(crate) fn new(engine_root: PathBuf) -> Self {
        Self {
            engine_root: Some(engine_root),
            owner_rollback: None,
        }
    }

    /// Creates an armed guard that unlinks staged hard links inside
    /// `<engine_root>/volumes` and restores canonical volume ownership to
    /// `(restore_uid, restore_gid)` on drop unless [`Self::disarm`] is called.
    pub(crate) fn with_owner_rollback(
        engine_root: PathBuf,
        volumes: Vec<VmmExtraVolume>,
        volumes_dir: PathBuf,
        restore_uid: u32,
        restore_gid: u32,
    ) -> Self {
        Self {
            engine_root: Some(engine_root),
            owner_rollback: Some(StagedVolumeOwnerRollback {
                volumes,
                volumes_dir,
                restore_uid,
                restore_gid,
            }),
        }
    }

    /// Disarms the guard after activation succeeds so `Drop` is a no-op.
    pub(crate) fn disarm(mut self) {
        self.engine_root = None;
        self.owner_rollback = None;
    }

    /// Runs cleanup/rollback immediately and disarms the guard.
    pub(crate) fn rollback_now(self) {
        drop(self);
    }
}

impl Drop for StagedWarmAttachVolumesGuard {
    fn drop(&mut self) {
        let Some(engine_root) = self.engine_root.take() else {
            return;
        };
        if let Some(rollback) = self.owner_rollback.take() {
            rollback_warm_attach_volumes(
                &rollback.volumes,
                &rollback.volumes_dir,
                &engine_root,
                rollback.restore_uid,
                rollback.restore_gid,
            );
        } else {
            cleanup_staged_warm_attach_volumes(&engine_root);
        }
    }
}

fn is_safe_absolute_dir(path: &Path) -> bool {
    path.is_absolute()
        && !path.components().any(|c| {
            matches!(
                c,
                Component::ParentDir | Component::CurDir | Component::Prefix(_)
            )
        })
        && path
            .components()
            .filter(|c| matches!(c, Component::Normal(_)))
            .count()
            >= 2
}

fn is_valid_warm_attach_volume_path(host_path: &Path, volumes_dir: &Path) -> bool {
    if !host_path.is_absolute()
        || host_path.components().any(|c| {
            matches!(
                c,
                Component::ParentDir | Component::CurDir | Component::Prefix(_)
            )
        })
        || !host_path.starts_with(volumes_dir)
        || host_path == volumes_dir
    {
        return false;
    }
    match fs::symlink_metadata(host_path) {
        Ok(meta) => !meta.file_type().is_symlink() && meta.file_type().is_file(),
        Err(_) => false,
    }
}

/// Re-assigns ownership of every volume file in `volumes` (strictly verified
/// to live inside `volumes_dir` as regular non-symlink files) to `(uid, gid)`.
///
/// Used to restore canonical ownership back to `(spec.uid_slot.uid,
/// spec.uid_slot.gid)` if warm-standby activation fails and falls back to
/// golden restore or `ColdBoot`.
pub(crate) fn reown_warm_attach_volumes(
    volumes: &[VmmExtraVolume],
    volumes_dir: &Path,
    uid: u32,
    gid: u32,
) -> Result<(), WorkerError> {
    for vol in volumes {
        if !is_valid_warm_attach_volume_path(&vol.host_path, volumes_dir) {
            return Err(WorkerError::InvalidRequest(format!(
                "refusing to re-own volume path {} outside {}",
                vol.host_path.display(),
                volumes_dir.display()
            )));
        }
        crate::fs_guard::chown_no_follow_if_root(&vol.host_path, uid, gid).map_err(|err| {
            WorkerError::Vmm(format!(
                "re-own warm-attach volume {} to {uid}:{gid}: {err}",
                vol.host_path.display()
            ))
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::confidential::ConfidentialVmmSpec;
    use crate::types::{LaunchMode, VmResources};
    use crate::uid_pool::UidSlot;
    use std::path::PathBuf;

    fn sample_spec(volumes: Vec<VmmExtraVolume>, confidential: bool) -> VmmLaunchSpec {
        VmmLaunchSpec {
            vm_id: "vm-vol-test".into(),
            vm_state_dir: PathBuf::from("/var/lib/cw-metal-worker/vms/vm-vol-test"),
            uid_slot: UidSlot {
                slot_index: 0,
                uid: 200_000,
                gid: 200_000,
            },
            resources: VmResources {
                vcpus: 2,
                memory_mib: 2048,
                disk_gib: 20,
            },
            launch_mode: LaunchMode::ColdBoot,
            kernel_path: PathBuf::from("/opt/codewire/vmlinux"),
            disk_path: PathBuf::from("/var/lib/cw-metal-worker/vms/vm-vol-test/state.raw"),
            snapshot_dir: None,
            netns_path: None,
            cgroup_path: None,
            image_ref: None,
            restore_generation: None,
            inline_binding: None,
            confidential: confidential.then(|| ConfidentialVmmSpec {
                igvm_path: PathBuf::from("/opt/codewire/stage0.igvm"),
                host_data_hex: "a".repeat(64),
                init_data_disk_path: PathBuf::from("/var/lib/cw-metal-worker/init.raw"),
            }),
            nested_kvm: false,
            extra_volumes: volumes,
            vmm_backend: Default::default(),
        }
    }

    #[test]
    fn accepts_regular_file_inside_volumes_dir_and_rejects_escapes_symlinks_dm_thin_and_confidential()
     {
        let tmp = tempfile::tempdir().unwrap();
        let volumes_dir = tmp.path().join("volumes");
        fs::create_dir_all(&volumes_dir).unwrap();
        let vol_file = volumes_dir.join("vol-1.raw");
        fs::write(&vol_file, b"ok").unwrap();

        let outside = tmp.path().join("outside.raw");
        fs::write(&outside, b"no").unwrap();

        let symlink_path = volumes_dir.join("vol-link.raw");
        std::os::unix::fs::symlink(&outside, &symlink_path).unwrap();

        let good_vol = VmmExtraVolume {
            volume_id: "vol-1".into(),
            host_path: vol_file.clone(),
            serial: "CWVOL0".into(),
            mount_path: "/mnt/data".into(),
            read_only: false,
            direct_io: true,
        };

        assert!(can_warm_attach_volumes(
            &sample_spec(vec![good_vol.clone()], false),
            &volumes_dir,
            false
        ));
        // dm-thin falls back to ColdBoot.
        assert!(!can_warm_attach_volumes(
            &sample_spec(vec![good_vol.clone()], false),
            &volumes_dir,
            true
        ));
        // Confidential SEV-SNP falls back / refuses warm attach.
        assert!(!can_warm_attach_volumes(
            &sample_spec(vec![good_vol.clone()], true),
            &volumes_dir,
            false
        ));
        // Empty extra_volumes returns false.
        assert!(!can_warm_attach_volumes(
            &sample_spec(Vec::new(), false),
            &volumes_dir,
            false
        ));
        // Symlink inside volumes_dir is refused.
        let mut symlink_vol = good_vol.clone();
        symlink_vol.host_path = symlink_path;
        assert!(!can_warm_attach_volumes(
            &sample_spec(vec![symlink_vol], false),
            &volumes_dir,
            false
        ));
        // Path outside volumes_dir is refused.
        let mut outside_vol = good_vol;
        outside_vol.host_path = outside;
        assert!(!can_warm_attach_volumes(
            &sample_spec(vec![outside_vol], false),
            &volumes_dir,
            false
        ));
    }

    #[test]
    fn stage_hard_links_volumes_into_private_engine_root_rolls_back_on_error_and_cleans_up() {
        let tmp = tempfile::tempdir().unwrap();
        let volumes_dir = tmp.path().join("volumes");
        let engine_root = tmp.path().join("r/w0-abcd1234");
        fs::create_dir_all(&volumes_dir).unwrap();
        fs::create_dir_all(&engine_root).unwrap();

        let vol1_canonical = volumes_dir.join("vol-one.raw");
        let vol2_canonical = volumes_dir.join("vol-two.raw");
        fs::write(&vol1_canonical, b"VOLUME-ONE-DATA").unwrap();
        fs::write(&vol2_canonical, b"VOLUME-TWO-DATA").unwrap();

        let uid = crate::fs_guard::current_euid();
        let gid = uid;
        let hotplug_dir = prepare_vm_hotplug_volumes_dir(&engine_root, uid, gid).unwrap();
        assert_eq!(hotplug_dir, engine_root.join("volumes"));
        assert_eq!(
            fs::symlink_metadata(&hotplug_dir).unwrap().mode() & 0o777,
            0o700
        );
        // Second prepare fails closed on AlreadyExists.
        assert!(prepare_vm_hotplug_volumes_dir(&engine_root, uid, gid).is_err());

        let vol1 = VmmExtraVolume {
            volume_id: "vol-one".into(),
            host_path: vol1_canonical.clone(),
            serial: "CWVOL0".into(),
            mount_path: "/mnt/one".into(),
            read_only: false,
            direct_io: true,
        };
        let vol2 = VmmExtraVolume {
            volume_id: "vol-two".into(),
            host_path: vol2_canonical.clone(),
            serial: "CWVOL1".into(),
            mount_path: "/mnt/two".into(),
            read_only: true,
            direct_io: false,
        };

        // Partial staging failure (second entry is a duplicate volume_id) rolls
        // back the first staged hard link so nlink returns to 1.
        let mut dup_vol = vol1.clone();
        dup_vol.serial = "CWVOL1".into();
        dup_vol.mount_path = "/mnt/dup".into();
        assert!(
            stage_warm_attach_volumes(
                &[vol1.clone(), dup_vol],
                &volumes_dir,
                &engine_root,
                uid,
                gid
            )
            .is_err()
        );
        assert!(!hotplug_dir.join("vol-one.raw").exists());
        assert_eq!(fs::symlink_metadata(&vol1_canonical).unwrap().nlink(), 1);

        // Happy path: both volumes hard-linked into private <engine_root>/volumes.
        let staged = stage_warm_attach_volumes(
            &[vol1.clone(), vol2.clone()],
            &volumes_dir,
            &engine_root,
            uid,
            gid,
        )
        .unwrap();
        assert_eq!(staged.len(), 2);
        assert_eq!(staged[0].path, hotplug_dir.join("vol-one.raw"));
        assert_eq!(staged[1].path, hotplug_dir.join("vol-two.raw"));
        let canonical_meta = fs::symlink_metadata(&vol1_canonical).unwrap();
        let staged_meta = fs::symlink_metadata(&staged[0].path).unwrap();
        assert_eq!(canonical_meta.ino(), staged_meta.ino());
        assert_eq!(canonical_meta.dev(), staged_meta.dev());
        assert_eq!(canonical_meta.nlink(), 2);

        // Writes through the staged path persist directly to the canonical volume.
        fs::write(&staged[0].path, b"MUTATED-VIA-HOTPLUG").unwrap();
        assert_eq!(fs::read(&vol1_canonical).unwrap(), b"MUTATED-VIA-HOTPLUG");

        // Rollback unlinks staged links without deleting canonical volume data.
        rollback_warm_attach_volumes(&[vol1, vol2], &volumes_dir, &engine_root, uid, gid);
        assert!(!staged[0].path.exists());
        assert!(!staged[1].path.exists());
        assert_eq!(fs::symlink_metadata(&vol1_canonical).unwrap().nlink(), 1);
        assert_eq!(fs::symlink_metadata(&vol2_canonical).unwrap().nlink(), 1);
        assert_eq!(fs::read(&vol1_canonical).unwrap(), b"MUTATED-VIA-HOTPLUG");
        assert_eq!(fs::read(&vol2_canonical).unwrap(), b"VOLUME-TWO-DATA");
    }

    #[tokio::test]
    async fn staged_warm_attach_volumes_guard_unlinks_on_future_cancellation_and_preserves_when_disarmed()
     {
        let tmp = tempfile::tempdir().unwrap();
        let volumes_dir = tmp.path().join("volumes");
        let engine_root = tmp.path().join("r/w0-cancel");
        fs::create_dir_all(&volumes_dir).unwrap();
        fs::create_dir_all(&engine_root).unwrap();

        let vol_canonical = volumes_dir.join("vol-cancel.raw");
        fs::write(&vol_canonical, b"CANCEL-SAFE-DATA").unwrap();
        let uid = crate::fs_guard::current_euid();
        let gid = uid;
        let hotplug_dir = prepare_vm_hotplug_volumes_dir(&engine_root, uid, gid).unwrap();

        let vol = VmmExtraVolume {
            volume_id: "vol-cancel".into(),
            host_path: vol_canonical.clone(),
            serial: "CWVOL0".into(),
            mount_path: "/mnt/data".into(),
            read_only: false,
            direct_io: true,
        };

        // 1. Warm-standby guard (`with_owner_rollback`): cancelling a suspended
        //    launch future immediately unlinks the staged hard link so
        //    `st_nlink` returns to 1.
        let staged = stage_warm_attach_volumes(
            std::slice::from_ref(&vol),
            &volumes_dir,
            &engine_root,
            uid,
            gid,
        )
        .unwrap();
        assert_eq!(staged[0].path, hotplug_dir.join("vol-cancel.raw"));
        assert_eq!(fs::symlink_metadata(&vol_canonical).unwrap().nlink(), 2);

        let guard = StagedWarmAttachVolumesGuard::with_owner_rollback(
            engine_root.clone(),
            vec![vol.clone()],
            volumes_dir.clone(),
            uid,
            gid,
        );
        let mut fut = Box::pin(async move {
            let _guard = guard;
            std::future::pending::<()>().await;
        });
        let waker = futures::task::noop_waker();
        let mut cx = std::task::Context::from_waker(&waker);
        assert!(fut.as_mut().poll(&mut cx).is_pending());
        // Still staged while future is alive.
        assert_eq!(fs::symlink_metadata(&vol_canonical).unwrap().nlink(), 2);
        // Cancel the future by dropping it before completion.
        drop(fut);
        assert!(
            !hotplug_dir.join("vol-cancel.raw").exists(),
            "future cancellation must unlink staged hard link immediately"
        );
        assert_eq!(
            fs::symlink_metadata(&vol_canonical).unwrap().nlink(),
            1,
            "canonical volume st_nlink must return to 1 immediately on future cancellation"
        );
        assert_eq!(fs::read(&vol_canonical).unwrap(), b"CANCEL-SAFE-DATA");

        // 2. Golden-restore guard (`new`): cancelling a suspended restore
        //    future unlinks the staged hard link immediately.
        let _staged = stage_warm_attach_volumes(
            std::slice::from_ref(&vol),
            &volumes_dir,
            &engine_root,
            uid,
            gid,
        )
        .unwrap();
        assert_eq!(fs::symlink_metadata(&vol_canonical).unwrap().nlink(), 2);

        let guard = StagedWarmAttachVolumesGuard::new(engine_root.clone());
        let mut fut = Box::pin(async move {
            let _guard = guard;
            std::future::pending::<()>().await;
        });
        assert!(fut.as_mut().poll(&mut cx).is_pending());
        drop(fut);
        assert!(!hotplug_dir.join("vol-cancel.raw").exists());
        assert_eq!(fs::symlink_metadata(&vol_canonical).unwrap().nlink(), 1);

        // 3. Disarming on activation success preserves the staged hard link
        //    until explicit teardown cleanup.
        let _staged = stage_warm_attach_volumes(
            std::slice::from_ref(&vol),
            &volumes_dir,
            &engine_root,
            uid,
            gid,
        )
        .unwrap();
        assert_eq!(fs::symlink_metadata(&vol_canonical).unwrap().nlink(), 2);
        let guard = StagedWarmAttachVolumesGuard::new(engine_root.clone());
        guard.disarm();
        assert!(hotplug_dir.join("vol-cancel.raw").exists());
        assert_eq!(fs::symlink_metadata(&vol_canonical).unwrap().nlink(), 2);

        cleanup_staged_warm_attach_volumes(&engine_root);
        assert_eq!(fs::symlink_metadata(&vol_canonical).unwrap().nlink(), 1);
    }

    #[test]
    fn stage_warm_attach_volumes_rejects_preexisting_hardlink_and_rolls_back_partial_batch() {
        let tmp = tempfile::tempdir().unwrap();
        let volumes_dir = tmp.path().join("volumes");
        let engine_root = tmp.path().join("r/w0-nlink-guard");
        fs::create_dir_all(&volumes_dir).unwrap();
        fs::create_dir_all(&engine_root).unwrap();

        let vol1_canonical = volumes_dir.join("vol-a.raw");
        let vol2_canonical = volumes_dir.join("vol-b.raw");
        let vol2_extra_link = tmp.path().join("stray-link.raw");
        fs::write(&vol1_canonical, b"VOL-A").unwrap();
        fs::write(&vol2_canonical, b"VOL-B").unwrap();
        // Pre-existing extra hard link on vol-b makes its nlink == 2 before
        // staging, so `chown_no_follow_if_root(0, 0)` must refuse it and roll
        // back vol-a's freshly created hard link.
        fs::hard_link(&vol2_canonical, &vol2_extra_link).unwrap();
        assert_eq!(fs::symlink_metadata(&vol2_canonical).unwrap().nlink(), 2);

        let uid = crate::fs_guard::current_euid();
        let hotplug_dir = prepare_vm_hotplug_volumes_dir(&engine_root, uid, uid).unwrap();
        let vol1 = VmmExtraVolume {
            volume_id: "vol-a".into(),
            host_path: vol1_canonical.clone(),
            serial: "CWVOL0".into(),
            mount_path: "/mnt/a".into(),
            read_only: false,
            direct_io: true,
        };
        let vol2 = VmmExtraVolume {
            volume_id: "vol-b".into(),
            host_path: vol2_canonical.clone(),
            serial: "CWVOL1".into(),
            mount_path: "/mnt/b".into(),
            read_only: false,
            direct_io: true,
        };

        let err = stage_warm_attach_volumes(
            &[vol1.clone(), vol2.clone()],
            &volumes_dir,
            &engine_root,
            uid,
            uid,
        )
        .expect_err("canonical volume with nlink > 1 must be refused before hard-linking");
        assert!(
            err.to_string().contains("nlink=2"),
            "expected nlink=2 anti-aliasing error, got: {err}"
        );
        // Partial batch rollback must unlink vol-a so its nlink returns to 1.
        assert!(!hotplug_dir.join("vol-a.raw").exists());
        assert!(!hotplug_dir.join("vol-b.raw").exists());
        assert_eq!(fs::symlink_metadata(&vol1_canonical).unwrap().nlink(), 1);

        // Once the stray link is removed, staging the full batch succeeds.
        fs::remove_file(&vol2_extra_link).unwrap();
        let staged = stage_warm_attach_volumes(&[vol1, vol2], &volumes_dir, &engine_root, uid, uid)
            .expect("staging batch succeeds once canonical nlink == 1");
        assert_eq!(staged.len(), 2);
        assert_eq!(fs::symlink_metadata(&vol1_canonical).unwrap().nlink(), 2);
        assert_eq!(fs::symlink_metadata(&vol2_canonical).unwrap().nlink(), 2);
        cleanup_staged_warm_attach_volumes(&engine_root);
        assert_eq!(fs::symlink_metadata(&vol1_canonical).unwrap().nlink(), 1);
        assert_eq!(fs::symlink_metadata(&vol2_canonical).unwrap().nlink(), 1);
    }
}
