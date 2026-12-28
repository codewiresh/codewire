//! Warm-attach helpers for persistent volumes on `metal-v2` warm standbys and
//! golden snapshot restores (#8109).
//!
//! Security boundary:
//! - Confidential SEV-SNP VMs and `dm-thin` block-device volumes never enter
//!   the warm `vm.add-disk` path (fail-closed fallback to `ColdBoot`).
//! - Every volume file must live strictly inside `<state_root>/volumes` (mode
//!   `0711` non-listable) and be a regular non-symlink file.
//! - When a warm standby (running under its own disjoint `standby.uid`) claims
//!   a VM with attached volumes, ownership of those volume files is atomically
//!   re-assigned to `(standby.uid, standby.uid)` via `O_NOFOLLOW` `fchown` and
//!   restored back to `(spec.uid_slot.uid, spec.uid_slot.gid)` if activation
//!   fails and falls back to golden restore or `ColdBoot`.

use std::fs;
use std::path::{Component, Path};

use codewire_local_vmm::cloud_hypervisor::ExtraVolumeDisk;

use crate::error::WorkerError;
use crate::vmm::{VmmExtraVolume, VmmLaunchSpec};

/// Returns `true` iff `spec`'s persistent volumes are eligible for warm
/// hotplug attach via Cloud Hypervisor `PUT /api/v1/vm.add-disk` on a warm
/// standby or restored golden VM.
///
/// Fails closed (returns `false`, triggering `ColdBoot` fallback) when:
/// - `spec.extra_volumes` is empty (caller takes the normal non-volume path),
/// - `spec.confidential.is_some()` (SEV-SNP forbids persistent volumes and
///   `--landlock-rules`),
/// - `dm_thin_enabled` is `true` (`dm-thin` `/dev/<vg>/...` symlinks to
///   `/dev/dm-N` are outside the narrow `<state_root>/volumes` Landlock rule),
/// - `volumes_dir` is non-absolute or contains traversal components,
/// - any volume path escapes `volumes_dir`, contains traversal components, or
///   is a symlink / non-regular file.
#[allow(dead_code)]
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
    spec.extra_volumes
        .iter()
        .all(|vol| is_valid_warm_attach_volume_path(&vol.host_path, volumes_dir))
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

/// Converts worker [`VmmExtraVolume`] entries into `codewire-local-vmm`
/// [`ExtraVolumeDisk`] descriptors.
pub(crate) fn to_extra_volume_disks(volumes: &[VmmExtraVolume]) -> Vec<ExtraVolumeDisk> {
    volumes
        .iter()
        .map(|vol| ExtraVolumeDisk {
            path: vol.host_path.clone(),
            serial: vol.serial.clone(),
            mount_path: vol.mount_path.clone(),
            read_only: vol.read_only,
            direct: vol.direct_io,
        })
        .collect()
}

/// Re-assigns ownership of every volume file in `volumes` (strictly verified
/// to live inside `volumes_dir` as regular non-symlink files) to `(uid, gid)`.
///
/// Used when a warm standby running under `standby.uid` claims a VM whose
/// volumes were initially `chown`ed to `spec.uid_slot.uid`, and to restore
/// ownership back to `spec.uid_slot.uid` if warm activation fails and falls
/// back to golden restore or `ColdBoot`.
#[allow(dead_code)]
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
}
