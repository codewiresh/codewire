//! Growing VM ext4 disk images (`state.raw`, `docker.raw`) while stopped.
//!
//! Local VMs call [`CloudHypervisorRunner::grow_stopped_state_disk`], which
//! enforces full same-mount identity (`st_dev` included). Hosted `standard`
//! Pods call [`CloudHypervisorRunner::grow_hosted_disks`] before cold boot so
//! PVC and `CODEWIRE_VM_*_DISK_MIB` growth expands both `state.raw` and
//! `docker.raw` cleanly across CSI remounts where `st_dev` may change (#6816).

use std::path::Path;
use std::process::Stdio;

use uuid::Uuid;

use super::{CloudHypervisorRunner, RunnerError, read_stopped_persisted_state};
use crate::host::path::PrivateRoot;
#[cfg(target_os = "linux")]
use crate::state::MINIMUM_DOCKER_DISK_BYTES;
use crate::state::{MINIMUM_STATE_DISK_BYTES, StateDiskIdentity, VmPaths};

impl CloudHypervisorRunner {
    pub async fn grow_stopped_state_disk(
        &self,
        vm_id: Uuid,
        target_bytes: u64,
    ) -> Result<u64, RunnerError> {
        if target_bytes < MINIMUM_STATE_DISK_BYTES || !target_bytes.is_multiple_of(1024 * 1024) {
            return Err(RunnerError::InvalidDiskGrowth(target_bytes));
        }
        let paths = VmPaths::create(&self.state_root, vm_id)?;
        let _lock = paths.lock()?;
        let mut persisted = read_stopped_persisted_state(&paths, vm_id)?;
        let current = StateDiskIdentity::capture(&paths.state_disk)?;
        match plan_stopped_disk_growth(
            persisted.as_ref().map(|state| &state.state_disk),
            &current,
            target_bytes,
            &paths.state_disk,
        )? {
            StoppedDiskGrowthPlan::AlreadyComplete => return Ok(target_bytes),
            StoppedDiskGrowthPlan::ResizeFilesystem => {}
        }

        let updated = resize_disk_file(
            &paths.disks_dir,
            Path::new("state.raw"),
            &paths.state_disk,
            &current,
            target_bytes,
            false,
        )
        .await?;
        if let Some(state) = persisted.as_mut() {
            state.state_disk = updated;
            state.write_atomic(&paths.state_file)?;
        }
        Ok(target_bytes)
    }

    /// Grow existing hosted `standard` Pod disks (`state.raw`, `docker.raw`
    /// when enabled, and the active generation's `root.raw` when present) up
    /// to their configured target sizes before cold boot. Missing disks are
    /// left for initial provisioning, already-sized disks are a no-op, and
    /// shrink requests fail closed.
    #[cfg(target_os = "linux")]
    pub(crate) async fn grow_hosted_disks(
        &self,
        vm_id: Uuid,
        state_disk_bytes: u64,
        docker_disk_bytes: Option<u64>,
        root_disk: Option<(&str, u64)>,
    ) -> Result<(), RunnerError> {
        if state_disk_bytes < MINIMUM_STATE_DISK_BYTES
            || !state_disk_bytes.is_multiple_of(1024 * 1024)
        {
            return Err(RunnerError::InvalidDiskGrowth(state_disk_bytes));
        }
        if let Some(bytes) = docker_disk_bytes
            && (bytes < MINIMUM_DOCKER_DISK_BYTES || !bytes.is_multiple_of(1024 * 1024))
        {
            return Err(RunnerError::InvalidDiskGrowth(bytes));
        }
        if let Some((_, bytes)) = root_disk
            && !crate::generation::valid_root_disk_bytes(bytes)
        {
            return Err(RunnerError::InvalidDiskGrowth(bytes));
        }
        let paths = VmPaths::create(&self.state_root, vm_id)?;
        let _lock = paths.lock()?;
        let mut persisted = read_stopped_persisted_state(&paths, vm_id)?;

        if paths.state_disk.exists()
            && let Some(updated) = grow_one_hosted_disk(
                &paths.disks_dir,
                Path::new("state.raw"),
                &paths.state_disk,
                persisted.as_ref().map(|state| &state.state_disk),
                state_disk_bytes,
            )
            .await?
            && let Some(state) = persisted.as_mut()
        {
            state.state_disk = updated;
            state.write_atomic(&paths.state_file)?;
        }

        if let Some(target_bytes) = docker_disk_bytes
            && paths.docker_disk.exists()
            && let Some(updated) = grow_one_hosted_disk(
                &paths.disks_dir,
                Path::new("docker.raw"),
                &paths.docker_disk,
                persisted
                    .as_ref()
                    .and_then(|state| state.docker_disk.as_ref()),
                target_bytes,
            )
            .await?
            && let Some(state) = persisted.as_mut()
        {
            state.docker_disk = Some(updated);
            state.write_atomic(&paths.state_file)?;
        }

        if let Some((generation, target_bytes)) = root_disk {
            let root_path = super::root_disk_path(&paths, generation)?;
            if root_path.exists()
                && let Some(generation_dir) = root_path.parent()
                && let Some(updated) = grow_one_hosted_disk(
                    generation_dir,
                    Path::new("root.raw"),
                    &root_path,
                    persisted
                        .as_ref()
                        .filter(|state| state.root_generation.as_deref() == Some(generation))
                        .and_then(|state| state.root_disk.as_ref()),
                    target_bytes,
                )
                .await?
                && let Some(state) = persisted.as_mut()
                && state.root_generation.as_deref() == Some(generation)
            {
                state.root_disk = Some(updated);
                state.write_atomic(&paths.state_file)?;
            }
        }

        Ok(())
    }
}

#[cfg(target_os = "linux")]
async fn grow_one_hosted_disk(
    disks_dir: &Path,
    file_name: &Path,
    disk_path: &Path,
    expected: Option<&StateDiskIdentity>,
    target_bytes: u64,
) -> Result<Option<StateDiskIdentity>, RunnerError> {
    let current = StateDiskIdentity::capture(disk_path)?;
    match plan_hosted_disk_growth(expected, &current, target_bytes, disk_path)? {
        StoppedDiskGrowthPlan::AlreadyComplete => Ok(None),
        StoppedDiskGrowthPlan::ResizeFilesystem => {
            let updated = resize_disk_file(
                disks_dir,
                file_name,
                disk_path,
                &current,
                target_bytes,
                true,
            )
            .await?;
            Ok(Some(updated))
        }
    }
}

async fn resize_disk_file(
    disks_dir: &Path,
    file_name: &Path,
    disk_path: &Path,
    current: &StateDiskIdentity,
    target_bytes: u64,
    hosted: bool,
) -> Result<StateDiskIdentity, RunnerError> {
    let disk_root = PrivateRoot::open(disks_dir)?;
    let disk =
        disk_root.open_regular(file_name, true, Some(current.file.size), false, Some(0o600))?;
    if current.file.size < target_bytes {
        disk.file()
            .set_len(target_bytes)
            .and_then(|()| disk.file().sync_all())
            .map_err(|source| RunnerError::Io {
                path: disk_path.to_owned(),
                source,
            })?;
    }
    drop(disk);

    run_e2fsck(disk_path).await?;
    run_resize2fs(disk_path).await?;
    let updated = StateDiskIdentity::capture(disk_path)?;
    let same_object = if hosted {
        same_disk_object_across_mount_ignoring_size(current, &updated)
    } else {
        same_disk_object_ignoring_size(current, &updated)
    };
    if updated.file.size != target_bytes || !same_object {
        return Err(RunnerError::StateDiskGrowthIdentityMismatch(
            disk_path.to_owned(),
        ));
    }
    Ok(updated)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum StoppedDiskGrowthPlan {
    AlreadyComplete,
    ResizeFilesystem,
}

pub(super) fn plan_stopped_disk_growth(
    expected: Option<&StateDiskIdentity>,
    current: &StateDiskIdentity,
    target_bytes: u64,
    disk: &Path,
) -> Result<StoppedDiskGrowthPlan, RunnerError> {
    if let Some(expected) = expected {
        if !same_disk_object_ignoring_size(expected, current)
            || !matches!(current.file.size, size if size == expected.file.size || size == target_bytes)
        {
            return Err(RunnerError::StateDiskGrowthIdentityMismatch(
                disk.to_owned(),
            ));
        }
        if expected.file.size == target_bytes && current.file.size == target_bytes {
            return Ok(StoppedDiskGrowthPlan::AlreadyComplete);
        }
    }
    if current.file.size > target_bytes {
        return Err(RunnerError::DiskShrinkUnsupported {
            current: current.file.size,
            requested: target_bytes,
        });
    }
    Ok(StoppedDiskGrowthPlan::ResizeFilesystem)
}

#[cfg(target_os = "linux")]
fn plan_hosted_disk_growth(
    expected: Option<&StateDiskIdentity>,
    current: &StateDiskIdentity,
    target_bytes: u64,
    disk: &Path,
) -> Result<StoppedDiskGrowthPlan, RunnerError> {
    if let Some(expected) = expected {
        if !same_disk_object_across_mount_ignoring_size(expected, current)
            || !matches!(current.file.size, size if size == expected.file.size || size == target_bytes)
        {
            return Err(RunnerError::StateDiskGrowthIdentityMismatch(
                disk.to_owned(),
            ));
        }
        if expected.file.size == target_bytes && current.file.size == target_bytes {
            return Ok(StoppedDiskGrowthPlan::AlreadyComplete);
        }
    } else if current.file.size == target_bytes {
        return Ok(StoppedDiskGrowthPlan::AlreadyComplete);
    }
    if current.file.size > target_bytes {
        return Err(RunnerError::DiskShrinkUnsupported {
            current: current.file.size,
            requested: target_bytes,
        });
    }
    Ok(StoppedDiskGrowthPlan::ResizeFilesystem)
}

fn same_disk_object_ignoring_size(
    expected: &StateDiskIdentity,
    actual: &StateDiskIdentity,
) -> bool {
    expected.file.device == actual.file.device
        && same_disk_object_across_mount_ignoring_size(expected, actual)
}

fn same_disk_object_across_mount_ignoring_size(
    expected: &StateDiskIdentity,
    actual: &StateDiskIdentity,
) -> bool {
    expected.filesystem_uuid == actual.filesystem_uuid
        && expected.file.inode == actual.file.inode
        && expected.file.uid == actual.file.uid
        && expected.file.mode == actual.file.mode
        && expected.file.links == actual.file.links
}

/// `program leading_args... disk`. e2fsck and resize2fs parse a filesystem
/// the guest wrote, so they run confined to that one disk
/// ([`crate::darwin::disk_tool`] on macOS, [`crate::linux::disk_tool`] on
/// Linux), with none of the supervisor's environment: the C locale and an
/// empty `TZ`, which libc takes as UTC without reading a zone file. A Mac's
/// profile denies and logs each such read, and `TZ=UTC0` still makes one on
/// macOS 27. The caller adds what its tool reads and sets the standard
/// streams.
fn disk_tool_command(
    program: &Path,
    leading_args: &[&str],
    disk: &Path,
) -> std::io::Result<tokio::process::Command> {
    let mut command = crate::host::disk_tool::command(program, leading_args, disk)?;
    command.env_clear().env("LC_ALL", "C").env("TZ", "");
    Ok(command)
}

async fn run_e2fsck(disk: &Path) -> Result<(), RunnerError> {
    let program = crate::host::e2fsprogs("e2fsck").ok_or(RunnerError::E2fsckUnavailable)?;
    let confinement = |source| RunnerError::DiskToolConfinement {
        program: "e2fsck",
        source,
    };
    let status = disk_tool_command(&program, &["-p", "-f"], disk)
        .map_err(confinement)?
        .env("E2FSCK_CONFIG", "/dev/null")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .map_err(confinement)?;
    if !matches!(status.code(), Some(0) | Some(1)) {
        return Err(RunnerError::E2fsckFailed(status.code()));
    }
    Ok(())
}

async fn run_resize2fs(disk: &Path) -> Result<(), RunnerError> {
    let program = crate::host::e2fsprogs("resize2fs").ok_or(RunnerError::Resize2fsUnavailable)?;
    let confinement = |source| RunnerError::DiskToolConfinement {
        program: "resize2fs",
        source,
    };
    let status = disk_tool_command(&program, &[], disk)
        .map_err(confinement)?
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .map_err(confinement)?;
    if !status.success() {
        return Err(RunnerError::Resize2fsFailed(status.code()));
    }
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;

    use uuid::Uuid;

    use super::*;
    use crate::generation::ensure_empty_root_generation;
    use crate::host::process::ProcessIdentity;
    use crate::state::{
        MINIMUM_ROOT_DISK_BYTES, PERSISTED_STATE_SCHEMA_VERSION, PersistedVmState, VmPhase,
    };
    use crate::workspace::{ensure_docker_data_disk, ensure_empty_state_disk};

    #[tokio::test]
    async fn grow_hosted_disks_expands_state_and_docker_disks_across_csi_remount() {
        if crate::host::e2fsprogs("mkfs.ext4").is_none()
            || crate::host::e2fsprogs("e2fsck").is_none()
            || crate::host::e2fsprogs("resize2fs").is_none()
        {
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let engine = PrivateRoot::create(&temp.path().join("engine")).unwrap();
        let vm_id = Uuid::new_v4();

        let initial_state = MINIMUM_STATE_DISK_BYTES;
        let initial_docker = MINIMUM_DOCKER_DISK_BYTES;
        let initial_root = MINIMUM_ROOT_DISK_BYTES;
        let root_generation = "a".repeat(64);
        ensure_empty_state_disk(engine.path(), vm_id, initial_state).unwrap();
        ensure_docker_data_disk(engine.path(), vm_id, initial_docker).unwrap();
        let created_root =
            ensure_empty_root_generation(engine.path(), vm_id, &root_generation, initial_root)
                .unwrap();

        let paths = VmPaths::create(&engine, vm_id).unwrap();
        let mut prior_state = StateDiskIdentity::capture(&paths.state_disk).unwrap();
        let mut prior_docker = StateDiskIdentity::capture(&paths.docker_disk).unwrap();
        let mut prior_root = created_root.identity;
        // Simulate CSI remount changing st_dev on the replacement Pod.
        prior_state.file.device = prior_state.file.device.wrapping_add(1);
        prior_docker.file.device = prior_docker.file.device.wrapping_add(1);
        prior_root.file.device = prior_root.file.device.wrapping_add(1);

        // Perturb start_time_ticks so read_stopped_persisted_state sees IdentityMismatch
        // and treats the previous boot's VMM process as exited.
        let mut dead_process = ProcessIdentity::capture(std::process::id()).unwrap();
        dead_process.start_time_ticks = dead_process.start_time_ticks.wrapping_add(1);
        let persisted = PersistedVmState {
            intercept: false,
            schema_version: PERSISTED_STATE_SCHEMA_VERSION,
            vm_id,
            generation: 1,
            vsock_cid: 7,
            daemon_vsock_port: 7_777,
            phase: VmPhase::Starting,
            process: dead_process,
            state_disk: prior_state,
            docker_disk: Some(prior_docker),
            root_generation: Some(root_generation.clone()),
            root_disk: Some(prior_root),
            unified_disk: false,
            cw_runtime_disk: None,
            cw_runtime_moved_from_generation: None,
            api_socket: None,
            vsock_socket: None,
        };
        persisted.write_atomic(&paths.state_file).unwrap();

        let grown_state = initial_state + 64 * 1024 * 1024;
        let grown_docker = initial_docker + 64 * 1024 * 1024;
        let grown_root = initial_root + 64 * 1024 * 1024;

        // Grow state.raw, docker.raw, and root.raw via the same path `pod_runtime` calls.
        let mut loaded = read_stopped_persisted_state(&paths, vm_id)
            .unwrap()
            .unwrap();
        let updated_state = grow_one_hosted_disk(
            &paths.disks_dir,
            Path::new("state.raw"),
            &paths.state_disk,
            Some(&loaded.state_disk),
            grown_state,
        )
        .await
        .unwrap()
        .expect("state disk must grow");
        loaded.state_disk = updated_state;
        let updated_docker = grow_one_hosted_disk(
            &paths.disks_dir,
            Path::new("docker.raw"),
            &paths.docker_disk,
            loaded.docker_disk.as_ref(),
            grown_docker,
        )
        .await
        .unwrap()
        .expect("docker disk must grow");
        loaded.docker_disk = Some(updated_docker);
        let root_path = super::super::root_disk_path(&paths, &root_generation).unwrap();
        let updated_root = grow_one_hosted_disk(
            root_path.parent().unwrap(),
            Path::new("root.raw"),
            &root_path,
            loaded.root_disk.as_ref(),
            grown_root,
        )
        .await
        .unwrap()
        .expect("root disk must grow");
        loaded.root_disk = Some(updated_root);
        loaded.write_atomic(&paths.state_file).unwrap();

        // All three disks now admit cleanly at their grown sizes.
        ensure_empty_state_disk(engine.path(), vm_id, grown_state).unwrap();
        ensure_docker_data_disk(engine.path(), vm_id, grown_docker).unwrap();
        ensure_empty_root_generation(engine.path(), vm_id, &root_generation, grown_root).unwrap();

        // A second boot at the same size is a fast no-op.
        let persisted_after = PersistedVmState::read(&paths.state_file).unwrap();
        assert_eq!(persisted_after.state_disk.file.size, grown_state);
        assert_eq!(
            persisted_after.docker_disk.as_ref().unwrap().file.size,
            grown_docker
        );
        assert_eq!(
            persisted_after.root_disk.as_ref().unwrap().file.size,
            grown_root
        );
        assert!(
            grow_one_hosted_disk(
                &paths.disks_dir,
                Path::new("state.raw"),
                &paths.state_disk,
                Some(&persisted_after.state_disk),
                grown_state,
            )
            .await
            .unwrap()
            .is_none()
        );

        // Shrinking fails closed.
        let shrink = grow_one_hosted_disk(
            &paths.disks_dir,
            Path::new("state.raw"),
            &paths.state_disk,
            Some(&persisted_after.state_disk),
            initial_state,
        )
        .await;
        assert!(matches!(
            shrink,
            Err(RunnerError::DiskShrinkUnsupported { .. })
        ));
    }

    #[tokio::test]
    async fn grow_hosted_disks_expands_unified_state_disk_only_across_csi_remount() {
        if crate::host::e2fsprogs("mkfs.ext4").is_none()
            || crate::host::e2fsprogs("e2fsck").is_none()
            || crate::host::e2fsprogs("resize2fs").is_none()
        {
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let engine = PrivateRoot::create(&temp.path().join("engine")).unwrap();
        let vm_id = Uuid::new_v4();

        let initial_unified = MINIMUM_STATE_DISK_BYTES + 64 * 1024 * 1024;
        let root_generation = "b".repeat(64);
        ensure_empty_state_disk(engine.path(), vm_id, initial_unified).unwrap();

        let paths = VmPaths::create(&engine, vm_id).unwrap();
        let mut prior_state = StateDiskIdentity::capture(&paths.state_disk).unwrap();
        // Simulate CSI remount changing st_dev on the replacement Pod.
        prior_state.file.device = prior_state.file.device.wrapping_add(1);

        let mut dead_process = ProcessIdentity::capture(std::process::id()).unwrap();
        dead_process.start_time_ticks = dead_process.start_time_ticks.wrapping_add(1);
        let persisted = PersistedVmState {
            intercept: false,
            schema_version: PERSISTED_STATE_SCHEMA_VERSION,
            vm_id,
            generation: 1,
            vsock_cid: 7,
            daemon_vsock_port: 7_777,
            phase: VmPhase::Starting,
            process: dead_process,
            state_disk: prior_state,
            docker_disk: None,
            root_generation: Some(root_generation),
            root_disk: None,
            unified_disk: true,
            cw_runtime_disk: None,
            cw_runtime_moved_from_generation: None,
            api_socket: None,
            vsock_socket: None,
        };
        persisted.write_atomic(&paths.state_file).unwrap();

        let grown_unified = initial_unified + 128 * 1024 * 1024;
        let mut loaded = read_stopped_persisted_state(&paths, vm_id)
            .unwrap()
            .unwrap();
        let updated_state = grow_one_hosted_disk(
            &paths.disks_dir,
            Path::new("state.raw"),
            &paths.state_disk,
            Some(&loaded.state_disk),
            grown_unified,
        )
        .await
        .unwrap()
        .expect("unified state disk must grow");
        loaded.state_disk = updated_state;
        loaded.write_atomic(&paths.state_file).unwrap();

        ensure_empty_state_disk(engine.path(), vm_id, grown_unified).unwrap();
        assert!(!paths.docker_disk.exists());
        let reloaded = PersistedVmState::read(&paths.state_file).unwrap();
        assert!(reloaded.unified_disk);
        assert_eq!(reloaded.state_disk.file.size, grown_unified);
        assert_eq!(reloaded.docker_disk, None);
        assert_eq!(reloaded.root_disk, None);

        // Second pass at the same size is a no-op; shrinking fails closed.
        assert!(
            grow_one_hosted_disk(
                &paths.disks_dir,
                Path::new("state.raw"),
                &paths.state_disk,
                Some(&reloaded.state_disk),
                grown_unified,
            )
            .await
            .unwrap()
            .is_none()
        );
        assert!(matches!(
            grow_one_hosted_disk(
                &paths.disks_dir,
                Path::new("state.raw"),
                &paths.state_disk,
                Some(&reloaded.state_disk),
                initial_unified,
            )
            .await,
            Err(RunnerError::DiskShrinkUnsupported { .. })
        ));
    }
}
