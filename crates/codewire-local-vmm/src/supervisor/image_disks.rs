//! Shared read-only image disk orchestration for the supervisor (#4646, #6825).
//!
//! When the environment's pinned guest init supports shared image disks, the
//! supervisor resolves or builds one read-only `image.raw` per
//! `(architecture, manifest_sha256)` under a per-image `flock`. The lock is
//! returned to the caller so it stays held until the VM record (or restored
//! environment record) naming that disk commits to SQLite (cw-security
//! condition 5). Building runs in an isolated `cw __native-image-builder`
//! child process that promotes nothing; only a clean exit 0 lets the
//! supervisor seal and promote the staged inode it created.

use std::collections::BTreeSet;
use std::io;
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};

use super::*;
use crate::image_disk::{
    AdmittedImageDisk, ImageDiskError, ImageDiskLock, ImageDiskStore, image_disk_id,
};
use crate::oci::{ContentStore, OciArchitecture, ResolvedImage};
use crate::runner::image_builder::{
    IMAGE_BUILD_TIMEOUT, PreparedImageBuild, finish_image_build, prepare_image_build,
};
use crate::workspace_generation::WorkspaceImageDisk;

const LOCK_WAIT_TIMEOUT: Duration = Duration::from_secs(16 * 60);

/// Open an already-admitted shared read-only image disk for `image` without
/// building one, returning both the workspace metadata and the held per-image
/// lock. Returns `Ok(None)` when the pinned guest init predates shared image
/// disk support or when the disk is not yet built.
pub(super) async fn open_cached(
    supervisor: &Supervisor,
    artifact_generation: &str,
    image: &ResolvedImage,
) -> Result<Option<(WorkspaceImageDisk, ImageDiskLock)>, SupervisorError> {
    let engine_root = supervisor.config.engine_root();
    let generation = artifact_generation.to_owned();
    let supported = tokio::task::spawn_blocking(move || -> Result<bool, SupervisorError> {
        let engine = PrivateRoot::open(&engine_root)?;
        let store = RuntimeArtifactStore::create(&engine).map_err(artifact_store_error)?;
        store
            .guest_supports_image_disk(&generation)
            .map_err(artifact_store_error)
    })
    .await
    .map_err(|_| SupervisorError::WorkspaceGenerationProvisionTask)??;
    if !supported {
        return Ok(None);
    }

    let architecture = match image.architecture {
        OciArchitecture::Amd64 => "amd64",
        OciArchitecture::Arm64 => "arm64",
    };
    let disk_id = image_disk_id(architecture, image.manifest.digest.hex())?;

    let engine_root = supervisor.config.engine_root();
    let disk_id_for_lock = disk_id.clone();
    let existing = tokio::task::spawn_blocking(
        move || -> Result<Option<(AdmittedImageDisk, ImageDiskLock)>, SupervisorError> {
            let engine = PrivateRoot::open(&engine_root)?;
            let store = ImageDiskStore::create(&engine)?;
            let lock = store.lock(&disk_id_for_lock, Instant::now() + LOCK_WAIT_TIMEOUT)?;
            match store.open(&lock) {
                Ok(admitted) => Ok(Some((admitted, lock))),
                Err(ImageDiskError::NotFound(_)) => Ok(None),
                Err(error) => Err(error.into()),
            }
        },
    )
    .await
    .map_err(|_| SupervisorError::WorkspaceGenerationProvisionTask)??;

    Ok(existing.map(|(admitted, lock)| {
        diagnostic_log::record(supervisor.log.as_deref(), "image_disk_cached", &[]);
        (
            WorkspaceImageDisk {
                image_disk_id: admitted.record.image_disk_id,
                build_id: admitted.record.build_id,
            },
            lock,
        )
    }))
}

/// Resolve an existing shared image disk or build one with an isolated builder
/// child, returning both the workspace metadata and the held per-image lock so
/// collection cannot run before the VM record commits.
///
/// Returns `Ok(None)` when the pinned guest init predates shared image disk
/// support, keeping older runtimes on the combined root disk.
pub(super) async fn resolve_or_build(
    supervisor: &Supervisor,
    artifact_generation: &str,
    image: &ResolvedImage,
) -> Result<Option<(WorkspaceImageDisk, ImageDiskLock)>, SupervisorError> {
    let engine_root = supervisor.config.engine_root();
    let generation = artifact_generation.to_owned();
    let supported = tokio::task::spawn_blocking(move || -> Result<bool, SupervisorError> {
        let engine = PrivateRoot::open(&engine_root)?;
        let store = RuntimeArtifactStore::create(&engine).map_err(artifact_store_error)?;
        store
            .guest_supports_image_disk(&generation)
            .map_err(artifact_store_error)
    })
    .await
    .map_err(|_| SupervisorError::WorkspaceGenerationProvisionTask)??;
    if !supported {
        return Ok(None);
    }

    let architecture = match image.architecture {
        OciArchitecture::Amd64 => "amd64",
        OciArchitecture::Arm64 => "arm64",
    };
    let disk_id = image_disk_id(architecture, image.manifest.digest.hex())?;

    let engine_root = supervisor.config.engine_root();
    let disk_id_for_lock = disk_id.clone();
    let (lock, existing) = tokio::task::spawn_blocking(
        move || -> Result<(ImageDiskLock, Option<AdmittedImageDisk>), SupervisorError> {
            let engine = PrivateRoot::open(&engine_root)?;
            let store = ImageDiskStore::create(&engine)?;
            let lock = store.lock(&disk_id_for_lock, Instant::now() + LOCK_WAIT_TIMEOUT)?;
            match store.open(&lock) {
                Ok(admitted) => Ok((lock, Some(admitted))),
                Err(ImageDiskError::NotFound(_)) => Ok((lock, None)),
                Err(error) => Err(error.into()),
            }
        },
    )
    .await
    .map_err(|_| SupervisorError::WorkspaceGenerationProvisionTask)??;

    if let Some(admitted) = existing {
        diagnostic_log::record(supervisor.log.as_deref(), "image_disk_cached", &[]);
        return Ok(Some((
            WorkspaceImageDisk {
                image_disk_id: admitted.record.image_disk_id,
                build_id: admitted.record.build_id,
            },
            lock,
        )));
    }

    let build_started = Instant::now();
    let engine_root = supervisor.config.engine_root();
    let image_for_build = image.clone();
    let (lock, prepared) = tokio::task::spawn_blocking(
        move || -> Result<(ImageDiskLock, PreparedImageBuild), SupervisorError> {
            let engine = PrivateRoot::open(&engine_root)?;
            let store = ImageDiskStore::create(&engine)?;
            let content = ContentStore::create(&engine)?;
            let prepared = prepare_image_build(&engine, &store, &lock, &content, &image_for_build)?;
            Ok((lock, prepared))
        },
    )
    .await
    .map_err(|_| SupervisorError::WorkspaceGenerationProvisionTask)??;

    let run_result = run_builder_process(
        &supervisor.config.executable,
        &supervisor.config.root,
        &supervisor.config.engine_root(),
        artifact_generation,
        prepared.work_name(),
        prepared.staged_name(),
    )
    .await;
    if let Err(error) = run_result {
        drop(prepared);
        return Err(error);
    }

    let engine_root = supervisor.config.engine_root();
    let (lock, admitted) = tokio::task::spawn_blocking(
        move || -> Result<(ImageDiskLock, AdmittedImageDisk), SupervisorError> {
            let engine = PrivateRoot::open(&engine_root)?;
            let store = ImageDiskStore::create(&engine)?;
            let admitted = finish_image_build(&store, &lock, prepared)?;
            Ok((lock, admitted))
        },
    )
    .await
    .map_err(|_| SupervisorError::WorkspaceGenerationProvisionTask)??;

    let elapsed_ms = u64::try_from(build_started.elapsed().as_millis()).unwrap_or(u64::MAX);
    diagnostic_log::record(
        supervisor.log.as_deref(),
        "image_disk_built",
        &[("elapsed_ms", LogField::Count(elapsed_ms))],
    );
    Ok(Some((
        WorkspaceImageDisk {
            image_disk_id: admitted.record.image_disk_id,
            build_id: admitted.record.build_id,
        },
        lock,
    )))
}

/// For a snapshot or checkpoint restore: acquire the per-image lock and verify
/// the exact build recorded on the snapshot before the restored environment
/// commits, returning the held lock so collection cannot remove the disk in
/// between (cw-security conditions 1 & 5).
pub(super) async fn admit_restored(
    engine_root: &Path,
    workspace: &WorkspaceGenerationRecord,
) -> Result<Option<ImageDiskLock>, SupervisorError> {
    let Some(disk) = workspace.image_disk.clone() else {
        return Ok(None);
    };
    let engine_root = engine_root.to_owned();
    tokio::task::spawn_blocking(move || -> Result<Option<ImageDiskLock>, SupervisorError> {
        let engine = PrivateRoot::open(&engine_root)?;
        let store = ImageDiskStore::create(&engine)?;
        let lock = store.lock(&disk.image_disk_id, Instant::now() + LOCK_WAIT_TIMEOUT)?;
        let _ = store.admit_attachment(&disk.image_disk_id, &disk.build_id)?;
        Ok(Some(lock))
    })
    .await
    .map_err(|_| SupervisorError::WorkspaceGenerationProvisionTask)?
}

/// Admit the workspace's image disk (if attached) and construct the first-boot
/// setup pack (`ensure_attached_setup_pack` with no layers when attached, else
/// the combined-root `ensure_setup_pack`).
pub(super) fn prepare_boot_setup(
    engine_state_root: &Path,
    environment_id: Uuid,
    workspace: &WorkspaceGenerationRecord,
    root_generation: &str,
    needs_setup: bool,
) -> Result<(Option<crate::setup_pack::SetupPack>, String, String), SupervisorError> {
    let engine = PrivateRoot::open(engine_state_root)?;
    let (image_disk_id, image_disk_build_id, build_bytes) = match &workspace.image_disk {
        Some(disk) => {
            let store = ImageDiskStore::create(&engine)?;
            let _ = store.admit_attachment(&disk.image_disk_id, &disk.build_id)?;
            let bytes = crate::image_disk::build_id_bytes(&disk.build_id)
                .ok_or(SupervisorError::WorkspaceGeneration)?;
            (
                disk.image_disk_id.clone(),
                disk.build_id.clone(),
                Some(bytes),
            )
        }
        None => (String::new(), String::new(), None),
    };
    let setup = if needs_setup {
        let project_json = workspace.project_spec_json()?;
        let content = ContentStore::create(&engine)?;
        let request = crate::setup_pack::SetupPackRequest {
            project_json,
            project_sha256: &workspace.project_sha256,
            storage_generation: root_generation,
            root_generation: &workspace.root_generation,
            image: &workspace.image,
        };
        let pack = match build_bytes {
            Some(build_id) => crate::setup_pack::ensure_attached_setup_pack(
                engine_state_root,
                environment_id,
                &content,
                request,
                build_id,
            )?,
            None => crate::setup_pack::ensure_setup_pack(
                engine_state_root,
                environment_id,
                &content,
                request,
            )?,
        };
        Some(pack)
    } else {
        None
    };
    Ok((setup, image_disk_id, image_disk_build_id))
}

/// Collect every sealed image disk absent from `retained`, checking each under
/// its own per-image `try_lock`.
pub(super) fn collect_unreferenced(
    engine_root: &PrivateRoot,
    retained: &BTreeSet<String>,
) -> Result<(), SupervisorError> {
    if !engine_root.path().join("image-disks").exists() {
        return Ok(());
    }
    let store = ImageDiskStore::create(engine_root)?;
    let _ = store.collect_unreferenced(|id| retained.contains(id))?;
    Ok(())
}

/// Spawn `cw __native-image-builder` in its own session/process group with
/// runner-level spawn hardening (plus `PR_SET_NO_NEW_PRIVS` on Linux), and
/// return `Ok(())` only on a clean exit status 0 within `IMAGE_BUILD_TIMEOUT`.
/// Any error, timeout or cancellation kills the entire child process group.
async fn run_builder_process(
    executable: &Path,
    working_dir: &Path,
    engine_root: &Path,
    artifact_generation: &str,
    work_name: &str,
    staged_name: &str,
) -> Result<(), SupervisorError> {
    let expected_parent = std::process::id() as libc::pid_t;
    let mut command = crate::swept_tokio_command(executable, &[]);
    command
        .arg("__native-image-builder")
        .arg("--engine-state-root")
        .arg(engine_root)
        .arg("--artifact-generation")
        .arg(artifact_generation)
        .arg("--work-name")
        .arg(work_name)
        .arg("--staged-name")
        .arg(staged_name)
        .env_clear()
        .current_dir(working_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(target_os = "linux")]
    if crate::cloud_hypervisor::verbose_kernel_boot_from_env() {
        command.env(crate::cloud_hypervisor::VERBOSE_KERNEL_BOOT_ENV, "1");
    }
    // SAFETY: only async-signal-safe scalar syscalls between fork and exec.
    #[cfg(target_os = "linux")]
    unsafe {
        command.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0
                || libc::getppid() != expected_parent
                || libc::setsid() < 0
                || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
                || libc::syscall(
                    libc::SYS_close_range,
                    3_u32,
                    u32::MAX,
                    libc::CLOSE_RANGE_CLOEXEC,
                ) != 0
            {
                return Err(io::Error::last_os_error());
            }
            libc::umask(0o077);
            Ok(())
        });
    }
    // SAFETY: as above. Darwin has no parent-death signal; the builder watches
    // its parent and exits with it, and swept_tokio_command closes fds >= 3.
    #[cfg(target_os = "macos")]
    unsafe {
        command.pre_exec(move || {
            if libc::getppid() != expected_parent || libc::setsid() < 0 {
                return Err(io::Error::last_os_error());
            }
            libc::umask(0o077);
            Ok(())
        });
    }

    let child = command
        .spawn()
        .map_err(|_| SupervisorError::ImageBuild(crate::ImageBuildError::Spawn))?;
    let mut guard = BuilderChildGuard::new(child);
    match tokio::time::timeout(IMAGE_BUILD_TIMEOUT, guard.wait()).await {
        Ok(Ok(status)) if status.success() => {
            guard.disarm();
            Ok(())
        }
        Ok(Ok(_)) => Err(SupervisorError::ImageBuild(
            crate::ImageBuildError::Incomplete,
        )),
        Ok(Err(_)) => Err(SupervisorError::ImageBuild(crate::ImageBuildError::Spawn)),
        Err(_) => {
            guard.kill_group_and_reap().await;
            Err(SupervisorError::ImageBuild(crate::ImageBuildError::Timeout))
        }
    }
}

/// Ensures the builder process group (builder + its VMM child) is killed and
/// reaped if the build fails, times out, or is cancelled.
struct BuilderChildGuard {
    child: tokio::process::Child,
    pid: Option<libc::pid_t>,
    active: bool,
}

impl BuilderChildGuard {
    fn new(child: tokio::process::Child) -> Self {
        let pid = child.id().and_then(|id| libc::pid_t::try_from(id).ok());
        Self {
            child,
            pid,
            active: true,
        }
    }

    async fn wait(&mut self) -> io::Result<std::process::ExitStatus> {
        self.child.wait().await
    }

    fn disarm(&mut self) {
        self.active = false;
    }

    async fn kill_group_and_reap(&mut self) {
        self.kill_group();
        let _ = self.child.wait().await;
        self.active = false;
    }

    fn kill_group(&self) {
        if let Some(pid) = self.pid.filter(|pid| *pid > 1) {
            // SAFETY: `setsid` made `pid` the process group leader of this
            // owned child, which has not been reaped yet.
            unsafe {
                libc::kill(-pid, libc::SIGKILL);
            }
        }
    }
}

impl Drop for BuilderChildGuard {
    fn drop(&mut self) {
        if self.active {
            self.kill_group();
            let _ = self.child.start_kill();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #4646 cw-security condition 5: collection skips a disk whose per-image
    /// lock is held, keeps any disk in `retained`, and removes unreferenced
    /// unlocked disks.
    #[cfg(target_os = "linux")]
    #[test]
    fn collection_respects_retained_set_and_active_image_disk_lock() {
        use std::collections::BTreeSet;
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let engine = PrivateRoot::open(dir.path()).unwrap();
        let store = ImageDiskStore::create(&engine).unwrap();

        let manifest_a = "1".repeat(64);
        let manifest_b = "2".repeat(64);
        let manifest_c = "3".repeat(64);
        let id_a = image_disk_id("amd64", &manifest_a).unwrap();
        let id_b = image_disk_id("amd64", &manifest_b).unwrap();
        let id_c = image_disk_id("amd64", &manifest_c).unwrap();

        for (id, manifest) in [
            (&id_a, &manifest_a),
            (&id_b, &manifest_b),
            (&id_c, &manifest_c),
        ] {
            let lock = store.try_lock(id).unwrap().unwrap();
            let staged = store.stage(&lock, "amd64", manifest).unwrap();
            let _ = store.promote(&lock, staged).unwrap();
        }

        // Hold lock on `id_b`, retain `id_a`, leave `id_c` unlocked & unreferenced.
        let held_lock = store.try_lock(&id_b).unwrap().unwrap();
        let retained = BTreeSet::from([id_a.clone()]);
        collect_unreferenced(&engine, &retained).unwrap();

        assert!(
            store
                .admit_attachment(
                    &id_a,
                    &store
                        .open(&store.try_lock(&id_a).unwrap().unwrap())
                        .unwrap()
                        .record
                        .build_id
                )
                .is_ok()
        );
        assert!(
            store.open(&held_lock).is_ok(),
            "locked disk must not be collected"
        );
        drop(held_lock);
        assert!(matches!(
            store.open(&store.try_lock(&id_c).unwrap().unwrap()),
            Err(ImageDiskError::NotFound(_))
        ));

        // Once unlocked and unreferenced, `id_b` is collected too.
        collect_unreferenced(&engine, &retained).unwrap();
        assert!(matches!(
            store.open(&store.try_lock(&id_b).unwrap().unwrap()),
            Err(ImageDiskError::NotFound(_))
        ));
    }

    /// #4646 cw-security condition 4: only a clean exit 0 from the builder
    /// child counts; a non-zero exit fails and never promotes.
    #[tokio::test]
    async fn builder_child_accepts_only_clean_exit_zero() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let true_bin = if cfg!(target_os = "macos") {
            Path::new("/usr/bin/true")
        } else {
            Path::new("/bin/true")
        };
        let false_bin = if cfg!(target_os = "macos") {
            Path::new("/usr/bin/false")
        } else {
            Path::new("/bin/false")
        };
        run_builder_process(true_bin, root, root, &"a".repeat(64), "work", "staged")
            .await
            .unwrap();
        let err = run_builder_process(false_bin, root, root, &"a".repeat(64), "work", "staged")
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            SupervisorError::ImageBuild(crate::ImageBuildError::Incomplete)
        ));
    }
}
