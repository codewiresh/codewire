//! The one freezable cgroup that holds the whole guest workload.
//!
//! Everything the workspace runs sits under `workload` in the guest's private
//! cgroup v1 hierarchy: the runc workspace container (and so every session the
//! daemon starts in it), dockerd with its containerd and shims, and every
//! Docker container. Codewire's own guest services (PID 1, the daemon, the
//! network agent and the progress server) stay outside it, so freezing
//! `workload` stops every workload task while those services keep running.
//! A VM checkpoint freezes it before the VM pauses and thaws it after the
//! resume hook has re-keyed the guest. The same cgroup carries the workload's
//! one ceiling on processes, with a smaller share on its `docker` child.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};

/// The workload cgroup, relative to the private hierarchy's root.
pub(crate) const WORKLOAD_CGROUP: &str = "workload";
/// runc's `linux.cgroupsPath` for the workspace container.
pub(crate) const WORKSPACE_CGROUPS_PATH: &str = "/workload/workspace";
/// The cgroup dockerd (and the containerd and shims it starts) runs in.
pub(crate) const DOCKERD_CGROUP: &str = "workload/dockerd";
/// dockerd's `--cgroup-parent` for every Docker container.
pub(crate) const DOCKER_CGROUP_PARENT: &str = "/workload/docker";
/// That cgroup, relative to the private hierarchy's root.
const DOCKER_CGROUP: &str = "workload/docker";
/// How long a freeze may take before it is abandoned and thawed. A task in
/// uninterruptible I/O can hold a cgroup in `FREEZING`.
#[allow(dead_code)] // The checkpoint hook is its first caller.
pub(crate) const FREEZE_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a thaw may take to read back `THAWED`.
pub(crate) const THAW_TIMEOUT: Duration = Duration::from_secs(5);
const POLL_INTERVAL: Duration = Duration::from_millis(1);
const MAX_POLL_INTERVAL: Duration = Duration::from_millis(10);
const STATE_FILE: &str = "freezer.state";
const PROCS_FILE: &str = "cgroup.procs";
const PIDS_MAX_FILE: &str = "pids.max";
/// The most processes and threads the whole workload may hold (#5384), so a
/// workload that forks without end is refused by the guest and cannot starve
/// the guest services outside it. The spec is `docs/dev/LINUX-LOCAL-VMS.md`,
/// "Limits inside a VM".
pub(crate) const WORKLOAD_PIDS_MAX: u32 = 4096;
/// The most of those every Docker container may hold together, so a
/// container that forks without end leaves the workspace room to stop it.
pub(crate) const DOCKER_PIDS_MAX: u32 = 1536;

const _: () = {
    assert!(DOCKER_PIDS_MAX > 0);
    assert!(DOCKER_PIDS_MAX < WORKLOAD_PIDS_MAX);
};

/// The cgroup v1 freezer's three states.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FreezerState {
    Thawed,
    Freezing,
    Frozen,
}

impl FreezerState {
    fn parse(value: &str) -> Result<Self> {
        match value.trim_end_matches('\n') {
            "THAWED" => Ok(Self::Thawed),
            "FREEZING" => Ok(Self::Freezing),
            "FROZEN" => Ok(Self::Frozen),
            other => bail!("workload freezer reported an unknown state {other:?}"),
        }
    }
}

/// Checks that a read-back `pids.max` value matches `ceiling`.
fn verify_process_ceiling_value(path: &Path, observed: &str, ceiling: u32) -> Result<()> {
    let expected = ceiling.to_string();
    let trimmed = observed.trim_end_matches('\n');
    ensure!(
        trimmed == expected,
        "the process ceiling {} stayed {trimmed:?} instead of {expected:?}",
        path.display()
    );
    Ok(())
}

/// Sets the most processes and threads `cgroup` and everything under it may
/// hold. A kernel that did not take the value would leave them unbounded, and
/// the guest does not start a workspace on that.
fn set_process_ceiling(cgroup: &Path, ceiling: u32) -> Result<()> {
    ensure!(ceiling > 0, "process ceiling must be non-zero");
    let path = cgroup.join(PIDS_MAX_FILE);
    let metadata = fs::symlink_metadata(&path)
        .with_context(|| format!("inspect process ceiling {}", path.display()))?;
    ensure!(
        metadata.file_type().is_file(),
        "process ceiling path {} is not a regular file",
        path.display()
    );
    let mut file = OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(&path)
        .with_context(|| format!("open process ceiling {}", path.display()))?;
    file.write_all(format!("{ceiling}\n").as_bytes())
        .with_context(|| format!("set the process ceiling {}", path.display()))?;
    drop(file);
    let set = fs::read_to_string(&path)
        .with_context(|| format!("read the process ceiling {}", path.display()))?;
    verify_process_ceiling_value(&path, &set, ceiling)
}

/// The workload cgroup inside one mounted cgroup v1 hierarchy.
#[derive(Clone, Debug)]
pub(crate) struct WorkloadCgroup {
    directory: PathBuf,
}

impl WorkloadCgroup {
    /// Creates `workload` and its `dockerd` and `docker` children under
    /// `hierarchy`, checks that the freezer and pids controllers govern them,
    /// and sets the workload's ceiling on processes (shared by every cgroup
    /// under it) and the Docker containers' share of it.
    pub(crate) fn create(hierarchy: &Path) -> Result<Self> {
        let workload = Self {
            directory: hierarchy.join(WORKLOAD_CGROUP),
        };
        let docker = hierarchy.join(DOCKER_CGROUP);
        for directory in [
            workload.directory.clone(),
            hierarchy.join(DOCKERD_CGROUP),
            docker.clone(),
        ] {
            match fs::create_dir(&directory) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => {
                    return Err(error)
                        .with_context(|| format!("create cgroup {}", directory.display()));
                }
            }
            let metadata = fs::symlink_metadata(&directory)
                .with_context(|| format!("inspect cgroup {}", directory.display()))?;
            ensure!(
                metadata.file_type().is_dir(),
                "workload cgroup path is not a directory"
            );
        }
        for required in [STATE_FILE, PROCS_FILE, PIDS_MAX_FILE] {
            let path = workload.directory.join(required);
            let metadata = fs::symlink_metadata(&path)
                .with_context(|| format!("inspect workload cgroup file {}", path.display()))?;
            ensure!(
                metadata.file_type().is_file(),
                "workload cgroup control path is not a regular file"
            );
        }
        ensure!(
            workload.state()? == FreezerState::Thawed,
            "a new workload cgroup must start thawed"
        );
        set_process_ceiling(&workload.directory, WORKLOAD_PIDS_MAX)?;
        set_process_ceiling(&docker, DOCKER_PIDS_MAX)?;
        Ok(workload)
    }

    /// The workload cgroup under `hierarchy`, without creating anything.
    #[allow(dead_code)] // The checkpoint hook is its first caller.
    pub(crate) fn at(hierarchy: &Path) -> Self {
        Self {
            directory: hierarchy.join(WORKLOAD_CGROUP),
        }
    }

    /// The `cgroup.procs` file a process writes `0` to so it joins dockerd's
    /// cgroup.
    pub(crate) fn dockerd_procs(hierarchy: &Path) -> PathBuf {
        hierarchy.join(DOCKERD_CGROUP).join(PROCS_FILE)
    }

    pub(crate) fn state(&self) -> Result<FreezerState> {
        let path = self.directory.join(STATE_FILE);
        let value = fs::read_to_string(&path)
            .with_context(|| format!("read workload freezer state {}", path.display()))?;
        FreezerState::parse(&value)
    }

    /// Freezes every workload task, waiting up to `timeout` for the kernel to
    /// report `FROZEN`. On a timeout or any error the workload is thawed
    /// again before the error returns, so a failed freeze never leaves it
    /// stopped.
    #[allow(dead_code)] // The checkpoint hook is its first caller.
    pub(crate) fn freeze(&self, timeout: Duration) -> Result<Duration> {
        let started = Instant::now();
        let result = self
            .write_state("FROZEN")
            .and_then(|()| settle(|| self.state(), FreezerState::Frozen, timeout));
        match result {
            Ok(()) => Ok(started.elapsed()),
            Err(error) => {
                if let Err(thaw) = self.thaw(THAW_TIMEOUT) {
                    return Err(error.context(format!("and the workload did not thaw: {thaw:#}")));
                }
                Err(error)
            }
        }
    }

    /// Thaws every workload task and waits up to `timeout` for `THAWED`.
    pub(crate) fn thaw(&self, timeout: Duration) -> Result<()> {
        self.write_state("THAWED")?;
        settle(|| self.state(), FreezerState::Thawed, timeout)
    }

    fn write_state(&self, value: &str) -> Result<()> {
        let path = self.directory.join(STATE_FILE);
        let mut file = OpenOptions::new()
            .write(true)
            .open(&path)
            .with_context(|| format!("open workload freezer state {}", path.display()))?;
        file.write_all(value.as_bytes())
            .with_context(|| format!("set workload freezer state to {value}"))
    }
}

/// Polls `read` until it reports `want`, with a short backoff, for at most
/// `timeout`.
fn settle(
    mut read: impl FnMut() -> Result<FreezerState>,
    want: FreezerState,
    timeout: Duration,
) -> Result<()> {
    let deadline = Instant::now() + timeout;
    let mut interval = POLL_INTERVAL;
    loop {
        let state = read()?;
        if state == want {
            return Ok(());
        }
        let now = Instant::now();
        if now >= deadline {
            bail!(
                "the workload freezer stayed {state:?} instead of {want:?} for {} ms",
                timeout.as_millis()
            );
        }
        thread::sleep(interval.min(deadline - now));
        interval = (interval * 2).min(MAX_POLL_INTERVAL);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    fn hierarchy() -> tempfile::TempDir {
        let directory = tempfile::tempdir().unwrap();
        // A real hierarchy gives every new cgroup its control files; a plain
        // directory needs them written first.
        for cgroup in [WORKLOAD_CGROUP, DOCKERD_CGROUP, DOCKER_CGROUP] {
            fs::create_dir_all(directory.path().join(cgroup)).unwrap();
            fs::write(directory.path().join(cgroup).join(STATE_FILE), "THAWED\n").unwrap();
            fs::write(directory.path().join(cgroup).join(PROCS_FILE), "").unwrap();
            fs::write(directory.path().join(cgroup).join(PIDS_MAX_FILE), "max\n").unwrap();
        }
        directory
    }

    /// The whole workload gets its ceiling as the cgroup is made, Docker
    /// containers get their share, and a hierarchy without the process
    /// controller is refused without creating control files.
    #[test]
    fn create_sets_the_workloads_process_ceiling() {
        let directory = hierarchy();
        WorkloadCgroup::create(directory.path()).unwrap();
        let workload = directory.path().join(WORKLOAD_CGROUP);
        let docker = directory.path().join(DOCKER_CGROUP);
        assert_eq!(
            fs::read_to_string(workload.join(PIDS_MAX_FILE)).unwrap(),
            "4096\n"
        );
        // Docker's containers get a share that leaves the workspace room;
        // dockerd's own cgroup keeps the kernel's default and counts only
        // against the whole.
        assert_eq!(
            fs::read_to_string(docker.join(PIDS_MAX_FILE)).unwrap(),
            "1536\n"
        );
        assert_eq!(
            fs::read_to_string(directory.path().join(DOCKERD_CGROUP).join(PIDS_MAX_FILE)).unwrap(),
            "max\n"
        );
        const { assert!(DOCKER_PIDS_MAX < WORKLOAD_PIDS_MAX) };

        // Recreating over an existing longer ceiling truncates cleanly.
        fs::write(docker.join(PIDS_MAX_FILE), "9999999\n").unwrap();
        WorkloadCgroup::create(directory.path()).unwrap();
        assert_eq!(
            fs::read_to_string(docker.join(PIDS_MAX_FILE)).unwrap(),
            "1536\n"
        );

        // Missing docker/pids.max is refused and must not create a plain file.
        fs::remove_file(docker.join(PIDS_MAX_FILE)).unwrap();
        let error = WorkloadCgroup::create(directory.path()).unwrap_err();
        assert!(format!("{error:#}").contains("pids.max"), "{error:#}");
        assert!(!docker.join(PIDS_MAX_FILE).exists());

        // Missing workload/pids.max is refused.
        fs::remove_file(workload.join(PIDS_MAX_FILE)).unwrap();
        let error = WorkloadCgroup::create(directory.path()).unwrap_err();
        assert!(format!("{error:#}").contains("pids.max"), "{error:#}");
    }

    #[test]
    fn process_ceiling_rejects_symlinks_zero_and_readback_mismatch() {
        let directory = hierarchy();
        let docker_pids = directory.path().join(DOCKER_CGROUP).join(PIDS_MAX_FILE);
        let decoy = directory.path().join("decoy");
        fs::write(&decoy, "max\n").unwrap();
        fs::remove_file(&docker_pids).unwrap();
        std::os::unix::fs::symlink(&decoy, &docker_pids).unwrap();
        let error = WorkloadCgroup::create(directory.path()).unwrap_err();
        assert!(
            format!("{error:#}").contains("not a regular file"),
            "{error:#}"
        );
        assert_eq!(fs::read_to_string(&decoy).unwrap(), "max\n");

        // A directory in place of pids.max is refused too.
        fs::remove_file(&docker_pids).unwrap();
        fs::create_dir(&docker_pids).unwrap();
        let error = WorkloadCgroup::create(directory.path()).unwrap_err();
        assert!(
            format!("{error:#}").contains("not a regular file"),
            "{error:#}"
        );

        let zero_err = set_process_ceiling(&directory.path().join(WORKLOAD_CGROUP), 0).unwrap_err();
        assert!(format!("{zero_err:#}").contains("non-zero"), "{zero_err:#}");

        let mismatch_err =
            verify_process_ceiling_value(Path::new("/workload/pids.max"), "max\n", 4096)
                .unwrap_err();
        assert!(
            format!("{mismatch_err:#}").contains("stayed \"max\" instead of \"4096\""),
            "{mismatch_err:#}"
        );
        verify_process_ceiling_value(Path::new("/workload/pids.max"), "4096\n", 4096).unwrap();
    }

    #[test]
    fn paths_put_every_workload_part_under_one_parent() {
        for path in [WORKSPACE_CGROUPS_PATH, DOCKER_CGROUP_PARENT] {
            assert!(path.starts_with(&format!("/{WORKLOAD_CGROUP}/")), "{path}");
        }
        assert!(DOCKERD_CGROUP.starts_with(&format!("{WORKLOAD_CGROUP}/")));
        assert!(DOCKER_CGROUP.starts_with(&format!("{WORKLOAD_CGROUP}/")));
        assert_eq!(DOCKER_CGROUP_PARENT, format!("/{DOCKER_CGROUP}"));
        assert_eq!(
            WorkloadCgroup::dockerd_procs(Path::new("/sys/fs/cgroup/codewire")),
            Path::new("/sys/fs/cgroup/codewire/workload/dockerd/cgroup.procs")
        );
    }

    #[test]
    fn create_requires_the_freezer_and_a_thawed_start() {
        let directory = hierarchy();
        let workload = WorkloadCgroup::create(directory.path()).unwrap();
        assert_eq!(workload.state().unwrap(), FreezerState::Thawed);

        fs::write(
            directory.path().join(WORKLOAD_CGROUP).join(STATE_FILE),
            "FROZEN\n",
        )
        .unwrap();
        assert!(WorkloadCgroup::create(directory.path()).is_err());

        let bare = tempfile::tempdir().unwrap();
        let error = WorkloadCgroup::create(bare.path()).unwrap_err();
        assert!(format!("{error:#}").contains("freezer.state"), "{error:#}");
    }

    #[test]
    fn freeze_and_thaw_write_the_freezer_state() {
        let directory = hierarchy();
        let workload = WorkloadCgroup::create(directory.path()).unwrap();
        workload.freeze(FREEZE_TIMEOUT).unwrap();
        assert_eq!(workload.state().unwrap(), FreezerState::Frozen);
        workload.thaw(THAW_TIMEOUT).unwrap();
        assert_eq!(workload.state().unwrap(), FreezerState::Thawed);
    }

    #[test]
    fn settle_waits_through_freezing_and_gives_up_at_the_deadline() {
        let reads = Cell::new(0);
        settle(
            || {
                reads.set(reads.get() + 1);
                Ok(if reads.get() < 4 {
                    FreezerState::Freezing
                } else {
                    FreezerState::Frozen
                })
            },
            FreezerState::Frozen,
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(reads.get(), 4);

        let started = Instant::now();
        let error = settle(
            || Ok(FreezerState::Freezing),
            FreezerState::Frozen,
            Duration::from_millis(30),
        )
        .unwrap_err();
        assert!(started.elapsed() >= Duration::from_millis(30));
        assert!(format!("{error}").contains("Freezing"), "{error}");
    }

    #[test]
    fn unknown_states_are_errors() {
        assert_eq!(
            FreezerState::parse("FROZEN\n").unwrap(),
            FreezerState::Frozen
        );
        assert!(FreezerState::parse("frozen").is_err());
        assert!(FreezerState::parse("").is_err());
    }
}
