use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use crate::error::HolderError;
use crate::protocol::{CgroupLimits, validate_vm_id};

const CGROUP_DRAIN_TIMEOUT: Duration = Duration::from_millis(500);
const CGROUP_DRAIN_POLL: Duration = Duration::from_millis(10);
const DEFAULT_CONTAINER_NS_CGROUP_ROOT: &str = "/var/lib/cw-metal-holder/cgroup";

/// Returns `true` when `/proc/self/cgroup` indicates `cw-metal-holder` runs
/// inside a private container cgroup namespace — either at the namespace root
/// (`0::/`) before evacuation or inside `0::/supervisor` after
/// [`resolve_and_prepare_cgroup_root`] evacuates holder processes so
/// `cgroup.subtree_control` can be enabled.
pub(crate) fn is_container_cgroup_ns_entry(proc_self_cgroup: &str) -> bool {
    let trimmed = proc_self_cgroup.trim();
    trimmed == "0::/" || trimmed == "0::/supervisor"
}

/// Resolve and prepare the cgroup v2 root where per-VM leaf slices live.
///
/// Inside a Kubernetes container running in a private cgroup namespace
/// (`/proc/self/cgroup` is `0::/` or `0::/supervisor`) with a `hostPath`
/// `/sys/fs/cgroup` mounted with `nsdelegate`, creating per-VM slices under a
/// sibling host slice fails on controller delegation or `cgroup.procs` attach.
/// Mounting `cgroup2` at `<holder_state_dir>/cgroup` exposes the container's
/// own cgroup namespace root, evacuates holder PIDs into `supervisor`, and
/// enables `+cpu +memory +pids` (plus `+io` best-effort) in
/// `cgroup.subtree_control`.
pub fn resolve_and_prepare_cgroup_root(
    configured_root: &Path,
    holder_state_dir: Option<&Path>,
) -> Result<PathBuf, HolderError> {
    let in_container_cgroup_ns = configured_root.starts_with("/sys/fs/cgroup")
        && Path::new("/sys/fs/cgroup/kubepods").exists()
        && fs::read_to_string("/proc/self/cgroup")
            .map(|s| is_container_cgroup_ns_entry(&s))
            .unwrap_or(false);

    let effective_root = if in_container_cgroup_ns {
        let ns_root = holder_state_dir
            .filter(|dir| !dir.as_os_str().is_empty())
            .map(|dir| dir.join("cgroup"))
            .unwrap_or_else(|| PathBuf::from(DEFAULT_CONTAINER_NS_CGROUP_ROOT));
        fs::create_dir_all(&ns_root).map_err(|err| {
            HolderError::Cgroup(format!(
                "create cgroup ns root {}: {err}",
                ns_root.display()
            ))
        })?;
        if !ns_root.join("cgroup.controllers").exists() {
            mount_cgroup2(&ns_root)?;
        }
        // Linux cgroup v2 forbids enabling subtree_control while processes sit
        // directly in the root cgroup; evacuate them into `supervisor`.
        let supervisor = ns_root.join("supervisor");
        fs::create_dir_all(&supervisor).map_err(|err| {
            HolderError::Cgroup(format!("create {}: {err}", supervisor.display()))
        })?;
        if let Ok(procs) = fs::read_to_string(ns_root.join("cgroup.procs")) {
            for pid in procs.lines().map(str::trim).filter(|l| !l.is_empty()) {
                // Best-effort per PID: short-lived child processes may exit
                // between reading `cgroup.procs` and migrating them.
                let _ = fs::write(supervisor.join("cgroup.procs"), format!("{pid}\n"));
            }
        }
        ns_root
    } else {
        fs::create_dir_all(configured_root).map_err(|err| {
            HolderError::Cgroup(format!(
                "create cgroup root {}: {err}",
                configured_root.display()
            ))
        })?;
        configured_root.to_path_buf()
    };

    enable_subtree_controllers(&effective_root)?;
    Ok(effective_root)
}

fn enable_subtree_controllers(effective_root: &Path) -> Result<(), HolderError> {
    let subtree_control = effective_root.join("cgroup.subtree_control");
    if !subtree_control.exists() {
        return Ok(());
    }

    let current = fs::read_to_string(&subtree_control).unwrap_or_default();
    let controllers: Vec<&str> = current.split_whitespace().collect();
    let available =
        fs::read_to_string(effective_root.join("cgroup.controllers")).unwrap_or_default();
    let io_available =
        available.is_empty() || available.split_whitespace().any(|ctrl| ctrl == "io");
    let missing_core = !controllers.contains(&"cpu")
        || !controllers.contains(&"memory")
        || !controllers.contains(&"pids");
    let missing_io = io_available && !controllers.contains(&"io");

    if missing_core || missing_io {
        if io_available {
            if fs::write(&subtree_control, "+cpu +memory +pids +io\n").is_err() && missing_core {
                fs::write(&subtree_control, "+cpu +memory +pids\n").map_err(|err| {
                    HolderError::Cgroup(format!("write {}: {err}", subtree_control.display()))
                })?;
            }
        } else if missing_core {
            fs::write(&subtree_control, "+cpu +memory +pids\n").map_err(|err| {
                HolderError::Cgroup(format!("write {}: {err}", subtree_control.display()))
            })?;
        }
    }
    Ok(())
}

fn mount_cgroup2(target: &Path) -> Result<(), HolderError> {
    #[cfg(target_os = "linux")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt as _;

        let target_cstr = CString::new(target.as_os_str().as_bytes()).map_err(|err| {
            HolderError::Cgroup(format!(
                "invalid cgroup mount target {}: {err}",
                target.display()
            ))
        })?;
        // SAFETY: `source`, `target_cstr`, and `fstype` are valid NUL-terminated
        // strings; `data` is null and flags are 0.
        let rc = unsafe {
            libc::mount(
                c"none".as_ptr(),
                target_cstr.as_ptr(),
                c"cgroup2".as_ptr(),
                0,
                std::ptr::null(),
            )
        };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            return Err(HolderError::Cgroup(format!(
                "mount cgroup2 at {}: {err}",
                target.display()
            )));
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = target;
        Err(HolderError::Cgroup(
            "cgroup2 mount is only supported on Linux".to_owned(),
        ))
    }
}

/// Create `<cgroup_root>/vm-<vm_id>` and enforce bounded `cpu.max`,
/// `memory.max`, `pids.max`, and optional `io.weight` limits.
pub fn create_vm_cgroup(
    cgroup_root: &Path,
    vm_id: &str,
    limits: &CgroupLimits,
) -> Result<PathBuf, HolderError> {
    validate_vm_id(vm_id)?;
    limits.validate()?;

    let dir = cgroup_root.join(format!("vm-{vm_id}"));
    fs::create_dir_all(&dir).map_err(|err| {
        HolderError::Cgroup(format!("create cgroup directory {}: {err}", dir.display()))
    })?;

    if let Err(err) = apply_limits(&dir, limits) {
        // Best-effort cleanup of partially initialized cgroup directory.
        let _ = fs::remove_dir(&dir);
        return Err(err);
    }
    Ok(dir)
}

fn apply_limits(dir: &Path, limits: &CgroupLimits) -> Result<(), HolderError> {
    let cpu_max = format!("{} {}\n", limits.cpu_quota_us, limits.cpu_period_us);
    fs::write(dir.join("cpu.max"), cpu_max)
        .map_err(|err| HolderError::Cgroup(format!("write cpu.max in {}: {err}", dir.display())))?;

    let mem_max = format!("{}\n", limits.memory_max_bytes);
    fs::write(dir.join("memory.max"), mem_max).map_err(|err| {
        HolderError::Cgroup(format!("write memory.max in {}: {err}", dir.display()))
    })?;

    let pids_max = format!("{}\n", limits.pids_max);
    fs::write(dir.join("pids.max"), pids_max).map_err(|err| {
        HolderError::Cgroup(format!("write pids.max in {}: {err}", dir.display()))
    })?;

    if let Some(weight) = limits.io_weight {
        let io_weight = format!("default {weight}\n");
        fs::write(dir.join("io.weight"), io_weight).map_err(|err| {
            HolderError::Cgroup(format!("write io.weight in {}: {err}", dir.display()))
        })?;
    }

    validate_vm_cgroup_limits(dir, limits)
}

/// Read back `cpu.max`, `memory.max`, and `pids.max` and verify none are
/// unbounded `"max"` and all match `limits`.
pub fn validate_vm_cgroup_limits(dir: &Path, limits: &CgroupLimits) -> Result<(), HolderError> {
    let cpu_raw = fs::read_to_string(dir.join("cpu.max"))
        .map_err(|err| HolderError::Cgroup(format!("read cpu.max in {}: {err}", dir.display())))?;
    let mut cpu_parts = cpu_raw.split_whitespace();
    let quota_str = cpu_parts
        .next()
        .ok_or_else(|| HolderError::Cgroup("empty cpu.max".to_owned()))?;
    let period_str = cpu_parts
        .next()
        .ok_or_else(|| HolderError::Cgroup("missing period in cpu.max".to_owned()))?;
    if quota_str == "max" {
        return Err(HolderError::Cgroup(
            "unbounded cpu.max ('max') is forbidden".to_owned(),
        ));
    }
    let quota: u64 = quota_str
        .parse()
        .map_err(|_| HolderError::Cgroup(format!("invalid cpu.max quota {quota_str:?}")))?;
    let period: u64 = period_str
        .parse()
        .map_err(|_| HolderError::Cgroup(format!("invalid cpu.max period {period_str:?}")))?;
    if quota != limits.cpu_quota_us || period != limits.cpu_period_us {
        return Err(HolderError::Cgroup(format!(
            "cpu.max mismatch: got {quota} {period}, expected {} {}",
            limits.cpu_quota_us, limits.cpu_period_us
        )));
    }

    let mem_raw = fs::read_to_string(dir.join("memory.max")).map_err(|err| {
        HolderError::Cgroup(format!("read memory.max in {}: {err}", dir.display()))
    })?;
    let mem_trimmed = mem_raw.trim();
    if mem_trimmed == "max" {
        return Err(HolderError::Cgroup(
            "unbounded memory.max ('max') is forbidden".to_owned(),
        ));
    }
    let mem: u64 = mem_trimmed
        .parse()
        .map_err(|_| HolderError::Cgroup(format!("invalid memory.max {mem_trimmed:?}")))?;
    if mem != limits.memory_max_bytes {
        return Err(HolderError::Cgroup(format!(
            "memory.max mismatch: got {mem}, expected {}",
            limits.memory_max_bytes
        )));
    }

    let pids_raw = fs::read_to_string(dir.join("pids.max"))
        .map_err(|err| HolderError::Cgroup(format!("read pids.max in {}: {err}", dir.display())))?;
    let pids_trimmed = pids_raw.trim();
    if pids_trimmed == "max" {
        return Err(HolderError::Cgroup(
            "unbounded pids.max ('max') is forbidden".to_owned(),
        ));
    }
    let pids: u32 = pids_trimmed
        .parse()
        .map_err(|_| HolderError::Cgroup(format!("invalid pids.max {pids_trimmed:?}")))?;
    if pids != limits.pids_max {
        return Err(HolderError::Cgroup(format!(
            "pids.max mismatch: got {pids}, expected {}",
            limits.pids_max
        )));
    }

    Ok(())
}

/// Open `<dir>/cgroup.procs` for writing so `pre_exec` can move a freshly
/// forked child into the per-VM cgroup before `exec`.
pub fn open_cgroup_procs(dir: &Path) -> Result<File, HolderError> {
    OpenOptions::new()
        .write(true)
        .open(dir.join("cgroup.procs"))
        .map_err(|err| {
            HolderError::Cgroup(format!("open cgroup.procs in {}: {err}", dir.display()))
        })
}

/// Write `1` to `<dir>/cgroup.kill` (when present), wait briefly for
/// `cgroup.procs` to drain, and remove the cgroup directory.
///
/// Returns `Ok(true)` if `cgroup.kill` was triggered.
pub fn kill_and_remove_cgroup(dir: &Path) -> Result<bool, HolderError> {
    if !dir.exists() {
        return Ok(false);
    }

    let kill_path = dir.join("cgroup.kill");
    let killed = if kill_path.exists() {
        fs::write(&kill_path, b"1\n").map_err(|err| {
            HolderError::Cgroup(format!("write cgroup.kill in {}: {err}", dir.display()))
        })?;
        true
    } else {
        false
    };

    let procs_path = dir.join("cgroup.procs");
    if procs_path.exists() {
        let deadline = Instant::now() + CGROUP_DRAIN_TIMEOUT;
        while Instant::now() < deadline {
            match fs::read_to_string(&procs_path) {
                Ok(content) if content.trim().is_empty() => break,
                Ok(_) => thread::sleep(CGROUP_DRAIN_POLL),
                Err(_) => break,
            }
        }
    }

    if let Err(err) = fs::remove_dir(dir)
        && err.kind() != std::io::ErrorKind::NotFound
    {
        // In non-kernel test directories, files inside the synthetic cgroup dir
        // prevent `rmdir`; real cgroupfs directories remove cleanly once empty.
        return Err(HolderError::Cgroup(format!(
            "remove cgroup directory {}: {err}",
            dir.display()
        )));
    }
    Ok(killed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::DEFAULT_CPU_PERIOD_US;

    #[test]
    fn create_and_validate_cgroup_writes_expected_control_files() {
        let root = tempfile::tempdir().expect("tempdir");
        let limits = CgroupLimits {
            cpu_quota_us: 200_000,
            cpu_period_us: DEFAULT_CPU_PERIOD_US,
            memory_max_bytes: 512 * 1024 * 1024,
            pids_max: 256,
            io_weight: Some(250),
        };
        let cg_dir = create_vm_cgroup(root.path(), "vm-test-1", &limits).expect("create cgroup");
        assert_eq!(cg_dir, root.path().join("vm-vm-test-1"));
        assert_eq!(
            fs::read_to_string(cg_dir.join("cpu.max")).expect("cpu.max"),
            "200000 100000\n"
        );
        assert_eq!(
            fs::read_to_string(cg_dir.join("memory.max")).expect("memory.max"),
            "536870912\n"
        );
        assert_eq!(
            fs::read_to_string(cg_dir.join("pids.max")).expect("pids.max"),
            "256\n"
        );
        assert_eq!(
            fs::read_to_string(cg_dir.join("io.weight")).expect("io.weight"),
            "default 250\n"
        );

        // Tampering with cpu.max to unbounded "max" must fail validation.
        fs::write(cg_dir.join("cpu.max"), "max 100000\n").expect("write max");
        assert!(validate_vm_cgroup_limits(&cg_dir, &limits).is_err());
    }

    #[test]
    fn container_cgroup_ns_matches_root_and_evacuated_supervisor() {
        assert!(is_container_cgroup_ns_entry("0::/\n"));
        assert!(is_container_cgroup_ns_entry("0::/supervisor\n"));
        assert!(!is_container_cgroup_ns_entry(
            "0::/kubepods.slice/kubepods-burstable.slice/pod123\n"
        ));
        assert!(!is_container_cgroup_ns_entry(""));
    }

    #[test]
    fn resolve_and_prepare_enables_subtree_controllers_when_empty() {
        let root = tempfile::tempdir().expect("tempdir");
        fs::write(
            root.path().join("cgroup.controllers"),
            "cpuset cpu io memory hugetlb pids\n",
        )
        .expect("write controllers");
        fs::write(root.path().join("cgroup.subtree_control"), "").expect("write subtree_control");

        let effective = resolve_and_prepare_cgroup_root(root.path(), None)
            .expect("resolve_and_prepare_cgroup_root");
        assert_eq!(effective, root.path());
        assert_eq!(
            fs::read_to_string(root.path().join("cgroup.subtree_control"))
                .expect("read subtree_control"),
            "+cpu +memory +pids +io\n"
        );
    }

    #[test]
    fn enable_subtree_controllers_omits_io_when_unavailable() {
        let root = tempfile::tempdir().expect("tempdir");
        fs::write(root.path().join("cgroup.controllers"), "cpu memory pids\n")
            .expect("write controllers");
        fs::write(root.path().join("cgroup.subtree_control"), "").expect("write subtree_control");

        enable_subtree_controllers(root.path()).expect("enable_subtree_controllers");
        assert_eq!(
            fs::read_to_string(root.path().join("cgroup.subtree_control"))
                .expect("read subtree_control"),
            "+cpu +memory +pids\n"
        );
    }

    #[test]
    fn enable_subtree_controllers_is_noop_when_already_enabled() {
        let root = tempfile::tempdir().expect("tempdir");
        fs::write(
            root.path().join("cgroup.controllers"),
            "cpu io memory pids\n",
        )
        .expect("write controllers");
        fs::write(
            root.path().join("cgroup.subtree_control"),
            "cpu io memory pids\n",
        )
        .expect("write subtree_control");

        enable_subtree_controllers(root.path()).expect("enable_subtree_controllers");
        assert_eq!(
            fs::read_to_string(root.path().join("cgroup.subtree_control"))
                .expect("read subtree_control"),
            "cpu io memory pids\n"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn mount_cgroup2_uses_direct_syscall_without_path_lookup() {
        let dir = tempfile::tempdir().expect("tempdir");
        let nonexistent = dir.path().join("does-not-exist");
        let err = mount_cgroup2(&nonexistent).unwrap_err().to_string();
        assert!(
            err.contains("mount cgroup2"),
            "unexpected mount_cgroup2 error: {err}"
        );
    }
}
