//! Per-VM cgroup v2 slice management (#8109).
//!
//! Each VM gets its own leaf cgroup (`<cgroup_root>/vm-<vm_id>`) enforcing
//! `cpu.max`, `memory.max`, and `pids.max`, and atomic teardown via
//! `cgroup.kill`.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::thread;
use std::time::Duration;

use crate::error::WorkerError;
use crate::types::VmResources;

/// Default cgroup v2 CPU period (100 ms in microseconds).
pub const DEFAULT_CPU_PERIOD_US: u64 = 100_000;
/// Default PID ceiling for a single Cloud Hypervisor VMM + vCPU/io_uring threads.
pub const DEFAULT_VMM_PIDS_MAX: u32 = 256;
/// Overhead memory added above guest RAM for the VMM process itself (MiB).
pub const VMM_MEMORY_OVERHEAD_MIB: u64 = 128;

/// Handle to a created per-VM cgroup v2 directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CgroupHandle {
    pub path: PathBuf,
    pub cpu_quota_us: u64,
    pub cpu_period_us: u64,
    pub memory_max_bytes: u64,
    pub pids_max: u32,
}

impl CgroupHandle {
    /// Verify that this handle enforces exact bounded CPU, memory, and PID
    /// limits matching `resources` (M4 noisy-neighbor containment invariant).
    pub fn verify_bounds(&self, resources: VmResources) -> Result<(), WorkerError> {
        resources.validate().map_err(WorkerError::InvalidRequest)?;
        let expected_quota = u64::from(resources.vcpus).saturating_mul(DEFAULT_CPU_PERIOD_US);
        let expected_mem =
            (u64::from(resources.memory_mib) + VMM_MEMORY_OVERHEAD_MIB).saturating_mul(1024 * 1024);
        if self.cpu_period_us != DEFAULT_CPU_PERIOD_US || self.cpu_quota_us != expected_quota {
            return Err(WorkerError::Cgroup(format!(
                "cgroup cpu.max mismatch: got {} {}, expected {expected_quota} {DEFAULT_CPU_PERIOD_US}",
                self.cpu_quota_us, self.cpu_period_us
            )));
        }
        if self.memory_max_bytes != expected_mem {
            return Err(WorkerError::Cgroup(format!(
                "cgroup memory.max mismatch: got {}, expected {expected_mem}",
                self.memory_max_bytes
            )));
        }
        if self.pids_max == 0 || self.pids_max > DEFAULT_VMM_PIDS_MAX {
            return Err(WorkerError::Cgroup(format!(
                "cgroup pids.max {} out of allowed range 1..={DEFAULT_VMM_PIDS_MAX}",
                self.pids_max
            )));
        }
        Ok(())
    }
}

/// Read back and validate cgroup v2 control files (`cpu.max`, `memory.max`,
/// `pids.max`) in `dir`, rejecting unbounded `"max"` values or mismatched caps.
pub fn validate_cgroup_v2_limits(dir: &Path, resources: VmResources) -> Result<(), WorkerError> {
    resources.validate().map_err(WorkerError::InvalidRequest)?;
    let cpu_raw = fs::read_to_string(dir.join("cpu.max"))
        .map_err(|err| WorkerError::Cgroup(format!("read cpu.max in {}: {err}", dir.display())))?;
    let mut cpu_parts = cpu_raw.split_whitespace();
    let quota_str = cpu_parts
        .next()
        .ok_or_else(|| WorkerError::Cgroup("empty cpu.max".into()))?;
    let period_str = cpu_parts
        .next()
        .ok_or_else(|| WorkerError::Cgroup("missing period in cpu.max".into()))?;
    if quota_str == "max" {
        return Err(WorkerError::Cgroup(
            "unbounded cpu.max ('max') is forbidden for multi-tenant VMs".into(),
        ));
    }
    let cpu_quota_us: u64 = quota_str
        .parse()
        .map_err(|_| WorkerError::Cgroup(format!("invalid cpu.max quota {quota_str:?}")))?;
    let cpu_period_us: u64 = period_str
        .parse()
        .map_err(|_| WorkerError::Cgroup(format!("invalid cpu.max period {period_str:?}")))?;

    let mem_raw = fs::read_to_string(dir.join("memory.max")).map_err(|err| {
        WorkerError::Cgroup(format!("read memory.max in {}: {err}", dir.display()))
    })?;
    let mem_trimmed = mem_raw.trim();
    if mem_trimmed == "max" {
        return Err(WorkerError::Cgroup(
            "unbounded memory.max ('max') is forbidden for multi-tenant VMs".into(),
        ));
    }
    let memory_max_bytes: u64 = mem_trimmed
        .parse()
        .map_err(|_| WorkerError::Cgroup(format!("invalid memory.max {mem_trimmed:?}")))?;

    let pids_raw = fs::read_to_string(dir.join("pids.max"))
        .map_err(|err| WorkerError::Cgroup(format!("read pids.max in {}: {err}", dir.display())))?;
    let pids_trimmed = pids_raw.trim();
    if pids_trimmed == "max" {
        return Err(WorkerError::Cgroup(
            "unbounded pids.max ('max') is forbidden for multi-tenant VMs".into(),
        ));
    }
    let pids_max: u32 = pids_trimmed
        .parse()
        .map_err(|_| WorkerError::Cgroup(format!("invalid pids.max {pids_trimmed:?}")))?;

    let handle = CgroupHandle {
        path: dir.to_path_buf(),
        cpu_quota_us,
        cpu_period_us,
        memory_max_bytes,
        pids_max,
    };
    handle.verify_bounds(resources)
}

/// Manages per-VM cgroup v2 slices.
pub trait CgroupManager: Send + Sync {
    fn create(&self, vm_id: &str, resources: VmResources) -> Result<CgroupHandle, WorkerError>;
    /// Optional CFS `cpu.weight` (1..=10000) proportional to billed vCPUs so
    /// burstable VMs share contended host cores fairly while bursting on idle
    /// cores up to their bounded `cpu.max` ceiling.
    fn set_cpu_weight(&self, _handle: &CgroupHandle, _weight: u32) -> Result<(), WorkerError> {
        Ok(())
    }
    fn attach_pid(&self, handle: &CgroupHandle, pid: u32) -> Result<(), WorkerError>;
    fn destroy(&self, handle: &CgroupHandle) -> Result<(), WorkerError>;
    /// Effective cgroup v2 memory ceiling (MiB) enclosing this worker, if a
    /// finite numeric `memory.max` cap is enforced (e.g. Kubernetes Pod limit).
    fn memory_limit_mib(&self) -> Option<u32> {
        None
    }
}

/// Real Linux cgroup v2 filesystem manager (`<root>/vm-<vm_id>`).
#[derive(Debug)]
pub struct LinuxCgroupV2Manager {
    root: PathBuf,
    init_lock: Mutex<()>,
}

impl LinuxCgroupV2Manager {
    pub fn new(root: PathBuf) -> Self {
        Self {
            root,
            init_lock: Mutex::new(()),
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Resolve and prepare the cgroup v2 root where per-VM leaf slices live.
    ///
    /// Inside a Kubernetes container running in a private cgroup namespace
    /// (`/proc/self/cgroup` is `0::/`), writing a PID to a sibling host slice
    /// under a `hostPath`-mounted `/sys/fs/cgroup` fails with `ENOENT` under
    /// `nsdelegate`. Mounting `cgroup2` at `/var/lib/cw-metal-worker/cgroup`
    /// exposes the container's own cgroup namespace root so per-VM slices are
    /// nested under the Pod's cgroup ceiling.
    fn resolve_and_prepare_root(&self) -> Result<PathBuf, WorkerError> {
        let _guard = self
            .init_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let in_container_cgroup_ns = self.root.starts_with("/sys/fs/cgroup")
            && Path::new("/sys/fs/cgroup/kubepods").exists()
            && fs::read_to_string("/proc/self/cgroup")
                .map(|s| is_container_cgroup_ns_entry(&s))
                .unwrap_or(false);

        let effective_root = if in_container_cgroup_ns {
            let ns_root = PathBuf::from("/var/lib/cw-metal-worker/cgroup");
            fs::create_dir_all(&ns_root).map_err(|err| {
                WorkerError::Cgroup(format!("create {}: {err}", ns_root.display()))
            })?;
            if !ns_root.join("cgroup.controllers").exists() {
                mount_cgroup2(&ns_root)?;
            }
            // Linux cgroup v2 forbids enabling subtree_control while processes
            // sit directly in the root cgroup; evacuate them into `supervisor`.
            let supervisor = ns_root.join("supervisor");
            fs::create_dir_all(&supervisor).map_err(|err| {
                WorkerError::Cgroup(format!("create {}: {err}", supervisor.display()))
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
            fs::create_dir_all(&self.root).map_err(|err| {
                WorkerError::Cgroup(format!("create {}: {err}", self.root.display()))
            })?;
            self.root.clone()
        };

        let subtree_control = effective_root.join("cgroup.subtree_control");
        if subtree_control.exists() {
            let current = fs::read_to_string(&subtree_control).unwrap_or_default();
            let controllers: Vec<&str> = current.split_whitespace().collect();
            if !controllers.contains(&"cpu")
                || !controllers.contains(&"memory")
                || !controllers.contains(&"pids")
            {
                write_cgroup_file(
                    &effective_root,
                    "cgroup.subtree_control",
                    "+cpu +memory +pids\n",
                )?;
            }
        }
        Ok(effective_root)
    }
}

impl CgroupManager for LinuxCgroupV2Manager {
    fn create(&self, vm_id: &str, resources: VmResources) -> Result<CgroupHandle, WorkerError> {
        resources.validate().map_err(WorkerError::InvalidRequest)?;
        let effective_root = self.resolve_and_prepare_root()?;
        let dir = effective_root.join(format!("vm-{vm_id}"));
        fs::create_dir_all(&dir)
            .map_err(|err| WorkerError::Cgroup(format!("create {}: {err}", dir.display())))?;

        let cpu_period_us: u64 = DEFAULT_CPU_PERIOD_US;
        let cpu_quota_us = u64::from(resources.vcpus).saturating_mul(cpu_period_us);
        let memory_max_bytes =
            (u64::from(resources.memory_mib) + VMM_MEMORY_OVERHEAD_MIB).saturating_mul(1024 * 1024);
        let pids_max = DEFAULT_VMM_PIDS_MAX;

        write_cgroup_file(
            &dir,
            "cpu.max",
            &format!("{cpu_quota_us} {cpu_period_us}\n"),
        )?;
        write_cgroup_file(&dir, "memory.max", &format!("{memory_max_bytes}\n"))?;
        write_cgroup_file(&dir, "pids.max", &format!("{pids_max}\n"))?;

        Ok(CgroupHandle {
            path: dir,
            cpu_quota_us,
            cpu_period_us,
            memory_max_bytes,
            pids_max,
        })
    }

    fn set_cpu_weight(&self, handle: &CgroupHandle, weight: u32) -> Result<(), WorkerError> {
        let clamped = weight.clamp(1, 10_000);
        write_cgroup_file(&handle.path, "cpu.weight", &format!("{clamped}\n"))
    }

    fn attach_pid(&self, handle: &CgroupHandle, pid: u32) -> Result<(), WorkerError> {
        write_cgroup_file(&handle.path, "cgroup.procs", &format!("{pid}\n"))
    }

    fn destroy(&self, handle: &CgroupHandle) -> Result<(), WorkerError> {
        let kill_path = handle.path.join("cgroup.kill");
        if kill_path.exists() {
            // Best-effort atomic kill of any lingering VMM threads before rmdir.
            let _ = fs::write(&kill_path, "1\n");
        }
        // Kernel thread teardown after `cgroup.kill` is asynchronous, so retry
        // briefly on EBUSY (re-issuing `cgroup.kill` periodically) before failing.
        for attempt in 0..50 {
            match fs::remove_dir(&handle.path) {
                Ok(()) => return Ok(()),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                Err(err) if err.raw_os_error() == Some(16) && attempt < 49 => {
                    if attempt % 10 == 9 && kill_path.exists() {
                        let _ = fs::write(&kill_path, "1\n");
                    }
                    thread::sleep(Duration::from_millis(20));
                }
                Err(err) => {
                    return Err(WorkerError::Cgroup(format!(
                        "remove {}: {err}",
                        handle.path.display()
                    )));
                }
            }
        }
        Ok(())
    }

    fn memory_limit_mib(&self) -> Option<u32> {
        if let Ok(effective_root) = self.resolve_and_prepare_root()
            && let Some(limit) =
                crate::memory_budget::read_cgroup_dir_memory_limit_mib(&effective_root)
        {
            return Some(limit);
        }
        crate::memory_budget::read_cgroup_dir_memory_limit_mib(&self.root).or_else(|| {
            crate::memory_budget::read_cgroup_dir_memory_limit_mib(Path::new("/sys/fs/cgroup"))
        })
    }
}

fn mount_cgroup2(target: &Path) -> Result<(), WorkerError> {
    #[cfg(target_os = "linux")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt as _;

        let target_cstr = CString::new(target.as_os_str().as_bytes()).map_err(|err| {
            WorkerError::Cgroup(format!(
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
            return Err(WorkerError::Cgroup(format!(
                "mount cgroup2 at {}: {err}",
                target.display()
            )));
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = target;
        Err(WorkerError::Cgroup(
            "cgroup2 mount is only supported on Linux".into(),
        ))
    }
}

fn write_cgroup_file(dir: &Path, name: &str, content: &str) -> Result<(), WorkerError> {
    let path = dir.join(name);
    fs::write(&path, content)
        .map_err(|err| WorkerError::Cgroup(format!("write {}: {err}", path.display())))
}

/// In-memory cgroup v2 manager for unit tests and throughput benchmarks.
#[derive(Debug, Default)]
pub struct InMemoryCgroupManager {
    slices: Mutex<HashMap<PathBuf, CgroupHandle>>,
    memory_limit_mib: Option<u32>,
}

impl InMemoryCgroupManager {
    /// Construct an in-memory cgroup manager enforcing a synthetic enclosing
    /// Pod/container cgroup v2 memory limit (in MiB) for admission tests.
    pub fn with_memory_limit_mib(limit_mib: u32) -> Self {
        Self {
            slices: Mutex::new(HashMap::new()),
            memory_limit_mib: Some(limit_mib),
        }
    }

    pub fn active_count(&self) -> usize {
        self.slices
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

impl CgroupManager for InMemoryCgroupManager {
    fn create(&self, vm_id: &str, resources: VmResources) -> Result<CgroupHandle, WorkerError> {
        resources.validate().map_err(WorkerError::InvalidRequest)?;
        let cpu_period_us: u64 = DEFAULT_CPU_PERIOD_US;
        let cpu_quota_us = u64::from(resources.vcpus).saturating_mul(cpu_period_us);
        let memory_max_bytes =
            (u64::from(resources.memory_mib) + VMM_MEMORY_OVERHEAD_MIB).saturating_mul(1024 * 1024);
        let handle = CgroupHandle {
            path: PathBuf::from(format!("/sys/fs/cgroup/cw-metal-worker.slice/vm-{vm_id}")),
            cpu_quota_us,
            cpu_period_us,
            memory_max_bytes,
            pids_max: DEFAULT_VMM_PIDS_MAX,
        };
        self.slices
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(handle.path.clone(), handle.clone());
        Ok(handle)
    }

    fn attach_pid(&self, _handle: &CgroupHandle, _pid: u32) -> Result<(), WorkerError> {
        Ok(())
    }

    fn destroy(&self, handle: &CgroupHandle) -> Result<(), WorkerError> {
        self.slices
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&handle.path);
        Ok(())
    }

    fn memory_limit_mib(&self) -> Option<u32> {
        self.memory_limit_mib
    }
}

/// Returns `true` when `/proc/self/cgroup` indicates `cw-metal-worker` runs
/// inside a private container cgroup namespace — either at the namespace root
/// (`0::/`) before the first VM create or inside `0::/supervisor` after
/// `resolve_and_prepare_root` evacuates the supervisor process so
/// `cgroup.subtree_control` can be enabled.
fn is_container_cgroup_ns_entry(proc_self_cgroup: &str) -> bool {
    let trimmed = proc_self_cgroup.trim();
    trimmed == "0::/" || trimmed == "0::/supervisor"
}

#[cfg(test)]
mod tests {
    use super::{is_container_cgroup_ns_entry, mount_cgroup2};

    #[test]
    fn container_cgroup_ns_matches_root_and_evacuated_supervisor() {
        assert!(is_container_cgroup_ns_entry("0::/\n"));
        assert!(is_container_cgroup_ns_entry("0::/supervisor\n"));
        assert!(!is_container_cgroup_ns_entry(
            "0::/kubepods.slice/kubepods-burstable.slice/pod123\n"
        ));
        assert!(!is_container_cgroup_ns_entry(""));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn mount_cgroup2_uses_direct_syscall_without_path_lookup() {
        let dir = tempfile::tempdir().unwrap();
        let nonexistent = dir.path().join("does-not-exist");
        let err = mount_cgroup2(&nonexistent).unwrap_err().to_string();
        // Direct syscall fails with ENOENT or EPERM from the kernel rather than
        // spawning an external `mount` binary via PATH.
        assert!(
            err.contains("mount cgroup2"),
            "unexpected mount_cgroup2 error: {err}"
        );
    }
}
