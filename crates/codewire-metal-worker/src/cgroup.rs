//! Per-VM cgroup v2 slice management (#8109).
//!
//! Each VM gets its own leaf cgroup (`<cgroup_root>/vm-<vm_id>`) enforcing
//! `cpu.max`, `memory.max`, and `pids.max`, and atomic teardown via
//! `cgroup.kill`.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use crate::error::WorkerError;
use crate::types::VmResources;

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

/// Manages per-VM cgroup v2 slices.
pub trait CgroupManager: Send + Sync {
    fn create(&self, vm_id: &str, resources: VmResources) -> Result<CgroupHandle, WorkerError>;
    fn attach_pid(&self, handle: &CgroupHandle, pid: u32) -> Result<(), WorkerError>;
    fn destroy(&self, handle: &CgroupHandle) -> Result<(), WorkerError>;
}

/// Real Linux cgroup v2 filesystem manager (`<root>/vm-<vm_id>`).
#[derive(Debug)]
pub struct LinuxCgroupV2Manager {
    root: PathBuf,
}

impl LinuxCgroupV2Manager {
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }
}

impl CgroupManager for LinuxCgroupV2Manager {
    fn create(&self, vm_id: &str, resources: VmResources) -> Result<CgroupHandle, WorkerError> {
        let dir = self.root.join(format!("vm-{vm_id}"));
        fs::create_dir_all(&dir)
            .map_err(|err| WorkerError::Cgroup(format!("create {}: {err}", dir.display())))?;

        let cpu_period_us: u64 = 100_000;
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

    fn attach_pid(&self, handle: &CgroupHandle, pid: u32) -> Result<(), WorkerError> {
        write_cgroup_file(&handle.path, "cgroup.procs", &format!("{pid}\n"))
    }

    fn destroy(&self, handle: &CgroupHandle) -> Result<(), WorkerError> {
        let kill_path = handle.path.join("cgroup.kill");
        if kill_path.exists() {
            // Best-effort atomic kill of any lingering VMM threads before rmdir.
            let _ = fs::write(&kill_path, "1\n");
        }
        match fs::remove_dir(&handle.path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(WorkerError::Cgroup(format!(
                "remove {}: {err}",
                handle.path.display()
            ))),
        }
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
}

impl InMemoryCgroupManager {
    pub fn active_count(&self) -> usize {
        self.slices
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

impl CgroupManager for InMemoryCgroupManager {
    fn create(&self, vm_id: &str, resources: VmResources) -> Result<CgroupHandle, WorkerError> {
        let cpu_period_us: u64 = 100_000;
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
}
