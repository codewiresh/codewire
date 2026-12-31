//! Per-VM cgroup v2 slice management (#8109).
//!
//! Each VM gets its own leaf cgroup (`<cgroup_root>/vm-<vm_id>`) enforcing
//! `cpu.max`, `memory.max`, and `pids.max`, and atomic teardown via
//! `cgroup.kill`.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::thread;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::error::WorkerError;
use crate::types::VmResources;

/// Default cgroup v2 CPU period (100 ms in microseconds).
pub const DEFAULT_CPU_PERIOD_US: u64 = 100_000;
/// Default PID ceiling for a single Cloud Hypervisor VMM + vCPU/io_uring threads.
pub const DEFAULT_VMM_PIDS_MAX: u32 = 256;
/// Legacy fixed per-VM overhead constant (MiB); actual cgroup `memory.max`
/// caps use proportional overhead via [`cgroup_memory_max_bytes`].
pub const VMM_MEMORY_OVERHEAD_MIB: u64 = 128;

/// Compute the exact per-VM cgroup v2 `memory.max` limit (bytes) aligned with
/// [`crate::memory_budget::vm_proportional_memory_footprint_mib`]
/// (`guest_memory_mib + 32 MiB + guest_memory_mib / 128`).
pub const fn cgroup_memory_max_bytes(guest_memory_mib: u32) -> u64 {
    (crate::memory_budget::vm_proportional_memory_footprint_mib(guest_memory_mib) as u64)
        .saturating_mul(1024 * 1024)
}

/// Compute the per-VM cgroup v2 `memory.high` soft-reclaim threshold (bytes).
///
/// Places `memory.high` at the midpoint of the proportional VMM overhead band
/// (strictly above `guest_memory_mib` and below `memory.max`, 4 KiB aligned) so
/// a guest using 100% of its allocated RAM — including `memory_restore_mode=copy`
/// live checkpoint restores — is never throttled by `memory.high`, while
/// runaway host-side VMM allocations still enter soft reclaim before `memory.max`.
pub const fn cgroup_memory_high_bytes(guest_memory_mib: u32) -> u64 {
    let guest_bytes = (guest_memory_mib as u64).saturating_mul(1024 * 1024);
    let max_bytes = cgroup_memory_max_bytes(guest_memory_mib);
    let overhead = max_bytes.saturating_sub(guest_bytes);
    guest_bytes.saturating_add(overhead / 2) & !4095_u64
}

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
        let expected_mem = cgroup_memory_max_bytes(resources.memory_mib);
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

/// Minimum CPU quota allowed when live-throttling a VM cgroup (1 ms per 100 ms period = 1%).
pub const MIN_CPU_QUOTA_US: u64 = 1_000;

/// Parsed `cpu.stat` counters from a per-VM cgroup v2 leaf slice.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CgroupCpuStat {
    pub usage_usec: u64,
    pub user_usec: u64,
    pub system_usec: u64,
    pub nr_periods: u64,
    pub nr_throttled: u64,
    pub throttled_usec: u64,
}

/// Aggregated `io.stat` counters summed across all block devices in a cgroup v2 slice.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CgroupIoStat {
    pub rbytes: u64,
    pub wbytes: u64,
    pub rios: u64,
    pub wios: u64,
}

/// One PSI pressure line (`some` or `full`) from `cpu.pressure`, `memory.pressure`,
/// or `io.pressure`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct PsiWindow {
    pub avg10: f64,
    pub avg60: f64,
    pub avg300: f64,
    pub total_usec: u64,
}

/// Parsed Linux Pressure Stall Information (PSI) for a resource.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct PsiPressure {
    pub some: PsiWindow,
    pub full: PsiWindow,
}

/// Point-in-time cgroup v2 resource and PSI counters read from a VM's leaf slice.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct CgroupVmStats {
    pub cpu: CgroupCpuStat,
    pub memory_current_bytes: u64,
    pub pids_current: u32,
    pub io: CgroupIoStat,
    pub cpu_pressure: PsiPressure,
    pub memory_pressure: PsiPressure,
    pub io_pressure: PsiPressure,
}

/// Parse cgroup v2 `cpu.stat` text (`key value` per line).
pub fn parse_cpu_stat(raw: &str) -> CgroupCpuStat {
    let mut stat = CgroupCpuStat::default();
    for line in raw.lines() {
        let mut parts = line.split_whitespace();
        let (Some(key), Some(val_str)) = (parts.next(), parts.next()) else {
            continue;
        };
        let Ok(val) = val_str.parse::<u64>() else {
            continue;
        };
        match key {
            "usage_usec" => stat.usage_usec = val,
            "user_usec" => stat.user_usec = val,
            "system_usec" => stat.system_usec = val,
            "nr_periods" => stat.nr_periods = val,
            "nr_throttled" => stat.nr_throttled = val,
            "throttled_usec" => stat.throttled_usec = val,
            _ => {}
        }
    }
    stat
}

/// Parse cgroup v2 `io.stat` text (`MAJ:MIN rbytes=... wbytes=... rios=... wios=...`).
pub fn parse_io_stat(raw: &str) -> CgroupIoStat {
    let mut stat = CgroupIoStat::default();
    for line in raw.lines() {
        for token in line.split_whitespace().skip(1) {
            let Some((key, val_str)) = token.split_once('=') else {
                continue;
            };
            let Ok(val) = val_str.parse::<u64>() else {
                continue;
            };
            match key {
                "rbytes" => stat.rbytes = stat.rbytes.saturating_add(val),
                "wbytes" => stat.wbytes = stat.wbytes.saturating_add(val),
                "rios" => stat.rios = stat.rios.saturating_add(val),
                "wios" => stat.wios = stat.wios.saturating_add(val),
                _ => {}
            }
        }
    }
    stat
}

/// Parse Linux PSI file (`some avg10=... avg60=... avg300=... total=...` and optional `full ...`).
pub fn parse_psi_pressure(raw: &str) -> PsiPressure {
    let mut pressure = PsiPressure::default();
    for line in raw.lines() {
        let mut parts = line.split_whitespace();
        let Some(kind) = parts.next() else {
            continue;
        };
        let mut window = PsiWindow::default();
        for token in parts {
            let Some((key, val_str)) = token.split_once('=') else {
                continue;
            };
            match key {
                "avg10" => {
                    if let Ok(v) = val_str.parse::<f64>()
                        && v.is_finite()
                    {
                        window.avg10 = v;
                    }
                }
                "avg60" => {
                    if let Ok(v) = val_str.parse::<f64>()
                        && v.is_finite()
                    {
                        window.avg60 = v;
                    }
                }
                "avg300" => {
                    if let Ok(v) = val_str.parse::<f64>()
                        && v.is_finite()
                    {
                        window.avg300 = v;
                    }
                }
                "total" => {
                    if let Ok(v) = val_str.parse::<u64>() {
                        window.total_usec = v;
                    }
                }
                _ => {}
            }
        }
        match kind {
            "some" => pressure.some = window,
            "full" => pressure.full = window,
            _ => {}
        }
    }
    pressure
}

/// Compute tier-proportional cgroup v2 `io.weight` (`1..=10000`) from `resources`.
///
/// Scales linearly at 100 weight units per vCPU so larger VMs receive
/// proportional NVMe I/O bandwidth under contention while background worker
/// jobs can run at `io.weight=10`.
pub fn io_weight_for_resources(resources: VmResources) -> u32 {
    resources.vcpus.saturating_mul(100).clamp(10, 10_000)
}

/// Format a tier-proportional cgroup v2 `io.max` line for block device
/// `device_maj_min` (e.g. `"259:0"`), matching [`crate::vmm::DiskIoLimits::tier_scaled`].
pub fn io_max_line_for_resources(device_maj_min: &str, resources: VmResources) -> String {
    let scaled = crate::vmm::DiskIoLimits::default().tier_scaled(resources);
    format!(
        "{device_maj_min} rbps={} wbps={} riops={} wiops={}\n",
        scaled.max_bw_bytes_per_sec, scaled.max_bw_bytes_per_sec, scaled.max_iops, scaled.max_iops
    )
}

/// Read a small cgroup file relative to an already-open directory FD using
/// `openat(2)` on Linux so polling 7 stats files avoids repeated path walks.
#[cfg(target_os = "linux")]
fn read_cgroup_file_at(dir_fd: std::os::fd::RawFd, name: &std::ffi::CStr) -> Option<String> {
    use std::io::Read as _;
    use std::os::fd::FromRawFd as _;

    // SAFETY: `dir_fd` is a valid open directory descriptor for the duration of
    // this call, and `name` is a valid NUL-terminated relative filename.
    let fd = unsafe {
        libc::openat(
            dir_fd,
            name.as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if fd < 0 {
        return None;
    }
    // SAFETY: `fd` is a newly opened descriptor owned exclusively here.
    let mut file = unsafe { fs::File::from_raw_fd(fd) };
    let mut buf = String::with_capacity(256);
    file.read_to_string(&mut buf).ok()?;
    Some(buf)
}

/// Read cgroup v2 resource and PSI files from a VM leaf cgroup directory.
/// Missing optional files (such as `io.stat` or `*.pressure` on kernels without
/// PSI enabled) default to zero rather than failing the whole poll.
pub fn read_cgroup_v2_stats(dir: &Path) -> Result<CgroupVmStats, WorkerError> {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd as _;
        use std::os::unix::fs::OpenOptionsExt as _;

        let dir_file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
            .open(dir)
            .map_err(|err| {
                WorkerError::Cgroup(format!("open cgroup directory {}: {err}", dir.display()))
            })?;
        let dir_fd = dir_file.as_raw_fd();

        let cpu = read_cgroup_file_at(dir_fd, c"cpu.stat")
            .map(|raw| parse_cpu_stat(&raw))
            .unwrap_or_default();
        let memory_current_bytes = read_cgroup_file_at(dir_fd, c"memory.current")
            .and_then(|raw| raw.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let pids_current = read_cgroup_file_at(dir_fd, c"pids.current")
            .and_then(|raw| raw.trim().parse::<u32>().ok())
            .unwrap_or(0);
        let io = read_cgroup_file_at(dir_fd, c"io.stat")
            .map(|raw| parse_io_stat(&raw))
            .unwrap_or_default();
        let cpu_pressure = read_cgroup_file_at(dir_fd, c"cpu.pressure")
            .map(|raw| parse_psi_pressure(&raw))
            .unwrap_or_default();
        let memory_pressure = read_cgroup_file_at(dir_fd, c"memory.pressure")
            .map(|raw| parse_psi_pressure(&raw))
            .unwrap_or_default();
        let io_pressure = read_cgroup_file_at(dir_fd, c"io.pressure")
            .map(|raw| parse_psi_pressure(&raw))
            .unwrap_or_default();

        Ok(CgroupVmStats {
            cpu,
            memory_current_bytes,
            pids_current,
            io,
            cpu_pressure,
            memory_pressure,
            io_pressure,
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        if !dir.exists() {
            return Err(WorkerError::Cgroup(format!(
                "cgroup directory {} does not exist",
                dir.display()
            )));
        }
        let cpu = fs::read_to_string(dir.join("cpu.stat"))
            .map(|raw| parse_cpu_stat(&raw))
            .unwrap_or_default();
        let memory_current_bytes = fs::read_to_string(dir.join("memory.current"))
            .ok()
            .and_then(|raw| raw.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let pids_current = fs::read_to_string(dir.join("pids.current"))
            .ok()
            .and_then(|raw| raw.trim().parse::<u32>().ok())
            .unwrap_or(0);
        let io = fs::read_to_string(dir.join("io.stat"))
            .map(|raw| parse_io_stat(&raw))
            .unwrap_or_default();
        let cpu_pressure = fs::read_to_string(dir.join("cpu.pressure"))
            .map(|raw| parse_psi_pressure(&raw))
            .unwrap_or_default();
        let memory_pressure = fs::read_to_string(dir.join("memory.pressure"))
            .map(|raw| parse_psi_pressure(&raw))
            .unwrap_or_default();
        let io_pressure = fs::read_to_string(dir.join("io.pressure"))
            .map(|raw| parse_psi_pressure(&raw))
            .unwrap_or_default();

        Ok(CgroupVmStats {
            cpu,
            memory_current_bytes,
            pids_current,
            io,
            cpu_pressure,
            memory_pressure,
            io_pressure,
        })
    }
}

/// Manages per-VM cgroup v2 slices.
pub trait CgroupManager: Send + Sync {
    fn create(&self, vm_id: &str, resources: VmResources) -> Result<CgroupHandle, WorkerError>;
    /// Update an existing per-VM cgroup v2 slice's `cpu.max` and `memory.max`
    /// limits to match `resources` (#8550).
    fn update(
        &self,
        handle: &CgroupHandle,
        resources: VmResources,
    ) -> Result<CgroupHandle, WorkerError>;
    /// Optional CFS `cpu.weight` (1..=10000) proportional to billed vCPUs so
    /// burstable VMs share contended host cores fairly while bursting on idle
    /// cores up to their bounded `cpu.max` ceiling.
    fn set_cpu_weight(&self, _handle: &CgroupHandle, _weight: u32) -> Result<(), WorkerError> {
        Ok(())
    }
    /// Live-update a VM's `cpu.max` quota/period (e.g. host-enforced anti-abuse
    /// throttling or restoring full allocated quota). Never accepts unbounded `"max"`.
    fn update_cpu_max(
        &self,
        _handle: &CgroupHandle,
        cpu_quota_us: u64,
        cpu_period_us: u64,
    ) -> Result<(), WorkerError> {
        if cpu_quota_us < MIN_CPU_QUOTA_US || cpu_period_us == 0 {
            return Err(WorkerError::InvalidRequest(format!(
                "invalid cpu.max quota={cpu_quota_us} period={cpu_period_us}"
            )));
        }
        Ok(())
    }
    /// Read current cgroup v2 CPU/memory/PIDs/IO and PSI telemetry for this VM slice.
    fn read_stats(&self, _handle: &CgroupHandle) -> Result<CgroupVmStats, WorkerError> {
        Ok(CgroupVmStats::default())
    }
    fn attach_pid(&self, handle: &CgroupHandle, pid: u32) -> Result<(), WorkerError>;
    /// Attach `root_pid` and all currently running descendant processes
    /// (e.g. a claimed warm-pool `__metal-hosted-supervisor` plus its
    /// `cloud-hypervisor` and `__network-worker` children) to `handle`.
    fn attach_process_tree(&self, handle: &CgroupHandle, root_pid: u32) -> Result<(), WorkerError> {
        self.attach_pid(handle, root_pid)?;
        for descendant in collect_descendant_pids(root_pid) {
            if let Err(err) = self.attach_pid(handle, descendant) {
                // Descendants may exit concurrently while walking /proc; ignore
                // missing-process errors while surfacing real cgroup failures.
                let is_gone = matches!(&err, WorkerError::Cgroup(msg) if msg.contains("No such process") || msg.contains("os error 3"));
                if !is_gone {
                    return Err(err);
                }
            }
        }
        Ok(())
    }
    fn destroy(&self, handle: &CgroupHandle) -> Result<(), WorkerError>;
    /// Remove a cgroup v2 leaf directory that has already been emptied (e.g.
    /// after migrating a claimed warm-pool standby's processes into its per-VM
    /// cgroup) without issuing `cgroup.kill`.
    fn remove_empty(&self, handle: &CgroupHandle) -> Result<(), WorkerError> {
        self.destroy(handle)
    }
    /// Effective cgroup v2 memory ceiling (MiB) enclosing this worker, if a
    /// finite numeric `memory.max` cap is enforced (e.g. Kubernetes Pod limit).
    fn memory_limit_mib(&self) -> Option<u32> {
        None
    }
    /// Live kernel cgroup v2 memory usage (`memory.current`) and memory PSI
    /// (`memory.pressure`) for the enclosing worker cgroup.
    fn worker_memory_pressure(&self) -> crate::memory_budget::WorkerMemoryPressure {
        crate::memory_budget::WorkerMemoryPressure::default()
    }
    /// Returns `true` when external holder telemetry is required (fail-closed).
    fn require_live_telemetry(&self) -> bool {
        false
    }
}

/// Real Linux cgroup v2 filesystem manager (`<root>/vm-<vm_id>`).
#[derive(Debug)]
pub struct LinuxCgroupV2Manager {
    root: PathBuf,
    state_root: Option<PathBuf>,
    init_lock: Mutex<()>,
    cached_root: OnceLock<PathBuf>,
    io_device_maj_min: Option<String>,
    holder: Option<Arc<crate::holder_client::HolderBridge>>,
}

impl LinuxCgroupV2Manager {
    pub fn new(root: PathBuf) -> Self {
        Self {
            root,
            state_root: None,
            init_lock: Mutex::new(()),
            cached_root: OnceLock::new(),
            io_device_maj_min: std::env::var("CW_METAL_CGROUP_IO_DEVICE")
                .ok()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty()),
            holder: None,
        }
    }

    /// Delegate cgroup memory/PSI telemetry to `cw-metal-holder` (#8109).
    pub fn with_holder(mut self, holder: Arc<crate::holder_client::HolderBridge>) -> Self {
        self.holder = Some(holder);
        self
    }

    /// Derive the container-cgroup-namespace mount point from `state_root`
    /// (`<state_root>/cgroup`) instead of a hardcoded `/var/lib/cw-metal-worker/cgroup`.
    pub fn with_state_root(mut self, state_root: PathBuf) -> Self {
        self.state_root = Some(state_root);
        self
    }

    fn container_ns_cgroup_root(&self) -> PathBuf {
        if let Some(state_root) = &self.state_root {
            return state_root.join("cgroup");
        }
        if let Ok(raw) = std::env::var("CW_METAL_STATE_ROOT") {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed).join("cgroup");
            }
        }
        PathBuf::from("/var/lib/cw-metal-worker/cgroup")
    }

    pub fn with_io_device(mut self, device_maj_min: impl Into<String>) -> Self {
        let trimmed = device_maj_min.into().trim().to_owned();
        self.io_device_maj_min = (!trimmed.is_empty()).then_some(trimmed);
        self
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Resolve and prepare the cgroup v2 root where per-VM leaf slices live.
    ///
    /// Cached in [`Self::cached_root`] after the first successful preparation
    /// so subsequent VM creates and memory-pressure samples avoid re-probing
    /// `/proc/self/cgroup` and `cgroup.subtree_control`.
    fn resolve_and_prepare_root(&self) -> Result<PathBuf, WorkerError> {
        if let Some(cached) = self.cached_root.get() {
            return Ok(cached.clone());
        }
        let _guard = self
            .init_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(cached) = self.cached_root.get() {
            return Ok(cached.clone());
        }
        let in_container_cgroup_ns = self.root.starts_with("/sys/fs/cgroup")
            && Path::new("/sys/fs/cgroup/kubepods").exists()
            && fs::read_to_string("/proc/self/cgroup")
                .map(|s| is_container_cgroup_ns_entry(&s))
                .unwrap_or(false);

        let effective_root = if in_container_cgroup_ns {
            let ns_root = self.container_ns_cgroup_root();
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
                    if write_cgroup_file(
                        &effective_root,
                        "cgroup.subtree_control",
                        "+cpu +memory +pids +io\n",
                    )
                    .is_err()
                        && missing_core
                    {
                        write_cgroup_file(
                            &effective_root,
                            "cgroup.subtree_control",
                            "+cpu +memory +pids\n",
                        )?;
                    }
                } else if missing_core {
                    write_cgroup_file(
                        &effective_root,
                        "cgroup.subtree_control",
                        "+cpu +memory +pids\n",
                    )?;
                }
            }
        }
        let _ = self.cached_root.set(effective_root.clone());
        Ok(effective_root)
    }

    fn apply_io_qos(&self, dir: &Path, resources: VmResources) {
        let weight = io_weight_for_resources(resources);
        // Best-effort: `io.weight` and `io.max` exist only when `+io` is active
        // in the enclosing cgroup hierarchy.
        let _ = write_cgroup_file(dir, "io.weight", &format!("{weight}\n"));
        if let Some(dev) = self.io_device_maj_min.as_deref() {
            let line = io_max_line_for_resources(dev, resources);
            let _ = write_cgroup_file(dir, "io.max", &line);
        }
    }

    fn holder_vm_id_for_handle(handle: &CgroupHandle) -> Result<&str, WorkerError> {
        handle
            .path
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_prefix("vm-"))
            .filter(|id| !id.is_empty())
            .ok_or_else(|| {
                WorkerError::Cgroup(format!(
                    "cannot derive holder vm_id from cgroup path {}",
                    handle.path.display()
                ))
            })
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
        let memory_max_bytes = cgroup_memory_max_bytes(resources.memory_mib);
        let pids_max = DEFAULT_VMM_PIDS_MAX;

        write_cgroup_file(
            &dir,
            "cpu.max",
            &format!("{cpu_quota_us} {cpu_period_us}\n"),
        )?;
        write_cgroup_file(&dir, "memory.max", &format!("{memory_max_bytes}\n"))?;
        write_cgroup_file(&dir, "pids.max", &format!("{pids_max}\n"))?;
        self.apply_io_qos(&dir, resources);

        Ok(CgroupHandle {
            path: dir,
            cpu_quota_us,
            cpu_period_us,
            memory_max_bytes,
            pids_max,
        })
    }

    fn update(
        &self,
        handle: &CgroupHandle,
        resources: VmResources,
    ) -> Result<CgroupHandle, WorkerError> {
        resources.validate().map_err(WorkerError::InvalidRequest)?;
        let cpu_period_us: u64 = DEFAULT_CPU_PERIOD_US;
        let cpu_quota_us = u64::from(resources.vcpus).saturating_mul(cpu_period_us);
        let memory_max_bytes = cgroup_memory_max_bytes(resources.memory_mib);

        if let Some(holder) = &self.holder {
            let holder_vm_id = Self::holder_vm_id_for_handle(handle)?;
            let resp =
                holder.update_cgroup(codewire_metal_holder::protocol::UpdateCgroupRequest {
                    vm_id: holder_vm_id.to_owned(),
                    cgroup_limits: Some(codewire_metal_holder::protocol::CgroupLimits {
                        cpu_quota_us,
                        cpu_period_us,
                        memory_max_bytes,
                        memory_high_bytes: Some(cgroup_memory_high_bytes(resources.memory_mib)),
                        pids_max: handle.pids_max,
                        io_weight: None,
                    }),
                    cpu_quota_us: None,
                    cpu_period_us: None,
                    cpu_weight: None,
                })?;
            if resp.cgroup_path.is_none() {
                return Err(WorkerError::Cgroup(format!(
                    "holder UpdateCgroup for {holder_vm_id} returned no cgroup_path"
                )));
            }
            return Ok(CgroupHandle {
                path: handle.path.clone(),
                cpu_quota_us,
                cpu_period_us,
                memory_max_bytes,
                pids_max: handle.pids_max,
            });
        }

        write_cgroup_file(
            &handle.path,
            "cpu.max",
            &format!("{cpu_quota_us} {cpu_period_us}\n"),
        )?;
        write_cgroup_file(&handle.path, "memory.max", &format!("{memory_max_bytes}\n"))?;
        self.apply_io_qos(&handle.path, resources);

        Ok(CgroupHandle {
            path: handle.path.clone(),
            cpu_quota_us,
            cpu_period_us,
            memory_max_bytes,
            pids_max: handle.pids_max,
        })
    }

    fn set_cpu_weight(&self, handle: &CgroupHandle, weight: u32) -> Result<(), WorkerError> {
        let clamped = weight.clamp(1, 10_000);
        if let Some(holder) = &self.holder {
            let holder_vm_id = Self::holder_vm_id_for_handle(handle)?;
            let resp =
                holder.update_cgroup(codewire_metal_holder::protocol::UpdateCgroupRequest {
                    vm_id: holder_vm_id.to_owned(),
                    cgroup_limits: None,
                    cpu_quota_us: None,
                    cpu_period_us: None,
                    cpu_weight: Some(clamped),
                })?;
            if resp.cgroup_path.is_none() {
                return Err(WorkerError::Cgroup(format!(
                    "holder UpdateCgroup (cpu.weight) for {holder_vm_id} returned no cgroup_path"
                )));
            }
            return Ok(());
        }
        write_cgroup_file(&handle.path, "cpu.weight", &format!("{clamped}\n"))
    }

    fn update_cpu_max(
        &self,
        handle: &CgroupHandle,
        cpu_quota_us: u64,
        cpu_period_us: u64,
    ) -> Result<(), WorkerError> {
        if cpu_quota_us < MIN_CPU_QUOTA_US || cpu_period_us == 0 {
            return Err(WorkerError::InvalidRequest(format!(
                "invalid cpu.max quota={cpu_quota_us} period={cpu_period_us}"
            )));
        }
        if let Some(holder) = &self.holder {
            let holder_vm_id = Self::holder_vm_id_for_handle(handle)?;
            let resp =
                holder.update_cgroup(codewire_metal_holder::protocol::UpdateCgroupRequest {
                    vm_id: holder_vm_id.to_owned(),
                    cgroup_limits: None,
                    cpu_quota_us: Some(cpu_quota_us),
                    cpu_period_us: Some(cpu_period_us),
                    cpu_weight: None,
                })?;
            if resp.cgroup_path.is_none() {
                return Err(WorkerError::Cgroup(format!(
                    "holder UpdateCgroup (cpu.max) for {holder_vm_id} returned no cgroup_path"
                )));
            }
            return Ok(());
        }
        write_cgroup_file(
            &handle.path,
            "cpu.max",
            &format!("{cpu_quota_us} {cpu_period_us}\n"),
        )
    }

    fn read_stats(&self, handle: &CgroupHandle) -> Result<CgroupVmStats, WorkerError> {
        if let Some(holder) = &self.holder {
            return holder.read_cgroup_vm_stats(&handle.path);
        }
        read_cgroup_v2_stats(&handle.path)
    }

    fn attach_pid(&self, handle: &CgroupHandle, pid: u32) -> Result<(), WorkerError> {
        write_cgroup_file(&handle.path, "cgroup.procs", &format!("{pid}\n"))
    }

    fn destroy(&self, handle: &CgroupHandle) -> Result<(), WorkerError> {
        destroy_cgroup_dir_with(&handle.path, 50, Duration::from_millis(20), |path| {
            fs::remove_dir(path)
        })
    }

    fn remove_empty(&self, handle: &CgroupHandle) -> Result<(), WorkerError> {
        match fs::remove_dir(&handle.path) {
            Ok(()) => return Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(err) if err.raw_os_error() == Some(libc::EBUSY) => {}
            Err(err) => {
                return Err(WorkerError::Cgroup(format!(
                    "remove empty cgroup {}: {err}",
                    handle.path.display()
                )));
            }
        }
        // `remove_empty` is only called after `cgroup.procs` has been verified
        // empty, so offloading residual kernel teardown `EBUSY` polling to an
        // async task cannot leak live processes or defeat UID-slot quarantine.
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            let path = handle.path.clone();
            rt.spawn(async move {
                reap_empty_cgroup_dir_async(path).await;
            });
            return Ok(());
        }
        for attempt in 0..25 {
            thread::sleep(Duration::from_millis(10));
            match fs::remove_dir(&handle.path) {
                Ok(()) => return Ok(()),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                Err(err) if err.raw_os_error() == Some(libc::EBUSY) && attempt < 24 => {}
                Err(err) => {
                    return Err(WorkerError::Cgroup(format!(
                        "remove empty cgroup {}: {err}",
                        handle.path.display()
                    )));
                }
            }
        }
        Err(WorkerError::Cgroup(format!(
            "remove empty cgroup {}: directory remained EBUSY after retries",
            handle.path.display()
        )))
    }

    fn memory_limit_mib(&self) -> Option<u32> {
        let cgroup_limit = if let Some(holder) = &self.holder {
            holder.holder_memory_limit_mib()
        } else if let Ok(effective_root) = self.resolve_and_prepare_root()
            && let Some(limit) =
                crate::memory_budget::read_cgroup_dir_memory_limit_mib(&effective_root)
        {
            Some(limit)
        } else {
            crate::memory_budget::read_cgroup_dir_memory_limit_mib(&self.root).or_else(|| {
                crate::memory_budget::read_cgroup_dir_memory_limit_mib(Path::new("/sys/fs/cgroup"))
            })
        };
        let host_meminfo =
            crate::memory_budget::read_proc_meminfo_total_mib(Path::new("/proc/meminfo"));
        match (cgroup_limit, host_meminfo) {
            (Some(cg), Some(host)) => Some(cg.min(host)),
            (Some(cg), None) => Some(cg),
            (None, Some(host)) => Some(host),
            (None, None) => None,
        }
    }

    fn worker_memory_pressure(&self) -> crate::memory_budget::WorkerMemoryPressure {
        if let Some(holder) = &self.holder {
            return holder.holder_memory_pressure();
        }
        let mut candidates = Vec::with_capacity(3);
        if let Ok(effective_root) = self.resolve_and_prepare_root() {
            candidates.push(effective_root);
        }
        candidates.push(self.root.clone());
        candidates.push(PathBuf::from("/sys/fs/cgroup"));

        let mut pressure = crate::memory_budget::WorkerMemoryPressure::default();
        for dir in candidates {
            let sample = crate::memory_budget::read_cgroup_dir_memory_pressure(&dir);
            if pressure.memory_current_mib.is_none() {
                pressure.memory_current_mib = sample.memory_current_mib;
            }
            if pressure.memory_psi_some_avg10_bps.is_none() {
                pressure.memory_psi_some_avg10_bps = sample.memory_psi_some_avg10_bps;
            }
            if pressure.memory_current_mib.is_some() && pressure.memory_psi_some_avg10_bps.is_some()
            {
                break;
            }
        }
        pressure
    }

    fn require_live_telemetry(&self) -> bool {
        self.holder.is_some()
    }
}

/// Synchronously kill and remove a cgroup v2 leaf directory, never returning
/// `Ok(())` while `rmdir` still reports `EBUSY`.
///
/// Waiting for actual `rmdir` completion (and returning `Err` if `EBUSY`
/// persists) preserves UID-slot quarantine (#9017/#9019): callers never
/// release `uid_slot` back to `UidPool` while processes may still be alive in
/// the cgroup.
fn destroy_cgroup_dir_with(
    path: &Path,
    max_attempts: usize,
    delay: Duration,
    mut remove_dir: impl FnMut(&Path) -> std::io::Result<()>,
) -> Result<(), WorkerError> {
    let kill_path = path.join("cgroup.kill");
    if kill_path.exists() {
        // Best-effort atomic kill of any lingering VMM threads before rmdir.
        let _ = fs::write(&kill_path, "1\n");
    }
    let attempts = max_attempts.max(1);
    for attempt in 0..attempts {
        match remove_dir(path) {
            Ok(()) => return Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(err) if err.raw_os_error() == Some(libc::EBUSY) && attempt + 1 < attempts => {
                if attempt % 10 == 9 && kill_path.exists() {
                    // Best-effort re-kill of any lingering VMM threads before retry.
                    let _ = fs::write(&kill_path, "1\n");
                }
                if !delay.is_zero() {
                    thread::sleep(delay);
                }
            }
            Err(err) => {
                return Err(WorkerError::Cgroup(format!(
                    "remove {}: {err}",
                    path.display()
                )));
            }
        }
    }
    Err(WorkerError::Cgroup(format!(
        "remove {}: cgroup directory remained EBUSY after {attempts} attempts",
        path.display()
    )))
}

async fn reap_empty_cgroup_dir_async(path: PathBuf) {
    const MAX_ATTEMPTS: usize = 25;
    for attempt in 0..MAX_ATTEMPTS {
        tokio::time::sleep(Duration::from_millis(10)).await;
        match fs::remove_dir(&path) {
            Ok(()) => return,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return,
            Err(err) if err.raw_os_error() == Some(libc::EBUSY) && attempt + 1 < MAX_ATTEMPTS => {}
            Err(err) => {
                tracing::debug!(
                    path = %path.display(),
                    error = %err,
                    "async empty cgroup directory reap exited before removal"
                );
                return;
            }
        }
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

/// Open `<cgroup_dir>/cgroup.procs` with `O_CLOEXEC | O_NOFOLLOW` before
/// `fork` so a `pre_exec` hook can attach the forked child (and therefore all
/// future descendants) into its per-VM cgroup v2 slice before `exec` and
/// before dropping root privileges.
///
/// Returns `Ok(None)` when `cgroup.procs` does not exist (e.g. in-memory test
/// cgroups); fails closed when `cgroup.procs` exists or `cgroup_dir` is a live
/// cgroup v2 directory but cannot be opened.
#[cfg(target_os = "linux")]
pub(crate) fn open_cgroup_procs_for_pre_exec(
    cgroup_dir: &Path,
) -> Result<Option<std::fs::File>, WorkerError> {
    use std::os::unix::fs::OpenOptionsExt as _;

    let procs_path = cgroup_dir.join("cgroup.procs");
    if !procs_path.exists() {
        if cgroup_dir.join("cgroup.controllers").exists() {
            return Err(WorkerError::Cgroup(format!(
                "cgroup v2 directory {} missing cgroup.procs",
                cgroup_dir.display()
            )));
        }
        return Ok(None);
    }
    let file = std::fs::OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(&procs_path)
        .map_err(|err| {
            WorkerError::Cgroup(format!(
                "open {} for pre_exec attach: {err}",
                procs_path.display()
            ))
        })?;
    Ok(Some(file))
}

/// Write the calling child's PID to an open `cgroup.procs` file descriptor
/// using strictly async-signal-safe syscalls and stack-only formatting.
///
/// # Safety
/// `fd` must be a valid open writable file descriptor referring to a cgroup v2
/// `cgroup.procs` file (or test sink).
#[cfg(target_os = "linux")]
pub(crate) unsafe fn write_self_to_cgroup_procs_fd(fd: std::os::fd::RawFd) -> std::io::Result<()> {
    // SAFETY: `getpid` is async-signal-safe and always succeeds.
    let pid = unsafe { libc::getpid() };
    let mut pid_u64 = u64::try_from(pid).unwrap_or(0);
    let mut buf = [0u8; 24];
    let mut pos = buf.len();
    pos -= 1;
    buf[pos] = b'\n';
    if pid_u64 == 0 {
        pos -= 1;
        buf[pos] = b'0';
    } else {
        while pid_u64 > 0 {
            pos -= 1;
            buf[pos] = b'0' + (pid_u64 % 10) as u8;
            pid_u64 /= 10;
        }
    }
    let slice = &buf[pos..];
    let mut written = 0usize;
    while written < slice.len() {
        // SAFETY: `slice[written..]` is valid readable stack memory for the
        // duration of the `write` syscall.
        let n = unsafe {
            libc::write(
                fd,
                slice.as_ptr().add(written).cast(),
                slice.len() - written,
            )
        };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "short write to cgroup.procs",
            ));
        }
        written += n as usize;
    }
    Ok(())
}

/// Parse a cgroup v2 `cgroup.procs` file into the set of resident PIDs.
#[cfg(any(feature = "hosted-guest", test))]
pub(crate) fn parse_cgroup_procs(raw: &str) -> HashSet<u32> {
    raw.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .filter_map(|line| line.parse::<u32>().ok())
        .collect()
}

#[cfg(any(feature = "hosted-guest", test))]
fn is_missing_process_cgroup_err(err: &WorkerError) -> bool {
    matches!(err, WorkerError::Cgroup(msg) if msg.contains("No such process") || msg.contains("os error 3"))
}

/// Core testable implementation of [`migrate_standby_into_vm_cgroup`].
#[cfg(any(feature = "hosted-guest", test))]
pub(crate) fn migrate_standby_into_vm_cgroup_with<FR, FW, FD>(
    has_standby_procs: bool,
    required_pids: &[u32],
    optional_pids: &[u32],
    mut read_procs: FR,
    mut write_target_pid: FW,
    mut descendants_of: FD,
) -> Result<(), WorkerError>
where
    FR: FnMut(bool) -> Result<HashSet<u32>, WorkerError>,
    FW: FnMut(u32) -> Result<(), WorkerError>,
    FD: FnMut(u32) -> Vec<u32>,
{
    let mut migrated = HashSet::new();

    // 1. Drain any processes currently in the dedicated per-standby cgroup.
    if has_standby_procs {
        for _ in 0..5 {
            let standby_pids = read_procs(false)?;
            if standby_pids.is_empty() {
                break;
            }
            for pid in standby_pids {
                if let Err(err) = write_target_pid(pid)
                    && !is_missing_process_cgroup_err(&err)
                {
                    return Err(err);
                }
                migrated.insert(pid);
            }
        }
    }

    // 2. Explicitly migrate every required PID (supervisor + Cloud Hypervisor)
    //    and their descendants.
    for &pid in required_pids {
        if !migrated.contains(&pid) {
            write_target_pid(pid)?;
            migrated.insert(pid);
        }
        for desc in descendants_of(pid) {
            if migrated.contains(&desc) {
                continue;
            }
            if let Err(err) = write_target_pid(desc)
                && !is_missing_process_cgroup_err(&err)
            {
                return Err(err);
            }
            migrated.insert(desc);
        }
    }

    // 3. Best-effort migrate optional companion PIDs (e.g. launcher) and descendants.
    for &pid in optional_pids {
        if !migrated.contains(&pid) {
            if let Err(err) = write_target_pid(pid)
                && !is_missing_process_cgroup_err(&err)
            {
                return Err(err);
            }
            migrated.insert(pid);
        }
        for desc in descendants_of(pid) {
            if migrated.contains(&desc) {
                continue;
            }
            if let Err(err) = write_target_pid(desc)
                && !is_missing_process_cgroup_err(&err)
            {
                return Err(err);
            }
            migrated.insert(desc);
        }
    }

    // 4. Final drain pass on the standby cgroup in case a child forked mid-migration.
    if has_standby_procs {
        let remaining = read_procs(false)?;
        for pid in remaining {
            if let Err(err) = write_target_pid(pid)
                && !is_missing_process_cgroup_err(&err)
            {
                return Err(err);
            }
        }
        let still_present = read_procs(false)?;
        if !still_present.is_empty() {
            return Err(WorkerError::Cgroup(format!(
                "standby cgroup still contains processes after migration: {still_present:?}"
            )));
        }
    }

    // 5. Verify target `cgroup.procs` contains every required PID.
    let target_pids = read_procs(true)?;
    for &pid in required_pids {
        if !target_pids.contains(&pid) {
            return Err(WorkerError::Cgroup(format!(
                "claimed warm-pool process {pid} missing from target cgroup.procs after migration"
            )));
        }
    }
    Ok(())
}

/// Migrate a claimed warm-pool standby's processes from `standby_cgroup_dir`
/// (and explicit `required_pids` / `optional_pids` plus their descendants) into
/// `target_cgroup_dir`, then verify `target_cgroup_dir/cgroup.procs` contains
/// every required PID before returning.
///
/// Fails closed when `target_cgroup_dir` is a live cgroup v2 directory (has
/// `cgroup.procs` or `cgroup.controllers`) and migration or verification fails.
/// Returns `Ok(())` as a no-op for non-cgroupfs stub paths (e.g. in-memory
/// test cgroups).
#[cfg(any(feature = "hosted-guest", test))]
pub(crate) fn migrate_standby_into_vm_cgroup(
    standby_cgroup_dir: Option<&Path>,
    target_cgroup_dir: &Path,
    required_pids: &[u32],
    optional_pids: &[u32],
) -> Result<(), WorkerError> {
    let target_procs = target_cgroup_dir.join("cgroup.procs");
    if !target_procs.exists() {
        if target_cgroup_dir.join("cgroup.controllers").exists() {
            return Err(WorkerError::Cgroup(format!(
                "target cgroup v2 directory {} missing cgroup.procs",
                target_cgroup_dir.display()
            )));
        }
        return Ok(());
    }
    let standby_procs = standby_cgroup_dir
        .map(|dir| dir.join("cgroup.procs"))
        .filter(|p| p.exists());
    migrate_standby_into_vm_cgroup_with(
        standby_procs.is_some(),
        required_pids,
        optional_pids,
        |is_target| {
            let path = if is_target {
                &target_procs
            } else {
                standby_procs
                    .as_ref()
                    .ok_or_else(|| WorkerError::Cgroup("standby cgroup.procs unavailable".into()))?
            };
            let raw = fs::read_to_string(path)
                .map_err(|err| WorkerError::Cgroup(format!("read {}: {err}", path.display())))?;
            Ok(parse_cgroup_procs(&raw))
        },
        |pid| write_cgroup_file(target_cgroup_dir, "cgroup.procs", &format!("{pid}\n")),
        collect_descendant_pids,
    )
}

/// Parse the parent PID (`ppid`, field 4) from a Linux `/proc/<pid>/stat`
/// line, handling process names (`comm`) containing spaces or parentheses.
#[cfg(any(target_os = "linux", test))]
fn parse_proc_stat_ppid(stat: &str) -> Option<u32> {
    let after_comm = stat.rsplit_once(')')?.1;
    // Fields after `)`: `<state> <ppid> ...`
    after_comm.split_whitespace().nth(1)?.parse::<u32>().ok()
}

/// Collect all currently running descendant PIDs of `root_pid` on Linux by
/// scanning `/proc/<pid>/stat` parent links and walking breadth-first from
/// `root_pid`. Works on all Linux kernels regardless of `CONFIG_PROC_CHILDREN`.
/// Returns an empty vector on non-Linux or when `/proc` is unavailable.
pub fn collect_descendant_pids(root_pid: u32) -> Vec<u32> {
    #[cfg(target_os = "linux")]
    {
        let Ok(proc_entries) = fs::read_dir("/proc") else {
            return Vec::new();
        };
        let mut children_by_parent: HashMap<u32, Vec<u32>> = HashMap::new();
        for entry in proc_entries.flatten() {
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let Ok(pid) = name.parse::<u32>() else {
                continue;
            };
            let Ok(stat) = fs::read_to_string(entry.path().join("stat")) else {
                continue;
            };
            if let Some(ppid) = parse_proc_stat_ppid(&stat) {
                children_by_parent.entry(ppid).or_default().push(pid);
            }
        }

        let mut visited = HashSet::new();
        visited.insert(root_pid);
        let mut queue = VecDeque::new();
        queue.push_back(root_pid);
        let mut descendants = Vec::new();
        while let Some(pid) = queue.pop_front() {
            if let Some(children) = children_by_parent.get(&pid) {
                for &child_pid in children {
                    if visited.insert(child_pid) {
                        descendants.push(child_pid);
                        queue.push_back(child_pid);
                    }
                }
            }
        }
        descendants
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = root_pid;
        Vec::new()
    }
}

/// In-memory cgroup v2 manager for unit tests and throughput benchmarks.
#[derive(Debug, Default)]
pub struct InMemoryCgroupManager {
    slices: Mutex<HashMap<PathBuf, CgroupHandle>>,
    synthetic_stats: Mutex<HashMap<PathBuf, CgroupVmStats>>,
    attached_pids: Mutex<HashMap<PathBuf, Vec<u32>>>,
    memory_limit_mib: Mutex<Option<u32>>,
    worker_memory_pressure: Mutex<crate::memory_budget::WorkerMemoryPressure>,
}

impl InMemoryCgroupManager {
    /// Construct an in-memory cgroup manager enforcing a synthetic enclosing
    /// Pod/container cgroup v2 memory limit (in MiB) for admission tests.
    pub fn with_memory_limit_mib(limit_mib: u32) -> Self {
        Self {
            slices: Mutex::new(HashMap::new()),
            synthetic_stats: Mutex::new(HashMap::new()),
            attached_pids: Mutex::new(HashMap::new()),
            memory_limit_mib: Mutex::new(Some(limit_mib)),
            worker_memory_pressure: Mutex::new(
                crate::memory_budget::WorkerMemoryPressure::default(),
            ),
        }
    }

    /// Dynamically update the synthetic enclosing cgroup v2 `memory.max` limit
    /// (in MiB) to test live memory ceiling refresh.
    pub fn set_memory_limit_mib(&self, limit_mib: Option<u32>) {
        *self
            .memory_limit_mib
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = limit_mib;
    }

    /// Inject synthetic enclosing worker cgroup memory usage and PSI pressure
    /// for fail-closed OOM guardrail tests.
    pub fn set_worker_memory_pressure(&self, pressure: crate::memory_budget::WorkerMemoryPressure) {
        *self
            .worker_memory_pressure
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = pressure;
    }

    pub fn active_count(&self) -> usize {
        self.slices
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// Inject synthetic cgroup v2 telemetry for a VM's cgroup path in tests.
    pub fn set_stats(&self, path: &Path, stats: CgroupVmStats) {
        self.synthetic_stats
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(path.to_path_buf(), stats);
    }

    /// Read the current in-memory [`CgroupHandle`] for `path` (e.g. after `update_cpu_max`).
    pub fn handle_for_path(&self, path: &Path) -> Option<CgroupHandle> {
        self.get(path)
    }

    pub fn get(&self, path: &Path) -> Option<CgroupHandle> {
        self.slices
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(path)
            .cloned()
    }

    pub fn attached_pids(&self, path: &Path) -> Vec<u32> {
        self.attached_pids
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(path)
            .cloned()
            .unwrap_or_default()
    }
}

impl CgroupManager for InMemoryCgroupManager {
    fn create(&self, vm_id: &str, resources: VmResources) -> Result<CgroupHandle, WorkerError> {
        resources.validate().map_err(WorkerError::InvalidRequest)?;
        let cpu_period_us: u64 = DEFAULT_CPU_PERIOD_US;
        let cpu_quota_us = u64::from(resources.vcpus).saturating_mul(cpu_period_us);
        let memory_max_bytes = cgroup_memory_max_bytes(resources.memory_mib);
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

    fn update_cpu_max(
        &self,
        handle: &CgroupHandle,
        cpu_quota_us: u64,
        cpu_period_us: u64,
    ) -> Result<(), WorkerError> {
        if cpu_quota_us < MIN_CPU_QUOTA_US || cpu_period_us == 0 {
            return Err(WorkerError::InvalidRequest(format!(
                "invalid cpu.max quota={cpu_quota_us} period={cpu_period_us}"
            )));
        }
        let mut guard = self.slices.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = guard.get_mut(&handle.path).ok_or_else(|| {
            WorkerError::Cgroup(format!("cgroup {} not found", handle.path.display()))
        })?;
        entry.cpu_quota_us = cpu_quota_us;
        entry.cpu_period_us = cpu_period_us;
        Ok(())
    }

    fn read_stats(&self, handle: &CgroupHandle) -> Result<CgroupVmStats, WorkerError> {
        Ok(self
            .synthetic_stats
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&handle.path)
            .copied()
            .unwrap_or_default())
    }

    fn update(
        &self,
        handle: &CgroupHandle,
        resources: VmResources,
    ) -> Result<CgroupHandle, WorkerError> {
        resources.validate().map_err(WorkerError::InvalidRequest)?;
        let cpu_period_us: u64 = DEFAULT_CPU_PERIOD_US;
        let cpu_quota_us = u64::from(resources.vcpus).saturating_mul(cpu_period_us);
        let memory_max_bytes = cgroup_memory_max_bytes(resources.memory_mib);
        let updated = CgroupHandle {
            path: handle.path.clone(),
            cpu_quota_us,
            cpu_period_us,
            memory_max_bytes,
            pids_max: handle.pids_max,
        };
        self.slices
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(updated.path.clone(), updated.clone());
        Ok(updated)
    }

    fn attach_pid(&self, handle: &CgroupHandle, pid: u32) -> Result<(), WorkerError> {
        self.attached_pids
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(handle.path.clone())
            .or_default()
            .push(pid);
        Ok(())
    }

    fn destroy(&self, handle: &CgroupHandle) -> Result<(), WorkerError> {
        self.slices
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&handle.path);
        self.synthetic_stats
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&handle.path);
        self.attached_pids
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&handle.path);
        Ok(())
    }

    fn memory_limit_mib(&self) -> Option<u32> {
        *self
            .memory_limit_mib
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn worker_memory_pressure(&self) -> crate::memory_budget::WorkerMemoryPressure {
        *self
            .worker_memory_pressure
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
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
    use super::{
        collect_descendant_pids, is_container_cgroup_ns_entry, mount_cgroup2, parse_cpu_stat,
        parse_io_stat, parse_psi_pressure, read_cgroup_v2_stats,
    };

    #[test]
    fn parses_cgroup_v2_cpu_io_and_psi_files() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("cpu.stat"),
            "usage_usec 950000\nuser_usec 800000\nsystem_usec 150000\nnr_periods 100\nnr_throttled 12\nthrottled_usec 42000\n",
        )
        .unwrap();
        std::fs::write(dir.path().join("memory.current"), "268435456\n").unwrap();
        std::fs::write(dir.path().join("pids.current"), "14\n").unwrap();
        std::fs::write(
            dir.path().join("io.stat"),
            "259:0 rbytes=4096 wbytes=8192 rios=1 wios=2 dbytes=0 dios=0\n259:1 rbytes=1024 wbytes=2048 rios=3 wios=4\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("cpu.pressure"),
            "some avg10=12.50 avg60=8.25 avg300=4.00 total=123456\nfull avg10=1.25 avg60=0.50 avg300=0.10 total=9876\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("memory.pressure"),
            "some avg10=0.40 avg60=0.20 avg300=0.05 total=500\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("io.pressure"),
            "some avg10=3.10 avg60=2.00 avg300=1.00 total=4000\nfull avg10=0.50 avg60=0.25 avg300=0.10 total=800\n",
        )
        .unwrap();

        let stats = read_cgroup_v2_stats(dir.path()).unwrap();
        assert_eq!(stats.cpu.usage_usec, 950_000);
        assert_eq!(stats.cpu.user_usec, 800_000);
        assert_eq!(stats.cpu.system_usec, 150_000);
        assert_eq!(stats.cpu.nr_periods, 100);
        assert_eq!(stats.cpu.nr_throttled, 12);
        assert_eq!(stats.cpu.throttled_usec, 42_000);
        assert_eq!(stats.memory_current_bytes, 268_435_456);
        assert_eq!(stats.pids_current, 14);
        assert_eq!(stats.io.rbytes, 5_120);
        assert_eq!(stats.io.wbytes, 10_240);
        assert_eq!(stats.io.rios, 4);
        assert_eq!(stats.io.wios, 6);
        assert!((stats.cpu_pressure.some.avg10 - 12.50).abs() < f64::EPSILON);
        assert_eq!(stats.cpu_pressure.full.total_usec, 9_876);
        assert!((stats.memory_pressure.some.avg10 - 0.40).abs() < f64::EPSILON);
        assert!((stats.io_pressure.some.avg10 - 3.10).abs() < f64::EPSILON);

        // Verify direct parsers handle malformed/partial lines safely.
        assert_eq!(parse_cpu_stat("usage_usec bad\n").usage_usec, 0);
        assert_eq!(parse_io_stat("259:0 rbytes=nope\n").rbytes, 0);
        assert_eq!(
            parse_psi_pressure("some avg10=NaN total=10\n").some.avg10,
            0.0
        );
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

    #[cfg(target_os = "linux")]
    #[test]
    fn pre_exec_cgroup_procs_attach_writes_child_pid_before_exec() {
        use std::os::fd::AsRawFd as _;
        use std::os::unix::process::CommandExt as _;
        use std::process::Command;

        let dir = tempfile::tempdir().unwrap();
        let procs_path = dir.path().join("cgroup.procs");
        std::fs::write(&procs_path, "").unwrap();

        let procs_file = super::open_cgroup_procs_for_pre_exec(dir.path())
            .unwrap()
            .expect("cgroup.procs should open");
        let raw_fd = procs_file.as_raw_fd();

        let mut cmd = Command::new("/bin/true");
        // SAFETY: `write_self_to_cgroup_procs_fd` and `close` are
        // async-signal-safe with no heap allocation.
        unsafe {
            cmd.pre_exec(move || {
                super::write_self_to_cgroup_procs_fd(raw_fd)?;
                let _ = libc::close(raw_fd);
                Ok(())
            });
        }
        let mut child = cmd.spawn().unwrap();
        let child_pid = child.id();
        drop(procs_file);
        let status = child.wait().unwrap();
        assert!(status.success());

        let written = std::fs::read_to_string(&procs_path).unwrap();
        assert_eq!(written, format!("{child_pid}\n"));
    }

    #[test]
    fn parse_proc_stat_ppid_handles_spaces_and_parens_in_comm() {
        assert_eq!(
            super::parse_proc_stat_ppid("2862 (sleep) S 2858 2858 1 0 -1"),
            Some(2858)
        );
        assert_eq!(
            super::parse_proc_stat_ppid("42 (weird (proc) name) R 100 100"),
            Some(100)
        );
        assert_eq!(super::parse_proc_stat_ppid("malformed"), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn collect_descendant_pids_finds_spawned_child() {
        use std::process::{Command, Stdio};

        let mut child = Command::new("/bin/sleep")
            .arg("5")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let child_pid = child.id();
        let descendants = collect_descendant_pids(std::process::id());
        let _ = child.kill();
        let _ = child.wait();
        assert!(
            descendants.contains(&child_pid),
            "expected child pid {child_pid} in descendants {descendants:?}"
        );
    }

    #[test]
    fn migrate_standby_into_vm_cgroup_moves_all_pids_and_verifies_target() {
        use std::cell::RefCell;
        use std::collections::HashSet;

        let standby_pids: RefCell<HashSet<u32>> =
            RefCell::new([1001, 1002, 1003].into_iter().collect());
        let target_pids: RefCell<HashSet<u32>> = RefCell::new(HashSet::new());

        super::migrate_standby_into_vm_cgroup_with(
            true,
            &[1001, 1002],
            &[1003],
            |is_target| {
                if is_target {
                    Ok(target_pids.borrow().clone())
                } else {
                    Ok(standby_pids.borrow().clone())
                }
            },
            |pid| {
                standby_pids.borrow_mut().remove(&pid);
                target_pids.borrow_mut().insert(pid);
                Ok(())
            },
            |pid| if pid == 1001 { vec![1004] } else { Vec::new() },
        )
        .expect("standby cgroup migration must succeed");

        assert!(standby_pids.borrow().is_empty());
        let target = target_pids.borrow();
        assert!(target.contains(&1001));
        assert!(target.contains(&1002));
        assert!(target.contains(&1003));
        assert!(target.contains(&1004));
    }

    #[test]
    fn migrate_standby_into_vm_cgroup_fails_closed_when_required_pid_missing() {
        use std::cell::RefCell;
        use std::collections::HashSet;

        let standby_pids: RefCell<HashSet<u32>> = RefCell::new([2001, 2002].into_iter().collect());
        let target_pids: RefCell<HashSet<u32>> = RefCell::new(HashSet::new());

        let err = super::migrate_standby_into_vm_cgroup_with(
            true,
            &[2001, 2002],
            &[],
            |is_target| {
                if is_target {
                    Ok(target_pids.borrow().clone())
                } else {
                    Ok(standby_pids.borrow().clone())
                }
            },
            |pid| {
                standby_pids.borrow_mut().remove(&pid);
                if pid == 2001 {
                    target_pids.borrow_mut().insert(pid);
                }
                Ok(())
            },
            |_| Vec::new(),
        )
        .expect_err("missing required VMM pid in target cgroup.procs must fail closed");
        assert!(err.to_string().contains("2002"), "unexpected error: {err}");
    }

    #[test]
    fn migrate_standby_into_vm_cgroup_fails_closed_when_standby_not_emptied() {
        use std::cell::RefCell;
        use std::collections::HashSet;

        let standby_pids: RefCell<HashSet<u32>> = RefCell::new([3001].into_iter().collect());
        let target_pids: RefCell<HashSet<u32>> = RefCell::new(HashSet::new());

        let err = super::migrate_standby_into_vm_cgroup_with(
            true,
            &[3001],
            &[],
            |is_target| {
                if is_target {
                    Ok(target_pids.borrow().clone())
                } else {
                    Ok(standby_pids.borrow().clone())
                }
            },
            |pid| {
                target_pids.borrow_mut().insert(pid);
                Ok(())
            },
            |_| Vec::new(),
        )
        .expect_err("non-empty standby cgroup after migration must fail closed");
        assert!(
            err.to_string().contains("still contains processes"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn migrate_standby_into_vm_cgroup_fails_closed_on_live_cgroup_dir_missing_procs() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("cgroup.controllers"), "cpu memory pids\n").unwrap();
        let err = super::migrate_standby_into_vm_cgroup(None, dir.path(), &[1234], &[])
            .expect_err("cgroup v2 dir without cgroup.procs must fail closed");
        assert!(err.to_string().contains("missing cgroup.procs"));
    }

    #[test]
    fn linux_cgroup_remove_empty_removes_dir_without_touching_cgroup_kill() {
        use super::CgroupManager as _;

        let dir = tempfile::tempdir().unwrap();
        let leaf = dir.path().join("vm-warm-standby-0");
        std::fs::create_dir(&leaf).unwrap();
        let mgr = super::LinuxCgroupV2Manager::new(dir.path().to_path_buf());
        let handle = super::CgroupHandle {
            path: leaf.clone(),
            cpu_quota_us: 100_000,
            cpu_period_us: 100_000,
            memory_max_bytes: 512 * 1024 * 1024,
            pids_max: super::DEFAULT_VMM_PIDS_MAX,
        };
        mgr.remove_empty(&handle).unwrap();
        assert!(!leaf.exists());
    }

    #[test]
    fn cgroup_io_weight_and_subtree_control_enable_plus_io() {
        use super::CgroupManager as _;

        assert_eq!(
            super::io_weight_for_resources(crate::types::VmResources {
                vcpus: 1,
                memory_mib: 1024,
                disk_gib: 10,
            }),
            100
        );
        assert_eq!(
            super::io_weight_for_resources(crate::types::VmResources {
                vcpus: 8,
                memory_mib: 8192,
                disk_gib: 20,
            }),
            800
        );
        let io_max = super::io_max_line_for_resources(
            "259:0",
            crate::types::VmResources {
                vcpus: 4,
                memory_mib: 4096,
                disk_gib: 20,
            },
        );
        assert!(io_max.starts_with("259:0 rbps="));
        assert!(io_max.contains("riops=6000 wiops=6000"));

        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("cgroup.controllers"),
            "cpu memory pids io\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("cgroup.subtree_control"),
            "cpu memory pids\n",
        )
        .unwrap();

        let mgr =
            super::LinuxCgroupV2Manager::new(dir.path().to_path_buf()).with_io_device("259:0");
        let handle = mgr
            .create(
                "io-test-1",
                crate::types::VmResources {
                    vcpus: 4,
                    memory_mib: 4096,
                    disk_gib: 20,
                },
            )
            .unwrap();

        let subtree = std::fs::read_to_string(dir.path().join("cgroup.subtree_control")).unwrap();
        assert!(
            subtree.contains("+io"),
            "expected +io in subtree_control, got {subtree:?}"
        );
        let weight = std::fs::read_to_string(handle.path.join("io.weight")).unwrap();
        assert_eq!(weight.trim(), "400");
        let max_written = std::fs::read_to_string(handle.path.join("io.max")).unwrap();
        assert_eq!(max_written, io_max);

        // Subsequent create uses the OnceLock-cached root without re-writing subtree_control.
        std::fs::write(
            dir.path().join("cgroup.subtree_control"),
            "cached-sentinel\n",
        )
        .unwrap();
        let _handle2 = mgr
            .create(
                "io-test-2",
                crate::types::VmResources {
                    vcpus: 2,
                    memory_mib: 2048,
                    disk_gib: 10,
                },
            )
            .unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.path().join("cgroup.subtree_control")).unwrap(),
            "cached-sentinel\n"
        );
    }

    #[tokio::test]
    async fn destroy_never_returns_ok_on_persistent_ebusy_and_waits_for_rmdir() {
        let dir = tempfile::tempdir().unwrap();
        let leaf = dir.path().join("vm-busy");
        std::fs::create_dir(&leaf).unwrap();

        // Persistent EBUSY must return Err even inside a Tokio runtime so
        // callers quarantine uid_slot instead of releasing it early.
        let mut attempts = 0usize;
        let err = super::destroy_cgroup_dir_with(&leaf, 4, std::time::Duration::ZERO, |_| {
            attempts += 1;
            Err(std::io::Error::from_raw_os_error(libc::EBUSY))
        })
        .expect_err("persistent EBUSY must fail closed");
        assert_eq!(attempts, 4);
        assert!(
            matches!(err, crate::error::WorkerError::Cgroup(_)),
            "unexpected error variant: {err}"
        );

        // Transient EBUSY followed by actual removal waits and returns Ok(()).
        let mut transient_attempts = 0usize;
        super::destroy_cgroup_dir_with(&leaf, 4, std::time::Duration::ZERO, |path| {
            transient_attempts += 1;
            if transient_attempts < 3 {
                Err(std::io::Error::from_raw_os_error(libc::EBUSY))
            } else {
                std::fs::remove_dir(path)
            }
        })
        .expect("transient EBUSY should succeed once rmdir completes");
        assert_eq!(transient_attempts, 3);
        assert!(!leaf.exists());
    }

    #[test]
    fn cgroup_memory_max_aligns_with_proportional_vmm_overhead() {
        use super::{CgroupManager as _, InMemoryCgroupManager, LinuxCgroupV2Manager};
        use crate::types::VmResources;

        // 32 GiB VM: 32_768 + (32 + 32_768 / 128) = 32_768 + 288 = 33_056 MiB.
        let res_32g = VmResources {
            vcpus: 8,
            memory_mib: 32_768,
            disk_gib: 40,
        };
        let expected_32g = 33_056_u64 * 1024 * 1024;
        assert_eq!(super::cgroup_memory_max_bytes(32_768), expected_32g);
        assert_eq!(
            super::cgroup_memory_max_bytes(16_384),
            (16_384_u64 + 160) * 1024 * 1024
        );

        let dir = tempfile::tempdir().unwrap();
        let linux_mgr = LinuxCgroupV2Manager::new(dir.path().to_path_buf());
        let handle = linux_mgr.create("vm-32g", res_32g).unwrap();
        assert_eq!(handle.memory_max_bytes, expected_32g);
        handle.verify_bounds(res_32g).unwrap();
        super::validate_cgroup_v2_limits(&handle.path, res_32g).unwrap();

        // Legacy hardcoded 128 MiB overhead must be rejected for 32 GiB VMs.
        let legacy_mem = (32_768_u64 + super::VMM_MEMORY_OVERHEAD_MIB) * 1024 * 1024;
        std::fs::write(handle.path.join("memory.max"), format!("{legacy_mem}\n")).unwrap();
        assert!(
            super::validate_cgroup_v2_limits(&handle.path, res_32g).is_err(),
            "legacy 128 MiB cap must fail validation against 288 MiB proportional overhead"
        );

        // In-memory manager matches on both create and update.
        let mem_mgr = InMemoryCgroupManager::default();
        let h_inmem = mem_mgr.create("vm-inmem", res_32g).unwrap();
        assert_eq!(h_inmem.memory_max_bytes, expected_32g);
        let res_16g = VmResources {
            vcpus: 4,
            memory_mib: 16_384,
            disk_gib: 40,
        };
        let h_updated = mem_mgr.update(&h_inmem, res_16g).unwrap();
        assert_eq!(h_updated.memory_max_bytes, (16_384_u64 + 160) * 1024 * 1024);
    }

    #[test]
    fn cgroup_memory_high_exceeds_guest_ram_and_stays_below_memory_max() {
        for memory_mib in [512_u32, 1_024, 2_048, 4_096, 8_192, 16_384, 32_768] {
            let guest_bytes = u64::from(memory_mib) * 1024 * 1024;
            let max_bytes = super::cgroup_memory_max_bytes(memory_mib);
            let high_bytes = super::cgroup_memory_high_bytes(memory_mib);
            assert!(
                high_bytes > guest_bytes,
                "memory.high ({high_bytes}) must exceed guest RAM ({guest_bytes}) for {memory_mib} MiB so full-RAM copy restores never throttle"
            );
            assert!(
                high_bytes < max_bytes,
                "memory.high ({high_bytes}) must stay below memory.max ({max_bytes}) for {memory_mib} MiB"
            );
            assert_eq!(high_bytes % 4096, 0, "memory.high must be 4 KiB aligned");

            let limits = codewire_metal_holder::protocol::CgroupLimits {
                cpu_quota_us: 2 * super::DEFAULT_CPU_PERIOD_US,
                cpu_period_us: super::DEFAULT_CPU_PERIOD_US,
                memory_max_bytes: max_bytes,
                memory_high_bytes: Some(high_bytes),
                pids_max: super::DEFAULT_VMM_PIDS_MAX,
                io_weight: None,
            };
            limits
                .validate()
                .expect("holder CgroupLimits must validate");
            assert_eq!(limits.effective_memory_high_bytes(), high_bytes);
        }
    }

    #[test]
    fn container_ns_cgroup_root_derives_from_state_root() {
        let mgr = super::LinuxCgroupV2Manager::new(std::path::PathBuf::from(
            "/sys/fs/cgroup/cw-metal-worker.slice",
        ))
        .with_state_root(std::path::PathBuf::from("/var/mnt/cw-metal-worker"));
        assert_eq!(
            mgr.container_ns_cgroup_root(),
            std::path::PathBuf::from("/var/mnt/cw-metal-worker/cgroup")
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn holder_backed_claimed_standby_cgroup_updates_delegate_to_holder_rpc() {
        use std::sync::Arc;
        use std::thread;

        use codewire_metal_holder::peer_auth::PeerAuthPolicy;
        use codewire_metal_holder::protocol::{CgroupLimits, ProcessSpec, SpawnVmRequest, VmRole};
        use codewire_metal_holder::server::linux::{HolderConfig, HolderServer};

        use super::{CgroupHandle, CgroupManager as _, LinuxCgroupV2Manager};
        use crate::holder_client::HolderBridge;
        use crate::types::VmResources;

        let dir = tempfile::tempdir().unwrap();
        let holder_cgroup_root = dir.path().join("holder-cgroup");
        let worker_cgroup_root = dir.path().join("worker-cgroup");
        std::fs::create_dir_all(&holder_cgroup_root).unwrap();
        std::fs::create_dir_all(&worker_cgroup_root).unwrap();

        let socket_path = dir.path().join("holder.sock");
        // SAFETY: `geteuid` has no preconditions and cannot fail on Linux.
        let uid = unsafe { libc::geteuid() };
        let mut server = HolderServer::bind(HolderConfig {
            socket_path: socket_path.clone(),
            cgroup_root: Some(holder_cgroup_root.clone()),
            peer_auth: PeerAuthPolicy::for_uid(uid),
        })
        .expect("bind HolderServer");
        let shutdown = server.shutdown_handle().expect("shutdown handle");
        let server_thread = thread::spawn(move || {
            let _ = server.run();
        });

        let bridge = Arc::new(HolderBridge::connect(socket_path).expect("connect HolderBridge"));
        let standby_holder_vm_id = "standby-86ae713642ec4440bc19f4eb808115b4";
        let initial_res = VmResources {
            vcpus: 1,
            memory_mib: 1024,
            disk_gib: 20,
        };
        let spawned = bridge
            .spawn_vm(SpawnVmRequest {
                vm_id: standby_holder_vm_id.to_owned(),
                role: VmRole::Standby,
                supervisor: ProcessSpec {
                    program: std::path::PathBuf::from("/bin/sleep"),
                    args: vec!["30".to_owned()],
                    env: Vec::new(),
                    working_dir: dir.path().to_path_buf(),
                    uid: None,
                    gid: None,
                },
                launcher: None,
                cgroup_limits: Some(CgroupLimits {
                    cpu_quota_us: super::DEFAULT_CPU_PERIOD_US,
                    cpu_period_us: super::DEFAULT_CPU_PERIOD_US,
                    memory_max_bytes: super::cgroup_memory_max_bytes(initial_res.memory_mib),
                    memory_high_bytes: Some(super::cgroup_memory_high_bytes(
                        initial_res.memory_mib,
                    )),
                    pids_max: super::DEFAULT_VMM_PIDS_MAX,
                    io_weight: None,
                }),
                direct_udp_port: None,
                vsock_api_socket_path: None,
                capture_stdio: false,
                pipe_stdin: false,
                launcher_fd_env_var: None,
                launcher_isolate_netns: false,
                runtime_artifact_sha256: None,
                image_disk_build_id: None,
            })
            .expect("spawn standby in holder");
        let real_holder_cg_dir = spawned
            .cgroup_path
            .expect("holder must create per-standby cgroup");
        assert!(real_holder_cg_dir.starts_with(&holder_cgroup_root));

        // Simulate split-Pod worker view where the holder's cgroup path does NOT
        // exist on the worker Pod's filesystem at all.
        let unmounted_holder_path = dir
            .path()
            .join("not-in-worker-pod")
            .join("cgroup")
            .join(format!("vm-{standby_holder_vm_id}"));
        assert!(
            !unmounted_holder_path.exists(),
            "test precondition: holder cgroup path must not exist in worker namespace"
        );
        let adopted_handle = CgroupHandle {
            path: unmounted_holder_path.clone(),
            cpu_quota_us: super::DEFAULT_CPU_PERIOD_US,
            cpu_period_us: super::DEFAULT_CPU_PERIOD_US,
            memory_max_bytes: super::cgroup_memory_max_bytes(initial_res.memory_mib),
            pids_max: super::DEFAULT_VMM_PIDS_MAX,
        };

        let mgr = LinuxCgroupV2Manager::new(worker_cgroup_root).with_holder(Arc::clone(&bridge));
        let resized_res = VmResources {
            vcpus: 4,
            memory_mib: 4096,
            disk_gib: 20,
        };
        let updated = mgr
            .update(&adopted_handle, resized_res)
            .expect("resize cgroup update must delegate to holder RPC");
        assert_eq!(updated.path, unmounted_holder_path);
        assert_eq!(updated.cpu_quota_us, 4 * super::DEFAULT_CPU_PERIOD_US);
        assert_eq!(
            updated.memory_max_bytes,
            super::cgroup_memory_max_bytes(resized_res.memory_mib)
        );
        assert!(
            !unmounted_holder_path.exists(),
            "worker must never write directly to local cgroupfs in holder mode"
        );

        let expected_mem_max = super::cgroup_memory_max_bytes(resized_res.memory_mib);
        let expected_mem_high = super::cgroup_memory_high_bytes(resized_res.memory_mib);
        assert_eq!(
            std::fs::read_to_string(real_holder_cg_dir.join("cpu.max")).unwrap(),
            format!(
                "{} {}\n",
                4 * super::DEFAULT_CPU_PERIOD_US,
                super::DEFAULT_CPU_PERIOD_US
            )
        );
        assert_eq!(
            std::fs::read_to_string(real_holder_cg_dir.join("memory.max")).unwrap(),
            format!("{expected_mem_max}\n")
        );
        assert_eq!(
            std::fs::read_to_string(real_holder_cg_dir.join("memory.high")).unwrap(),
            format!("{expected_mem_high}\n")
        );

        // set_cpu_weight and update_cpu_max must also delegate to holder RPC
        // without clobbering memory.high or touching local cgroupfs.
        mgr.set_cpu_weight(&updated, 200)
            .expect("set_cpu_weight must delegate to holder RPC");
        assert_eq!(
            std::fs::read_to_string(real_holder_cg_dir.join("cpu.weight")).unwrap(),
            "200\n"
        );
        mgr.update_cpu_max(&updated, 50_000, super::DEFAULT_CPU_PERIOD_US)
            .expect("update_cpu_max must delegate to holder RPC");
        assert_eq!(
            std::fs::read_to_string(real_holder_cg_dir.join("cpu.max")).unwrap(),
            format!("50000 {}\n", super::DEFAULT_CPU_PERIOD_US)
        );
        assert_eq!(
            std::fs::read_to_string(real_holder_cg_dir.join("memory.high")).unwrap(),
            format!("{expected_mem_high}\n")
        );
        assert!(!unmounted_holder_path.exists());

        bridge
            .teardown_vm(standby_holder_vm_id, Some(1_000))
            .expect("teardown standby");
        let _ = shutdown.trigger();
        let _ = server_thread.join();
    }
}
