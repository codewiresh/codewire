//! Cgroup v2 resource and PSI counter wire types for `cw-metal-worker`.

use serde::{Deserialize, Serialize};

/// Fixed per-VM VMM and supervisor memory overhead (MiB) added to cgroup
/// `memory.max` limits.
pub const VMM_MEMORY_OVERHEAD_MIB: u64 = 128;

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
