//! Host/Pod cgroup memory ceiling, worker base headroom, per-VM VMM overhead,
//! CoW-aware idle warm-pool accounting, and fail-closed OOM guardrails for
//! `cw-metal-worker` (#8109).

use std::fmt;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use crate::cgroup::VMM_MEMORY_OVERHEAD_MIB;
use crate::types::WarmPoolSlotHint;

/// Default worker-level memory headroom (MiB) reserved for the `cw-metal-worker`
/// daemon, Tokio runtime, TLS/HTTP buffers, and kernel slab/page cache inside
/// the worker's cgroup ceiling.
pub const DEFAULT_WORKER_MEMORY_HEADROOM_MIB: u32 = 512;

/// Per-VM VMM and supervisor memory overhead (MiB) added on top of each guest's
/// nominal RAM (`memory_mib`) for active tenant VMs and on top of the CoW
/// working set for idle warm-pool standbys, matching `cgroup::VMM_MEMORY_OVERHEAD_MIB`.
pub const PER_VM_MEMORY_OVERHEAD_MIB: u32 = 128;

const _: () = assert!(VMM_MEMORY_OVERHEAD_MIB == 128);

/// Optional environment variable tuning the assumed per-slot CoW guest working
/// set (MiB) for idle warm-pool standbys (default `96`, valid range `64..=2048`).
pub const CW_METAL_WARM_POOL_IDLE_COW_MIB_ENV: &str = "CW_METAL_WARM_POOL_IDLE_COW_MIB";

/// Conservative default CoW guest working set (MiB) for an idle post-systemd
/// warm-pool standby VM (~50-100 MiB real CoW guest RSS; combined with
/// `PER_VM_MEMORY_OVERHEAD_MIB = 128`, each idle slot is accounted at 224 MiB).
pub const DEFAULT_WARM_STANDBY_COW_WORKING_SET_MIB: u32 = 96;

/// Minimum allowed configured CoW guest working set (MiB) so operators cannot
/// disable idle warm-pool memory accounting by setting it to zero.
pub const MIN_WARM_STANDBY_COW_WORKING_SET_MIB: u32 = 64;

/// Maximum allowed configured CoW guest working set (MiB).
pub const MAX_WARM_STANDBY_COW_WORKING_SET_MIB: u32 = 2_048;

/// Enclosing worker cgroup real RSS percentage (`memory.current / effective_total`)
/// at or above which background warm-pool standby refill pauses.
pub const WARM_POOL_REFILL_MAX_REAL_RSS_PERCENT: u8 = 80;

/// Enclosing worker cgroup real RSS percentage at or above which idle warm-pool
/// standbys are proactively evicted to preserve active-VM OOM headroom.
pub const WARM_POOL_EVICT_REAL_RSS_PERCENT: u8 = 85;

/// Enclosing worker cgroup memory PSI `some avg10` threshold in basis points
/// (`10.00% = 1000 bps`) at or above which warm-pool refill pauses.
pub const WARM_POOL_REFILL_MAX_PSI_SOME_AVG10_BPS: u32 = 1_000;

/// Enclosing worker cgroup memory PSI `some avg10` threshold in basis points
/// (`25.00% = 2500 bps`) at or above which idle warm-pool standbys are evicted.
pub const WARM_POOL_EVICT_PSI_SOME_AVG10_BPS: u32 = 2_500;

/// Total memory footprint (MiB) reserved for a single active VM of
/// `guest_memory_mib`, including its VMM/supervisor overhead (100% nominal).
pub const fn vm_memory_footprint_mib(guest_memory_mib: u32, per_vm_overhead_mib: u32) -> u32 {
    guest_memory_mib.saturating_add(per_vm_overhead_mib)
}

/// CoW-aware idle memory footprint (MiB) accounted for a single unclaimed
/// warm-pool standby VM: `min(guest_memory_mib, cow_working_set_mib) + per_vm_overhead_mib`.
pub const fn idle_warm_slot_footprint_mib(
    guest_memory_mib: u32,
    per_vm_overhead_mib: u32,
    cow_working_set_mib: u32,
) -> u32 {
    let guest_cow = if guest_memory_mib < cow_working_set_mib {
        guest_memory_mib
    } else {
        cow_working_set_mib
    };
    guest_cow.saturating_add(per_vm_overhead_mib)
}

/// Effective idle warm-pool slot footprint (MiB), taking the maximum of the
/// CoW floor and any live measured RSS so memory drift inside a long-lived
/// idle standby is never under-counted, capped at the VM's full nominal footprint.
pub const fn idle_warm_slot_effective_footprint_mib(
    guest_memory_mib: u32,
    per_vm_overhead_mib: u32,
    cow_working_set_mib: u32,
    measured_rss_mib: Option<u32>,
) -> u32 {
    let floor =
        idle_warm_slot_footprint_mib(guest_memory_mib, per_vm_overhead_mib, cow_working_set_mib);
    let max_nominal = vm_memory_footprint_mib(guest_memory_mib, per_vm_overhead_mib);
    let effective = match measured_rss_mib {
        Some(measured) if measured > floor => measured,
        _ => floor,
    };
    if effective > max_nominal {
        max_nominal
    } else {
        effective
    }
}

/// Parse an optional `CW_METAL_WARM_POOL_IDLE_COW_MIB` value, rejecting
/// out-of-range values fail-closed.
pub fn parse_warm_standby_cow_working_set_mib(raw: &str) -> Result<Option<u32>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let mib: u32 = trimmed
        .parse()
        .map_err(|err| format!("invalid warm-pool idle CoW MiB {trimmed:?}: {err}"))?;
    if !(MIN_WARM_STANDBY_COW_WORKING_SET_MIB..=MAX_WARM_STANDBY_COW_WORKING_SET_MIB).contains(&mib)
    {
        return Err(format!(
            "warm-pool idle CoW MiB {mib} must be in {MIN_WARM_STANDBY_COW_WORKING_SET_MIB}..={MAX_WARM_STANDBY_COW_WORKING_SET_MIB}"
        ));
    }
    Ok(Some(mib))
}

/// Total CoW-aware memory footprint (MiB) accounted for all ready warm-pool
/// standby slots reported in `hints`, using an explicit `cow_working_set_mib`.
pub fn warm_pool_hints_cow_memory_mib(
    hints: &[WarmPoolSlotHint],
    per_vm_overhead_mib: u32,
    cow_working_set_mib: u32,
) -> u32 {
    hints.iter().fold(0_u32, |acc, slot| {
        let per_vm =
            idle_warm_slot_footprint_mib(slot.memory_mib, per_vm_overhead_mib, cow_working_set_mib);
        acc.saturating_add(slot.ready_count.saturating_mul(per_vm))
    })
}

/// Total CoW-aware memory footprint (MiB) accounted for all ready warm-pool
/// standby slots reported in `hints`, using [`DEFAULT_WARM_STANDBY_COW_WORKING_SET_MIB`].
pub fn warm_pool_hints_memory_mib(hints: &[WarmPoolSlotHint], per_vm_overhead_mib: u32) -> u32 {
    warm_pool_hints_cow_memory_mib(
        hints,
        per_vm_overhead_mib,
        DEFAULT_WARM_STANDBY_COW_WORKING_SET_MIB,
    )
}

/// Total nominal guest RAM + VMM overhead (MiB) represented by all ready
/// warm-pool standby slots (for diagnostics and comparison against CoW RSS).
pub fn warm_pool_hints_nominal_memory_mib(
    hints: &[WarmPoolSlotHint],
    per_vm_overhead_mib: u32,
) -> u32 {
    hints.iter().fold(0_u32, |acc, slot| {
        let per_vm = vm_memory_footprint_mib(slot.memory_mib, per_vm_overhead_mib);
        acc.saturating_add(slot.ready_count.saturating_mul(per_vm))
    })
}

/// Effective node memory ceiling (MiB), clamped to the enclosing Pod/container
/// cgroup v2 `memory.max` ceiling when one is present.
pub const fn effective_total_memory_mib(
    configured_total_mib: u32,
    cgroup_limit_mib: Option<u32>,
) -> u32 {
    match cgroup_limit_mib {
        Some(limit) if limit < configured_total_mib => limit,
        _ => configured_total_mib,
    }
}

/// Parse a Linux cgroup v2 `memory.max` file payload (bytes or `"max"`) into a
/// finite floor-rounded MiB ceiling, returning `None` when unbounded or invalid.
pub fn parse_cgroup_memory_max_mib(raw: &str) -> Option<u32> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "max" {
        return None;
    }
    let bytes: u64 = trimmed.parse().ok()?;
    let mib = bytes / (1024 * 1024);
    Some(u32::try_from(mib).unwrap_or(u32::MAX))
}

/// Parse a Linux cgroup v2 `memory.current` file payload (bytes) into a
/// ceil-rounded MiB usage value so real host memory usage is never under-reported.
pub fn parse_cgroup_memory_current_mib(raw: &str) -> Option<u32> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let bytes: u64 = trimmed.parse().ok()?;
    let mib = bytes.div_ceil(1024 * 1024);
    Some(u32::try_from(mib).unwrap_or(u32::MAX))
}

/// Parse `some avg10=<pct>` from a Linux cgroup v2 `memory.pressure` file into
/// integer basis points (`0..=10_000`, where `10.00% = 1_000 bps`).
pub fn parse_cgroup_memory_psi_some_avg10_bps(raw: &str) -> Option<u32> {
    for line in raw.lines() {
        let mut parts = line.split_whitespace();
        if parts.next() != Some("some") {
            continue;
        }
        for token in parts {
            let Some(("avg10", value)) = token.split_once('=') else {
                continue;
            };
            let pct: f64 = value.parse().ok()?;
            if !pct.is_finite() || pct < 0.0 {
                return None;
            }
            let bps = (pct * 100.0).round().clamp(0.0, 10_000.0);
            // SAFETY-INVARIANT: `bps` is clamped to `0.0..=10_000.0`, which fits
            // losslessly in `u32`.
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            return Some(bps as u32);
        }
    }
    None
}

/// Snapshot of real kernel cgroup v2 memory usage and PSI pressure for the
/// enclosing worker cgroup.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WorkerMemoryPressure {
    pub memory_current_mib: Option<u32>,
    pub memory_psi_some_avg10_bps: Option<u32>,
}

/// Read `<dir>/memory.max` and parse a finite MiB ceiling if present.
pub fn read_cgroup_dir_memory_limit_mib(dir: &Path) -> Option<u32> {
    let raw = fs::read_to_string(dir.join("memory.max")).ok()?;
    parse_cgroup_memory_max_mib(&raw)
}

/// Read `<dir>/memory.current` and `<dir>/memory.pressure` if present.
pub fn read_cgroup_dir_memory_pressure(dir: &Path) -> WorkerMemoryPressure {
    let memory_current_mib = fs::read_to_string(dir.join("memory.current"))
        .ok()
        .and_then(|raw| parse_cgroup_memory_current_mib(&raw));
    let memory_psi_some_avg10_bps = fs::read_to_string(dir.join("memory.pressure"))
        .ok()
        .and_then(|raw| parse_cgroup_memory_psi_some_avg10_bps(&raw));
    WorkerMemoryPressure {
        memory_current_mib,
        memory_psi_some_avg10_bps,
    }
}

/// Closed set of warm-pool refill/eviction actions derived from live host
/// memory pressure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WarmPoolPressureAction {
    AllowRefill,
    PauseRefill,
    EvictIdle,
}

/// Maximum allowed percentage of node allocatable memory that warm-pool
/// standbys may occupy when `CW_METAL_WARM_POOL_MAX_MEMORY_PERCENT` is set.
pub const MAX_WARM_POOL_MEMORY_PERCENT: u8 = 80;

/// Per-node bounded memory cap for warm-pool standbys (#8109 L10).
///
/// When both `max_memory_mib` and `max_memory_percent` are configured, the
/// stricter (smaller) limit wins, and warm-pool standbys are additionally
/// always bounded by the worker's overall [`WorkerMemoryBudget`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WarmPoolMemoryCap {
    pub max_memory_mib: Option<u32>,
    pub max_memory_percent: Option<u8>,
}

impl WarmPoolMemoryCap {
    /// Parse an optional `CW_METAL_WARM_POOL_MAX_MEMORY_MIB` value (must be
    /// `>= 512` MiB when non-empty).
    pub fn parse_max_memory_mib(raw: &str) -> Result<Option<u32>, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        let mib: u32 = trimmed
            .parse()
            .map_err(|err| format!("invalid warm-pool max memory MiB {trimmed:?}: {err}"))?;
        if mib < 512 {
            return Err(format!(
                "warm-pool max memory MiB {mib} must be at least 512"
            ));
        }
        Ok(Some(mib))
    }

    /// Parse an optional `CW_METAL_WARM_POOL_MAX_MEMORY_PERCENT` value (must be
    /// within `1..=80` when non-empty).
    pub fn parse_max_memory_percent(raw: &str) -> Result<Option<u8>, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        let pct: u8 = trimmed
            .parse()
            .map_err(|err| format!("invalid warm-pool max memory percent {trimmed:?}: {err}"))?;
        if pct == 0 || pct > MAX_WARM_POOL_MEMORY_PERCENT {
            return Err(format!(
                "warm-pool max memory percent {pct} must be in 1..={MAX_WARM_POOL_MEMORY_PERCENT}"
            ));
        }
        Ok(Some(pct))
    }

    /// Resolve the effective warm-pool memory cap (MiB) for a node with
    /// `effective_total_memory_mib` and `worker_memory_headroom_mib`.
    pub const fn effective_cap_mib(
        &self,
        effective_total_memory_mib: u32,
        worker_memory_headroom_mib: u32,
    ) -> u32 {
        let allocatable = effective_total_memory_mib.saturating_sub(worker_memory_headroom_mib);
        let mut cap = allocatable;
        if let Some(mib) = self.max_memory_mib
            && mib < cap
        {
            cap = mib;
        }
        if let Some(pct) = self.max_memory_percent {
            let pct_mib = ((allocatable as u64) * (pct as u64)) / 100;
            let pct_mib = if pct_mib > u32::MAX as u64 {
                u32::MAX
            } else {
                pct_mib as u32
            };
            if pct_mib < cap {
                cap = pct_mib;
            }
        }
        cap
    }
}

type PressureReader = Arc<dyn Fn() -> WorkerMemoryPressure + Send + Sync>;

/// Shared read-only view of `MetalVmManager`'s memory ceiling, active VM
/// nominal reservations, CoW warm-pool working-set size, and live cgroup memory
/// pressure so background standby refills never overcommit the worker's cgroup
/// memory cap.
#[derive(Clone)]
pub struct WorkerMemoryBudget {
    effective_total_memory_mib: u32,
    worker_memory_headroom_mib: u32,
    per_vm_memory_overhead_mib: u32,
    cow_working_set_mib: u32,
    active_vm_memory_mib: Arc<AtomicU32>,
    pressure_reader: Option<PressureReader>,
}

impl fmt::Debug for WorkerMemoryBudget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkerMemoryBudget")
            .field(
                "effective_total_memory_mib",
                &self.effective_total_memory_mib,
            )
            .field(
                "worker_memory_headroom_mib",
                &self.worker_memory_headroom_mib,
            )
            .field(
                "per_vm_memory_overhead_mib",
                &self.per_vm_memory_overhead_mib,
            )
            .field("cow_working_set_mib", &self.cow_working_set_mib)
            .field(
                "active_vm_memory_mib",
                &self.active_vm_memory_mib.load(Ordering::Acquire),
            )
            .field("has_pressure_reader", &self.pressure_reader.is_some())
            .finish()
    }
}

impl WorkerMemoryBudget {
    pub fn new(
        effective_total_memory_mib: u32,
        worker_memory_headroom_mib: u32,
        per_vm_memory_overhead_mib: u32,
        active_vm_memory_mib: Arc<AtomicU32>,
    ) -> Self {
        Self {
            effective_total_memory_mib,
            worker_memory_headroom_mib,
            per_vm_memory_overhead_mib,
            cow_working_set_mib: DEFAULT_WARM_STANDBY_COW_WORKING_SET_MIB,
            active_vm_memory_mib,
            pressure_reader: None,
        }
    }

    pub fn with_cow_working_set_mib(mut self, cow_working_set_mib: u32) -> Self {
        self.cow_working_set_mib = cow_working_set_mib.clamp(
            MIN_WARM_STANDBY_COW_WORKING_SET_MIB,
            MAX_WARM_STANDBY_COW_WORKING_SET_MIB,
        );
        self
    }

    pub fn with_pressure_reader(mut self, reader: PressureReader) -> Self {
        self.pressure_reader = Some(reader);
        self
    }

    pub const fn effective_total_memory_mib(&self) -> u32 {
        self.effective_total_memory_mib
    }

    pub const fn worker_memory_headroom_mib(&self) -> u32 {
        self.worker_memory_headroom_mib
    }

    pub const fn per_vm_overhead_mib(&self) -> u32 {
        self.per_vm_memory_overhead_mib
    }

    pub const fn cow_working_set_mib(&self) -> u32 {
        self.cow_working_set_mib
    }

    /// Idle CoW-aware memory footprint (MiB, including VMM overhead) for a
    /// standby VM of `guest_memory_mib`.
    pub const fn idle_standby_footprint_mib(&self, guest_memory_mib: u32) -> u32 {
        idle_warm_slot_footprint_mib(
            guest_memory_mib,
            self.per_vm_memory_overhead_mib,
            self.cow_working_set_mib,
        )
    }

    /// Read live enclosing cgroup memory usage and PSI pressure when wired.
    pub fn memory_pressure(&self) -> WorkerMemoryPressure {
        self.pressure_reader
            .as_ref()
            .map_or_else(WorkerMemoryPressure::default, |reader| reader())
    }

    /// Classify enclosing worker memory pressure into a fail-closed warm-pool
    /// action (`AllowRefill`, `PauseRefill`, or `EvictIdle`).
    pub fn evaluate_warm_pool_pressure(
        &self,
        pressure: WorkerMemoryPressure,
    ) -> WarmPoolPressureAction {
        let total = u64::from(self.effective_total_memory_mib);
        let evict_rss = pressure.memory_current_mib.is_some_and(|current| {
            total == 0
                || u64::from(current).saturating_mul(100)
                    >= total.saturating_mul(u64::from(WARM_POOL_EVICT_REAL_RSS_PERCENT))
        });
        let evict_psi = pressure
            .memory_psi_some_avg10_bps
            .is_some_and(|bps| bps >= WARM_POOL_EVICT_PSI_SOME_AVG10_BPS);
        if evict_rss || evict_psi {
            return WarmPoolPressureAction::EvictIdle;
        }

        let pause_rss = pressure.memory_current_mib.is_some_and(|current| {
            u64::from(current).saturating_mul(100)
                >= total.saturating_mul(u64::from(WARM_POOL_REFILL_MAX_REAL_RSS_PERCENT))
        });
        let pause_psi = pressure
            .memory_psi_some_avg10_bps
            .is_some_and(|bps| bps >= WARM_POOL_REFILL_MAX_PSI_SOME_AVG10_BPS);
        if pause_rss || pause_psi {
            return WarmPoolPressureAction::PauseRefill;
        }

        WarmPoolPressureAction::AllowRefill
    }

    /// Fail-closed admission check on real kernel cgroup RSS: refuse new active
    /// VM placement when the enclosing cgroup has less than
    /// `worker_memory_headroom_mib` remaining below `effective_total_memory_mib`.
    pub fn real_rss_within_admission_bound(&self, pressure: WorkerMemoryPressure) -> bool {
        match pressure.memory_current_mib {
            Some(current_mib) => {
                current_mib.saturating_add(self.worker_memory_headroom_mib)
                    <= self.effective_total_memory_mib
            }
            None => true,
        }
    }

    /// Remaining memory (MiB) after subtracting worker base headroom, active
    /// tenant VMs (100% nominal), and currently resident/booting warm-pool
    /// standbys (CoW working set).
    pub fn available_memory_mib(&self, warm_pool_memory_mib: u32) -> u32 {
        let active = self.active_vm_memory_mib.load(Ordering::Acquire);
        let used = self
            .worker_memory_headroom_mib
            .saturating_add(active)
            .saturating_add(warm_pool_memory_mib);
        self.effective_total_memory_mib.saturating_sub(used)
    }

    /// Returns `true` when an additional active tenant VM of `guest_memory_mib`
    /// (at 100% nominal RAM + VMM overhead) fits within the worker's effective
    /// memory ceiling.
    pub fn can_admit(&self, guest_memory_mib: u32, warm_pool_memory_mib: u32) -> bool {
        let required = vm_memory_footprint_mib(guest_memory_mib, self.per_vm_memory_overhead_mib);
        self.available_memory_mib(warm_pool_memory_mib) >= required
    }

    /// Returns `true` when an additional idle warm-pool standby of
    /// `guest_memory_mib` fits within:
    /// 1. the node's allocatable ceiling at full nominal size (so we never
    ///    pre-boot an unclaimable standby larger than the node itself),
    /// 2. the per-node [`WarmPoolMemoryCap`] at its CoW idle footprint,
    /// 3. the worker's remaining [`Self::available_memory_mib`], and
    /// 4. the real kernel RSS / memory PSI OOM guardrail.
    pub fn can_admit_warm_standby(
        &self,
        guest_memory_mib: u32,
        warm_pool_memory_mib: u32,
        cap: WarmPoolMemoryCap,
    ) -> bool {
        if self.evaluate_warm_pool_pressure(self.memory_pressure())
            != WarmPoolPressureAction::AllowRefill
        {
            return false;
        }
        let allocatable = self
            .effective_total_memory_mib
            .saturating_sub(self.worker_memory_headroom_mib);
        let claim_nominal =
            vm_memory_footprint_mib(guest_memory_mib, self.per_vm_memory_overhead_mib);
        if claim_nominal > allocatable {
            return false;
        }
        let required_idle = self.idle_standby_footprint_mib(guest_memory_mib);
        let next_warm = warm_pool_memory_mib.saturating_add(required_idle);
        let effective_cap = cap.effective_cap_mib(
            self.effective_total_memory_mib,
            self.worker_memory_headroom_mib,
        );
        next_warm <= effective_cap
            && self.available_memory_mib(warm_pool_memory_mib) >= required_idle
    }
}

#[cfg(test)]
#[path = "memory_budget_tests.rs"]
mod tests;
