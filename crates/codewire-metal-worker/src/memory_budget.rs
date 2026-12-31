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

/// Base per-VM VMM and supervisor memory overhead (MiB) for proportional
/// scaling (`32 MiB + guest_memory_mib / 128`).
pub const VMM_OVERHEAD_BASE_MIB: u32 = 32;

/// Divisor applied to `guest_memory_mib` when scaling per-VM VMM overhead
/// proportionally (`32 MiB + guest_memory_mib / 128`).
pub const VMM_OVERHEAD_GUEST_DIVISOR: u32 = 128;

/// Legacy fixed per-VM VMM memory overhead (MiB) matching
/// `cgroup::VMM_MEMORY_OVERHEAD_MIB`.
pub const PER_VM_MEMORY_OVERHEAD_MIB: u32 = 128;

const _: () = assert!(VMM_MEMORY_OVERHEAD_MIB == 128);

/// Optional environment variable configuring fail-closed standard-VM memory
/// overcommit ratio (default `1.0`, valid range `1.0..=5.0`; strictly clamped
/// to `1.0` for AMD SEV-SNP confidential VMs).
pub const CW_METAL_MEMORY_OVERCOMMIT_RATIO_ENV: &str = "CW_METAL_MEMORY_OVERCOMMIT_RATIO";

/// Basis-point scale for [`MemoryOvercommitRatio`] (`10_000 = 1.00x`).
pub const MEMORY_OVERCOMMIT_RATIO_BPS_SCALE: u32 = 10_000;

/// Minimum valid memory overcommit ratio in basis points (`1.00x`).
pub const MIN_MEMORY_OVERCOMMIT_RATIO_BPS: u32 = 10_000;

/// Maximum valid memory overcommit ratio in basis points (`5.00x`).
pub const MAX_MEMORY_OVERCOMMIT_RATIO_BPS: u32 = 50_000;

/// Enclosing worker cgroup real RSS percentage (`memory.current / effective_total`)
/// at or above which closed-loop `virtio-balloon` reclaim begins inflating
/// eligible non-confidential VM balloons.
pub const BALLOON_RECLAIM_TRIGGER_RSS_PERCENT: u8 = 70;

/// Enclosing worker cgroup real RSS percentage below which the closed-loop
/// `virtio-balloon` reclaimer gradually deflates previously inflated balloons
/// back toward zero (5% hysteresis band below [`BALLOON_RECLAIM_TRIGGER_RSS_PERCENT`]).
pub const BALLOON_RECLAIM_RELEASE_RSS_PERCENT: u8 = 65;

/// Enclosing worker cgroup memory PSI `some avg10` threshold in basis points
/// (`5.00% = 500 bps`) at or above which closed-loop `virtio-balloon` reclaim
/// begins gently reclaiming slack ahead of the `10.00%` overcommit clamp.
pub const BALLOON_RECLAIM_TRIGGER_PSI_SOME_AVG10_BPS: u32 = 500;

/// Enclosing worker cgroup real RSS percentage (`memory.current / effective_total`)
/// at or above which memory overcommit admission fails closed to `1.0x`.
pub const OVERCOMMIT_MAX_REAL_RSS_PERCENT: u8 = 80;

/// Enclosing worker cgroup real RSS percentage (`memory.current / effective_total`)
/// at or above which new active VM placement and positive memory resize are
/// rejected so the scheduler spills over new VMs to peer nodes with headroom.
pub const MEMORY_SPILLOVER_ADMISSION_RSS_PERCENT: u8 = 82;

/// Enclosing worker cgroup memory PSI `some avg10` threshold in basis points
/// (`10.00% = 1000 bps`) at or above which memory overcommit admission fails
/// closed to `1.0x`.
pub const OVERCOMMIT_MAX_PSI_SOME_AVG10_BPS: u32 = 1_000;

/// Validated fail-closed memory overcommit ratio for standard (non-confidential)
/// VMs (`1.00x..=5.00x`, stored in basis points where `10_000 = 1.00x`).
///
/// AMD SEV-SNP confidential VMs pin 100% of encrypted guest RAM in hardware and
/// are unconditionally clamped to [`Self::ONE`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct MemoryOvercommitRatio {
    bps: u32,
}

impl Default for MemoryOvercommitRatio {
    fn default() -> Self {
        Self::ONE
    }
}

impl MemoryOvercommitRatio {
    /// Strict 1.00x (no overcommit).
    pub const ONE: Self = Self {
        bps: MIN_MEMORY_OVERCOMMIT_RATIO_BPS,
    };

    /// Parse `CW_METAL_MEMORY_OVERCOMMIT_RATIO` fail-closed. Empty/whitespace
    /// defaults to `1.0x`; values outside `1.0..=5.0` or non-finite inputs
    /// return `Err`.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(Self::ONE);
        }
        let val: f64 = trimmed
            .parse()
            .map_err(|err| format!("invalid memory overcommit ratio {trimmed:?}: {err}"))?;
        Self::from_f64(val)
    }

    /// Construct from an `f64` ratio, rejecting non-finite or out-of-range
    /// values fail-closed (`1.0..=5.0`).
    pub fn from_f64(val: f64) -> Result<Self, String> {
        if !val.is_finite() || !(1.0..=5.0).contains(&val) {
            return Err(format!(
                "memory overcommit ratio {val} must be finite and within 1.0..=5.0"
            ));
        }
        let scaled = (val * f64::from(MEMORY_OVERCOMMIT_RATIO_BPS_SCALE)).round();
        // SAFETY-INVARIANT: `val` is finite and in `1.0..=5.0`, so `scaled` is
        // in `10_000.0..=50_000.0`, which fits losslessly in `u32`.
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let bps = (scaled as u32).clamp(
            MIN_MEMORY_OVERCOMMIT_RATIO_BPS,
            MAX_MEMORY_OVERCOMMIT_RATIO_BPS,
        );
        Ok(Self { bps })
    }

    pub const fn as_bps(self) -> u32 {
        self.bps
    }

    pub fn as_f64(self) -> f64 {
        f64::from(self.bps) / f64::from(MEMORY_OVERCOMMIT_RATIO_BPS_SCALE)
    }

    pub const fn is_overcommitted(self) -> bool {
        self.bps > MIN_MEMORY_OVERCOMMIT_RATIO_BPS
    }

    /// Clamp strictly to `1.0x` for AMD SEV-SNP confidential VMs.
    pub const fn effective_for_confidential(self, is_confidential: bool) -> Self {
        if is_confidential { Self::ONE } else { self }
    }

    /// Scale a physical MiB budget by this ratio using saturating integer math.
    pub const fn scale_mib(self, base_mib: u32) -> u32 {
        let scaled = (base_mib as u64).saturating_mul(self.bps as u64)
            / (MEMORY_OVERCOMMIT_RATIO_BPS_SCALE as u64);
        if scaled > u32::MAX as u64 {
            u32::MAX
        } else {
            scaled as u32
        }
    }
}

/// Closed set of fail-closed gating verdicts when evaluating
/// [`MemoryOvercommitRatio`] against workload confidentiality and live cgroup
/// memory/PSI telemetry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OvercommitGateReason {
    /// Configured ratio is `1.0x` (overcommit disabled).
    Disabled,
    /// Overcommit is enabled and permitted by live cgroup RSS and PSI.
    Allowed,
    /// Clamped to `1.0x` because the workload is an AMD SEV-SNP confidential VM.
    ConfidentialClamped,
    /// Clamped to `1.0x` because live cgroup `memory.current` or `memory.pressure`
    /// is unavailable (fail-closed).
    TelemetryUnavailable,
    /// Clamped to `1.0x` because live cgroup RSS reached [`OVERCOMMIT_MAX_REAL_RSS_PERCENT`].
    RealRssPressure,
    /// Clamped to `1.0x` because live cgroup memory PSI reached [`OVERCOMMIT_MAX_PSI_SOME_AVG10_BPS`].
    PsiPressure,
}

impl OvercommitGateReason {
    /// Bounded Prometheus label value when overcommit was clamped to `1.0x`.
    pub const fn clamp_metric_label(self) -> Option<&'static str> {
        match self {
            Self::Disabled | Self::Allowed => None,
            Self::ConfidentialClamped => Some("confidential_sev_snp"),
            Self::TelemetryUnavailable => Some("telemetry_unavailable"),
            Self::RealRssPressure => Some("real_rss_pressure"),
            Self::PsiPressure => Some("psi_pressure"),
        }
    }
}

/// Proportional per-VM VMM/supervisor memory overhead (MiB) for a guest of
/// `guest_memory_mib`: `32 MiB + guest_memory_mib / 128`.
pub const fn proportional_vmm_overhead_mib(guest_memory_mib: u32) -> u32 {
    VMM_OVERHEAD_BASE_MIB.saturating_add(guest_memory_mib / VMM_OVERHEAD_GUEST_DIVISOR)
}

/// Total memory footprint (MiB) reserved for a single active VM of
/// `guest_memory_mib` using proportional VMM overhead
/// (`guest_memory_mib + proportional_vmm_overhead_mib(guest_memory_mib)`).
pub const fn vm_proportional_memory_footprint_mib(guest_memory_mib: u32) -> u32 {
    vm_memory_footprint_mib(
        guest_memory_mib,
        proportional_vmm_overhead_mib(guest_memory_mib),
    )
}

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
/// standby slots reported in `hints`, using proportional VMM overhead
/// (`32 MiB + guest_mib / 128`) and an explicit `cow_working_set_mib`.
pub fn warm_pool_hints_proportional_cow_memory_mib(
    hints: &[WarmPoolSlotHint],
    cow_working_set_mib: u32,
) -> u32 {
    hints.iter().fold(0_u32, |acc, slot| {
        let per_vm = idle_warm_slot_footprint_mib(
            slot.memory_mib,
            proportional_vmm_overhead_mib(slot.memory_mib),
            cow_working_set_mib,
        );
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

/// Parse `MemTotal:` from Linux `/proc/meminfo` into floor-rounded MiB.
pub fn parse_proc_meminfo_total_mib(raw: &str) -> Option<u32> {
    for line in raw.lines() {
        let Some(rest) = line.strip_prefix("MemTotal:") else {
            continue;
        };
        let kib_str = rest.split_whitespace().next()?;
        let kib: u64 = kib_str.parse().ok()?;
        let mib = kib / 1024;
        return Some(u32::try_from(mib).unwrap_or(u32::MAX));
    }
    None
}

/// Read `<path>` (typically `/proc/meminfo`) and parse `MemTotal` in MiB.
pub fn read_proc_meminfo_total_mib(path: &Path) -> Option<u32> {
    let raw = fs::read_to_string(path).ok()?;
    parse_proc_meminfo_total_mib(&raw)
}

/// Read `<dir>/memory.max` and parse a finite MiB ceiling if present.
pub fn read_cgroup_dir_memory_limit_mib(dir: &Path) -> Option<u32> {
    let raw = fs::read_to_string(dir.join("memory.max")).ok()?;
    parse_cgroup_memory_max_mib(&raw)
}

/// Read `<dir>/memory.current` and parse a ceil-rounded MiB usage value if present.
pub fn read_cgroup_dir_memory_current_mib(dir: &Path) -> Option<u32> {
    let raw = fs::read_to_string(dir.join("memory.current")).ok()?;
    parse_cgroup_memory_current_mib(&raw)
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
type LimitReader = Arc<dyn Fn() -> Option<u32> + Send + Sync>;

/// Shared read-only view of `MetalVmManager`'s memory ceiling, active VM
/// nominal reservations, CoW warm-pool working-set size, fail-closed overcommit
/// ratio, and live cgroup memory pressure so background standby refills and VM
/// admissions stay within live host/cgroup bounds.
#[derive(Clone)]
pub struct WorkerMemoryBudget {
    configured_total_memory_mib: u32,
    effective_total_memory_mib: Arc<AtomicU32>,
    worker_memory_headroom_mib: u32,
    per_vm_memory_overhead_mib: u32,
    cow_working_set_mib: u32,
    overcommit_ratio: MemoryOvercommitRatio,
    active_vm_memory_mib: Arc<AtomicU32>,
    limit_reader: Option<LimitReader>,
    pressure_reader: Option<PressureReader>,
    require_live_telemetry: bool,
}

impl fmt::Debug for WorkerMemoryBudget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkerMemoryBudget")
            .field(
                "configured_total_memory_mib",
                &self.configured_total_memory_mib,
            )
            .field(
                "effective_total_memory_mib",
                &self.effective_total_memory_mib.load(Ordering::Acquire),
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
            .field("overcommit_ratio", &self.overcommit_ratio)
            .field(
                "active_vm_memory_mib",
                &self.active_vm_memory_mib.load(Ordering::Acquire),
            )
            .field("has_limit_reader", &self.limit_reader.is_some())
            .field("has_pressure_reader", &self.pressure_reader.is_some())
            .field("require_live_telemetry", &self.require_live_telemetry)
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
            configured_total_memory_mib: effective_total_memory_mib,
            effective_total_memory_mib: Arc::new(AtomicU32::new(effective_total_memory_mib)),
            worker_memory_headroom_mib,
            per_vm_memory_overhead_mib,
            cow_working_set_mib: DEFAULT_WARM_STANDBY_COW_WORKING_SET_MIB,
            overcommit_ratio: MemoryOvercommitRatio::ONE,
            active_vm_memory_mib,
            limit_reader: None,
            pressure_reader: None,
            require_live_telemetry: false,
        }
    }

    /// Share the manager's live `AtomicU32` effective memory ceiling and its
    /// configured upper bound so dynamic refreshes propagate lock-free.
    pub fn with_shared_effective_total_memory_mib(
        mut self,
        shared: Arc<AtomicU32>,
        configured_total_memory_mib: u32,
    ) -> Self {
        self.configured_total_memory_mib = configured_total_memory_mib;
        self.effective_total_memory_mib = shared;
        self
    }

    pub fn with_limit_reader(mut self, reader: LimitReader) -> Self {
        self.limit_reader = Some(reader);
        self
    }

    pub fn with_cow_working_set_mib(mut self, cow_working_set_mib: u32) -> Self {
        self.cow_working_set_mib = cow_working_set_mib.clamp(
            MIN_WARM_STANDBY_COW_WORKING_SET_MIB,
            MAX_WARM_STANDBY_COW_WORKING_SET_MIB,
        );
        self
    }

    pub fn with_overcommit_ratio(mut self, overcommit_ratio: MemoryOvercommitRatio) -> Self {
        self.overcommit_ratio = overcommit_ratio;
        self
    }

    pub fn with_pressure_reader(mut self, reader: PressureReader) -> Self {
        self.pressure_reader = Some(reader);
        self
    }

    /// Require live cgroup memory telemetry for VM admission and warm-pool
    /// refills (enabled in split-pod holder mode so unreachable holder
    /// telemetry fails closed).
    pub fn with_require_live_telemetry(mut self, require: bool) -> Self {
        self.require_live_telemetry = require;
        self
    }

    pub fn effective_total_memory_mib(&self) -> u32 {
        self.effective_total_memory_mib.load(Ordering::Acquire)
    }

    /// Dynamically re-read enclosing cgroup `memory.max` / `/proc/meminfo`
    /// when a limit reader is wired and store the refreshed ceiling atomically.
    pub fn refresh_effective_total_memory_mib(&self) -> u32 {
        let Some(reader) = &self.limit_reader else {
            return self.effective_total_memory_mib.load(Ordering::Acquire);
        };
        let next = effective_total_memory_mib(self.configured_total_memory_mib, reader());
        self.effective_total_memory_mib
            .store(next, Ordering::Release);
        next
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

    pub const fn overcommit_ratio(&self) -> MemoryOvercommitRatio {
        self.overcommit_ratio
    }

    /// Idle CoW-aware memory footprint (MiB, including proportional VMM
    /// overhead) for a standby VM of `guest_memory_mib`.
    pub const fn idle_standby_footprint_mib(&self, guest_memory_mib: u32) -> u32 {
        idle_warm_slot_footprint_mib(
            guest_memory_mib,
            proportional_vmm_overhead_mib(guest_memory_mib),
            self.cow_working_set_mib,
        )
    }

    /// Read live enclosing cgroup memory usage and PSI pressure when wired.
    pub fn memory_pressure(&self) -> WorkerMemoryPressure {
        self.pressure_reader
            .as_ref()
            .map_or_else(WorkerMemoryPressure::default, |reader| reader())
    }

    /// Evaluate the effective fail-closed overcommit ratio for a VM admission.
    ///
    /// - Confidential AMD SEV-SNP VMs are unconditionally clamped to `1.0x`.
    /// - When `overcommit_ratio > 1.0`, missing live cgroup RSS or PSI
    ///   telemetry fails closed to `1.0x`.
    /// - Live cgroup RSS >= [`OVERCOMMIT_MAX_REAL_RSS_PERCENT`] or memory PSI
    ///   >= [`OVERCOMMIT_MAX_PSI_SOME_AVG10_BPS`] fails closed to `1.0x`.
    pub fn effective_overcommit_ratio(
        &self,
        is_confidential: bool,
        pressure: WorkerMemoryPressure,
    ) -> (MemoryOvercommitRatio, OvercommitGateReason) {
        if !self.overcommit_ratio.is_overcommitted() {
            return (MemoryOvercommitRatio::ONE, OvercommitGateReason::Disabled);
        }
        if is_confidential {
            return (
                MemoryOvercommitRatio::ONE,
                OvercommitGateReason::ConfidentialClamped,
            );
        }
        let (Some(current_mib), Some(psi_bps)) = (
            pressure.memory_current_mib,
            pressure.memory_psi_some_avg10_bps,
        ) else {
            return (
                MemoryOvercommitRatio::ONE,
                OvercommitGateReason::TelemetryUnavailable,
            );
        };
        let total = u64::from(self.effective_total_memory_mib());
        if total == 0
            || u64::from(current_mib).saturating_mul(100)
                >= total.saturating_mul(u64::from(OVERCOMMIT_MAX_REAL_RSS_PERCENT))
        {
            return (
                MemoryOvercommitRatio::ONE,
                OvercommitGateReason::RealRssPressure,
            );
        }
        if psi_bps >= OVERCOMMIT_MAX_PSI_SOME_AVG10_BPS {
            return (
                MemoryOvercommitRatio::ONE,
                OvercommitGateReason::PsiPressure,
            );
        }
        (self.overcommit_ratio, OvercommitGateReason::Allowed)
    }

    /// Classify enclosing worker memory pressure into a fail-closed warm-pool
    /// action (`AllowRefill`, `PauseRefill`, or `EvictIdle`).
    pub fn evaluate_warm_pool_pressure(
        &self,
        pressure: WorkerMemoryPressure,
    ) -> WarmPoolPressureAction {
        if self.require_live_telemetry && pressure.memory_current_mib.is_none() {
            return WarmPoolPressureAction::PauseRefill;
        }
        let total = u64::from(self.effective_total_memory_mib());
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

    /// Returns `true` when enclosing cgroup real RSS has reached or exceeded
    /// [`MEMORY_SPILLOVER_ADMISSION_RSS_PERCENT`] (82%), signaling that new
    /// active VM placements and positive memory resizes must spill over to
    /// peer nodes rather than pushing this host toward OOM.
    pub fn is_spillover_active(&self, pressure: WorkerMemoryPressure) -> bool {
        let total = u64::from(self.effective_total_memory_mib());
        pressure.memory_current_mib.is_some_and(|current_mib| {
            total == 0
                || u64::from(current_mib).saturating_mul(100)
                    >= total.saturating_mul(u64::from(MEMORY_SPILLOVER_ADMISSION_RSS_PERCENT))
        })
    }

    /// Fail-closed admission check on real kernel cgroup RSS: refuse new active
    /// VM placement when the enclosing cgroup has reached the spillover
    /// threshold ([`MEMORY_SPILLOVER_ADMISSION_RSS_PERCENT`]) or has less than
    /// `worker_memory_headroom_mib` remaining below `effective_total_memory_mib`.
    pub fn real_rss_within_admission_bound(&self, pressure: WorkerMemoryPressure) -> bool {
        if self.is_spillover_active(pressure) {
            return false;
        }
        let effective_total = self.effective_total_memory_mib();
        match pressure.memory_current_mib {
            Some(current_mib) => {
                current_mib.saturating_add(self.worker_memory_headroom_mib) <= effective_total
            }
            None => !self.require_live_telemetry,
        }
    }

    /// Remaining physical memory (MiB) after subtracting worker base headroom,
    /// active tenant VMs, and currently resident/booting warm-pool standbys.
    pub fn available_memory_mib(&self, warm_pool_memory_mib: u32) -> u32 {
        let effective_total = self.effective_total_memory_mib();
        let active = self.active_vm_memory_mib.load(Ordering::Acquire);
        let used = self
            .worker_memory_headroom_mib
            .saturating_add(active)
            .saturating_add(warm_pool_memory_mib);
        effective_total.saturating_sub(used)
    }

    /// Returns `true` when an additional active tenant VM of `guest_memory_mib`
    /// fits within the worker's effective memory ceiling (respecting
    /// proportional VMM overhead and fail-closed overcommit gating).
    pub fn can_admit(&self, guest_memory_mib: u32, warm_pool_memory_mib: u32) -> bool {
        self.can_admit_vm(guest_memory_mib, warm_pool_memory_mib, false)
    }

    /// Returns `true` when an additional active VM of `guest_memory_mib`
    /// (standard or SEV-SNP confidential) fits within the fail-closed memory
    /// budget, live cgroup RSS headroom, and overcommit policy.
    pub fn can_admit_vm(
        &self,
        guest_memory_mib: u32,
        warm_pool_memory_mib: u32,
        is_confidential: bool,
    ) -> bool {
        let effective_total = self.refresh_effective_total_memory_mib();
        let pressure = self.memory_pressure();
        if !self.real_rss_within_admission_bound(pressure) {
            return false;
        }
        let required = vm_proportional_memory_footprint_mib(guest_memory_mib);
        let physical_node_allocatable =
            effective_total.saturating_sub(self.worker_memory_headroom_mib);
        if required > physical_node_allocatable {
            return false;
        }
        let (effective_ratio, _) = self.effective_overcommit_ratio(is_confidential, pressure);
        let reserved_base = self
            .worker_memory_headroom_mib
            .saturating_add(warm_pool_memory_mib);
        let physical_for_active = effective_total.saturating_sub(reserved_base);
        let active_budget = effective_ratio.scale_mib(physical_for_active);
        let active = self.active_vm_memory_mib.load(Ordering::Acquire);
        active.saturating_add(required) <= active_budget
    }

    /// Returns `true` when an additional idle warm-pool standby of
    /// `guest_memory_mib` fits within:
    /// 1. the node's refreshed allocatable ceiling at full nominal size (so we
    ///    never pre-boot an unclaimable standby larger than the node itself),
    /// 2. the per-node [`WarmPoolMemoryCap`] at its CoW idle footprint,
    /// 3. the worker's remaining [`Self::available_memory_mib`], and
    /// 4. the real kernel RSS / memory PSI OOM guardrail.
    pub fn can_admit_warm_standby(
        &self,
        guest_memory_mib: u32,
        warm_pool_memory_mib: u32,
        cap: WarmPoolMemoryCap,
    ) -> bool {
        let effective_total = self.refresh_effective_total_memory_mib();
        if self.evaluate_warm_pool_pressure(self.memory_pressure())
            != WarmPoolPressureAction::AllowRefill
        {
            return false;
        }
        let allocatable = effective_total.saturating_sub(self.worker_memory_headroom_mib);
        let claim_nominal = vm_proportional_memory_footprint_mib(guest_memory_mib);
        if claim_nominal > allocatable {
            return false;
        }
        let required_idle = self.idle_standby_footprint_mib(guest_memory_mib);
        let next_warm = warm_pool_memory_mib.saturating_add(required_idle);
        let effective_cap = cap.effective_cap_mib(effective_total, self.worker_memory_headroom_mib);
        next_warm <= effective_cap
            && self.available_memory_mib(warm_pool_memory_mib) >= required_idle
    }
}

#[cfg(test)]
#[path = "memory_budget_tests.rs"]
mod tests;
