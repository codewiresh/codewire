//! Host/Pod cgroup memory ceiling, worker base headroom, per-VM VMM overhead,
//! and warm-pool memory accounting for `cw-metal-worker` (#8109).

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
/// nominal RAM (`memory_mib`) for both active tenant VMs and warm-pool standby
/// VMs, matching `cgroup::VMM_MEMORY_OVERHEAD_MIB`.
pub const PER_VM_MEMORY_OVERHEAD_MIB: u32 = 128;

const _: () = assert!(VMM_MEMORY_OVERHEAD_MIB == 128);

/// Total memory footprint (MiB) reserved for a single VM of `guest_memory_mib`,
/// including its VMM/supervisor overhead.
pub const fn vm_memory_footprint_mib(guest_memory_mib: u32, per_vm_overhead_mib: u32) -> u32 {
    guest_memory_mib.saturating_add(per_vm_overhead_mib)
}

/// Total memory footprint (MiB) reserved by all ready warm-pool standby slots
/// reported in `hints`, including per-VM VMM overhead for every standby VM.
pub fn warm_pool_hints_memory_mib(hints: &[WarmPoolSlotHint], per_vm_overhead_mib: u32) -> u32 {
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

/// Read `<dir>/memory.max` and parse a finite MiB ceiling if present.
pub fn read_cgroup_dir_memory_limit_mib(dir: &Path) -> Option<u32> {
    let raw = fs::read_to_string(dir.join("memory.max")).ok()?;
    parse_cgroup_memory_max_mib(&raw)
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

/// Shared read-only view of `MetalVmManager`'s memory ceiling and active VM
/// reservations, used by `HostedGuestVmmBackend`'s warm-pool refill loop so
/// background standby boots never overcommit the worker's cgroup memory cap.
#[derive(Clone, Debug)]
pub struct WorkerMemoryBudget {
    effective_total_memory_mib: u32,
    worker_memory_headroom_mib: u32,
    per_vm_memory_overhead_mib: u32,
    active_vm_memory_mib: Arc<AtomicU32>,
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
            active_vm_memory_mib,
        }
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

    /// Remaining memory (MiB) after subtracting worker base headroom, active
    /// tenant VMs, and currently resident/booting warm-pool standbys.
    pub fn available_memory_mib(&self, warm_pool_memory_mib: u32) -> u32 {
        let active = self.active_vm_memory_mib.load(Ordering::Acquire);
        let used = self
            .worker_memory_headroom_mib
            .saturating_add(active)
            .saturating_add(warm_pool_memory_mib);
        self.effective_total_memory_mib.saturating_sub(used)
    }

    /// Returns `true` when an additional VM of `guest_memory_mib` (plus per-VM
    /// VMM overhead) fits within the worker's effective memory ceiling.
    pub fn can_admit(&self, guest_memory_mib: u32, warm_pool_memory_mib: u32) -> bool {
        let required = vm_memory_footprint_mib(guest_memory_mib, self.per_vm_memory_overhead_mib);
        self.available_memory_mib(warm_pool_memory_mib) >= required
    }

    /// Returns `true` when an additional warm-pool standby of `guest_memory_mib`
    /// fits within BOTH the worker's effective memory ceiling (accounting for
    /// active tenant VMs) AND the per-node [`WarmPoolMemoryCap`].
    pub fn can_admit_warm_standby(
        &self,
        guest_memory_mib: u32,
        warm_pool_memory_mib: u32,
        cap: WarmPoolMemoryCap,
    ) -> bool {
        let required = vm_memory_footprint_mib(guest_memory_mib, self.per_vm_memory_overhead_mib);
        let next_warm = warm_pool_memory_mib.saturating_add(required);
        let effective_cap = cap.effective_cap_mib(
            self.effective_total_memory_mib,
            self.worker_memory_headroom_mib,
        );
        next_warm <= effective_cap && self.available_memory_mib(warm_pool_memory_mib) >= required
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_cgroup_memory_max_handles_unbounded_and_finite_limits() {
        assert_eq!(parse_cgroup_memory_max_mib("max\n"), None);
        assert_eq!(parse_cgroup_memory_max_mib(""), None);
        assert_eq!(parse_cgroup_memory_max_mib("not-a-number"), None);
        // 16 GiB in bytes
        assert_eq!(
            parse_cgroup_memory_max_mib("17179869184\n"),
            Some(16 * 1024)
        );
        // Sub-MiB remainder floors down so we never over-report ceiling.
        assert_eq!(
            parse_cgroup_memory_max_mib(&(1024 * 1024 + 524_288).to_string()),
            Some(1)
        );
    }

    #[test]
    fn effective_total_memory_clamps_to_cgroup_limit() {
        assert_eq!(effective_total_memory_mib(262_144, Some(16_384)), 16_384);
        assert_eq!(effective_total_memory_mib(8_192, Some(16_384)), 8_192);
        assert_eq!(effective_total_memory_mib(262_144, None), 262_144);
    }

    #[test]
    fn warm_pool_hints_sum_includes_per_vm_overhead() {
        let hints = vec![
            WarmPoolSlotHint {
                vcpus: 1,
                memory_mib: 1024,
                disk_gib: 20,
                image_ref: None,
                ready_count: 8,
            },
            WarmPoolSlotHint {
                vcpus: 2,
                memory_mib: 2048,
                disk_gib: 20,
                image_ref: Some("ubuntu:24.04".into()),
                ready_count: 1,
            },
        ];
        // 8 * (1024 + 128) + 1 * (2048 + 128) = 9216 + 2176 = 11392 MiB
        assert_eq!(
            warm_pool_hints_memory_mib(&hints, PER_VM_MEMORY_OVERHEAD_MIB),
            11_392
        );
    }

    #[test]
    fn worker_memory_budget_rejects_12gib_vm_when_warm_pool_occupies_16gib_pod() {
        let active = Arc::new(AtomicU32::new(0));
        let budget = WorkerMemoryBudget::new(
            16_384,
            DEFAULT_WORKER_MEMORY_HEADROOM_MIB,
            PER_VM_MEMORY_OVERHEAD_MIB,
            Arc::clone(&active),
        );
        // 8 warm-pool VMs of 1024 MiB each + 128 MiB overhead = 9216 MiB.
        let warm_pool_mib = 8 * (1024 + PER_VM_MEMORY_OVERHEAD_MIB);
        // Available = 16384 - 512 - 9216 = 6656 MiB.
        assert_eq!(budget.available_memory_mib(warm_pool_mib), 6_656);
        assert!(!budget.can_admit(12 * 1024, warm_pool_mib));
        // A 4 GiB VM (4096 + 128 = 4224 MiB) still fits cleanly.
        assert!(budget.can_admit(4 * 1024, warm_pool_mib));
    }

    #[test]
    fn warm_pool_memory_cap_parses_bounds_and_enforces_multishape_ceiling() {
        assert_eq!(WarmPoolMemoryCap::parse_max_memory_mib("").unwrap(), None);
        assert_eq!(
            WarmPoolMemoryCap::parse_max_memory_mib("49152").unwrap(),
            Some(49_152)
        );
        assert!(WarmPoolMemoryCap::parse_max_memory_mib("0").is_err());
        assert!(WarmPoolMemoryCap::parse_max_memory_mib("256").is_err());
        assert!(WarmPoolMemoryCap::parse_max_memory_mib("bad").is_err());

        assert_eq!(
            WarmPoolMemoryCap::parse_max_memory_percent("").unwrap(),
            None
        );
        assert_eq!(
            WarmPoolMemoryCap::parse_max_memory_percent("50").unwrap(),
            Some(50)
        );
        assert!(WarmPoolMemoryCap::parse_max_memory_percent("0").is_err());
        assert!(WarmPoolMemoryCap::parse_max_memory_percent("81").is_err());

        // 64 GiB node with 512 MiB worker headroom -> 65,024 MiB allocatable.
        // 50% cap = 32,512 MiB; explicit 40,960 MiB -> stricter 32,512 MiB wins.
        let active = Arc::new(AtomicU32::new(0));
        let budget = WorkerMemoryBudget::new(
            65_536,
            DEFAULT_WORKER_MEMORY_HEADROOM_MIB,
            PER_VM_MEMORY_OVERHEAD_MIB,
            Arc::clone(&active),
        );
        let cap = WarmPoolMemoryCap {
            max_memory_mib: Some(40_960),
            max_memory_percent: Some(50),
        };
        assert_eq!(
            cap.effective_cap_mib(65_536, DEFAULT_WORKER_MEMORY_HEADROOM_MIB),
            32_512
        );

        // 1x 8c/16G (16512) + 1x 4c/8G (8320) + 1x 2c/8G (8320) = 33152 > 32512:
        // first two fit (24832 <= 32512), third exceeds cap, while 1c/1G (1152) still fits!
        let mut used_warm = 0_u32;
        assert!(budget.can_admit_warm_standby(16_384, used_warm, cap));
        used_warm += vm_memory_footprint_mib(16_384, PER_VM_MEMORY_OVERHEAD_MIB);
        assert!(budget.can_admit_warm_standby(8_192, used_warm, cap));
        used_warm += vm_memory_footprint_mib(8_192, PER_VM_MEMORY_OVERHEAD_MIB);
        assert!(!budget.can_admit_warm_standby(8_192, used_warm, cap));
        assert!(budget.can_admit_warm_standby(1_024, used_warm, cap));

        // Active tenant VMs also reduce available headroom below the warm-pool cap.
        active.store(40_000, Ordering::Release);
        assert!(!budget.can_admit_warm_standby(1_024, used_warm, cap));
    }
}
