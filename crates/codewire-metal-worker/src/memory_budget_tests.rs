use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use super::*;

#[test]
fn parse_cgroup_memory_max_handles_unbounded_and_finite_limits() {
    assert_eq!(parse_cgroup_memory_max_mib("max\n"), None);
    assert_eq!(parse_cgroup_memory_max_mib(""), None);
    assert_eq!(parse_cgroup_memory_max_mib("not-a-number"), None);
    assert_eq!(
        parse_cgroup_memory_max_mib("17179869184\n"),
        Some(16 * 1024)
    );
    // Sub-MiB remainder floors down so ceiling is never over-reported.
    assert_eq!(
        parse_cgroup_memory_max_mib(&(1024 * 1024 + 524_288).to_string()),
        Some(1)
    );
}

#[test]
fn parse_cgroup_memory_current_ceils_and_psi_parses_basis_points() {
    assert_eq!(parse_cgroup_memory_current_mib(""), None);
    assert_eq!(parse_cgroup_memory_current_mib("bad"), None);
    assert_eq!(parse_cgroup_memory_current_mib("0\n"), Some(0));
    // Sub-MiB remainder rounds up so real RSS is never under-reported.
    assert_eq!(
        parse_cgroup_memory_current_mib(&(1024 * 1024 + 1).to_string()),
        Some(2)
    );
    assert_eq!(
        parse_cgroup_memory_psi_some_avg10_bps(
            "some avg10=12.34 avg60=5.00 avg300=1.00 total=99\nfull avg10=1.20 avg60=0.00 avg300=0.00 total=5\n"
        ),
        Some(1_234)
    );
    assert_eq!(
        parse_cgroup_memory_psi_some_avg10_bps("some avg10=0.00 avg60=0.00 avg300=0.00 total=0\n"),
        Some(0)
    );
    assert_eq!(parse_cgroup_memory_psi_some_avg10_bps("malformed"), None);
}

#[test]
fn effective_total_memory_clamps_to_cgroup_limit() {
    assert_eq!(effective_total_memory_mib(262_144, Some(16_384)), 16_384);
    assert_eq!(effective_total_memory_mib(8_192, Some(16_384)), 8_192);
    assert_eq!(effective_total_memory_mib(262_144, None), 262_144);
}

#[test]
fn idle_cow_working_set_parser_enforces_fail_closed_bounds() {
    assert_eq!(parse_warm_standby_cow_working_set_mib("").unwrap(), None);
    assert_eq!(
        parse_warm_standby_cow_working_set_mib("96").unwrap(),
        Some(96)
    );
    assert_eq!(
        parse_warm_standby_cow_working_set_mib("64").unwrap(),
        Some(64)
    );
    assert_eq!(
        parse_warm_standby_cow_working_set_mib("2048").unwrap(),
        Some(2048)
    );
    assert!(parse_warm_standby_cow_working_set_mib("0").is_err());
    assert!(parse_warm_standby_cow_working_set_mib("63").is_err());
    assert!(parse_warm_standby_cow_working_set_mib("2049").is_err());
    assert!(parse_warm_standby_cow_working_set_mib("nope").is_err());
}

#[test]
fn warm_pool_hints_sum_uses_cow_working_set_plus_vmm_overhead() {
    let hints = vec![
        WarmPoolSlotHint {
            vcpus: 1,
            memory_mib: 1024,
            disk_gib: 20,
            max_vcpus: None,
            max_memory_mib: None,
            image_ref: None,
            nested_kvm: false,
            ready_count: 8,
        },
        WarmPoolSlotHint {
            vcpus: 8,
            memory_mib: 16_384,
            disk_gib: 120,
            max_vcpus: None,
            max_memory_mib: None,
            image_ref: Some("ubuntu:24.04".into()),
            nested_kvm: false,
            ready_count: 1,
        },
    ];
    // 9 idle slots * (96 MiB CoW + 128 MiB VMM overhead = 224 MiB) = 2016 MiB
    assert_eq!(
        warm_pool_hints_memory_mib(&hints, PER_VM_MEMORY_OVERHEAD_MIB),
        9 * (DEFAULT_WARM_STANDBY_COW_WORKING_SET_MIB + PER_VM_MEMORY_OVERHEAD_MIB)
    );
    // Nominal sum remains exact for reporting: 8 * 1152 + 1 * 16512 = 25728 MiB
    assert_eq!(
        warm_pool_hints_nominal_memory_mib(&hints, PER_VM_MEMORY_OVERHEAD_MIB),
        25_728
    );
}

#[test]
fn idle_effective_footprint_floors_at_cow_and_scales_up_on_rss_creep() {
    // Normal idle 16 GiB slot (~70 MiB real RSS) floors at 96 + 128 = 224 MiB.
    assert_eq!(
        idle_warm_slot_effective_footprint_mib(16_384, 128, 96, Some(70)),
        224
    );
    // Drifted standby using 400 MiB real RSS is accounted at 400 MiB.
    assert_eq!(
        idle_warm_slot_effective_footprint_mib(16_384, 128, 96, Some(400)),
        400
    );
    // Never exceeds full nominal guest + overhead footprint.
    assert_eq!(
        idle_warm_slot_effective_footprint_mib(1_024, 128, 96, Some(2_000)),
        1_152
    );
}

#[test]
fn dev_64gib_and_prod_256gib_multishape_pools_fit_cow_budget_while_reserving_100pct_on_claim() {
    // 64 GiB Dev node with 16 GiB warm-pool cap (matches live Dev overlay):
    // 3x 1c/1G + 1x 2c/8G + 1x 4c/8G + 1x 8c/16G = 6 slots * 224 MiB = 1344 MiB
    // (previously 36,608 MiB nominal which failed to fit 8c/16G under 16 GiB cap).
    let active_dev = Arc::new(AtomicU32::new(0));
    let dev_budget = WorkerMemoryBudget::new(
        65_536,
        DEFAULT_WORKER_MEMORY_HEADROOM_MIB,
        PER_VM_MEMORY_OVERHEAD_MIB,
        Arc::clone(&active_dev),
    );
    let dev_cap = WarmPoolMemoryCap {
        max_memory_mib: Some(16_384),
        max_memory_percent: Some(75),
    };
    let mut dev_warm = 0_u32;
    for guest_mib in [1_024, 1_024, 1_024, 8_192, 8_192, 16_384] {
        assert!(dev_budget.can_admit_warm_standby(guest_mib, dev_warm, dev_cap));
        dev_warm += dev_budget.idle_standby_footprint_mib(guest_mib);
    }
    assert_eq!(dev_warm, 6 * 224);
    assert_eq!(
        dev_budget.available_memory_mib(dev_warm),
        65_536 - 512 - 1_344
    );

    // 256 GiB Prod node: 64 multi-shape idle slots take only 14,336 MiB (5.5%).
    let active_prod = Arc::new(AtomicU32::new(0));
    let prod_budget = WorkerMemoryBudget::new(
        262_144,
        DEFAULT_WORKER_MEMORY_HEADROOM_MIB,
        PER_VM_MEMORY_OVERHEAD_MIB,
        Arc::clone(&active_prod),
    );
    let prod_cap = WarmPoolMemoryCap {
        max_memory_mib: None,
        max_memory_percent: Some(10),
    };
    let mut prod_warm = 0_u32;
    for _ in 0..64 {
        assert!(prod_budget.can_admit_warm_standby(16_384, prod_warm, prod_cap));
        prod_warm += prod_budget.idle_standby_footprint_mib(16_384);
    }
    assert_eq!(prod_warm, 64 * 224);
    assert!(prod_budget.available_memory_mib(prod_warm) > 245_000);
}

#[test]
fn warm_standby_refill_rejects_unclaimable_shape_and_respects_pressure_guardrails() {
    let active = Arc::new(AtomicU32::new(0));
    let pressure = Arc::new(std::sync::Mutex::new(WorkerMemoryPressure::default()));
    let pressure_read = Arc::clone(&pressure);
    let budget = WorkerMemoryBudget::new(
        16_384,
        DEFAULT_WORKER_MEMORY_HEADROOM_MIB,
        PER_VM_MEMORY_OVERHEAD_MIB,
        Arc::clone(&active),
    )
    .with_pressure_reader(Arc::new(move || *pressure_read.lock().unwrap()));
    let cap = WarmPoolMemoryCap::default();

    // A 16 GiB guest (16,512 MiB nominal) can NEVER be claimed on a 16 GiB pod
    // (15,872 MiB allocatable) -> must refuse to pre-boot a dead standby.
    assert!(!budget.can_admit_warm_standby(16_384, 0, cap));
    // An 8 GiB guest (8,320 MiB nominal <= 15,872 MiB) is claimable and fits.
    assert!(budget.can_admit_warm_standby(8_192, 0, cap));

    // Real RSS at 80% pauses refill; at 85% triggers proactive eviction.
    *pressure.lock().unwrap() = WorkerMemoryPressure {
        memory_current_mib: Some(13_108), // >= 80% of 16,384 (13,107.2)
        memory_psi_some_avg10_bps: Some(0),
    };
    assert_eq!(
        budget.evaluate_warm_pool_pressure(budget.memory_pressure()),
        WarmPoolPressureAction::PauseRefill
    );
    assert!(!budget.can_admit_warm_standby(1_024, 0, cap));
    assert!(budget.real_rss_within_admission_bound(budget.memory_pressure()));

    *pressure.lock().unwrap() = WorkerMemoryPressure {
        memory_current_mib: Some(13_927), // >= 85% of 16,384
        memory_psi_some_avg10_bps: Some(0),
    };
    assert_eq!(
        budget.evaluate_warm_pool_pressure(budget.memory_pressure()),
        WarmPoolPressureAction::EvictIdle
    );

    // Real RSS within worker_headroom (512 MiB) of ceiling fails admission closed.
    *pressure.lock().unwrap() = WorkerMemoryPressure {
        memory_current_mib: Some(15_873), // 15,873 + 512 > 16,384
        memory_psi_some_avg10_bps: Some(0),
    };
    assert!(!budget.real_rss_within_admission_bound(budget.memory_pressure()));

    // High PSI pauses (>= 1000 bps) and evicts (>= 2500 bps) even at low RSS.
    *pressure.lock().unwrap() = WorkerMemoryPressure {
        memory_current_mib: Some(2_048),
        memory_psi_some_avg10_bps: Some(1_000),
    };
    assert_eq!(
        budget.evaluate_warm_pool_pressure(budget.memory_pressure()),
        WarmPoolPressureAction::PauseRefill
    );
    assert!(!budget.can_admit_warm_standby(1_024, 0, cap));

    *pressure.lock().unwrap() = WorkerMemoryPressure {
        memory_current_mib: Some(2_048),
        memory_psi_some_avg10_bps: Some(2_500),
    };
    assert_eq!(
        budget.evaluate_warm_pool_pressure(budget.memory_pressure()),
        WarmPoolPressureAction::EvictIdle
    );
}

#[test]
fn warm_pool_memory_cap_parses_bounds_and_enforces_cow_ceiling() {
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

    let active = Arc::new(AtomicU32::new(0));
    let budget = WorkerMemoryBudget::new(
        65_536,
        DEFAULT_WORKER_MEMORY_HEADROOM_MIB,
        PER_VM_MEMORY_OVERHEAD_MIB,
        Arc::clone(&active),
    );
    // Explicit 512 MiB cap fits 2 idle slots (448 MiB) and rejects the 3rd (672 MiB).
    let tight_cap = WarmPoolMemoryCap {
        max_memory_mib: Some(512),
        max_memory_percent: Some(50),
    };
    assert_eq!(
        tight_cap.effective_cap_mib(65_536, DEFAULT_WORKER_MEMORY_HEADROOM_MIB),
        512
    );
    let mut used_warm = 0_u32;
    assert!(budget.can_admit_warm_standby(16_384, used_warm, tight_cap));
    used_warm += budget.idle_standby_footprint_mib(16_384);
    assert!(budget.can_admit_warm_standby(8_192, used_warm, tight_cap));
    used_warm += budget.idle_standby_footprint_mib(8_192);
    assert!(!budget.can_admit_warm_standby(1_024, used_warm, tight_cap));

    // Active tenant VMs occupying almost the whole node also block refill.
    active.store(64_900, Ordering::Release);
    assert!(!budget.can_admit_warm_standby(1_024, 0, WarmPoolMemoryCap::default()));
}
