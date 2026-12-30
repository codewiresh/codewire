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
            max_disk_gib: None,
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
            max_disk_gib: None,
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
    // Proportional VMM overhead (32 + guest/128):
    // 3 * (96 + 40) + 2 * (96 + 96) + 1 * (96 + 160) = 408 + 384 + 256 = 1,048 MiB.
    assert_eq!(dev_warm, 1_048);
    assert_eq!(
        dev_budget.available_memory_mib(dev_warm),
        65_536 - 512 - 1_048
    );

    // 256 GiB Prod node: 64 multi-shape idle slots take 64 * (96 + 160) = 16,384 MiB (6.25%).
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
    assert_eq!(prod_warm, 64 * (96 + proportional_vmm_overhead_mib(16_384)));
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

#[test]
fn proportional_vmm_overhead_scales_as_32_mib_plus_guest_div_128() {
    assert_eq!(proportional_vmm_overhead_mib(0), 32);
    assert_eq!(proportional_vmm_overhead_mib(1_024), 40);
    assert_eq!(proportional_vmm_overhead_mib(2_048), 48);
    assert_eq!(proportional_vmm_overhead_mib(4_096), 64);
    assert_eq!(proportional_vmm_overhead_mib(8_192), 96);
    assert_eq!(proportional_vmm_overhead_mib(16_384), 160);
    assert_eq!(proportional_vmm_overhead_mib(32_768), 288);
    assert_eq!(proportional_vmm_overhead_mib(65_536), 544);

    assert_eq!(vm_proportional_memory_footprint_mib(1_024), 1_064);
    assert_eq!(vm_proportional_memory_footprint_mib(8_192), 8_288);
    assert_eq!(vm_proportional_memory_footprint_mib(16_384), 16_544);
}

#[test]
fn parse_proc_meminfo_total_mib_extracts_floor_mib() {
    let sample = "MemTotal:       525243136 kB\nMemFree:        400000000 kB\n";
    assert_eq!(parse_proc_meminfo_total_mib(sample), Some(512_932));
    // Sub-MiB remainder floors down.
    assert_eq!(parse_proc_meminfo_total_mib("MemTotal: 2047 kB\n"), Some(1));
    assert_eq!(parse_proc_meminfo_total_mib("MemFree: 1024 kB\n"), None);
    assert_eq!(parse_proc_meminfo_total_mib("MemTotal: bad kB\n"), None);
}

#[test]
fn dynamic_memory_max_refresh_updates_atomic_effective_total_clamped_to_config() {
    let active = Arc::new(AtomicU32::new(0));
    let shared_total = Arc::new(AtomicU32::new(16_384));
    let live_limit = Arc::new(std::sync::Mutex::new(Some(16_384_u32)));
    let limit_read = Arc::clone(&live_limit);

    let budget = WorkerMemoryBudget::new(
        16_384,
        DEFAULT_WORKER_MEMORY_HEADROOM_MIB,
        PER_VM_MEMORY_OVERHEAD_MIB,
        Arc::clone(&active),
    )
    .with_shared_effective_total_memory_mib(Arc::clone(&shared_total), 65_536)
    .with_limit_reader(Arc::new(move || *limit_read.lock().unwrap()));

    assert_eq!(budget.effective_total_memory_mib(), 16_384);
    assert!(!budget.can_admit(24_576, 0));

    // Enclosing cgroup memory.max raised in-place to 64 GiB -> refresh unlocks 24 GiB VM.
    *live_limit.lock().unwrap() = Some(65_536);
    assert_eq!(budget.refresh_effective_total_memory_mib(), 65_536);
    assert_eq!(shared_total.load(Ordering::Acquire), 65_536);
    assert!(budget.can_admit(24_576, 0));

    // Unbounded cgroup ("max" -> None) clamps to configured_total_memory_mib (64 GiB).
    *live_limit.lock().unwrap() = None;
    assert_eq!(budget.refresh_effective_total_memory_mib(), 65_536);

    // Lowering cgroup memory.max back to 32 GiB immediately clamps ceiling down.
    *live_limit.lock().unwrap() = Some(32_768);
    assert_eq!(budget.refresh_effective_total_memory_mib(), 32_768);
    assert_eq!(shared_total.load(Ordering::Acquire), 32_768);
    assert!(!budget.can_admit(32_768, 0));
}

#[test]
fn memory_overcommit_ratio_parser_enforces_fail_closed_bounds() {
    assert_eq!(
        MemoryOvercommitRatio::parse("").unwrap(),
        MemoryOvercommitRatio::ONE
    );
    assert_eq!(
        MemoryOvercommitRatio::parse("   ").unwrap(),
        MemoryOvercommitRatio::ONE
    );
    assert_eq!(
        MemoryOvercommitRatio::parse("1.0").unwrap().as_bps(),
        10_000
    );
    assert_eq!(
        MemoryOvercommitRatio::parse("3.5").unwrap().as_bps(),
        35_000
    );
    assert_eq!(
        MemoryOvercommitRatio::parse("5.0").unwrap().as_bps(),
        50_000
    );

    for bad in [
        "0", "0.99", "-1.5", "5.01", "10", "NaN", "inf", "-inf", "abc",
    ] {
        assert!(
            MemoryOvercommitRatio::parse(bad).is_err(),
            "expected {bad:?} to be rejected fail-closed"
        );
    }

    let ratio = MemoryOvercommitRatio::parse("4.0").unwrap();
    assert_eq!(ratio.effective_for_confidential(false), ratio);
    assert_eq!(
        ratio.effective_for_confidential(true),
        MemoryOvercommitRatio::ONE
    );
}

#[test]
fn overcommit_budget_clamps_sev_snp_to_1x_and_gates_on_live_rss_and_psi() {
    let active = Arc::new(AtomicU32::new(0));
    let pressure = Arc::new(std::sync::Mutex::new(WorkerMemoryPressure::default()));
    let pressure_read = Arc::clone(&pressure);
    let ratio = MemoryOvercommitRatio::parse("3.0").unwrap();

    let budget = WorkerMemoryBudget::new(
        16_384,
        DEFAULT_WORKER_MEMORY_HEADROOM_MIB,
        PER_VM_MEMORY_OVERHEAD_MIB,
        Arc::clone(&active),
    )
    .with_overcommit_ratio(ratio)
    .with_pressure_reader(Arc::new(move || *pressure_read.lock().unwrap()));

    // 1. Missing cgroup RSS/PSI telemetry fails closed to 1.0x.
    assert_eq!(
        budget.effective_overcommit_ratio(false, budget.memory_pressure()),
        (
            MemoryOvercommitRatio::ONE,
            OvercommitGateReason::TelemetryUnavailable
        )
    );
    active.store(12_000, Ordering::Release);
    assert!(!budget.can_admit_vm(8_192, 0, false));

    // 2. Healthy live RSS (4 GiB = 25%) and low PSI (100 bps = 1.00%) allow 3.0x for standard VMs.
    *pressure.lock().unwrap() = WorkerMemoryPressure {
        memory_current_mib: Some(4_096),
        memory_psi_some_avg10_bps: Some(100),
    };
    assert_eq!(
        budget.effective_overcommit_ratio(false, budget.memory_pressure()),
        (ratio, OvercommitGateReason::Allowed)
    );
    assert!(budget.can_admit_vm(8_192, 0, false));

    // 3. AMD SEV-SNP confidential VM is ALWAYS strictly clamped to 1.0x even with low RSS & PSI!
    assert_eq!(
        budget.effective_overcommit_ratio(true, budget.memory_pressure()),
        (
            MemoryOvercommitRatio::ONE,
            OvercommitGateReason::ConfidentialClamped
        )
    );
    assert!(
        !budget.can_admit_vm(8_192, 0, true),
        "SEV-SNP confidential VM must fail closed when active + required > 1.0x physical allocatable"
    );

    // 4. Memory PSI >= 10.00% (1000 bps) fails closed to 1.0x even when RSS is low.
    *pressure.lock().unwrap() = WorkerMemoryPressure {
        memory_current_mib: Some(4_096),
        memory_psi_some_avg10_bps: Some(OVERCOMMIT_MAX_PSI_SOME_AVG10_BPS),
    };
    assert_eq!(
        budget.effective_overcommit_ratio(false, budget.memory_pressure()),
        (
            MemoryOvercommitRatio::ONE,
            OvercommitGateReason::PsiPressure
        )
    );
    assert!(!budget.can_admit_vm(8_192, 0, false));

    // 5. Real RSS >= 80% fails closed to 1.0x even when PSI is zero.
    *pressure.lock().unwrap() = WorkerMemoryPressure {
        memory_current_mib: Some(13_108), // >= 80% of 16,384
        memory_psi_some_avg10_bps: Some(0),
    };
    assert_eq!(
        budget.effective_overcommit_ratio(false, budget.memory_pressure()),
        (
            MemoryOvercommitRatio::ONE,
            OvercommitGateReason::RealRssPressure
        )
    );
    assert!(!budget.can_admit_vm(8_192, 0, false));

    // 6. Even under 3.0x overcommit, a single VM larger than physical allocatable is rejected.
    *pressure.lock().unwrap() = WorkerMemoryPressure {
        memory_current_mib: Some(1_024),
        memory_psi_some_avg10_bps: Some(0),
    };
    active.store(0, Ordering::Release);
    assert!(!budget.can_admit_vm(16_384, 0, false));
}

#[test]
fn spillover_threshold_blocks_admission_at_82_percent_and_allows_below() {
    let active = Arc::new(AtomicU32::new(0));
    let pressure = Arc::new(std::sync::Mutex::new(WorkerMemoryPressure::default()));
    let pressure_read = Arc::clone(&pressure);
    let budget = WorkerMemoryBudget::new(
        16_384,
        DEFAULT_WORKER_MEMORY_HEADROOM_MIB,
        PER_VM_MEMORY_OVERHEAD_MIB,
        Arc::clone(&active),
    )
    .with_overcommit_ratio(MemoryOvercommitRatio::parse("3.0").unwrap())
    .with_pressure_reader(Arc::new(move || *pressure_read.lock().unwrap()));

    // 81.99% (13,434 / 16,384): below 82% spillover threshold -> admission still
    // permitted (at 1.0x since >= 80% clamps overcommit).
    *pressure.lock().unwrap() = WorkerMemoryPressure {
        memory_current_mib: Some(13_434),
        memory_psi_some_avg10_bps: Some(0),
    };
    assert!(!budget.is_spillover_active(budget.memory_pressure()));
    assert!(budget.real_rss_within_admission_bound(budget.memory_pressure()));
    assert!(budget.can_admit_vm(1_024, 0, false));

    // 82.00% (13,435 / 16,384 = 82.0007%): spillover active -> admission fails
    // closed for both standard and confidential VMs even with 0 active MiB.
    *pressure.lock().unwrap() = WorkerMemoryPressure {
        memory_current_mib: Some(13_435),
        memory_psi_some_avg10_bps: Some(0),
    };
    assert!(budget.is_spillover_active(budget.memory_pressure()));
    assert!(!budget.real_rss_within_admission_bound(budget.memory_pressure()));
    assert!(!budget.can_admit_vm(1_024, 0, false));
    assert!(!budget.can_admit_vm(1_024, 0, true));
}
