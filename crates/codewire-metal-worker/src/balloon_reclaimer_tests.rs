use std::time::Duration;

use super::*;
use crate::memory_budget::{MemoryOvercommitRatio, WorkerMemoryPressure};

#[test]
fn config_parse_env_defaults_and_rejects_invalid_values() {
    let one = MemoryOvercommitRatio::ONE;
    let three = MemoryOvercommitRatio::parse("3.0").unwrap();

    let default_1x = BalloonReclaimerConfig::parse_env(one, None, None).unwrap();
    assert!(!default_1x.enabled);
    assert_eq!(default_1x.poll_interval, Duration::from_secs(5));

    let default_3x = BalloonReclaimerConfig::parse_env(three, None, None).unwrap();
    assert!(default_3x.enabled);

    let forced_off = BalloonReclaimerConfig::parse_env(three, Some("false"), Some("10")).unwrap();
    assert!(!forced_off.enabled);
    assert_eq!(forced_off.poll_interval, Duration::from_secs(10));

    let forced_on = BalloonReclaimerConfig::parse_env(one, Some("true"), Some("1")).unwrap();
    assert!(forced_on.enabled);
    assert_eq!(forced_on.poll_interval, Duration::from_secs(1));

    assert!(BalloonReclaimerConfig::parse_env(one, Some("maybe"), None).is_err());
    assert!(BalloonReclaimerConfig::parse_env(one, None, Some("0")).is_err());
    assert!(BalloonReclaimerConfig::parse_env(one, None, Some("61")).is_err());
    assert!(BalloonReclaimerConfig::parse_env(one, None, Some("abc")).is_err());

    let bad_hysteresis = BalloonReclaimerConfig {
        release_rss_percent: 70,
        trigger_rss_percent: 70,
        ..BalloonReclaimerConfig::default()
    };
    assert!(bad_hysteresis.validate().is_err());

    let bad_trigger = BalloonReclaimerConfig {
        trigger_rss_percent: MEMORY_SPILLOVER_ADMISSION_RSS_PERCENT,
        ..BalloonReclaimerConfig::default()
    };
    assert!(bad_trigger.validate().is_err());
}

#[test]
fn classify_pressure_zone_respects_70_percent_trigger_65_percent_release_and_psi() {
    let cfg = BalloonReclaimerConfig::default();
    let total = 16_384;

    // Missing telemetry fails closed.
    assert_eq!(
        classify_pressure_zone(total, WorkerMemoryPressure::default(), &cfg),
        BalloonPressureZone::TelemetryUnavailable
    );
    assert_eq!(
        classify_pressure_zone(
            0,
            WorkerMemoryPressure {
                memory_current_mib: Some(1_024),
                memory_psi_some_avg10_bps: Some(0),
            },
            &cfg
        ),
        BalloonPressureZone::TelemetryUnavailable
    );

    // Below 65% (10,649 / 16,384 = 64.996%) -> Release.
    assert_eq!(
        classify_pressure_zone(
            total,
            WorkerMemoryPressure {
                memory_current_mib: Some(10_649),
                memory_psi_some_avg10_bps: Some(100),
            },
            &cfg
        ),
        BalloonPressureZone::Release
    );

    // 65%..70% (10,650..=11,468) -> Hold hysteresis band.
    assert_eq!(
        classify_pressure_zone(
            total,
            WorkerMemoryPressure {
                memory_current_mib: Some(10_650),
                memory_psi_some_avg10_bps: Some(100),
            },
            &cfg
        ),
        BalloonPressureZone::Hold
    );
    assert_eq!(
        classify_pressure_zone(
            total,
            WorkerMemoryPressure {
                memory_current_mib: Some(11_468),
                memory_psi_some_avg10_bps: Some(499),
            },
            &cfg
        ),
        BalloonPressureZone::Hold
    );

    // >= 70% (11,469 / 16,384 = 70.001%) -> Reclaim.
    assert_eq!(
        classify_pressure_zone(
            total,
            WorkerMemoryPressure {
                memory_current_mib: Some(11_469),
                memory_psi_some_avg10_bps: Some(0),
            },
            &cfg
        ),
        BalloonPressureZone::Reclaim
    );

    // Low RSS but PSI >= 500 bps -> Reclaim.
    assert_eq!(
        classify_pressure_zone(
            total,
            WorkerMemoryPressure {
                memory_current_mib: Some(4_096),
                memory_psi_some_avg10_bps: Some(500),
            },
            &cfg
        ),
        BalloonPressureZone::Reclaim
    );
}

#[test]
fn max_safe_balloon_mib_protects_live_rss_headroom_min_ram_and_fraction_cap() {
    let cfg = BalloonReclaimerConfig::default();

    // 4 GiB VM using 800 MiB RSS: capped at 50% fraction = 2,048 MiB.
    assert_eq!(max_safe_balloon_mib(4_096, 800, &cfg), 2_048);

    // 4 GiB VM using 3,200 MiB RSS (+ 256 headroom = 3,456) -> 640 MiB.
    assert_eq!(max_safe_balloon_mib(4_096, 3_200, &cfg), 640);

    // 4 GiB VM using 3,201 MiB RSS (+ 256 = 3,457 -> 639 -> aligned down to 636 MiB).
    assert_eq!(max_safe_balloon_mib(4_096, 3_201, &cfg), 636);

    // Hot 4 GiB VM using 3,900 MiB RSS -> 0 MiB reclaimable.
    assert_eq!(max_safe_balloon_mib(4_096, 3_900, &cfg), 0);

    // Small 512 MiB VM protected by min_guest_available_mib (512 MiB) -> 0 MiB.
    assert_eq!(max_safe_balloon_mib(512, 100, &cfg), 0);
}

#[test]
fn plan_reclaim_prioritizes_highest_slack_excludes_sev_snp_and_protects_hot_vms() {
    let cfg = BalloonReclaimerConfig::default();
    let pressure_reclaim = WorkerMemoryPressure {
        memory_current_mib: Some(12_000), // 73.2% of 16,384
        memory_psi_some_avg10_bps: Some(100),
    };

    let candidates = vec![
        BalloonCandidate {
            vm_id: "vm-sev-snp".into(),
            guest_memory_mib: 8_192,
            current_balloon_mib: 0,
            measured_rss_mib: Some(512),
            confidential: true,
            eligible: true,
        },
        BalloonCandidate {
            vm_id: "vm-no-stats".into(),
            guest_memory_mib: 8_192,
            current_balloon_mib: 0,
            measured_rss_mib: None,
            confidential: false,
            eligible: true,
        },
        BalloonCandidate {
            vm_id: "vm-hot-ballooned".into(),
            guest_memory_mib: 4_096,
            current_balloon_mib: 512,
            measured_rss_mib: Some(3_900),
            confidential: false,
            eligible: true,
        },
        BalloonCandidate {
            vm_id: "vm-idle-big".into(),
            guest_memory_mib: 8_192,
            current_balloon_mib: 0,
            measured_rss_mib: Some(512),
            confidential: false,
            eligible: true,
        },
        BalloonCandidate {
            vm_id: "vm-idle-small".into(),
            guest_memory_mib: 2_048,
            current_balloon_mib: 0,
            measured_rss_mib: Some(512),
            confidential: false,
            eligible: true,
        },
    ];

    let plan = plan_balloon_reclaim_tick(16_384, pressure_reclaim, &candidates, &cfg);
    assert_eq!(plan.zone, BalloonPressureZone::Reclaim);

    // Defensive deflation for hot VM comes first, then highest-slack idle VMs.
    // Neither `vm-sev-snp` nor `vm-no-stats` may appear in the plan.
    assert_eq!(plan.actions.len(), 3);
    assert_eq!(plan.actions[0].vm_id, "vm-hot-ballooned");
    assert_eq!(plan.actions[0].direction, BalloonDirection::Deflate);
    assert_eq!(plan.actions[0].target_balloon_mib, 0);

    assert_eq!(plan.actions[1].vm_id, "vm-idle-big");
    assert_eq!(plan.actions[1].direction, BalloonDirection::Inflate);
    assert_eq!(plan.actions[1].target_balloon_mib, 256);

    assert_eq!(plan.actions[2].vm_id, "vm-idle-small");
    assert_eq!(plan.actions[2].direction, BalloonDirection::Inflate);
    assert_eq!(plan.actions[2].target_balloon_mib, 256);

    // In the Hold band (67% RSS), no new inflations happen, but a hot ballooned
    // VM is still defensively deflated immediately.
    let pressure_hold = WorkerMemoryPressure {
        memory_current_mib: Some(11_000),
        memory_psi_some_avg10_bps: Some(0),
    };
    let hold_plan = plan_balloon_reclaim_tick(16_384, pressure_hold, &candidates, &cfg);
    assert_eq!(hold_plan.zone, BalloonPressureZone::Hold);
    assert_eq!(hold_plan.actions.len(), 1);
    assert_eq!(hold_plan.actions[0].vm_id, "vm-hot-ballooned");
    assert_eq!(hold_plan.actions[0].direction, BalloonDirection::Deflate);

    // In the Release band (< 65% RSS), inflated non-confidential VMs step down
    // by deflate_step_mib toward 0.
    let pressure_release = WorkerMemoryPressure {
        memory_current_mib: Some(8_000),
        memory_psi_some_avg10_bps: Some(0),
    };
    let release_plan = plan_balloon_reclaim_tick(16_384, pressure_release, &candidates, &cfg);
    assert_eq!(release_plan.zone, BalloonPressureZone::Release);
    assert_eq!(release_plan.actions.len(), 1);
    assert_eq!(release_plan.actions[0].vm_id, "vm-hot-ballooned");
    assert_eq!(release_plan.actions[0].direction, BalloonDirection::Deflate);
    assert_eq!(release_plan.actions[0].target_balloon_mib, 256);
}
