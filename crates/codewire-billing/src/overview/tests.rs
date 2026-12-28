use super::*;
use crate::credit::{SNAPSHOT_STORAGE_FREE_GIB, SnapshotInterval};

const GIB: i64 = 1_i64 << 30;
const HOUR_MICROS: i64 = 3_600_000_000;

#[test]
fn display_name_coalesces_like_go() {
    assert_eq!(
        coalesce_plan_display_name(&["", "none", "Starter"]),
        "Starter"
    );
    assert_eq!(coalesce_plan_display_name(&["", "none", ""]), "No plan");
    assert_eq!(
        coalesce_plan_display_name(&["Custom", "Starter", "x"]),
        "Custom"
    );
}

#[test]
fn out_of_credit_follows_the_live_balance_not_the_minute_mark() {
    use codewire_server_core::credit_enforcement::CreditEnforcement::{Off, On};
    let now = OffsetDateTime::parse(
        "2026-11-14T20:17:30Z",
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap();
    let marked = now - Duration::seconds(40);
    // Credit came back, the mark not yet cleared (Dev, 2026-11-14:
    // +€2 at 20:17:25, cleared at 20:17:58): not out of credit.
    assert_eq!(
        out_of_credit_since(On, false, 2_000_000_000, Some(marked), now),
        None
    );
    // Ran out, the mark not yet set: out of credit from now.
    assert_eq!(
        out_of_credit_since(On, false, -1_090_000_000, None, now),
        Some(now)
    );
    assert_eq!(out_of_credit_since(On, false, 0, None, now), Some(now));
    // Marked: the time it ran out, for "running ones stop at".
    assert_eq!(
        out_of_credit_since(On, false, 0, Some(marked), now),
        Some(marked)
    );
    // Never while credit isn't enforced, or on the Unlimited card.
    assert_eq!(out_of_credit_since(Off, false, -1, Some(marked), now), None);
    assert_eq!(out_of_credit_since(On, true, -1, Some(marked), now), None);
}

#[test]
fn top_up_is_charging_only_until_settlement_marks_the_organization() {
    use codewire_server_core::credit_enforcement::CreditEnforcement::{Off, On};
    let marked = Some(OffsetDateTime::now_utc());
    assert!(top_up_charging(On, false, 0, true, true, None));
    assert!(top_up_charging(On, false, -1_140_000_000, true, true, None));
    // A declined charge, or no card, marks it: no longer charging.
    assert!(!top_up_charging(On, false, -1, true, true, marked));
    // An organization that never saved a card has nothing to charge, even
    // before settlement marks it.
    assert!(!top_up_charging(On, false, 0, true, false, None));
    // Funded, top-up off, Unlimited, or credit not enforced.
    assert!(!top_up_charging(On, false, 1, true, true, None));
    assert!(!top_up_charging(On, false, -1, false, true, None));
    assert!(!top_up_charging(On, true, -1, true, true, None));
    assert!(!top_up_charging(Off, false, -1, true, true, None));
}

#[test]
fn storage_breakdown_separates_running_parked_and_snapshot_storage() {
    let rates = CreditRates {
        disk_per_gib_hour: 87_000,
        parked_storage_per_gib_hour: 0,
        snapshot_storage_per_gib_hour: 109_589,
        ..CreditRates::default()
    };
    let usage = UsageSums {
        cpu_hours: 4.0,
        mem_gb_hours: 16.0,
        running_disk_gb_hours: 40.0,
        running_disk_gib_micros: 40 * HOUR_MICROSECONDS,
        parked_disk_gb_hours: 200.0,
        parked_disk_gib_micros: 200 * HOUR_MICROSECONDS,
    };
    // 20 GiB snapshot stored for 2 hours => 40 GiB-hrs total, 10 GiB over free tier => 20 billable GiB-hrs.
    let snapshots = [SnapshotInterval {
        size_bytes: 20 * GIB,
        from_micros: 0,
        to_micros: 2 * HOUR_MICROS,
    }];

    let breakdown = compute_storage_breakdown(usage, &snapshots, rates, false);

    assert_eq!(breakdown.running_disk_gb_hours, 40.0);
    assert_eq!(breakdown.running_disk_cost_nano_usd, 40 * 87_000);
    assert_eq!(breakdown.parked_disk_gb_hours, 200.0);
    assert_eq!(breakdown.parked_disk_cost_nano_usd, 0);
    assert_eq!(breakdown.snapshot_storage_gb_hours, 40.0);
    assert_eq!(breakdown.snapshot_free_tier_gib, SNAPSHOT_STORAGE_FREE_GIB);
    assert_eq!(breakdown.snapshot_storage_cost_nano_usd, 20 * 109_589);
    assert_eq!(
        breakdown.snapshot_storage_rate_nano_usd_per_gib_hour,
        109_589
    );
}

#[test]
fn storage_breakdown_waives_snapshot_storage_within_free_tier() {
    let rates = CreditRates {
        disk_per_gib_hour: 87_000,
        parked_storage_per_gib_hour: 0,
        snapshot_storage_per_gib_hour: 109_589,
        ..CreditRates::default()
    };
    let usage = UsageSums {
        parked_disk_gb_hours: 120.0,
        parked_disk_gib_micros: 120 * HOUR_MICROSECONDS,
        ..UsageSums::default()
    };
    // Two concurrent 4 GiB snapshots (8 GiB total <= 10 GiB free tier) for 5 hours.
    let snapshots = [
        SnapshotInterval {
            size_bytes: 4 * GIB,
            from_micros: 0,
            to_micros: 5 * HOUR_MICROS,
        },
        SnapshotInterval {
            size_bytes: 4 * GIB,
            from_micros: 0,
            to_micros: 5 * HOUR_MICROS,
        },
    ];

    let breakdown = compute_storage_breakdown(usage, &snapshots, rates, false);

    assert_eq!(breakdown.running_disk_gb_hours, 0.0);
    assert_eq!(breakdown.running_disk_cost_nano_usd, 0);
    assert_eq!(breakdown.parked_disk_gb_hours, 120.0);
    assert_eq!(breakdown.parked_disk_cost_nano_usd, 0);
    assert_eq!(breakdown.snapshot_storage_gb_hours, 40.0);
    assert_eq!(breakdown.snapshot_free_tier_gib, 10);
    assert_eq!(breakdown.snapshot_storage_cost_nano_usd, 0);
    assert_eq!(
        breakdown.snapshot_storage_rate_nano_usd_per_gib_hour,
        109_589
    );
}

#[test]
fn storage_breakdown_zeroes_costs_and_rate_when_unmetered() {
    let rates = CreditRates {
        disk_per_gib_hour: 87_000,
        parked_storage_per_gib_hour: 5_000,
        snapshot_storage_per_gib_hour: 109_589,
        ..CreditRates::default()
    };
    let usage = UsageSums {
        running_disk_gb_hours: 50.0,
        running_disk_gib_micros: 50 * HOUR_MICROSECONDS,
        parked_disk_gb_hours: 100.0,
        parked_disk_gib_micros: 100 * HOUR_MICROSECONDS,
        ..UsageSums::default()
    };
    let snapshots = [SnapshotInterval {
        size_bytes: 25 * GIB,
        from_micros: 0,
        to_micros: 4 * HOUR_MICROS,
    }];

    let breakdown = compute_storage_breakdown(usage, &snapshots, rates, true);

    assert_eq!(breakdown.running_disk_gb_hours, 50.0);
    assert_eq!(breakdown.running_disk_cost_nano_usd, 0);
    assert_eq!(breakdown.parked_disk_gb_hours, 100.0);
    assert_eq!(breakdown.parked_disk_cost_nano_usd, 0);
    assert_eq!(breakdown.snapshot_storage_gb_hours, 100.0);
    assert_eq!(breakdown.snapshot_free_tier_gib, 10);
    assert_eq!(breakdown.snapshot_storage_cost_nano_usd, 0);
    assert_eq!(breakdown.snapshot_storage_rate_nano_usd_per_gib_hour, 0);
}
