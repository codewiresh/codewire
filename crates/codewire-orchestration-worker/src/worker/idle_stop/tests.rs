use std::time::{Duration, Instant};

use super::*;

const SIX_HOURS: i32 = 6 * 3600;

fn at(now: time::OffsetDateTime, seconds_ago: i64) -> Result<DaemonActivity, String> {
    Ok(DaemonActivity::LastActive(Some(
        now.unix_timestamp() - seconds_ago,
    )))
}

#[test]
fn the_switch_is_off_unless_turned_on_and_a_typo_is_refused() {
    for value in [None, Some(""), Some(" "), Some("off")] {
        assert_eq!(IdleStop::parse(value), Ok(IdleStop::Off), "{value:?}");
    }
    assert_eq!(IdleStop::parse(Some(" on ")), Ok(IdleStop::On));
    assert!(
        IdleStop::parse(Some("yes"))
            .unwrap_err()
            .contains(IDLE_STOP_ENV)
    );
}

#[test]
fn a_daemon_that_saw_use_within_the_timeout_keeps_it_up() {
    let now = time::OffsetDateTime::now_utc();
    let stale = now - time::Duration::seconds(i64::from(SIX_HOURS) + 60);
    let instant = Instant::now();
    let seen = codewire_orchestration_core::time_util::from_unix_timestamp_parts(
        now.unix_timestamp() - 60,
        0,
    )
    .unwrap();
    assert_eq!(
        decide(SIX_HOURS, stale, &at(now, 60), None, now, instant),
        Decision::Active(seen)
    );
    // A time in the future counts as now.
    let future = Ok(DaemonActivity::LastActive(Some(
        now.unix_timestamp() + 3600,
    )));
    assert_eq!(
        decide(SIX_HOURS, stale, &future, None, now, instant),
        Decision::Active(now)
    );
}

#[test]
fn a_daemon_that_saw_nothing_recent_lets_it_stop() {
    let now = time::OffsetDateTime::now_utc();
    let stale = now - time::Duration::seconds(i64::from(SIX_HOURS) + 60);
    let instant = Instant::now();
    assert_eq!(
        decide(
            SIX_HOURS,
            stale,
            &at(now, i64::from(SIX_HOURS)),
            None,
            now,
            instant
        ),
        Decision::Stop
    );
    let nothing = Ok(DaemonActivity::LastActive(None));
    assert_eq!(
        decide(SIX_HOURS, stale, &nothing, None, now, instant),
        Decision::Stop
    );
}

#[test]
fn entering_the_warning_window_warns_before_stopping() {
    assert_eq!(warning_lead_seconds(300), 60);
    assert_eq!(warning_lead_seconds(900), 180);
    assert_eq!(warning_lead_seconds(1800), 300);
    assert_eq!(warning_lead_seconds(SIX_HOURS), 300);

    let now = codewire_orchestration_core::time_util::from_unix_timestamp_parts(1_800_000_000, 0)
        .unwrap();
    let instant = Instant::now();

    // 5-minute timeout, last active 250s ago (50s remaining <= 60s lead): warns.
    let baseline = now - time::Duration::seconds(250);
    let nothing = Ok(DaemonActivity::LastActive(None));
    assert_eq!(
        decide(300, baseline, &nothing, None, now, instant),
        Decision::Warn {
            stop_at: baseline + time::Duration::seconds(300),
            remaining_seconds: 50,
        }
    );

    // 6-hour timeout, daemon saw activity 5h56m ago (4m remaining <= 5m lead): warns.
    let stale = now - time::Duration::seconds(i64::from(SIX_HOURS) + 60);
    let four_min_left = i64::from(SIX_HOURS) - 240;
    assert_eq!(
        decide(
            SIX_HOURS,
            stale,
            &at(now, four_min_left),
            None,
            now,
            instant
        ),
        Decision::Warn {
            stop_at: codewire_orchestration_core::time_util::from_unix_timestamp_parts(
                now.unix_timestamp() - four_min_left,
                0
            )
            .unwrap()
                + time::Duration::seconds(i64::from(SIX_HOURS)),
            remaining_seconds: 240,
        }
    );
}

#[test]
fn an_older_daemon_keeps_it_up() {
    let now = time::OffsetDateTime::now_utc();
    let stale = now - time::Duration::seconds(i64::from(SIX_HOURS) + 60);
    assert_eq!(
        decide(
            SIX_HOURS,
            stale,
            &Ok(DaemonActivity::Unsupported),
            None,
            now,
            Instant::now()
        ),
        Decision::Active(now)
    );
}

#[test]
fn a_silent_daemon_holds_it_for_one_timeout_then_lets_it_stop() {
    let now = time::OffsetDateTime::now_utc();
    let stale = now - time::Duration::seconds(600);
    let instant = Instant::now() + Duration::from_secs(10 * 60);
    let failed = Err("unreachable".to_owned());
    let five_minutes = 300;
    assert_eq!(
        decide(five_minutes, stale, &failed, Some(instant), now, instant),
        Decision::Wait
    );
    assert_eq!(
        decide(
            five_minutes,
            stale,
            &failed,
            Some(instant - Duration::from_secs(299)),
            now,
            instant
        ),
        Decision::Wait
    );
    assert_eq!(
        decide(
            five_minutes,
            stale,
            &failed,
            Some(instant - Duration::from_secs(300)),
            now,
            instant
        ),
        Decision::Stop
    );
}

fn candidate(id: &str) -> Candidate {
    Candidate {
        id: id.to_owned(),
        namespace: "ns".to_owned(),
        idle_stop_seconds: 300,
        last_activity_at: None,
        effective_last_activity_at: time::OffsetDateTime::now_utc() - time::Duration::seconds(600),
        idle_stop_at: None,
        suspended: false,
    }
}

/// A silence is forgotten once its Sandbox stops being a candidate, so a
/// later single failure waits a whole timeout again instead of stopping it.
#[test]
fn a_silence_is_forgotten_when_its_sandbox_is_no_longer_a_candidate() {
    let now = time::OffsetDateTime::now_utc();
    let stale = now - time::Duration::seconds(600);
    let instant = Instant::now() + Duration::from_secs(3600);
    let mut silent = HashMap::new();
    silent.insert("busy".to_owned(), instant - Duration::from_secs(1800));
    silent.insert("still".to_owned(), instant - Duration::from_secs(1800));

    // "busy" was active, so it is not a candidate this check.
    forget_silence_of_others(&mut silent, &[candidate("still")]);
    assert!(!silent.contains_key("busy"));
    assert!(silent.contains_key("still"));

    // Idle again later, its first failure starts a new silence and waits.
    let since = *silent.entry("busy".to_owned()).or_insert(instant);
    let failed = Err("unreachable".to_owned());
    assert_eq!(
        decide(300, stale, &failed, Some(since), now, instant),
        Decision::Wait
    );
}

#[test]
fn only_a_vm_guest_counts_its_whole_cpu() {
    for profile in [
        "standard",
        " standard ",
        "commodity",
        " commodity ",
        "confidential",
    ] {
        assert!(counts_guest_cpu(profile), "{profile:?}");
    }
    for profile in ["runc", "none", ""] {
        assert!(!counts_guest_cpu(profile), "{profile:?}");
    }
}
