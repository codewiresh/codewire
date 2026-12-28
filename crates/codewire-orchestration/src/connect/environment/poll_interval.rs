//! Progressive, bounded poll-interval hints for environment readiness RPCs.

use std::time::Duration as StdDuration;

use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::api::environments::Environment;

const FAST_POLL_INTERVAL: StdDuration = StdDuration::from_millis(100);
const MEDIUM_POLL_INTERVAL: StdDuration = StdDuration::from_millis(250);
const SLOW_POLL_INTERVAL: StdDuration = StdDuration::from_secs(1);

const FAST_WINDOW: StdDuration = StdDuration::from_secs(3);
const MEDIUM_WINDOW: StdDuration = StdDuration::from_secs(10);
const SLOW_WINDOW: StdDuration = StdDuration::from_secs(30);

const SETUP_FAST_WINDOW: StdDuration = StdDuration::from_secs(5);
const SETUP_FAST_POLL_INTERVAL: StdDuration = StdDuration::from_millis(250);
const SETUP_STEADY_POLL_INTERVAL: StdDuration = StdDuration::from_secs(2);

const PENDING_STEADY_POLL_INTERVAL: StdDuration = StdDuration::from_secs(5);
const CREATING_STEADY_POLL_INTERVAL: StdDuration = StdDuration::from_secs(3);

/// Bounded readiness poll hint for an environment at `now`.
///
/// Newly transitioning environments (`pending` / `creating`) receive fast
/// sub-second hints so fast boots and snapshot restores are observed without
/// multi-second sleep stalls, while long-running image pulls back off
/// progressively to the existing steady-state intervals.
pub(super) fn environment_poll_interval(
    environment: &Environment,
    now: OffsetDateTime,
) -> Option<StdDuration> {
    match environment.state.as_str() {
        "pending" => Some(progressive_boot_interval(
            transition_age(environment, now),
            PENDING_STEADY_POLL_INTERVAL,
        )),
        "creating" => Some(progressive_boot_interval(
            transition_age(environment, now),
            CREATING_STEADY_POLL_INTERVAL,
        )),
        "running" if !environment.setup_complete => {
            Some(progressive_setup_interval(transition_age(environment, now)))
        }
        _ => None,
    }
}

fn progressive_boot_interval(age: StdDuration, steady: StdDuration) -> StdDuration {
    if age < FAST_WINDOW {
        FAST_POLL_INTERVAL
    } else if age < MEDIUM_WINDOW {
        MEDIUM_POLL_INTERVAL
    } else if age < SLOW_WINDOW {
        SLOW_POLL_INTERVAL
    } else {
        steady
    }
}

fn progressive_setup_interval(age: StdDuration) -> StdDuration {
    if age < SETUP_FAST_WINDOW {
        SETUP_FAST_POLL_INTERVAL
    } else if age < SLOW_WINDOW {
        SLOW_POLL_INTERVAL
    } else {
        SETUP_STEADY_POLL_INTERVAL
    }
}

fn transition_age(environment: &Environment, now: OffsetDateTime) -> StdDuration {
    let ts = parse_rfc3339(&environment.state_changed_at)
        .or_else(|| parse_rfc3339(&environment.created_at));
    match ts {
        Some(changed_at) => {
            let delta = now - changed_at;
            if delta.is_negative() {
                StdDuration::ZERO
            } else {
                StdDuration::try_from(delta).unwrap_or(StdDuration::MAX)
            }
        }
        None => StdDuration::ZERO,
    }
}

fn parse_rfc3339(raw: &str) -> Option<OffsetDateTime> {
    OffsetDateTime::parse(raw, &Rfc3339).ok()
}
