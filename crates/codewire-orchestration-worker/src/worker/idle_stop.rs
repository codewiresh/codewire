//! Idle stop (#3384, `docs/dev/IDLE-STOP.md`): a running cloud Sandbox with
//! an idle timeout that has had no activity for that long stops itself, as
//! the ordinary stop, keeping its disk.
//!
//! Activity has two halves. Orchestration keeps `environments.last_activity_at`:
//! a start, a finished agent or `cw` runtime request, and a preview request
//! from anyone, at most once a minute ([`note_activity`]). An agent or runtime
//! request still open counts as activity now. The Sandbox's daemon keeps the
//! rest, CPU, terminal input or output and inbound connections, and answers
//! `GetActivity`.

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use futures::StreamExt as _;
use sqlx::PgPool;

use super::WorkerContext;
use crate::daemon_rpc::{
    DaemonActivity, environment_daemon_activity_for_worker,
    environment_daemon_notify_idle_stop_warning_for_worker,
};
use crate::lifecycle::{PgLifecycleStore, Service};
use crate::sandbox::template::{
    RUNTIME_PROFILE_COMMODITY, RUNTIME_PROFILE_CONFIDENTIAL, RUNTIME_PROFILE_GVISOR,
    RUNTIME_PROFILE_METAL_V2, RUNTIME_PROFILE_STANDARD,
};

/// `on` or `off`. Unset or empty is off.
pub const IDLE_STOP_ENV: &str = "CODEWIRE_IDLE_STOP";

/// Whether this deployment stops idle Sandboxes. Off unless a deployment
/// turns it on, so a release never starts stopping Sandboxes by itself.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum IdleStop {
    #[default]
    Off,
    On,
}

impl IdleStop {
    /// Anything else than `on` or `off` is refused, so a typo stops the
    /// service instead of quietly choosing whether Sandboxes stop.
    pub fn parse(value: Option<&str>) -> Result<Self, String> {
        match value.map(str::trim) {
            None | Some("" | "off") => Ok(Self::Off),
            Some("on") => Ok(Self::On),
            Some(value) => Err(format!(
                "{IDLE_STOP_ENV} must be \"on\" or \"off\"; got {value:?}"
            )),
        }
    }

    /// [`Self::parse`] of [`IDLE_STOP_ENV`].
    pub fn from_env() -> anyhow::Result<Self> {
        Self::parse(std::env::var(IDLE_STOP_ENV).ok().as_deref()).map_err(anyhow::Error::msg)
    }

    pub fn is_on(self) -> bool {
        self == Self::On
    }
}

/// No agent or `cw` runtime request of the Sandbox `e` is open. A request
/// open for over a day no longer counts, so a row that never closes can't
/// hold a Sandbox up for ever.
pub(crate) const NO_OPEN_REQUEST: &str = r#"NOT EXISTS (
        SELECT 1 FROM environment_platform_agent_requests r
        WHERE r.organization_id = e.org_id AND r.environment_id = e.id
          AND r.terminal_at IS NULL AND r.admitted_at > NOW() - interval '24 hours')
    AND NOT EXISTS (
        SELECT 1 FROM environment_cw_runtime_requests r
        WHERE r.organization_id = e.org_id AND r.environment_id = e.id
          AND r.terminal_at IS NULL AND r.admitted_at > NOW() - interval '24 hours')"#;

/// Whether the guest kernel's CPU is this Sandbox's own. Under VM profiles
/// (`standard`, `commodity`, `confidential`) and `gvisor` (whose Sentry scopes
/// `/proc/stat` to the Sandbox), each Sandbox's kernel CPU belongs solely to
/// that Sandbox. Under `runc` or `none`, which only diagnostics use, the kernel
/// is the host's, so only the workspace container's CPU counts.
pub(crate) fn counts_guest_cpu(runtime_profile: &str) -> bool {
    matches!(
        runtime_profile.trim(),
        RUNTIME_PROFILE_STANDARD
            | RUNTIME_PROFILE_METAL_V2
            | RUNTIME_PROFILE_COMMODITY
            | RUNTIME_PROFILE_CONFIDENTIAL
            | RUNTIME_PROFILE_GVISOR
    )
}

/// Daemons asked at once in one check.
const DAEMON_CALLS_AT_ONCE: usize = 8;

/// How often one Sandbox's own activity is written, at most.
const NOTE_INTERVAL: Duration = Duration::from_secs(60);

/// How far ahead of an idle stop to warn attached sessions and the dashboard
/// (#6109): 1 minute for a 5-minute timeout, scaling up to 5 minutes for
/// timeouts of 25 minutes or longer.
pub(crate) const fn warning_lead_seconds(idle_stop_seconds: i32) -> i32 {
    let fifth = idle_stop_seconds / 5;
    if fifth < 60 {
        60
    } else if fifth > 300 {
        300
    } else {
        fifth
    }
}

/// A running Sandbox inside its warning window or past its timeout by what
/// orchestration saw.
#[derive(Debug, Clone, sqlx::FromRow)]
pub(crate) struct Candidate {
    pub id: String,
    pub namespace: String,
    pub idle_stop_seconds: i32,
    pub last_activity_at: Option<time::OffsetDateTime>,
    /// `COALESCE(last_activity_at, started_at, created_at)`: the baseline clock
    /// orchestration has when the daemon reports no activity since boot.
    pub effective_last_activity_at: time::OffsetDateTime,
    /// Projected stop time already recorded for the current idle stretch, if
    /// warned.
    pub idle_stop_at: Option<time::OffsetDateTime>,
    /// Its VM is paused (`docs/dev/IDLE-STOP.md`, "Suspend"): its daemon is
    /// never asked, since the call would wake it, and nothing runs, so its
    /// time counts toward the stop.
    pub suspended: bool,
}

/// The running Sandboxes whose own activity is inside their pre-stop warning
/// window or past their timeout, with no request open. Each is idle unless its
/// daemon saw use.
pub(crate) async fn candidates(pool: &PgPool) -> Result<Vec<Candidate>, sqlx::Error> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        r#"SELECT e.id, b.namespace, e.idle_stop_seconds, e.last_activity_at,
                  COALESCE(e.last_activity_at, e.started_at, e.created_at) AS effective_last_activity_at,
                  e.idle_stop_at,
                  e.suspended_at IS NOT NULL AS suspended
           FROM environments e
           JOIN sandbox_environment_backend b ON b.environment_id = e.id
           WHERE e.idle_stop_seconds > 0
             AND NOT (e.runtime_profile IN ('standard', 'metal-v2') AND e.isolation_tier <> 'confidential' AND e.idle_hibernate_seconds > 0)
             AND e.desired_state = 'started' AND e.state = 'running'
             AND COALESCE(e.last_activity_at, e.started_at, e.created_at)
                 < NOW() - make_interval(
                     secs => GREATEST(0, e.idle_stop_seconds - LEAST(300, GREATEST(60, e.idle_stop_seconds / 5)))
                 )
             AND {NO_OPEN_REQUEST}
           ORDER BY e.id"#
    )))
    .fetch_all(pool)
    .await
}

/// What the check does with one candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Decision {
    /// In use (outside the pre-stop warning window): record this as its
    /// activity and clear any warning, so the check skips it until its warning
    /// window comes around again.
    Active(time::OffsetDateTime),
    /// Inside the pre-stop warning window: record `stop_at` and warn attached
    /// sessions once per idle stretch.
    Warn {
        stop_at: time::OffsetDateTime,
        remaining_seconds: u32,
    },
    /// Its daemon has not answered for less than a timeout: ask again.
    Wait,
    /// Idle: stop it.
    Stop,
}

/// Classifies an idle duration from `last_active` against `idle_stop_seconds`
/// and its warning window.
fn decide_from_last_active(
    idle_stop_seconds: i32,
    last_active: time::OffsetDateTime,
    now: time::OffsetDateTime,
) -> Decision {
    let seen = last_active.min(now);
    let timeout = Duration::from_secs(u64::try_from(idle_stop_seconds).unwrap_or(0));
    let lead =
        Duration::from_secs(u64::try_from(warning_lead_seconds(idle_stop_seconds)).unwrap_or(0));
    let warn_after = timeout.saturating_sub(lead);
    let idle_for = codewire_orchestration_core::time_util::non_negative_std_duration(now - seen);
    if idle_for >= timeout {
        Decision::Stop
    } else if idle_for >= warn_after {
        let remaining = timeout.saturating_sub(idle_for);
        let remaining_seconds = u32::try_from(remaining.as_secs().max(1)).unwrap_or(u32::MAX);
        let stop_at = seen + time::Duration::seconds(i64::from(idle_stop_seconds));
        Decision::Warn {
            stop_at,
            remaining_seconds,
        }
    } else {
        Decision::Active(seen)
    }
}

/// Decides one candidate from its daemon's answer. `effective_last_activity_at`
/// is orchestration's own last-activity baseline (`COALESCE(last_activity_at,
/// started_at, created_at)`). `silent_since` is when its daemon first failed to
/// answer, as this worker remembers it.
pub(crate) fn decide(
    idle_stop_seconds: i32,
    effective_last_activity_at: time::OffsetDateTime,
    answer: &Result<DaemonActivity, String>,
    silent_since: Option<Instant>,
    now: time::OffsetDateTime,
    now_instant: Instant,
) -> Decision {
    let timeout = Duration::from_secs(u64::try_from(idle_stop_seconds).unwrap_or(0));
    match answer {
        Ok(DaemonActivity::LastActive(Some(seconds))) => {
            let daemon_seen =
                codewire_orchestration_core::time_util::from_unix_timestamp_parts(*seconds, 0)
                    .unwrap_or(now);
            let latest = daemon_seen.max(effective_last_activity_at);
            decide_from_last_active(idle_stop_seconds, latest, now)
        }
        Ok(DaemonActivity::LastActive(None)) => {
            decide_from_last_active(idle_stop_seconds, effective_last_activity_at, now)
        }
        Ok(DaemonActivity::Unsupported) => Decision::Active(now),
        // Silent for a whole timeout: its CPU and input are unknown, and
        // nothing orchestration saw is recent, so it stops.
        Err(_) => match silent_since {
            Some(since) if now_instant.duration_since(since) >= timeout => Decision::Stop,
            _ => Decision::Wait,
        },
    }
}

/// When each Sandbox's daemon first failed to answer. Kept in this worker
/// only: a restart forgets it, which only delays a stop by up to a timeout.
static SILENT_SINCE: LazyLock<Mutex<HashMap<String, Instant>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Forgets the silence of every Sandbox that is not a candidate now: one
/// that was active, stopped or gone since starts its silence again if it is
/// ever a candidate, so an old silence never stops it at its first failure.
pub(crate) fn forget_silence_of_others(
    silent: &mut HashMap<String, Instant>,
    candidates: &[Candidate],
) {
    silent.retain(|id, _| candidates.iter().any(|candidate| &candidate.id == id));
}

/// Stops the idle Sandboxes, once per reconciler tick.
pub(crate) async fn stop_idle_environments(ctx: &WorkerContext) {
    if !ctx.idle_stop.is_on() {
        return;
    }
    let candidates = match candidates(&ctx.pool).await {
        Ok(candidates) => candidates,
        Err(error) => {
            tracing::error!(error = %error, "reconciler: query idle environments");
            return;
        }
    };
    forget_silence_of_others(
        &mut SILENT_SINCE
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()),
        &candidates,
    );
    enum ActivityProbe {
        Suspended,
        Locked,
        Checked(Result<DaemonActivity, String>),
    }

    let include_guest_cpu = counts_guest_cpu(&ctx.sandbox_cfg.runtime_profile);
    let answers: Vec<(Candidate, ActivityProbe)> = futures::stream::iter(candidates)
        .map(|candidate| async move {
            if candidate.suspended {
                return (candidate, ActivityProbe::Suspended);
            }
            // Skip Sandboxes held under the sleep/quiesce lock (e.g., live
            // snapshot/checkpoint/fork capture) so polling port 7777 never
            // wakes a frozen VM.
            let sleep_lock =
                match crate::sleep_lock::try_lock_environment_sleep(&ctx.pool, &candidate.id).await
                {
                    Ok(Some(guard)) => guard,
                    Ok(None) => return (candidate, ActivityProbe::Locked),
                    Err(error) => {
                        tracing::warn!(
                            environment_id = candidate.id,
                            error = %error,
                            "reconciler: acquire sleep lock for idle stop activity check"
                        );
                        return (candidate, ActivityProbe::Locked);
                    }
                };
            let answer = environment_daemon_activity_for_worker(
                &ctx.pool,
                ctx.runtime.as_deref(),
                &ctx.sandbox_cfg.session_secret,
                &candidate.namespace,
                &candidate.id,
                include_guest_cpu,
            )
            .await
            .map_err(|error| error.to_string());
            sleep_lock.release().await;
            (candidate, ActivityProbe::Checked(answer))
        })
        .buffer_unordered(DAEMON_CALLS_AT_ONCE)
        .collect()
        .await;
    let svc = Service::<PgLifecycleStore>::for_pool(ctx.pool.clone());
    for (candidate, probe) in answers {
        let answer = match probe {
            ActivityProbe::Locked => continue,
            ActivityProbe::Suspended => None,
            ActivityProbe::Checked(answer) => Some(answer),
        };
        let silent_since = {
            let mut silent = SILENT_SINCE
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            match &answer {
                None | Some(Ok(_)) => {
                    silent.remove(&candidate.id);
                    None
                }
                Some(Err(_)) => Some(
                    *silent
                        .entry(candidate.id.clone())
                        .or_insert_with(Instant::now),
                ),
            }
        };
        let decision = match &answer {
            None => decide_from_last_active(
                candidate.idle_stop_seconds,
                candidate.effective_last_activity_at,
                time::OffsetDateTime::now_utc(),
            ),
            Some(answer) => decide(
                candidate.idle_stop_seconds,
                candidate.effective_last_activity_at,
                answer,
                silent_since,
                time::OffsetDateTime::now_utc(),
                Instant::now(),
            ),
        };
        match decision {
            Decision::Active(seen) => {
                if let Err(error) = record_activity(&ctx.pool, &candidate.id, seen).await {
                    tracing::warn!(environment_id = candidate.id, error = %error, "reconciler: record daemon activity");
                }
            }
            Decision::Warn {
                stop_at,
                remaining_seconds,
            } => {
                if candidate.idle_stop_at.is_some() {
                    continue;
                }
                match record_idle_stop_warning(
                    &ctx.pool,
                    &candidate.id,
                    candidate.last_activity_at,
                    stop_at,
                )
                .await
                {
                    Ok(true) => {
                        tracing::info!(
                            environment_id = candidate.id,
                            remaining_seconds,
                            "reconciler: recorded idle stop pre-warning"
                        );
                        if !candidate.suspended
                            && let Err(error) =
                                environment_daemon_notify_idle_stop_warning_for_worker(
                                    &ctx.pool,
                                    ctx.runtime.as_deref(),
                                    &ctx.sandbox_cfg.session_secret,
                                    &candidate.namespace,
                                    &candidate.id,
                                    remaining_seconds,
                                )
                                .await
                        {
                            tracing::debug!(
                                environment_id = candidate.id,
                                error = %error,
                                "reconciler: best-effort daemon idle stop warning failed"
                            );
                        }
                    }
                    Ok(false) => {}
                    Err(error) => {
                        tracing::warn!(
                            environment_id = candidate.id,
                            error = %error,
                            "reconciler: record idle stop pre-warning"
                        );
                    }
                }
            }
            Decision::Wait => {
                tracing::debug!(
                    environment_id = candidate.id,
                    "reconciler: idle check waits for a silent daemon"
                );
            }
            Decision::Stop => {
                match svc
                    .request_idle_stop(&candidate.id, candidate.last_activity_at)
                    .await
                {
                    Ok(true) => {
                        SILENT_SINCE
                            .lock()
                            .unwrap_or_else(|poison| poison.into_inner())
                            .remove(&candidate.id);
                        tracing::info!(
                            environment_id = candidate.id,
                            idle_stop_seconds = candidate.idle_stop_seconds,
                            "reconciler: stopping an idle sandbox"
                        );
                        let stopped = crate::audit::Lifecycle::Stopped {
                            reason: Some(crate::audit::PlatformReason::Idle),
                            idle_stop_seconds: u32::try_from(candidate.idle_stop_seconds).ok(),
                        };
                        crate::audit::record_platform(
                            &ctx.pool,
                            &candidate.id,
                            crate::audit::What::Lifecycle(stopped),
                        )
                        .await;
                        if let Err(error) = super::loops::enqueue_environment_reconcile(
                            ctx,
                            &candidate.id,
                            false,
                            "idle",
                        )
                        .await
                        {
                            tracing::error!(environment_id = candidate.id, error = %error, "reconciler: failed to enqueue reconcile for idle stop");
                        }
                    }
                    // Activity arrived during the check.
                    Ok(false) => {}
                    Err(error) => {
                        tracing::error!(environment_id = candidate.id, error = %error, "reconciler: idle stop");
                    }
                }
            }
        }
    }
}

/// Records the projected idle-stop deadline once per idle stretch, only while
/// the Sandbox is still running with unchanged `last_activity_at` and no open
/// request. Returns `true` when this call transitioned `idle_stop_at` from
/// `NULL` to `stop_at`.
pub(crate) async fn record_idle_stop_warning(
    pool: &PgPool,
    environment_id: &str,
    seen_activity: Option<time::OffsetDateTime>,
    stop_at: time::OffsetDateTime,
) -> Result<bool, sqlx::Error> {
    let result = sqlx::query(sqlx::AssertSqlSafe(format!(
        r#"UPDATE environments e
           SET idle_stop_at = $3
           WHERE e.id = $1
             AND e.desired_state = 'started'
             AND e.state = 'running'
             AND e.idle_stop_at IS NULL
             AND e.last_activity_at IS NOT DISTINCT FROM $2
             AND {NO_OPEN_REQUEST}"#
    )))
    .bind(environment_id)
    .bind(seen_activity)
    .bind(stop_at)
    .execute(pool)
    .await?;
    Ok(result.rows_affected() > 0)
}

/// Records `seen` as the Sandbox's activity, never moving it back, and clears
/// any active pre-stop warning.
pub(crate) async fn record_activity(
    pool: &PgPool,
    environment_id: &str,
    seen: time::OffsetDateTime,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE environments SET last_activity_at = $2, idle_stop_at = NULL \
         WHERE id = $1 AND (last_activity_at IS NULL OR last_activity_at < $2)",
    )
    .bind(environment_id)
    .bind(seen)
    .execute(pool)
    .await
    .map(|_| ())
}

/// When this process last wrote each Sandbox's activity.
static NOTED: LazyLock<Mutex<HashMap<String, Instant>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Notes activity orchestration carries itself, such as a preview request,
/// at most once a minute per Sandbox, without waiting for the write.
pub fn note_activity(pool: &PgPool, environment_id: &str) {
    let now = Instant::now();
    {
        let mut noted = NOTED.lock().unwrap_or_else(|poison| poison.into_inner());
        if noted
            .get(environment_id)
            .is_some_and(|last| now.duration_since(*last) < NOTE_INTERVAL)
        {
            return;
        }
        // Forget the Sandboxes not seen for a while, so the map stays small.
        noted.retain(|_, last| now.duration_since(*last) < NOTE_INTERVAL);
        noted.insert(environment_id.to_owned(), now);
    }
    let pool = pool.clone();
    let environment_id = environment_id.to_owned();
    tokio::spawn(async move {
        if let Err(error) =
            record_activity(&pool, &environment_id, time::OffsetDateTime::now_utc()).await
        {
            tracing::warn!(environment_id, error = %error, "record activity");
        }
    });
}

#[cfg(test)]
#[path = "idle_stop/tests.rs"]
mod tests;
