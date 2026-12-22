//! Scheduler integration and leader-gated background loop for Sandbox
//! automations (#6750).
//!
//! Periodically evaluates due unpaused automations (`next_run_at <= NOW()`),
//! derives a deterministic per-occurrence key (`scheduled:<rfc3339>`), and
//! routes admission through [`super::admit_scheduled_automation_run_core`].
//! Disabling `organizations.automations_enabled`, pausing an automation, or
//! removing/suspending the automation owner refuses admission with zero
//! `automation_runs` rows and zero Sandboxes, and advances `next_run_at` past
//! `NOW()` so re-enabling the organization never replays the disabled interval.

use std::sync::Arc;
use std::time::Duration;

#[cfg(test)]
use codewire_server_core::credit_enforcement::CreditEnforcement;
use codewire_server_core::{AppError, AppResult};
use sqlx::{PgConnection, PgPool};
use time::OffsetDateTime;
use tokio::sync::Semaphore;

#[cfg(test)]
use super::runner::AutomationSandboxBackend;
use super::runner::{PlatformSandboxBackend, execute_admitted_run};
use super::validation::{compute_next_run_at_in, parse_local_time};
use super::{AutomationRunRecord, AutomationRunStatus, admit_scheduled_automation_run_core};
#[cfg(test)]
use super::{AutomationRunTrigger, admit_automation_run_in_pool};
use crate::api::ApiState;
use crate::worker::loops::Leadership;

const AUTOMATIONS_POLL_INTERVAL: Duration = Duration::from_secs(10);
const DUE_BATCH_LIMIT: i64 = 64;
const PENDING_BATCH_LIMIT: i64 = 32;
const MAX_CONCURRENT_RUNS: usize = 8;
/// Runs still in `starting` or `running` past this age (start budget + action
/// budget + margin) are marked failed as abandoned after a replica crash.
const ABANDONED_RUN_MAX_AGE_SECS: i64 = 1_800;

#[derive(Debug, sqlx::FromRow)]
struct DueAutomationRow {
    id: String,
    org_id: String,
    weekday: Option<i16>,
    local_time: String,
    timezone: String,
    next_run_at: OffsetDateTime,
}

#[derive(Debug, sqlx::FromRow)]
struct PendingRunRow {
    id: String,
    org_id: String,
}

#[derive(Debug, Default)]
pub(crate) struct SchedulePollSummary {
    pub(crate) admitted: Vec<AutomationRunRecord>,
    pub(crate) skipped: usize,
}

/// Deterministic occurrence key carrying only the scheduled wall-clock
/// timestamp (no secrets or user data).
pub(crate) fn scheduled_occurrence_key(scheduled_at: OffsetDateTime) -> String {
    format!(
        "scheduled:{}",
        codewire_orchestration_core::time_util::format_rfc3339_secs(scheduled_at)
    )
}

/// Leader-gated background loop driving due scheduled automations, recovering
/// pending runs, and settling abandoned in-flight runs.
pub async fn automations_loop(state: ApiState, leadership: Arc<Leadership>) {
    let concurrency = Arc::new(Semaphore::new(MAX_CONCURRENT_RUNS));
    let mut ticker = tokio::time::interval(AUTOMATIONS_POLL_INTERVAL);
    ticker.tick().await;
    loop {
        ticker.tick().await;
        let Some(_pass) = leadership.pass() else {
            continue;
        };

        let now = OffsetDateTime::now_utc();
        let abandon_cutoff = now - time::Duration::seconds(ABANDONED_RUN_MAX_AGE_SECS);
        match fail_abandoned_runs_once(&state.pool, abandon_cutoff).await {
            Ok(0) => {}
            Ok(settled) => tracing::warn!(
                settled,
                "automations loop: marked abandoned in-flight runs as failed"
            ),
            Err(error) => tracing::warn!(
                error = %error,
                "automations loop: abandoned-run sweep failed"
            ),
        }

        match poll_due_automations_core(&state, now, DUE_BATCH_LIMIT).await {
            Ok(summary) => {
                if !summary.admitted.is_empty() || summary.skipped > 0 {
                    tracing::info!(
                        admitted = summary.admitted.len(),
                        skipped = summary.skipped,
                        "automations loop: processed due scheduled automations"
                    );
                }
                for run in summary.admitted {
                    spawn_bounded_run(&state, &concurrency, run.org_id, run.id);
                }
            }
            Err(error) => tracing::warn!(
                error = %error,
                "automations loop: failed to poll due automations"
            ),
        }

        match list_pending_runs(&state.pool, PENDING_BATCH_LIMIT).await {
            Ok(pending) => {
                for run in pending {
                    spawn_bounded_run(&state, &concurrency, run.org_id, run.id);
                }
            }
            Err(error) => tracing::warn!(
                error = %error,
                "automations loop: failed to list pending automation runs"
            ),
        }
    }
}

fn spawn_bounded_run(
    state: &ApiState,
    concurrency: &Arc<Semaphore>,
    org_id: String,
    run_id: String,
) {
    let Ok(permit) = concurrency.clone().try_acquire_owned() else {
        // At concurrency cap; pending run stays pending and will be picked up
        // on the next pass once an in-flight run finishes.
        return;
    };
    let run_state = state.clone();
    tokio::spawn(async move {
        let _permit = permit;
        let pool = run_state.pool.clone();
        let backend = PlatformSandboxBackend::new(run_state);
        if let Err(error) = execute_admitted_run(&pool, &backend, &org_id, &run_id).await {
            tracing::error!(
                org_id,
                run_id,
                error = %error,
                "automations loop: failed to execute run"
            );
        }
    });
}

/// Evaluates up to `batch_limit` due automations through
/// [`admit_scheduled_automation_run_core`], advancing `next_run_at` past `now`
/// on refusal so disabled or unauthorized intervals are never replayed.
pub(crate) async fn poll_due_automations_core(
    state: &ApiState,
    now: OffsetDateTime,
    batch_limit: i64,
) -> AppResult<SchedulePollSummary> {
    let due_rows = fetch_due_automations(&state.pool, now, batch_limit).await?;
    let mut summary = SchedulePollSummary::default();

    for due in due_rows {
        let occurrence_key = scheduled_occurrence_key(due.next_run_at);
        match admit_scheduled_automation_run_core(state, &due.org_id, &due.id, &occurrence_key)
            .await
        {
            Ok(run) => summary.admitted.push(run),
            Err(error) => {
                tracing::info!(
                    org_id = %due.org_id,
                    automation_id = %due.id,
                    occurrence_key = %occurrence_key,
                    error = %error,
                    "automations scheduler: refused due scheduled occurrence at admission"
                );
                advance_skipped_schedule(&state.pool, &due, now).await?;
                summary.skipped += 1;
            }
        }
    }

    Ok(summary)
}

/// Pool-level variant of [`poll_due_automations_core`] for deterministic
/// database tests that do not construct a full HTTP/Kubernetes [`ApiState`].
#[cfg(test)]
pub(crate) async fn poll_due_automations_in_pool(
    pool: &PgPool,
    credit_enforcement: CreditEnforcement,
    now: OffsetDateTime,
    batch_limit: i64,
) -> AppResult<SchedulePollSummary> {
    let due_rows = fetch_due_automations(pool, now, batch_limit).await?;
    let mut summary = SchedulePollSummary::default();

    for due in due_rows {
        let occurrence_key = scheduled_occurrence_key(due.next_run_at);
        match admit_automation_run_in_pool(
            pool,
            credit_enforcement,
            &due.org_id,
            &due.id,
            AutomationRunTrigger::Scheduled,
            Some(&occurrence_key),
            None,
        )
        .await
        {
            Ok(run) => summary.admitted.push(run),
            Err(_) => {
                advance_skipped_schedule(pool, &due, now).await?;
                summary.skipped += 1;
            }
        }
    }

    Ok(summary)
}

/// Executes up to `batch_limit` pending runs synchronously against `backend`.
#[cfg(test)]
pub(crate) async fn dispatch_pending_runs_once<B: AutomationSandboxBackend>(
    pool: &PgPool,
    backend: &B,
    batch_limit: i64,
) -> AppResult<Vec<AutomationRunRecord>> {
    let pending = list_pending_runs(pool, batch_limit).await?;
    let mut completed = Vec::with_capacity(pending.len());
    for run in pending {
        if let Some(record) = execute_admitted_run(pool, backend, &run.org_id, &run.id).await? {
            completed.push(record);
        }
    }
    Ok(completed)
}

/// Advances any stale (`next_run_at <= now`) unpaused automations in `org_id`
/// to their next future occurrence. Called when an organization transitions
/// `automations_enabled` from `false` to `true` so occurrences missed while
/// disabled are never replayed.
pub(crate) async fn advance_stale_schedules_in(
    conn: &mut PgConnection,
    org_id: &str,
    now: OffsetDateTime,
) -> AppResult<usize> {
    let stale: Vec<DueAutomationRow> = sqlx::query_as(
        r#"SELECT id, org_id, weekday, local_time, timezone, next_run_at
           FROM automations
           WHERE org_id = $1
             AND NOT paused
             AND next_run_at IS NOT NULL
             AND next_run_at <= $2
           FOR UPDATE"#,
    )
    .bind(org_id)
    .bind(now)
    .fetch_all(&mut *conn)
    .await
    .map_err(AppError::from)?;

    let mut advanced = 0;
    for row in stale {
        let (_, hour, minute) = parse_local_time(&row.local_time)?;
        let next_run =
            compute_next_run_at_in(&mut *conn, now, hour, minute, &row.timezone, row.weekday)
                .await?;
        sqlx::query(
            r#"UPDATE automations
               SET next_run_at = $3, updated_at = NOW()
               WHERE id = $1 AND org_id = $2 AND NOT paused"#,
        )
        .bind(&row.id)
        .bind(org_id)
        .bind(next_run)
        .execute(&mut *conn)
        .await
        .map_err(AppError::from)?;
        advanced += 1;
    }
    Ok(advanced)
}

/// Marks in-flight runs (`starting` or `running`) older than `cutoff` as
/// `failed` so a replica crash never leaves a run stuck forever.
pub(crate) async fn fail_abandoned_runs_once(
    pool: &PgPool,
    cutoff: OffsetDateTime,
) -> AppResult<usize> {
    let result = sqlx::query(
        r#"UPDATE automation_runs
           SET status = $2,
               error_code = 'runner_abandoned',
               error_message = 'automation runner stopped before completing the run',
               finished_at = NOW()
           WHERE status IN ($3, $4)
             AND started_at < $1"#,
    )
    .bind(cutoff)
    .bind(AutomationRunStatus::Failed.as_str())
    .bind(AutomationRunStatus::Starting.as_str())
    .bind(AutomationRunStatus::Running.as_str())
    .execute(pool)
    .await
    .map_err(AppError::from)?;
    Ok(usize::try_from(result.rows_affected()).unwrap_or(usize::MAX))
}

async fn fetch_due_automations(
    pool: &PgPool,
    now: OffsetDateTime,
    batch_limit: i64,
) -> AppResult<Vec<DueAutomationRow>> {
    sqlx::query_as(
        r#"SELECT id, org_id, weekday, local_time, timezone, next_run_at
           FROM automations
           WHERE NOT paused
             AND next_run_at IS NOT NULL
             AND next_run_at <= $1
           ORDER BY next_run_at ASC, id ASC
           LIMIT $2"#,
    )
    .bind(now)
    .bind(batch_limit)
    .fetch_all(pool)
    .await
    .map_err(AppError::from)
}

async fn list_pending_runs(pool: &PgPool, batch_limit: i64) -> AppResult<Vec<PendingRunRow>> {
    sqlx::query_as(
        r#"SELECT id, org_id
           FROM automation_runs
           WHERE status = $1
           ORDER BY started_at ASC, id ASC
           LIMIT $2"#,
    )
    .bind(AutomationRunStatus::Pending.as_str())
    .bind(batch_limit)
    .fetch_all(pool)
    .await
    .map_err(AppError::from)
}

async fn advance_skipped_schedule(
    pool: &PgPool,
    due: &DueAutomationRow,
    now: OffsetDateTime,
) -> AppResult<()> {
    let (_, hour, minute) = parse_local_time(&due.local_time)?;
    let mut tx = pool.begin().await.map_err(AppError::from)?;
    let next_run =
        compute_next_run_at_in(&mut tx, now, hour, minute, &due.timezone, due.weekday).await?;
    sqlx::query(
        r#"UPDATE automations
           SET next_run_at = $4, updated_at = NOW()
           WHERE id = $1
             AND org_id = $2
             AND NOT paused
             AND next_run_at = $3"#,
    )
    .bind(&due.id)
    .bind(&due.org_id)
    .bind(due.next_run_at)
    .bind(next_run)
    .execute(&mut *tx)
    .await
    .map_err(AppError::from)?;
    tx.commit().await.map_err(AppError::from)?;
    Ok(())
}
