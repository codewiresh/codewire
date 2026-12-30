//! PostgreSQL persistence for `public.orchestration_jobs`: atomic outbox
//! enqueue + `pg_notify`, `FOR UPDATE SKIP LOCKED` claiming, lease heartbeats,
//! step transitions (with `environment_lifecycle_journal` entries), retry
//! backoff, and admin inspection queries.

use std::time::Duration;

use sqlx::{PgPool, Postgres, Transaction};

use super::{
    EnqueueJobRequest, EnqueueOutcome, JobKind, JobListFilter, JobState, JobStep,
    ORCHESTRATION_JOBS_CHANNEL, OrchestrationJobRow,
};

const COLUMNS: &str = "id, kind, subject_id, environment_id, generation, state, step, \
                       payload_json, checkpoint_json, run_after, lease_owner, lease_expires_at, \
                       attempts, max_attempts, last_error, created_at, updated_at, completed_at";

const J_COLUMNS: &str = "j.id, j.kind, j.subject_id, j.environment_id, j.generation, j.state, \
                         j.step, j.payload_json, j.checkpoint_json, j.run_after, j.lease_owner, \
                         j.lease_expires_at, j.attempts, j.max_attempts, j.last_error, \
                         j.created_at, j.updated_at, j.completed_at";

/// Identifying lease metadata shared across step-transition and terminal
/// mutations on a claimed [`OrchestrationJobRow`].
#[derive(Debug, Clone, Copy)]
pub struct JobLeaseRef<'a> {
    pub job_id: &'a str,
    pub lease_owner: &'a str,
    pub kind: &'a str,
    pub environment_id: Option<&'a str>,
}

/// Atomically enqueue a job and emit `pg_notify('orchestration_jobs', kind)`
/// inside the caller's open transaction.
///
/// Uses the partial unique index `orchestration_jobs_active_subject_uidx` so
/// duplicate active enqueues for `(kind, subject_id)` are a safe idempotent
/// no-op without raising a unique-violation error or aborting the transaction.
pub async fn enqueue_job_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    req: &EnqueueJobRequest,
) -> Result<EnqueueOutcome, sqlx::Error> {
    let job_id = super::operations::new_operation_id();
    let kind = req.kind.as_str();
    let step = req.kind.initial_step().as_str();
    let initial_checkpoint = serde_json::json!({
        "last_progress_at": super::operations::format_progress_timestamp(time::OffsetDateTime::now_utc()),
    });

    let inserted: Option<String> = sqlx::query_scalar(
        "INSERT INTO public.orchestration_jobs
             (id, kind, subject_id, environment_id, generation, state, step, payload_json, checkpoint_json, max_attempts)
         VALUES ($1, $2, $3, $4, $5, 'pending', $6, $7, $8, $9)
         ON CONFLICT (kind, subject_id) WHERE state IN ('pending', 'running')
         DO NOTHING
         RETURNING id",
    )
    .bind(&job_id)
    .bind(kind)
    .bind(&req.subject_id)
    .bind(req.environment_id.as_deref())
    .bind(req.generation)
    .bind(step)
    .bind(&req.payload)
    .bind(&initial_checkpoint)
    .bind(req.max_attempts)
    .fetch_optional(&mut **tx)
    .await?;

    if let Some(id) = inserted {
        sqlx::query("SELECT pg_catalog.pg_notify($1, $2)")
            .bind(ORCHESTRATION_JOBS_CHANNEL)
            .bind(kind)
            .execute(&mut **tx)
            .await?;
        Ok(EnqueueOutcome::Enqueued { job_id: id })
    } else {
        Ok(EnqueueOutcome::AlreadyActive)
    }
}

/// Atomically enqueue a job (or resolve the already-active single-flight job
/// for `(kind, subject_id)`) and return its stable `op_...` identifier.
pub async fn enqueue_job_returning_id_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    req: &EnqueueJobRequest,
) -> Result<String, sqlx::Error> {
    match enqueue_job_in_tx(tx, req).await? {
        EnqueueOutcome::Enqueued { job_id } => Ok(job_id),
        EnqueueOutcome::AlreadyActive => {
            let existing: Option<String> = sqlx::query_scalar(
                "SELECT id
                   FROM public.orchestration_jobs
                  WHERE kind = $1
                    AND subject_id = $2
                    AND state IN ('pending', 'running')
                  ORDER BY created_at DESC
                  LIMIT 1",
            )
            .bind(req.kind.as_str())
            .bind(&req.subject_id)
            .fetch_optional(&mut **tx)
            .await?;
            Ok(existing.unwrap_or_else(super::operations::new_operation_id))
        }
    }
}

/// Convenience single-transaction wrapper around [`enqueue_job_returning_id_in_tx`].
pub async fn enqueue_job_returning_id(
    pool: &PgPool,
    req: &EnqueueJobRequest,
) -> Result<String, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let job_id = enqueue_job_returning_id_in_tx(&mut tx, req).await?;
    tx.commit().await?;
    Ok(job_id)
}

/// Convenience single-transaction wrapper around [`enqueue_job_in_tx`].
pub async fn enqueue_job(
    pool: &PgPool,
    req: &EnqueueJobRequest,
) -> Result<EnqueueOutcome, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let outcome = enqueue_job_in_tx(&mut tx, req).await?;
    tx.commit().await?;
    Ok(outcome)
}

/// Claim the next eligible orchestration job using
/// `SELECT ... FOR UPDATE SKIP LOCKED`, restricted to kinds owned by
/// `codewire-orchestration-worker` (never stealing billing-owned jobs).
///
/// Picks either a `pending` job whose `run_after <= now()` or a `running` job
/// whose `lease_expires_at <= now()` (crashed worker reclaim), transitions it
/// to `running`, stamps `lease_owner` + `lease_expires_at`, and increments
/// `attempts`.
pub async fn claim_next_job(
    pool: &PgPool,
    lease_owner: &str,
    lease_ttl: Duration,
) -> Result<Option<OrchestrationJobRow>, sqlx::Error> {
    claim_next_job_for_kinds(
        pool,
        lease_owner,
        lease_ttl,
        JobKind::ORCHESTRATION_WORKER_KINDS,
    )
    .await
}

/// Claim the next eligible job matching `kinds` using
/// `SELECT ... FOR UPDATE SKIP LOCKED`.
pub async fn claim_next_job_for_kinds(
    pool: &PgPool,
    lease_owner: &str,
    lease_ttl: Duration,
    kinds: &[&str],
) -> Result<Option<OrchestrationJobRow>, sqlx::Error> {
    let lease_secs = lease_ttl.as_secs_f64().max(1.0);
    sqlx::query_as::<_, OrchestrationJobRow>(sqlx::AssertSqlSafe(format!(
        "WITH next_job AS (
             SELECT id
               FROM public.orchestration_jobs
              WHERE kind = ANY($3)
                AND attempts < max_attempts
                AND (
                    (state = 'pending' AND run_after <= now())
                    OR (state = 'running' AND lease_expires_at IS NOT NULL AND lease_expires_at <= now())
                )
              ORDER BY run_after ASC, created_at ASC
              FOR UPDATE SKIP LOCKED
              LIMIT 1
         )
         UPDATE public.orchestration_jobs j
            SET state = 'running',
                lease_owner = $1,
                lease_expires_at = now() + make_interval(secs => $2),
                attempts = j.attempts + 1,
                updated_at = now()
           FROM next_job
          WHERE j.id = next_job.id
          RETURNING {J_COLUMNS}"
    )))
    .bind(lease_owner)
    .bind(lease_secs)
    .bind(kinds)
    .fetch_optional(pool)
    .await
}

/// Extend an active worker's lease heartbeat. Returns `false` if the lease was
/// lost or the job is no longer running under `lease_owner`.
pub async fn renew_lease(
    pool: &PgPool,
    job_id: &str,
    lease_owner: &str,
    lease_ttl: Duration,
) -> Result<bool, sqlx::Error> {
    let lease_secs = lease_ttl.as_secs_f64().max(1.0);
    let result = sqlx::query(
        "UPDATE public.orchestration_jobs
            SET lease_expires_at = now() + make_interval(secs => $3),
                updated_at = now()
          WHERE id = $1
            AND state = 'running'
            AND lease_owner = $2",
    )
    .bind(job_id)
    .bind(lease_owner)
    .bind(lease_secs)
    .execute(pool)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// Advance a leased running job to `next_step` and persist `checkpoint_json`.
///
/// When `environment_id` is present, records a structured step transition in
/// `environment_lifecycle_journal` inside the same transaction so operators
/// have a durable Temporal-UI replacement timeline.
pub async fn advance_step(
    pool: &PgPool,
    lease: JobLeaseRef<'_>,
    from_step: JobStep,
    next_step: JobStep,
    checkpoint: &serde_json::Value,
) -> Result<bool, sqlx::Error> {
    let mut merged = checkpoint.clone();
    if let Some(map) = merged.as_object_mut() {
        map.insert(
            "last_completed_step".to_owned(),
            serde_json::json!(from_step.as_str()),
        );
        map.insert(
            "last_progress_at".to_owned(),
            serde_json::json!(super::operations::format_progress_timestamp(
                time::OffsetDateTime::now_utc()
            )),
        );
    }
    let mut tx = pool.begin().await?;
    let result = sqlx::query(
        "UPDATE public.orchestration_jobs
            SET step = $3,
                checkpoint_json = checkpoint_json || $4::jsonb,
                updated_at = now()
          WHERE id = $1
            AND state = 'running'
            AND lease_owner = $2",
    )
    .bind(lease.job_id)
    .bind(lease.lease_owner)
    .bind(next_step.as_str())
    .bind(&merged)
    .execute(&mut *tx)
    .await?;
    if result.rows_affected() != 1 {
        return Ok(false);
    }
    if let Some(env_id) = lease.environment_id {
        record_job_journal_in_tx(
            &mut tx,
            env_id,
            lease.job_id,
            lease.kind,
            "step_transition",
            "completed",
            Some(from_step.as_str()),
            Some(next_step.as_str()),
            None,
        )
        .await?;
    }
    tx.commit().await?;
    Ok(true)
}

/// Mark a leased running job `completed`, clearing its lease and recording a
/// completion entry in `environment_lifecycle_journal` when applicable.
pub async fn complete_job(
    pool: &PgPool,
    lease: JobLeaseRef<'_>,
    final_step: JobStep,
    checkpoint: &serde_json::Value,
) -> Result<bool, sqlx::Error> {
    let mut merged = checkpoint.clone();
    if let Some(map) = merged.as_object_mut() {
        map.insert(
            "last_completed_step".to_owned(),
            serde_json::json!(final_step.as_str()),
        );
        map.insert(
            "last_progress_at".to_owned(),
            serde_json::json!(super::operations::format_progress_timestamp(
                time::OffsetDateTime::now_utc()
            )),
        );
    }
    let mut tx = pool.begin().await?;
    let result = sqlx::query(
        "UPDATE public.orchestration_jobs
            SET state = 'completed',
                checkpoint_json = checkpoint_json || $3::jsonb,
                lease_owner = NULL,
                lease_expires_at = NULL,
                last_error = NULL,
                updated_at = now(),
                completed_at = now()
          WHERE id = $1
            AND state = 'running'
            AND lease_owner = $2",
    )
    .bind(lease.job_id)
    .bind(lease.lease_owner)
    .bind(&merged)
    .execute(&mut *tx)
    .await?;
    if result.rows_affected() != 1 {
        return Ok(false);
    }
    if let Some(env_id) = lease.environment_id {
        record_job_journal_in_tx(
            &mut tx,
            env_id,
            lease.job_id,
            lease.kind,
            "completed",
            "completed",
            Some(final_step.as_str()),
            Some("completed"),
            None,
        )
        .await?;
    }
    tx.commit().await?;
    Ok(true)
}

/// Reschedule a leased running job for retry with backoff at the current step,
/// or transition it to terminal `failed` if `attempts >= max_attempts`.
pub async fn retry_or_fail_job(
    pool: &PgPool,
    lease: JobLeaseRef<'_>,
    step: JobStep,
    error_message: &str,
    backoff: Duration,
) -> Result<Option<JobState>, sqlx::Error> {
    retry_or_fail_job_at_step(pool, lease, step, step, error_message, backoff).await
}

/// Reschedule a leased running job for retry with backoff at `next_step` (e.g.
/// returning from `Verify` back to `Execute` with exponential backoff), or
/// transition it to terminal `failed` if `attempts >= max_attempts`.
pub async fn retry_or_fail_job_at_step(
    pool: &PgPool,
    lease: JobLeaseRef<'_>,
    from_step: JobStep,
    next_step: JobStep,
    error_message: &str,
    backoff: Duration,
) -> Result<Option<JobState>, sqlx::Error> {
    let backoff_secs = backoff.as_secs_f64().max(0.1);
    let truncated_error: String = error_message.chars().take(1024).collect();
    let typed_failure = JobKind::parse(lease.kind)
        .map(|k| super::operations::typed_failure_code_for_step(k, from_step))
        .unwrap_or("step_failed");
    let fail_patch = serde_json::json!({
        "failure_code": typed_failure,
        "last_progress_at": super::operations::format_progress_timestamp(
            time::OffsetDateTime::now_utc()
        ),
    });
    let mut tx = pool.begin().await?;
    let new_state: Option<String> = sqlx::query_scalar(
        "UPDATE public.orchestration_jobs
            SET state = CASE WHEN attempts >= max_attempts THEN 'failed' ELSE 'pending' END,
                step = CASE WHEN attempts >= max_attempts THEN step ELSE $5 END,
                run_after = CASE
                    WHEN attempts >= max_attempts THEN run_after
                    ELSE now() + make_interval(secs => $4)
                END,
                checkpoint_json = CASE
                    WHEN attempts >= max_attempts THEN checkpoint_json || $6::jsonb
                    ELSE checkpoint_json
                END,
                lease_owner = NULL,
                lease_expires_at = NULL,
                last_error = $3,
                updated_at = now(),
                completed_at = CASE WHEN attempts >= max_attempts THEN now() ELSE NULL END
          WHERE id = $1
            AND state = 'running'
            AND lease_owner = $2
          RETURNING state",
    )
    .bind(lease.job_id)
    .bind(lease.lease_owner)
    .bind(&truncated_error)
    .bind(backoff_secs)
    .bind(next_step.as_str())
    .bind(&fail_patch)
    .fetch_optional(&mut *tx)
    .await?;

    let parsed = new_state.as_deref().and_then(JobState::parse);
    if let (Some(env_id), Some(state)) = (lease.environment_id, parsed) {
        let status = if state == JobState::Failed {
            "failed"
        } else {
            "retrying"
        };
        record_job_journal_in_tx(
            &mut tx,
            env_id,
            lease.job_id,
            lease.kind,
            from_step.as_str(),
            status,
            Some(from_step.as_str()),
            Some(state.as_str()),
            Some(&truncated_error),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(parsed)
}

/// Immediately mark a leased running job terminally `failed` (for non-retryable
/// errors).
pub async fn fail_job(
    pool: &PgPool,
    lease: JobLeaseRef<'_>,
    step: JobStep,
    error_message: &str,
) -> Result<bool, sqlx::Error> {
    let truncated_error: String = error_message.chars().take(1024).collect();
    let typed_failure = JobKind::parse(lease.kind)
        .map(|k| super::operations::typed_failure_code_for_step(k, step))
        .unwrap_or("step_failed");
    let fail_patch = serde_json::json!({
        "failure_code": typed_failure,
        "last_progress_at": super::operations::format_progress_timestamp(
            time::OffsetDateTime::now_utc()
        ),
    });
    let mut tx = pool.begin().await?;
    let result = sqlx::query(
        "UPDATE public.orchestration_jobs
            SET state = 'failed',
                checkpoint_json = checkpoint_json || $4::jsonb,
                lease_owner = NULL,
                lease_expires_at = NULL,
                last_error = $3,
                updated_at = now(),
                completed_at = now()
          WHERE id = $1
            AND state = 'running'
            AND lease_owner = $2",
    )
    .bind(lease.job_id)
    .bind(lease.lease_owner)
    .bind(&truncated_error)
    .bind(&fail_patch)
    .execute(&mut *tx)
    .await?;
    if result.rows_affected() != 1 {
        return Ok(false);
    }
    if let Some(env_id) = lease.environment_id {
        record_job_journal_in_tx(
            &mut tx,
            env_id,
            lease.job_id,
            lease.kind,
            step.as_str(),
            "failed",
            Some(step.as_str()),
            Some("failed"),
            Some(&truncated_error),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(true)
}

/// Release a leased running job back to `pending` during graceful worker
/// shutdown without burning an attempt or ever transitioning it to `failed`.
pub async fn release_lease_for_drain(
    pool: &PgPool,
    lease: JobLeaseRef<'_>,
) -> Result<bool, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let result = sqlx::query(
        "UPDATE public.orchestration_jobs
            SET state = 'pending',
                run_after = now(),
                lease_owner = NULL,
                lease_expires_at = NULL,
                attempts = GREATEST(attempts - 1, 0),
                updated_at = now()
          WHERE id = $1
            AND state = 'running'
            AND lease_owner = $2",
    )
    .bind(lease.job_id)
    .bind(lease.lease_owner)
    .execute(&mut *tx)
    .await?;
    if result.rows_affected() != 1 {
        return Ok(false);
    }
    sqlx::query("SELECT pg_catalog.pg_notify($1, $2)")
        .bind(ORCHESTRATION_JOBS_CHANNEL)
        .bind(lease.kind)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(true)
}

/// Defer a running job back to `pending` after `delay` without consuming a
/// retry attempt. Used when a step is waiting on an asynchronous cross-service
/// job (e.g. billing teardown) or subordinate deletion operations.
pub async fn defer_job(
    pool: &PgPool,
    lease: JobLeaseRef<'_>,
    delay: Duration,
) -> Result<bool, sqlx::Error> {
    let delay_secs = delay.as_secs_f64().max(0.1);
    let result = sqlx::query(
        "UPDATE public.orchestration_jobs
            SET state = 'pending',
                run_after = now() + make_interval(secs => $3),
                lease_owner = NULL,
                lease_expires_at = NULL,
                attempts = GREATEST(attempts - 1, 0),
                updated_at = now()
          WHERE id = $1
            AND state = 'running'
            AND lease_owner = $2",
    )
    .bind(lease.job_id)
    .bind(lease.lease_owner)
    .bind(delay_secs)
    .execute(pool)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// Inspect the latest job state and error for `(kind, subject_id)`.
pub async fn latest_job_state(
    pool: &PgPool,
    kind: JobKind,
    subject_id: &str,
) -> Result<Option<(JobState, Option<String>)>, sqlx::Error> {
    let row: Option<(String, Option<String>)> = sqlx::query_as(
        "SELECT state, last_error
           FROM public.orchestration_jobs
          WHERE kind = $1
            AND subject_id = $2
          ORDER BY created_at DESC
          LIMIT 1",
    )
    .bind(kind.as_str())
    .bind(subject_id)
    .fetch_optional(pool)
    .await?;
    Ok(row.and_then(|(state, err)| JobState::parse(&state).map(|parsed| (parsed, err))))
}

/// Reclaim expired `running` job leases by moving them back to `pending` (or
/// `failed` when `attempts >= max_attempts`), releasing any orphaned
/// `inline-op-active:*` generation claim on those environments when no other
/// job is running for them, and notifying workers.
pub async fn reclaim_expired_leases(pool: &PgPool) -> Result<u64, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let expired: Vec<(String, Option<String>)> = sqlx::query_as(
        "UPDATE public.orchestration_jobs
            SET state = CASE WHEN attempts >= max_attempts THEN 'failed' ELSE 'pending' END,
                lease_owner = NULL,
                lease_expires_at = NULL,
                run_after = now(),
                last_error = COALESCE(last_error, 'worker lease expired'),
                updated_at = now(),
                completed_at = CASE WHEN attempts >= max_attempts THEN now() ELSE NULL END
          WHERE state = 'running'
            AND lease_expires_at IS NOT NULL
            AND lease_expires_at <= now()
          RETURNING state, environment_id",
    )
    .fetch_all(&mut *tx)
    .await?;

    let reclaimed_total = expired.len();
    let reclaimed_pending = expired
        .iter()
        .filter(|(state, _)| state == "pending")
        .count();

    let mut env_ids: Vec<String> = expired
        .into_iter()
        .filter_map(|(_, env_id)| env_id)
        .collect();
    env_ids.sort();
    env_ids.dedup();
    for env_id in env_ids {
        let done_run_id =
            crate::worker::activity_authority::inline_op_done_run_id("reclaimed", &env_id);
        sqlx::query(
            "UPDATE public.environment_operation_generation_claims c
                SET workflow_run_id = $2
               FROM public.environments e
              WHERE c.environment_id = $1
                AND e.id = c.environment_id
                AND c.generation = e.environment_operation_generation
                AND c.workflow_run_id LIKE $3
                AND NOT EXISTS (
                    SELECT 1
                      FROM public.orchestration_jobs j
                     WHERE j.environment_id = $1
                       AND j.state = 'running'
                )",
        )
        .bind(&env_id)
        .bind(&done_run_id)
        .bind(format!(
            "{}%",
            crate::worker::activity_authority::INLINE_OP_ACTIVE_PREFIX
        ))
        .execute(&mut *tx)
        .await?;
    }

    if reclaimed_pending > 0 {
        sqlx::query("SELECT pg_catalog.pg_notify($1, 'reclaimed')")
            .bind(ORCHESTRATION_JOBS_CHANNEL)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(u64::try_from(reclaimed_total).unwrap_or(0))
}

/// List jobs for the admin inspection view (`GET /admin/jobs`).
pub async fn list_jobs(
    pool: &PgPool,
    filter: &JobListFilter,
) -> Result<Vec<OrchestrationJobRow>, sqlx::Error> {
    let limit = filter.limit.clamp(1, 200);
    let kind = filter.kind.map(|k| k.as_str());
    let state = filter.state.map(|s| s.as_str());
    sqlx::query_as::<_, OrchestrationJobRow>(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS}
           FROM public.orchestration_jobs
          WHERE ($1::text IS NULL OR kind = $1)
            AND ($2::text IS NULL OR state = $2)
            AND ($3::text IS NULL OR environment_id = $3)
            AND ($4::text IS NULL OR subject_id = $4)
          ORDER BY updated_at DESC, created_at DESC
          LIMIT $5"
    )))
    .bind(kind)
    .bind(state)
    .bind(filter.environment_id.as_deref())
    .bind(filter.subject_id.as_deref())
    .bind(limit)
    .fetch_all(pool)
    .await
}

/// Write a best-effort journal entry into `environment_lifecycle_journal` if
/// the referenced environment still exists (environments may be deleted during
/// `destroy_gc` or post-deletion cleanup).
#[allow(clippy::too_many_arguments)]
async fn record_job_journal_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    environment_id: &str,
    job_id: &str,
    kind: &str,
    phase: &str,
    status: &str,
    from_state: Option<&str>,
    to_state: Option<&str>,
    reason: Option<&str>,
) -> Result<(), sqlx::Error> {
    let metadata = serde_json::json!({
        "job_id": job_id,
        "job_kind": kind,
    });
    sqlx::query(
        "INSERT INTO public.environment_lifecycle_journal
             (id, environment_id, kind, actor, phase, status, from_state, to_state, checkpoint, reason, metadata)
         SELECT $1, e.id, 'checkpoint', 'orchestration_jobs', $3, $4, $5, $6, $3, $7, $8
           FROM public.environments e
          WHERE e.id = $2",
    )
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(environment_id)
    .bind(phase)
    .bind(status)
    .bind(from_state)
    .bind(to_state)
    .bind(reason)
    .bind(metadata)
    .execute(&mut **tx)
    .await?;
    Ok(())
}
