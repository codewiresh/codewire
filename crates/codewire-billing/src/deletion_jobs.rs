//! Native NVMe Postgres `orchestration_jobs` worker for `codewire-billing`
//! (D3B Phase 4, #8840).
//!
//! Claims and executes billing-owned deletion jobs (`org_billing_teardown`,
//! `account_stripe_cleanup`, `account_deleted_mail`) via
//! `LISTEN orchestration_jobs` + `FOR UPDATE SKIP LOCKED`, eliminating the
//! Temporal dependency for cross-service organization and account deletion.

use std::time::Duration;

use codewire_server_core::account_deletion::{self, AccountDeletionPhase};
use sqlx::postgres::PgListener;
use sqlx::{FromRow, PgPool};

use crate::billing_teardown::{
    OrganizationBillingTeardownInput, delete_account_stripe_customers,
    finalize_organization_billing,
};
use crate::email::EmailClient;
use crate::stripe_client::StripeHandle;

/// Postgres `LISTEN`/`NOTIFY` channel shared with `codewire-orchestration-worker`.
pub const ORCHESTRATION_JOBS_CHANNEL: &str = "orchestration_jobs";

/// Environment variable disabling Temporal Server integration.
pub const TEMPORAL_DISABLED_ENV: &str = "CODEWIRE_TEMPORAL_DISABLED";

/// Job kinds owned exclusively by `codewire-billing`.
pub const BILLING_JOB_KINDS: &[&str] = &[
    "org_billing_teardown",
    "account_stripe_cleanup",
    "account_deleted_mail",
];

const LEASE_TTL: Duration = Duration::from_secs(60);
const FALLBACK_POLL_INTERVAL: Duration = Duration::from_secs(2);
const MAX_RETRY_BACKOFF_SECS: u64 = 60;

/// Whether Temporal Server integration is disabled for this process.
pub fn temporal_disabled() -> bool {
    std::env::var(TEMPORAL_DISABLED_ENV)
        .ok()
        .as_deref()
        .map(str::trim)
        .is_some_and(|v| {
            v == "1" || v.eq_ignore_ascii_case("true") || v.eq_ignore_ascii_case("yes")
        })
}

#[derive(Debug, Clone, FromRow)]
struct BillingJobRow {
    id: String,
    kind: String,
    subject_id: String,
    generation: i64,
    payload_json: serde_json::Value,
    attempts: i32,
    max_attempts: i32,
}

fn retry_backoff_secs(attempts: i32) -> f64 {
    let shift = u32::try_from(attempts.saturating_sub(1))
        .unwrap_or(0)
        .min(6);
    let secs = 1u64
        .checked_shl(shift)
        .unwrap_or(MAX_RETRY_BACKOFF_SECS)
        .min(MAX_RETRY_BACKOFF_SECS);
    secs as f64
}

fn parent_notify_kind(billing_kind: &str) -> &'static str {
    match billing_kind {
        "org_billing_teardown" => "organization_deletion",
        _ => "account_deletion",
    }
}

async fn claim_next_billing_job(
    pool: &PgPool,
    lease_owner: &str,
) -> Result<Option<BillingJobRow>, sqlx::Error> {
    let lease_secs = LEASE_TTL.as_secs_f64();
    sqlx::query_as::<_, BillingJobRow>(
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
          RETURNING j.id, j.kind, j.subject_id, j.generation, j.payload_json, j.attempts, j.max_attempts",
    )
    .bind(lease_owner)
    .bind(lease_secs)
    .bind(BILLING_JOB_KINDS)
    .fetch_optional(pool)
    .await
}

async fn complete_billing_job(
    pool: &PgPool,
    job: &BillingJobRow,
    lease_owner: &str,
    checkpoint: &serde_json::Value,
) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    let updated = sqlx::query(
        "UPDATE public.orchestration_jobs
            SET state = 'completed',
                checkpoint_json = $3,
                lease_owner = NULL,
                lease_expires_at = NULL,
                last_error = NULL,
                completed_at = now(),
                updated_at = now()
          WHERE id = $1
            AND state = 'running'
            AND lease_owner = $2",
    )
    .bind(&job.id)
    .bind(lease_owner)
    .bind(checkpoint)
    .execute(&mut *tx)
    .await?;
    if updated.rows_affected() == 1 {
        // Wake up the parent orchestration_deletion or account_deletion job immediately.
        sqlx::query(
            "UPDATE public.orchestration_jobs
                SET run_after = LEAST(run_after, now()),
                    updated_at = now()
              WHERE kind = $1
                AND subject_id = $2
                AND state = 'pending'",
        )
        .bind(parent_notify_kind(&job.kind))
        .bind(&job.subject_id)
        .execute(&mut *tx)
        .await?;
        sqlx::query("SELECT pg_catalog.pg_notify($1, $2)")
            .bind(ORCHESTRATION_JOBS_CHANNEL)
            .bind(parent_notify_kind(&job.kind))
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await
}

async fn retry_or_fail_billing_job(
    pool: &PgPool,
    job: &BillingJobRow,
    lease_owner: &str,
    error_message: &str,
) -> Result<(), sqlx::Error> {
    let terminal = job.attempts >= job.max_attempts;
    let backoff_secs = retry_backoff_secs(job.attempts);
    let mut tx = pool.begin().await?;
    let updated = if terminal {
        sqlx::query(
            "UPDATE public.orchestration_jobs
                SET state = 'failed',
                    lease_owner = NULL,
                    lease_expires_at = NULL,
                    last_error = $3,
                    completed_at = now(),
                    updated_at = now()
              WHERE id = $1
                AND state = 'running'
                AND lease_owner = $2",
        )
        .bind(&job.id)
        .bind(lease_owner)
        .bind(error_message)
        .execute(&mut *tx)
        .await?
    } else {
        sqlx::query(
            "UPDATE public.orchestration_jobs
                SET state = 'pending',
                    run_after = now() + make_interval(secs => $4),
                    lease_owner = NULL,
                    lease_expires_at = NULL,
                    last_error = $3,
                    updated_at = now()
              WHERE id = $1
                AND state = 'running'
                AND lease_owner = $2",
        )
        .bind(&job.id)
        .bind(lease_owner)
        .bind(error_message)
        .bind(backoff_secs)
        .execute(&mut *tx)
        .await?
    };
    if terminal && updated.rows_affected() == 1 {
        sqlx::query(
            "UPDATE public.orchestration_jobs
                SET run_after = LEAST(run_after, now()),
                    updated_at = now()
              WHERE kind = $1
                AND subject_id = $2
                AND state = 'pending'",
        )
        .bind(parent_notify_kind(&job.kind))
        .bind(&job.subject_id)
        .execute(&mut *tx)
        .await?;
        sqlx::query("SELECT pg_catalog.pg_notify($1, $2)")
            .bind(ORCHESTRATION_JOBS_CHANNEL)
            .bind(parent_notify_kind(&job.kind))
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await
}

async fn execute_billing_job(
    pool: &PgPool,
    stripe: &StripeHandle,
    email: &EmailClient,
    job: &BillingJobRow,
) -> Result<serde_json::Value, String> {
    match job.kind.as_str() {
        "org_billing_teardown" => {
            let input = serde_json::from_value::<OrganizationBillingTeardownInput>(
                job.payload_json.clone(),
            )
            .or_else(|_| {
                let organization_id = job
                    .payload_json
                    .get("organization_id")
                    .and_then(serde_json::Value::as_str)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        "missing organization_id in org_billing_teardown payload".to_owned()
                    })?;
                Ok::<_, String>(OrganizationBillingTeardownInput {
                    operation_id: job.subject_id.clone(),
                    organization_id: organization_id.to_owned(),
                    generation: job.generation,
                })
            })?;
            let result = finalize_organization_billing(pool, stripe, &input)
                .await
                .map_err(|err| format!("organization billing teardown failed: {err}"))?;
            Ok(serde_json::json!({
                "state": result.state,
                "terminal_subscription_count": result.terminal_subscription_count,
            }))
        }
        "account_stripe_cleanup" => {
            let operation_id = job
                .payload_json
                .get("operation_id")
                .and_then(serde_json::Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or(job.subject_id.as_str());
            delete_account_stripe_customers(pool, stripe, operation_id)
                .await
                .map_err(|err| format!("account stripe cleanup failed: {err}"))?;
            Ok(serde_json::json!({ "stripe_customers_deleted": true }))
        }
        "account_deleted_mail" => {
            let operation_id = job
                .payload_json
                .get("operation_id")
                .and_then(serde_json::Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or(job.subject_id.as_str());
            let operation = account_deletion::account_deletion_operation(pool, operation_id)
                .await
                .map_err(|err| format!("load account deletion operation: {err}"))?;
            match operation
                .phase()
                .map_err(|err| format!("parse account deletion phase: {err}"))?
            {
                AccountDeletionPhase::UserDeleted => {}
                AccountDeletionPhase::Completed => {
                    return Ok(serde_json::json!({ "already_completed": true }));
                }
                _ => return Err("the user is not deleted yet".to_owned()),
            }
            match operation
                .email
                .as_deref()
                .filter(|_| operation.notify_email)
            {
                Some(address) if email.is_configured() => email
                    .send_account_deleted(address)
                    .await
                    .map_err(|err| format!("send account deleted mail: {err}"))?,
                Some(_) => tracing::warn!(
                    operation_id = operation.id,
                    "account deleted without a confirmation mail: delivery is not configured"
                ),
                None => {}
            }
            account_deletion::complete_account_deletion(pool, operation_id)
                .await
                .map_err(|err| format!("complete account deletion: {err}"))?;
            Ok(serde_json::json!({ "account_deleted_mail_handled": true }))
        }
        other => Err(format!("unsupported billing job kind '{other}'")),
    }
}

/// Claim and execute at most one pending billing job. Returns `Ok(true)` if a
/// job was claimed and processed, or `Ok(false)` when the queue is empty.
pub async fn process_next_billing_job(
    pool: &PgPool,
    stripe: &StripeHandle,
    email: &EmailClient,
    lease_owner: &str,
) -> anyhow::Result<bool> {
    let Some(job) = claim_next_billing_job(pool, lease_owner).await? else {
        return Ok(false);
    };
    match execute_billing_job(pool, stripe, email, &job).await {
        Ok(checkpoint) => {
            complete_billing_job(pool, &job, lease_owner, &checkpoint).await?;
        }
        Err(error_message) => {
            tracing::warn!(
                job_id = %job.id,
                kind = %job.kind,
                subject_id = %job.subject_id,
                attempt = job.attempts,
                error = %error_message,
                "billing orchestration_jobs: job execution failed"
            );
            retry_or_fail_billing_job(pool, &job, lease_owner, &error_message).await?;
        }
    }
    Ok(true)
}

/// Spawn the background Postgres `orchestration_jobs` worker for
/// `codewire-billing` (`org_billing_teardown`, `account_stripe_cleanup`,
/// `account_deleted_mail`).
pub fn spawn_billing_jobs_worker(
    pool: PgPool,
    stripe: StripeHandle,
    email: EmailClient,
) -> tokio::task::JoinHandle<()> {
    let lease_owner = format!("codewire-billing-{}", uuid::Uuid::new_v4());
    tokio::spawn(async move {
        tracing::info!(
            lease_owner = %lease_owner,
            "billing orchestration_jobs worker started"
        );
        let mut listener = connect_listener(&pool).await;
        let mut poll = tokio::time::interval(FALLBACK_POLL_INTERVAL);
        poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            loop {
                match process_next_billing_job(&pool, &stripe, &email, &lease_owner).await {
                    Ok(true) => continue,
                    Ok(false) => break,
                    Err(err) => {
                        tracing::warn!(
                            error = %err,
                            "billing orchestration_jobs: failed to process job"
                        );
                        break;
                    }
                }
            }

            if let Some(ref mut pg_listener) = listener {
                tokio::select! {
                    _ = poll.tick() => {}
                    recv = pg_listener.recv() => {
                        if let Err(err) = recv {
                            tracing::warn!(
                                error = %err,
                                "billing orchestration_jobs: PgListener recv error; reconnecting"
                            );
                            listener = None;
                        }
                    }
                }
            } else {
                poll.tick().await;
                listener = connect_listener(&pool).await;
            }
        }
    })
}

async fn connect_listener(pool: &PgPool) -> Option<PgListener> {
    let mut listener = PgListener::connect_with(pool).await.ok()?;
    listener.listen(ORCHESTRATION_JOBS_CHANNEL).await.ok()?;
    Some(listener)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn billing_job_kinds_and_parent_notifications_are_consistent() {
        assert_eq!(
            BILLING_JOB_KINDS,
            &[
                "org_billing_teardown",
                "account_stripe_cleanup",
                "account_deleted_mail",
            ]
        );
        assert_eq!(
            parent_notify_kind("org_billing_teardown"),
            "organization_deletion"
        );
        assert_eq!(
            parent_notify_kind("account_stripe_cleanup"),
            "account_deletion"
        );
        assert_eq!(
            parent_notify_kind("account_deleted_mail"),
            "account_deletion"
        );
        assert_eq!(retry_backoff_secs(1), 1.0);
        assert_eq!(retry_backoff_secs(2), 2.0);
        assert_eq!(retry_backoff_secs(10), 60.0);
    }
}
