//! Level-triggered reconciler for `public.orchestration_jobs` and stranded
//! inline Metal V2 operations (D3B, #8840).
//!
//! Runs inside the leader-elected reconciliation cycle:
//! 1. Reclaims expired `running` job leases so crashed workers never strand a
//!    job past its lease TTL.
//! 2. Enqueues `JobKind::CheckpointRestore` for any `environment_restore_operations`
//!    row that has gone quiet (e.g., API pod crashed mid-inline-restore).

use super::{EnqueueJobRequest, JobKind, store};
use crate::worker::WorkerContext;

/// Minutes an unsettled restore operation may sit idle before the reconciler
/// enqueues a recovery `CheckpointRestore` job.
const STRANDED_RESTORE_AFTER_MINUTES: i32 = 2;

/// Leader-gated reconciliation sweep for `orchestration_jobs`.
pub async fn reconcile_orchestration_jobs(ctx: &WorkerContext) -> anyhow::Result<()> {
    let reclaimed = store::reclaim_expired_leases(&ctx.pool).await?;
    if reclaimed > 0 {
        tracing::warn!(
            reclaimed,
            "orchestration_jobs reconciler reclaimed expired worker leases"
        );
    }

    // Finish any inline Metal V2 checkpoint restore interrupted by an API pod crash.
    let stranded_restores: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT r.environment_id
           FROM public.environment_restore_operations r
           JOIN public.environments e ON e.id = r.environment_id
          WHERE r.state IN ('pending', 'stopping', 'staging', 'restoring')
            AND r.updated_at <= now() - make_interval(mins => $1)
            AND e.runtime_profile = 'metal-v2'
            AND e.isolation_tier <> 'confidential'",
    )
    .bind(STRANDED_RESTORE_AFTER_MINUTES)
    .fetch_all(&ctx.pool)
    .await?;

    for env_id in stranded_restores {
        let req = EnqueueJobRequest::new(JobKind::CheckpointRestore, &env_id)
            .with_environment_id(&env_id);
        if let Err(err) = store::enqueue_job(&ctx.pool, &req).await {
            tracing::warn!(
                environment_id = %env_id,
                error = %err,
                "orchestration_jobs reconciler failed to enqueue stranded checkpoint restore"
            );
        }
    }

    // When D3B destroy_gc jobs are enabled, sweep stranded destroying
    // environments whose external cleanup has not yet completed (and any
    // environment with desired_state = 'destroyed' when Temporal is disabled,
    // such as TTL evictions or graced deletions).
    if super::destroy_gc_jobs_enabled() {
        let stranded_destroys: Vec<String> = if super::temporal_disabled() {
            sqlx::query_scalar(
                "SELECT e.id
                   FROM public.environments e
                  WHERE e.desired_state = 'destroyed'
                    AND e.external_cleanup_completed_at IS NULL
                    AND e.state_changed_at <= now() - make_interval(mins => $1)
                  LIMIT 100",
            )
            .bind(STRANDED_RESTORE_AFTER_MINUTES)
            .fetch_all(&ctx.pool)
            .await?
        } else {
            sqlx::query_scalar(
                "SELECT e.id
                   FROM public.environments e
                  WHERE e.desired_state = 'destroyed'
                    AND e.external_cleanup_completed_at IS NULL
                    AND e.state IN ('destroying', 'destroyed', 'error')
                    AND e.state_changed_at <= now() - make_interval(mins => $1)
                  LIMIT 100",
            )
            .bind(STRANDED_RESTORE_AFTER_MINUTES)
            .fetch_all(&ctx.pool)
            .await?
        };

        enqueue_stranded(&ctx.pool, JobKind::DestroyGc, stranded_destroys).await;
    }

    // When D3B r2_hibernate jobs are enabled, sweep stranded hibernate stops
    // (and any stranded stop from any stoppable state when Temporal is disabled).
    if super::r2_hibernate_jobs_enabled() {
        let stranded_hibernates: Vec<String> = if super::temporal_disabled() {
            sqlx::query_scalar(
                "SELECT e.id
                   FROM public.environments e
                  WHERE e.desired_state = 'stopped'
                    AND e.state NOT IN ('stopped', 'destroying', 'destroyed')
                    AND e.state_changed_at <= now() - make_interval(mins => $1)
                  LIMIT 100",
            )
            .bind(STRANDED_RESTORE_AFTER_MINUTES)
            .fetch_all(&ctx.pool)
            .await?
        } else {
            sqlx::query_scalar(
                "SELECT e.id
                   FROM public.environments e
                  WHERE e.desired_state = 'stopped'
                    AND e.state IN ('running', 'stopping')
                    AND e.stop_reason IN ('hibernate_user', 'hibernate_idle')
                    AND e.state_changed_at <= now() - make_interval(mins => $1)
                  LIMIT 100",
            )
            .bind(STRANDED_RESTORE_AFTER_MINUTES)
            .fetch_all(&ctx.pool)
            .await?
        };

        enqueue_stranded(&ctx.pool, JobKind::R2Hibernate, stranded_hibernates).await;
    }

    // When D3B r2_uffd_wake jobs are enabled, sweep stranded stopped/starting
    // environments whose desired_state is already 'started'.
    if super::r2_uffd_wake_jobs_enabled() {
        let stranded_wakes: Vec<String> = sqlx::query_scalar(
            "SELECT e.id
               FROM public.environments e
              WHERE e.desired_state = 'started'
                AND e.state IN ('stopped', 'starting')
                AND e.state_changed_at <= now() - make_interval(mins => $1)
              LIMIT 100",
        )
        .bind(STRANDED_RESTORE_AFTER_MINUTES)
        .fetch_all(&ctx.pool)
        .await?;

        enqueue_stranded(&ctx.pool, JobKind::R2UffdWake, stranded_wakes).await;
    }

    // When D3B cold_oci_pull jobs are enabled, sweep stranded non-confidential
    // creates waiting in pending/creating.
    if super::cold_oci_pull_jobs_enabled() {
        let stranded_cold: Vec<String> = sqlx::query_scalar(
            "SELECT e.id
               FROM public.environments e
              WHERE e.desired_state = 'started'
                AND e.state IN ('pending', 'creating')
                AND e.isolation_tier <> 'confidential'
                AND e.state_changed_at <= now() - make_interval(mins => $1)
              LIMIT 100",
        )
        .bind(STRANDED_RESTORE_AFTER_MINUTES)
        .fetch_all(&ctx.pool)
        .await?;

        enqueue_stranded(&ctx.pool, JobKind::ColdOciPull, stranded_cold).await;
    }

    // When D3B sev_snp_boot jobs are enabled, sweep stranded confidential
    // creates waiting in pending/creating.
    if super::sev_snp_boot_jobs_enabled() {
        let stranded_sev: Vec<String> = sqlx::query_scalar(
            "SELECT e.id
               FROM public.environments e
              WHERE e.desired_state = 'started'
                AND e.state IN ('pending', 'creating')
                AND e.isolation_tier = 'confidential'
                AND e.state_changed_at <= now() - make_interval(mins => $1)
              LIMIT 100",
        )
        .bind(STRANDED_RESTORE_AFTER_MINUTES)
        .fetch_all(&ctx.pool)
        .await?;

        enqueue_stranded(&ctx.pool, JobKind::SevSnpBoot, stranded_sev).await;
    }

    // Sweep stranded running sandboxes whose durable setup never ran (e.g.
    // after inline create transitioned `creating -> running` with
    // `setup_complete = false` and setup dispatch was interrupted).
    if super::temporal_disabled()
        || super::cold_oci_pull_jobs_enabled()
        || super::sev_snp_boot_jobs_enabled()
    {
        let stranded_setups: Vec<String> = sqlx::query_scalar(
            "SELECT e.id
               FROM public.environments e
               JOIN public.sandbox_environment_backend b
                 ON b.environment_id = e.id
              WHERE e.desired_state = 'started'
                AND e.state = 'running'
                AND NOT b.setup_complete
                AND NULLIF(BTRIM(COALESCE(b.setup_error, '')), '') IS NULL
                AND e.state_changed_at <= now() - make_interval(mins => $1)
              LIMIT 100",
        )
        .bind(STRANDED_RESTORE_AFTER_MINUTES)
        .fetch_all(&ctx.pool)
        .await?;

        enqueue_stranded(&ctx.pool, JobKind::RetrySetup, stranded_setups).await;
    }

    // When Temporal is disabled, also sweep stranded resizes and source restarts.
    if super::temporal_disabled() {
        let stranded_resizes: Vec<String> = sqlx::query_scalar(
            "SELECT e.id
               FROM public.environments e
              WHERE e.desired_state = 'resized'
                AND e.state = 'resizing'
                AND e.state_changed_at <= now() - make_interval(mins => $1)
              LIMIT 100",
        )
        .bind(STRANDED_RESTORE_AFTER_MINUTES)
        .fetch_all(&ctx.pool)
        .await?;

        enqueue_stranded(&ctx.pool, JobKind::EnvironmentResize, stranded_resizes).await;

        let stranded_source_restarts: Vec<String> = sqlx::query_scalar(
            "SELECT e.id
               FROM public.environments e
              WHERE e.desired_state = 'started'
                AND e.state = 'stopping'
                AND e.state_changed_at <= now() - make_interval(mins => $1)
              LIMIT 100",
        )
        .bind(STRANDED_RESTORE_AFTER_MINUTES)
        .fetch_all(&ctx.pool)
        .await?;

        enqueue_stranded(&ctx.pool, JobKind::RestartSources, stranded_source_restarts).await;
    }

    Ok(())
}

async fn enqueue_stranded(pool: &sqlx::PgPool, kind: JobKind, env_ids: Vec<String>) {
    for env_id in env_ids {
        let req = EnqueueJobRequest::new(kind, &env_id).with_environment_id(&env_id);
        if let Err(err) = store::enqueue_job(pool, &req).await {
            tracing::warn!(
                environment_id = %env_id,
                job_kind = %kind.as_str(),
                error = %err,
                "orchestration_jobs reconciler failed to enqueue stranded job"
            );
        }
    }
}
