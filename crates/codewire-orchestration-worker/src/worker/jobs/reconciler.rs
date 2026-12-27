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

    Ok(())
}
