//! Inline warm-pool create fast path on `POST /environments` (#6790).
//!
//! When a create matches a configured shared warm pool and the local
//! `WarmPoolCache` holds a fresh pre-attested member, execute the warm claim
//! inline right after `insert_environment` commits rather than waiting on
//! Temporal `SignalWithStart` and worker queue polling. On any cold miss,
//! setup work, timeout, or error, mark the inline generation claim done and
//! hand off cleanly to Temporal, which takes over the same generation without
//! bumping it or replacing the Pod.

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use super::{
    CreateHandover, environment_rendering_intent, handle_environment_create_before_setup_inline,
    load_environment_template_config, pool_route,
};
use crate::api::ApiState;
use crate::api::environments::Environment;
use crate::runtime::{Placement, RenderingIntent};
use crate::worker::activity_authority::{
    ActivityAuthority, inline_create_active_run_id, is_authority_lost,
};
use crate::worker::env_data::{
    BackendRow, EnvironmentRow, load_environment_for_candidate_generation,
};

/// Pre-validated environment, template, rendering intent, and matched warm-pool
/// name passed from `try_inline_warm_create` so the inline warm path skips
/// redundant Postgres reloads before `POST SandboxClaim`.
pub(crate) struct InlineWarmSeed {
    pub env: EnvironmentRow,
    pub image_ref: String,
    pub template_base: String,
    pub intent: RenderingIntent,
    pub pool_name: String,
}

impl InlineWarmSeed {
    pub(super) fn initial_backend(&self, namespace: &str) -> BackendRow {
        BackendRow {
            namespace: namespace.to_owned(),
            claim_name: String::new(),
            claim_uid: String::new(),
            pod_ip: String::new(),
            pod_name: String::new(),
            setup_phase: 0,
            setup_complete: false,
            setup_error: String::new(),
            pod_uid: None,
            workspace_pvc_uid: None,
        }
    }
}

/// Records the warm `SandboxClaim` name/UID and emits the `create_claim`
/// completed + `access_ready` started log rows and `pg_notify` in one SQL CTE
/// inside the caller's fenced transaction (#6790).
pub(super) async fn record_warm_claim_bookkeeping(
    tx: &mut sqlx::PgConnection,
    env_id: &str,
    claim_name: &str,
    claim_uid: &str,
    claim_meta: Option<serde_json::Value>,
    access_ready_message: &str,
) -> anyhow::Result<()> {
    let updated: i64 = sqlx::query_scalar(
        r#"WITH backend_upd AS (
               UPDATE sandbox_environment_backend
                  SET sandbox_claim_name = $1, sandbox_claim_uid = $2
                WHERE environment_id = $3
               RETURNING environment_id
           ),
           log_ins AS (
               INSERT INTO environment_logs
                   (id, environment_id, phase, status, message, metadata)
               SELECT l.id, b.environment_id, l.phase, l.status, l.message, l.metadata
                 FROM backend_upd b
                 CROSS JOIN (VALUES
                     ($4, 'create_claim', 'completed', '', $5::jsonb),
                     ($6, 'access_ready', 'started', $7, NULL::jsonb)
                 ) AS l(id, phase, status, message, metadata)
           ),
           notified AS (
               SELECT pg_notify('environment_logs', environment_id)
                 FROM backend_upd
           )
           SELECT COUNT(*)::bigint FROM notified"#,
    )
    .bind(claim_name)
    .bind(claim_uid)
    .bind(env_id)
    .bind(uuid::Uuid::new_v4().simple().to_string())
    .bind(claim_meta)
    .bind(uuid::Uuid::new_v4().simple().to_string())
    .bind(access_ready_message)
    .fetch_one(tx)
    .await?;
    if updated != 1 {
        anyhow::bail!("sandbox backend row missing during claim bookkeeping");
    }
    Ok(())
}
use crate::worker::setup::{SetupAfterCreate, handle_environment_setup_after_create_inline};
use crate::worker::{JobPayload, WorkerContext};

/// Upper bound for the inline warm-create fast path before handing off to
/// Temporal so `POST /environments` never blocks on a slow cluster or cold
/// fallback.
const INLINE_WARM_TIMEOUT: Duration = Duration::from_secs(5);

/// Result of attempting the inline warm-create fast path after
/// `insert_environment`.
#[derive(Debug)]
pub(crate) enum InlineWarmOutcome {
    /// Environment reached `running` and completed its no-setup-work finish
    /// inline; carries the reloaded API row (fetched in parallel with marking
    /// the inline claim done) so Temporal does not need to be triggered.
    Completed(Option<Box<Environment>>),
    /// Not a warm-pool candidate or no cached warm member available; caller
    /// triggers Temporal as usual.
    NotCandidate,
    /// Create finished inline, but the environment has setup work that
    /// Temporal's durable setup activity must run.
    NeedsSetup,
    /// Inline attempt missed warm pool, timed out, or errored; caller triggers
    /// Temporal so it completes or recovers durably.
    FallbackToTemporal,
}

/// Attempts the inline warm-pool create fast path for a freshly inserted
/// environment. Safe to call on every sandbox create: returns `NotCandidate`
/// in sub-millisecond time whenever no cached pre-attested warm member matches.
///
/// The async work is boxed behind a non-inlined boundary so the large worker
/// state machines never inflate `create_environment_core`'s future or stack
/// frame in unoptimized builds.
pub(crate) async fn try_inline_warm_create(
    state: &ApiState,
    env: &Environment,
) -> InlineWarmOutcome {
    let Some(wctx) = state.inline_worker.as_ref() else {
        return InlineWarmOutcome::NotCandidate;
    };
    if env.env_type != "sandbox"
        || !wctx.sandbox_cfg.has_warm_pools_configured()
        || wctx.runtime.is_none()
    {
        return InlineWarmOutcome::NotCandidate;
    }
    try_inline_warm_create_boxed(wctx, env).await
}

#[inline(never)]
fn try_inline_warm_create_boxed<'a>(
    wctx: &'a WorkerContext,
    env: &'a Environment,
) -> Pin<Box<dyn Future<Output = InlineWarmOutcome> + Send + 'a>> {
    Box::pin(try_inline_warm_create_inner(wctx, env))
}

#[inline(never)]
fn start_inline_create<'a>(
    wctx: &'a WorkerContext,
    payload: &'a JobPayload,
    authority: &'a ActivityAuthority,
    seed: InlineWarmSeed,
) -> Pin<Box<dyn Future<Output = anyhow::Result<Option<CreateHandover>>> + Send + 'a>> {
    Box::pin(handle_environment_create_before_setup_inline(
        wctx, payload, authority, seed,
    ))
}

#[inline(never)]
fn start_inline_setup<'a>(
    wctx: &'a WorkerContext,
    payload: &'a JobPayload,
    authority: &'a ActivityAuthority,
    handover: &'a CreateHandover,
) -> Pin<Box<dyn Future<Output = anyhow::Result<SetupAfterCreate>> + Send + 'a>> {
    Box::pin(handle_environment_setup_after_create_inline(
        wctx, payload, authority, handover,
    ))
}

async fn try_inline_warm_create_inner(
    wctx: &WorkerContext,
    env: &Environment,
) -> InlineWarmOutcome {
    let Some(runtime) = wctx.runtime.as_deref() else {
        return InlineWarmOutcome::NotCandidate;
    };

    // Freshly inserted rows have operation_generation = 0 until
    // ActivityAuthority::claim allocates generation 1 below; evaluate
    // projection selection at generation 1 for the candidate check only.
    let row = match load_environment_for_candidate_generation(&wctx.pool, &env.id, 1).await {
        Ok(row) => row,
        Err(error) => {
            tracing::debug!(env = %env.id, error = %error, "inline warm create skipped: load_environment");
            return InlineWarmOutcome::NotCandidate;
        }
    };
    let (image_ref, template_base) = match load_environment_template_config(&wctx.pool, &row).await
    {
        Ok(cfg) => cfg,
        Err(error) => {
            tracing::debug!(env = %env.id, error = %error, "inline warm create skipped: template_config");
            return InlineWarmOutcome::NotCandidate;
        }
    };
    let intent = match environment_rendering_intent(
        &image_ref,
        &template_base,
        &row,
        row.operation_generation,
    ) {
        Ok(intent) => intent,
        Err(error) => {
            tracing::debug!(env = %env.id, error = %error, "inline warm create skipped: rendering_intent");
            return InlineWarmOutcome::NotCandidate;
        }
    };
    let wanted = match pool_route::pool_candidate(&wctx.sandbox_cfg, &row, &image_ref, &intent) {
        Ok(wanted) => wanted,
        Err(reason) => {
            tracing::debug!(env = %env.id, reason = reason.as_str(), "inline warm create skipped: pool_candidate");
            return InlineWarmOutcome::NotCandidate;
        }
    };
    let placement = Placement::new(&wctx.sandbox_cfg.sandbox_namespace);
    let Some(pool_name) = runtime.try_reserve_inline_warm_slot(&placement, &wanted, &intent) else {
        tracing::debug!(env = %env.id, "inline warm create skipped: no cached warm slot");
        return InlineWarmOutcome::NotCandidate;
    };
    runtime.trigger_warm_pool_cache_refresh(&placement, &wanted);
    if let Err(error) = runtime.ensure_placement(&placement).await {
        tracing::debug!(env = %env.id, error = %error, "inline warm create skipped: ensure_placement");
        return InlineWarmOutcome::NotCandidate;
    }

    let run_id = inline_create_active_run_id(&env.id);
    // Use timestamp 1 so slight clock skew between the API pod and Temporal
    // never causes `claim_taking_over`'s `scheduled_at_unix_nanos < $4` check
    // to reject a `NeedsSetup` / `FallbackToTemporal` handoff with AuthorityLost.
    let Ok(authority) = ActivityAuthority::claim_inline_creating(
        &wctx.pool,
        &env.id,
        &run_id,
        1,
        &wctx.sandbox_cfg.sandbox_namespace,
    )
    .await
    else {
        return InlineWarmOutcome::FallbackToTemporal;
    };

    let mut row = row;
    row.state = "creating".to_owned();
    let seed = InlineWarmSeed {
        env: row,
        image_ref,
        template_base,
        intent,
        pool_name,
    };

    let create_payload = JobPayload {
        tenant_id: env.org_id.clone(),
        resource_id: env.id.clone(),
        environment_id: env.id.clone(),
        resource_type: "sandbox".to_owned(),
        action: "environment.create".to_owned(),
        ..Default::default()
    };

    let result = tokio::time::timeout(
        INLINE_WARM_TIMEOUT,
        start_inline_create(wctx, &create_payload, &authority, seed),
    )
    .await;

    let outcome = match result {
        Ok(Ok(Some(handover))) => {
            let setup_payload = JobPayload {
                action: "environment.setup".to_owned(),
                ..create_payload
            };
            match tokio::time::timeout(
                INLINE_WARM_TIMEOUT,
                start_inline_setup(wctx, &setup_payload, &authority, &handover),
            )
            .await
            {
                Ok(Ok(SetupAfterCreate::Ran)) => InlineWarmOutcome::Completed(None),
                Ok(Ok(SetupAfterCreate::Deferred)) => InlineWarmOutcome::NeedsSetup,
                Ok(Err(error)) if is_authority_lost(&error) => InlineWarmOutcome::Completed(None),
                Ok(Err(error)) => {
                    tracing::warn!(env = %env.id, error = %format!("{error:#}"), "inline warm setup failed; falling back to Temporal");
                    InlineWarmOutcome::FallbackToTemporal
                }
                Err(_) => {
                    tracing::warn!(env = %env.id, "inline warm setup timed out; falling back to Temporal");
                    InlineWarmOutcome::FallbackToTemporal
                }
            }
        }
        Ok(Ok(None)) => InlineWarmOutcome::FallbackToTemporal,
        Ok(Err(error)) if is_authority_lost(&error) => InlineWarmOutcome::Completed(None),
        Ok(Err(error)) => {
            tracing::debug!(env = %env.id, error = %format!("{error:#}"), "inline warm create fell back to Temporal");
            InlineWarmOutcome::FallbackToTemporal
        }
        Err(_) => {
            tracing::warn!(env = %env.id, "inline warm create timed out; falling back to Temporal");
            InlineWarmOutcome::FallbackToTemporal
        }
    };

    if matches!(outcome, InlineWarmOutcome::Completed(_)) {
        let (done_res, updated_res) = tokio::join!(
            authority.mark_inline_create_done(),
            crate::api::create::load_api_environment(&wctx.pool, &env.id),
        );
        if let Err(error) = done_res {
            tracing::warn!(env = %env.id, error = %format!("{error:#}"), "failed to mark inline warm create done");
        }
        return InlineWarmOutcome::Completed(updated_res.ok().flatten().map(Box::new));
    }
    if let Err(error) = authority.mark_inline_create_done().await {
        tracing::warn!(env = %env.id, error = %format!("{error:#}"), "failed to mark inline warm create done");
    }
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;

    fn size_of_return2<A, B, R>(_: fn(A, B) -> R) -> usize {
        std::mem::size_of::<R>()
    }
    fn size_of_return4<A, B, C, D, R>(_: fn(A, B, C, D) -> R) -> usize {
        std::mem::size_of::<R>()
    }

    /// Regression guard: `create_environment_core` and `try_inline_warm_create`
    /// run inside unoptimized test-archive builds on Tokio's 2 MiB worker
    /// stacks, so the inline warm-create worker futures must stay boxed behind
    /// `#[inline(never)]` boundaries instead of inflating the request future.
    #[test]
    fn inline_warm_and_create_futures_stay_bounded_on_the_stack() {
        let create_core_bytes = size_of_return4(crate::api::create::create_environment_core);
        let inline_bytes = size_of_return2(try_inline_warm_create);
        assert!(
            create_core_bytes < 16 * 1024,
            "create_environment_core future grew to {create_core_bytes} bytes"
        );
        assert!(
            inline_bytes < 1024,
            "try_inline_warm_create future grew to {inline_bytes} bytes"
        );
    }
}
