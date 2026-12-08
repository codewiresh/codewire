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

use crate::api::ApiState;
use crate::api::create::RecordedRuntime;
use crate::api::environments::Environment;
use crate::quota::OrgQuotaState;
use crate::runtime::{Placement, RenderingIntent};
use crate::worker::activity_authority::{
    ActivityAuthority, inline_create_active_run_id, is_authority_lost,
};
use crate::worker::create::direct_warm::{
    DirectWarmPoolTarget, has_ready_direct_slot, match_direct_warm_pool, try_direct_warm_create,
};
use crate::worker::create::inline_warm::InlineWarmSeed;
use crate::worker::create::{
    CreateHandover, environment_rendering_intent, handle_environment_create_before_setup_inline,
    load_environment_template_config_for_runtime, pool_route,
    resolve_environment_template_config_in_memory,
};
use crate::worker::env_data::{
    EnvironmentRow, PlainInlineEnvironmentInput, load_environment_for_candidate_generation,
};
use crate::worker::setup::{SetupAfterCreate, handle_environment_setup_after_create_inline};
use crate::worker::{JobPayload, WorkerContext};

/// Upper bound for the inline warm-create fast path before handing off to
/// Temporal so `POST /environments` never blocks on a slow cluster or cold
/// fallback.
const INLINE_WARM_TIMEOUT: Duration = Duration::from_secs(5);
/// Direct warm-Pod creates already lease a live pre-attested Pod in TX1; giving
/// them a slightly wider inline budget avoids aborting nearly-finished creates
/// under 100-way burst load and dumping redundant work onto Temporal.
const DIRECT_INLINE_WARM_TIMEOUT: Duration = Duration::from_secs(10);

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

/// In-memory values already loaded during `create_environment_core` /
/// `insert_environment` so the inline warm-create candidate check skips
/// redundant post-insert Postgres re-reads.
pub(crate) struct InlineWarmPrefetch {
    pub row: Option<Box<EnvironmentRow>>,
    pub preset_template_config: Option<(String, String)>,
}

impl InlineWarmPrefetch {
    pub(crate) fn boxed(
        row: Option<Box<EnvironmentRow>>,
        preset_template_config: Option<(String, String)>,
    ) -> Option<Box<Self>> {
        if row.is_none() && preset_template_config.is_none() {
            None
        } else {
            Some(Box::new(Self {
                row,
                preset_template_config,
            }))
        }
    }
}

/// Builds a candidate generation-1 [`EnvironmentRow`] in memory from the exact
/// row inserted on the plain-create path and the locked organization flags.
pub(crate) fn build_plain_inline_row(
    env: &Environment,
    org_state: &OrgQuotaState,
    runtime: &RecordedRuntime,
    project_spec: &codewire_project::ProjectSpec,
) -> Option<Box<EnvironmentRow>> {
    EnvironmentRow::from_plain_inline_create(PlainInlineEnvironmentInput {
        id: env.id.clone(),
        org_id: env.org_id.clone(),
        created_by: env.created_by.clone(),
        preset_id: env.preset_id.clone(),
        env_type: env.env_type.clone(),
        state: env.state.clone(),
        desired_state: env.desired_state.clone(),
        cpu_millicores: env.cpu_millicores,
        memory_mb: env.memory_mb,
        disk_gb: env.disk_gb,
        isolation_tier: env.isolation_tier.clone(),
        dedicated_cpu: org_state.dedicated_cpu(),
        systemd_workspace: runtime.systemd_workspace,
        runtime_profile: runtime.profile.clone(),
        systemd_environments_enabled: org_state.systemd_environments_enabled(),
        ttl_seconds: env.ttl_seconds,
        project_spec: project_spec.clone(),
    })
    .map(Box::new)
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
    prefetch: Option<Box<InlineWarmPrefetch>>,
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
    try_inline_warm_create_boxed(wctx, env, prefetch).await
}

#[inline(never)]
fn try_inline_warm_create_boxed<'a>(
    wctx: &'a WorkerContext,
    env: &'a Environment,
    prefetch: Option<Box<InlineWarmPrefetch>>,
) -> Pin<Box<dyn Future<Output = InlineWarmOutcome> + Send + 'a>> {
    Box::pin(try_inline_warm_create_inner(wctx, env, prefetch))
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
fn start_direct_inline_create<'a>(
    wctx: &'a WorkerContext,
    authority: &'a ActivityAuthority,
    env: &'a EnvironmentRow,
    intent: &'a RenderingIntent,
    target: &'a DirectWarmPoolTarget,
) -> Pin<Box<dyn Future<Output = anyhow::Result<Option<CreateHandover>>> + Send + 'a>> {
    Box::pin(try_direct_warm_create(
        wctx,
        authority,
        env,
        intent,
        Some(target),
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
    prefetch: Option<Box<InlineWarmPrefetch>>,
) -> InlineWarmOutcome {
    let Some(runtime) = wctx.runtime.as_deref() else {
        return InlineWarmOutcome::NotCandidate;
    };
    let (prefetched_row, prefetched_template_config) = match prefetch {
        Some(prefetch) => (prefetch.row, prefetch.preset_template_config),
        None => (None, None),
    };

    // Freshly inserted rows have operation_generation = 0 until
    // ActivityAuthority::claim allocates generation 1 below; evaluate
    // projection selection at generation 1 for the candidate check only.
    let row = match prefetched_row {
        Some(row) => *row,
        None => match load_environment_for_candidate_generation(&wctx.pool, &env.id, 1).await {
            Ok(row) => row,
            Err(error) => {
                tracing::debug!(env = %env.id, error = %error, "inline warm create skipped: load_environment");
                return InlineWarmOutcome::NotCandidate;
            }
        },
    };
    let (image_ref, template_base) = match resolve_environment_template_config_in_memory(
        wctx.sandbox_cfg.standard_runtime.as_ref(),
        &row,
        prefetched_template_config.as_ref(),
    ) {
        Some(cfg) => cfg,
        None => match load_environment_template_config_for_runtime(
            &wctx.pool,
            wctx.sandbox_cfg.standard_runtime.as_ref(),
            &row,
        )
        .await
        {
            Ok(cfg) => cfg,
            Err(error) => {
                tracing::debug!(env = %env.id, error = %error, "inline warm create skipped: template_config");
                return InlineWarmOutcome::NotCandidate;
            }
        },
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
    let direct_target = if crate::sandbox::direct_pool::direct_warm_pool_enabled() {
        let Some(target) = match_direct_warm_pool(&wctx.sandbox_cfg, &row, &image_ref, &intent)
        else {
            return InlineWarmOutcome::NotCandidate;
        };
        if !has_ready_direct_slot(&wctx.pool, &target).await {
            tracing::debug!(env = %env.id, "inline direct warm create skipped: no ready parked slot");
            return InlineWarmOutcome::NotCandidate;
        }
        Some(target)
    } else {
        None
    };
    let pool_name = if let Some(target) = &direct_target {
        target.pool_name.clone()
    } else {
        let Some(pool_name) = runtime.try_reserve_inline_warm_slot(&placement, &wanted, &intent)
        else {
            tracing::debug!(env = %env.id, "inline warm create skipped: no cached warm slot");
            return InlineWarmOutcome::NotCandidate;
        };
        runtime.trigger_warm_pool_cache_refresh(&placement, &wanted);
        pool_name
    };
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
    let create_payload = JobPayload {
        tenant_id: env.org_id.clone(),
        resource_id: env.id.clone(),
        environment_id: env.id.clone(),
        resource_type: "sandbox".to_owned(),
        action: "environment.create".to_owned(),
        ..Default::default()
    };

    let result = if let Some(target) = &direct_target {
        tokio::time::timeout(
            DIRECT_INLINE_WARM_TIMEOUT,
            start_direct_inline_create(wctx, &authority, &row, &intent, target),
        )
        .await
    } else {
        let seed = InlineWarmSeed {
            env: row,
            image_ref,
            template_base,
            intent,
            pool_name,
        };
        tokio::time::timeout(
            INLINE_WARM_TIMEOUT,
            start_inline_create(wctx, &create_payload, &authority, seed),
        )
        .await
    };

    let outcome = match result {
        Ok(Ok(Some(handover))) if handover.setup_completed() => InlineWarmOutcome::Completed(None),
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
        match crate::api::create::finish_inline_create_and_load_api_environment(
            &wctx.pool, &authority,
        )
        .await
        {
            Ok(updated) => return InlineWarmOutcome::Completed(updated.map(Box::new)),
            Err(error) => {
                tracing::warn!(
                    env = %env.id,
                    error = %format!("{error:?}"),
                    "failed to finalize inline warm create and reload environment"
                );
                if let Err(done_error) = authority.mark_inline_create_done().await {
                    tracing::warn!(
                        env = %env.id,
                        error = %format!("{done_error:#}"),
                        "failed to mark inline warm create done"
                    );
                }
                return InlineWarmOutcome::Completed(None);
            }
        }
    }
    if let Err(error) = authority.mark_inline_create_done().await {
        tracing::warn!(env = %env.id, error = %format!("{error:#}"), "failed to mark inline warm create done");
    }
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;

    fn size_of_return3<A, B, C, R>(_: fn(A, B, C) -> R) -> usize {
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
        let inline_bytes = size_of_return3(try_inline_warm_create);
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
