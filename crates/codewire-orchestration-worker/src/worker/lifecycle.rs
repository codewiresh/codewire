//! Environment lifecycle jobs — port of `HandleEnvironmentStop`,
//! `HandleEnvironmentStart`, `HandleEnvironmentDestroy`, and
//! `HandleEnvironmentReconcile` (handler_environment.go). Reconcile's
//! `Create` action runs create + setup inline (D3: the env-setup NATS
//! publish is retired, so the recovery path chains setup itself).

pub(crate) mod direct;
pub(crate) mod hibernate;

use std::collections::BTreeSet;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use temporalio_sdk::activities::ActivityContext;

use super::activity_authority::{ActivityAuthority, AuthorityLost, is_authority_lost};
use super::create::{
    environment_per_env_template_name, environment_rendering_intent, front_door_hosts,
    load_environment_rendering_intent, ready_timeout_for_environment,
    reconcile_or_refresh_runtime_identity, reconcile_runtime_identity_for_pod,
    refresh_workspace_bootstrap, requires_running_runtime_identity, run_template_mutation,
};
use super::env_data::{hint_backend_node, load_backend_row, load_environment};
use super::env_log::emit_authoritative_environment_log_for_states;
use super::port_dns;
use super::setup::{
    is_setup_activity_cancelled, is_setup_recovery_failed, jittered_duration, wait_for_sidecar,
};
use super::setup_lease::release_stale_claimed_owner;
use super::start_timing::{duration_ms, start_profile};
use super::workspace_binding::release_workspace_binding;
use super::{JobPayload, WorkerContext};
use crate::lifecycle::{
    Action, PgLifecycleStore, RestartCause, RuntimeAbsenceProof, Service, Snapshot,
};
use crate::runtime::RuntimeProbe;
use crate::runtime::{
    ClaimRef, Incarnation, Placement, RuntimeTeardown, within_workspace_deadline,
};
use crate::sandbox::host_keys::RecordedHostKeys;
use crate::start_metrics::{self, StartPath, StartProfile, StartStage};

pub(super) const DELETED_TIMEOUT: Duration = Duration::from_secs(120);
const POD_IP_POLL_TIMEOUT: Duration = Duration::from_secs(300); // start: 5-minute pod IP poll
const RUNNING_RUNTIME_RECOVERY_TIMEOUT: Duration = Duration::from_secs(60);
const RUNNING_RUNTIME_RECOVERY_POLL: Duration = Duration::from_millis(500);
pub(crate) const START_MUTATION_STATES: &[&str] = &["starting"];
const RUNNING_MUTATION_STATES: &[&str] = &["running"];
const STOP_MUTATION_STATES: &[&str] = &["stopping"];
const DESTROY_MUTATION_STATES: &[&str] = &["destroying"];
const DESTROY_CLEANUP_MUTATION_STATES: &[&str] = &["destroying", "destroyed"];

fn is_lifecycle_control_loss(error: &anyhow::Error) -> bool {
    is_authority_lost(error)
        || is_setup_activity_cancelled(error)
        || is_setup_recovery_failed(error)
}

/// Control loss during post-start configuration after the environment is
/// already `running`: only authority loss or activity cancellation skips
/// emitting the terminal `configure_environment` failure row, because
/// `SetupRecoveryFailed` retries into `skip_start` and would otherwise leave
/// `cw start` waiting forever for a terminal log row (#8109).
pub(super) fn is_post_start_control_loss(error: &anyhow::Error) -> bool {
    is_authority_lost(error) || is_setup_activity_cancelled(error)
}

async fn await_reconcile_or_cancel<T, F>(
    activity_ctx: &ActivityContext,
    future: F,
) -> anyhow::Result<T>
where
    F: std::future::Future<Output = anyhow::Result<T>>,
{
    await_reconcile_or_cancel_opt(Some(activity_ctx), future).await
}

pub(super) async fn await_reconcile_or_cancel_opt<T, F>(
    activity_ctx: Option<&ActivityContext>,
    future: F,
) -> anyhow::Result<T>
where
    F: std::future::Future<Output = anyhow::Result<T>>,
{
    match activity_ctx {
        Some(ctx) => tokio::select! {
            result = future => result,
            _ = ctx.cancelled() => Err(super::setup::SetupActivityCancelled.into()),
        },
        None => future.await,
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReconcileOutcome {
    #[default]
    Continue,
    Destroyed,
}

/// Mirrors `recordEnvironmentError` (log-only on failure).
async fn record_environment_error(
    svc: &Service<PgLifecycleStore>,
    authority: &ActivityAuthority,
    env_id: &str,
    reason: &str,
) -> anyhow::Result<()> {
    authority.ensure().await?;
    let states = match authority.desired_state() {
        "started" => START_MUTATION_STATES,
        "stopped" => STOP_MUTATION_STATES,
        "destroyed" => DESTROY_MUTATION_STATES,
        _ => &[],
    };
    if let Err(e) = svc.mark_error_for_states(env_id, reason, states).await {
        authority.ensure().await?;
        tracing::error!(
            environment_id = env_id,
            reason,
            error = %e,
            "environment lifecycle: failed to mark error"
        );
    }
    Ok(())
}

pub(super) fn snapshot(
    id: &str,
    state: &str,
    desired: &str,
    external_cleanup_complete: bool,
) -> Snapshot {
    Snapshot {
        id: id.to_string(),
        state: state.to_string(),
        desired_state: desired.to_string(),
        external_cleanup_complete,
    }
}

pub(super) fn start_runtime_is_ready(probe: &RuntimeProbe) -> bool {
    probe.claim_exists
        && probe.claim_ready
        && probe.pod_exists
        && probe.pod_phase == "Running"
        && !probe.pod_name.is_empty()
        && !probe.pod_uid.is_empty()
        && !probe.pod_ip.is_empty()
}

async fn reconcile_running_runtime_identity(
    ctx: &WorkerContext,
    environment: &super::env_data::EnvironmentRow,
    authority: &ActivityAuthority,
) -> anyhow::Result<()> {
    let backend = load_backend_row(&ctx.pool, &environment.id)
        .await
        .map_err(|_| anyhow::anyhow!("environment runtime backend is unavailable"))?;
    if backend.namespace.is_empty() {
        anyhow::bail!("environment runtime backend is unavailable");
    }
    if let Some(runtime) = ctx.runtime.as_deref() {
        hint_backend_node(runtime, &environment.id, &backend);
    }
    if crate::sandbox::direct_pool::is_direct_claim_name(&backend.claim_name) {
        return direct::check_direct_running_identity(ctx, environment, &backend).await;
    }
    let runtime = ctx
        .runtime
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("environment runtime is unavailable"))?;
    let placement = Placement::new(&backend.namespace);
    let deadline = tokio::time::Instant::now() + RUNNING_RUNTIME_RECOVERY_TIMEOUT;
    let probe = authority
        .run_while_authoritative_for_states(RUNNING_MUTATION_STATES, async {
            loop {
                match runtime.probe(&placement, &environment.id).await {
                    Ok(probe) if start_runtime_is_ready(&probe) => break Ok(probe),
                    Ok(_) => {
                        tracing::debug!(
                            environment_id = environment.id,
                            "waiting for current running workspace runtime"
                        );
                    }
                    Err(error) => {
                        tracing::debug!(
                            environment_id = environment.id,
                            error = %error,
                            "retrying workspace runtime probe"
                        );
                    }
                }
                if tokio::time::Instant::now() >= deadline {
                    anyhow::bail!("environment runtime Pod recovery timed out");
                }
                tokio::time::sleep(RUNNING_RUNTIME_RECOVERY_POLL).await;
            }
        })
        .await?;
    let pod_replaced = backend
        .pod_uid
        .as_deref()
        .is_some_and(|bound| !bound.is_empty() && bound != probe.pod_uid);
    let restarted = reconcile_or_refresh_runtime_identity(
        ctx,
        environment,
        &backend,
        authority,
        RUNNING_MUTATION_STATES,
        &probe,
        true,
    )
    .await?;
    if let Some(cause) = restarted {
        // Infra's unplanned-restart alert matches this line's text
        // (docs/CONFIGURATION.md, "Unplanned restarts"). It comes first, so
        // the alert fires even when the record below fails.
        tracing::warn!(
            environment_id = environment.id,
            reason = "workspace bootstrap is stale",
            restart_cause = cause.as_str(),
            "running bootstrap check: running sandbox's runtime was restarted"
        );
        // Nobody asked for this restart: its user and the organization's
        // owners are told (#5997, #6105).
        Service::for_activity(ctx.pool.clone(), authority.clone())
            .mark_restarted(&environment.id, cause)
            .await?;
    } else if pod_replaced
        && Service::for_activity(ctx.pool.clone(), authority.clone())
            .mark_restarted_if_unleased(&environment.id, RestartCause::RuntimeReplaced)
            .await?
    {
        tracing::warn!(
            environment_id = environment.id,
            reason = "workspace Pod was replaced",
            "sandbox liveness: running sandbox's runtime is being replaced"
        );
    }
    Ok(())
}

/// The claim an environment's operation holds on its runtime.
fn workspace_claim(
    env: &super::env_data::EnvironmentRow,
    backend: &super::env_data::BackendRow,
) -> ClaimRef {
    ClaimRef {
        placement: Placement::new(&backend.namespace),
        environment_id: env.id.clone(),
        organization_id: env.org_id.clone(),
        operation_generation: env.operation_generation,
        name: backend.claim_name.clone(),
        uid: backend.claim_uid.clone(),
    }
}

async fn ensure_access_stack_for_env(
    ctx: &WorkerContext,
    env_id: &str,
    namespace: &str,
    authority: &ActivityAuthority,
) -> anyhow::Result<()> {
    let env = load_environment(&ctx.pool, env_id).await?;
    let (image_ref, template_base) = super::create::load_environment_template_config_for_runtime(
        &ctx.pool,
        ctx.sandbox_cfg.standard_runtime.as_ref(),
        &env,
    )
    .await?;
    let intent = environment_rendering_intent(
        &image_ref,
        &template_base,
        &env,
        authority.operation_generation(),
    )?;
    let runtime = ctx.require_runtime()?;
    runtime.check_rendering(&intent)?;
    let placement = Placement::new(namespace);
    run_template_mutation(
        authority,
        &intent,
        START_MUTATION_STATES,
        runtime.ensure_access(&placement, &intent),
    )
    .await?;
    authority
        .run_while_authoritative_for_states(START_MUTATION_STATES, async {
            if env.isolation_tier == "confidential" {
                front_door_hosts::prove_confidential_access_fast(
                    ctx,
                    &placement,
                    env_id,
                    super::create::ready_timeout_for_environment(&ctx.sandbox_cfg, &env),
                    &RecordedHostKeys(&ctx.pool),
                    None,
                )
                .await
                .map(|_| ())
            } else {
                front_door_hosts::wait_access_ready(
                    ctx,
                    &placement,
                    env_id,
                    super::create::ready_timeout_for_environment(&ctx.sandbox_cfg, &env),
                    &RecordedHostKeys(&ctx.pool),
                )
                .await
            }
        })
        .await
}

/// Creation may fail before a preset or its runtime configuration exists.
/// Keep any available deterministic name as a hint, but deletion must still
/// discover environment-owned resources when that hint is unavailable.
async fn destroy_template_hint(
    pool: &PgPool,
    standard_runtime: Option<&crate::sandbox::template::StandardRuntime>,
    preset_id: Option<&str>,
    image: &str,
    env_id: &str,
) -> anyhow::Result<Option<String>> {
    if let Some(preset_id) = preset_id.filter(|id| !id.is_empty()) {
        let config: Option<(String, String)> = sqlx::query_as(
            "SELECT image_ref, sandbox_template_name FROM sandbox_template_config WHERE preset_id = $1",
        )
        .bind(preset_id)
        .fetch_optional(pool)
        .await
        .map_err(|error| anyhow::anyhow!("load destroy template hint: {error}"))?;
        return Ok(
            config.map(|(image, base)| environment_per_env_template_name(&image, &base, env_id))
        );
    }
    Ok(
        super::create::image_template_config_for_runtime(image, standard_runtime)
            .map(|(image, base)| environment_per_env_template_name(&image, &base, env_id)),
    )
}

/// Mirrors `HandleEnvironmentStop`.
#[tracing::instrument(level = "debug", skip_all, fields(environment_id = %payload.environment_id))]
pub async fn handle_environment_stop(
    ctx: &WorkerContext,
    payload: &JobPayload,
    authority: &ActivityAuthority,
) -> anyhow::Result<()> {
    let env_id = &payload.environment_id;
    tracing::info!(environment_id = env_id, "environment.stop received");
    let svc = Service::for_activity(ctx.pool.clone(), authority.clone());

    authority.ensure().await?;

    let env = load_environment(&ctx.pool, env_id).await?;

    if env.state != "running" && env.state != "stopping" {
        tracing::info!(
            environment_id = env_id,
            state = env.state,
            "environment.stop: evaluating lifecycle state"
        );
    }

    let proceed = svc
        .prepare_stop(&snapshot(
            &env.id,
            &env.state,
            &env.desired_state,
            env.external_cleanup_completed_at.is_some(),
        ))
        .await?;
    if !proceed {
        if requires_running_runtime_identity(&env.state, &env.desired_state) {
            reconcile_running_runtime_identity(ctx, &env, authority).await?;
        }
        tracing::info!(
            environment_id = env_id,
            state = env.state,
            "environment.stop: state not stoppable, skipping"
        );
        return Ok(());
    }

    let backend = match load_backend_row(&ctx.pool, env_id).await {
        Ok(b) => Some(b),
        Err(e)
            if matches!(
                e.downcast_ref::<sqlx::Error>(),
                Some(sqlx::Error::RowNotFound)
            ) =>
        {
            None
        }
        Err(e) => {
            record_environment_error(&svc, authority, env_id, &format!("load backend: {e:#}"))
                .await?;
            return Err(e);
        }
    };

    if let (Some(runtime), Some(backend)) = (ctx.runtime.as_deref(), backend.as_ref()) {
        hint_backend_node(runtime, env_id, backend);
    }

    if let Some(backend) = backend.as_ref()
        && crate::sandbox::direct_pool::is_direct_claim_name(&backend.claim_name)
    {
        return Box::pin(direct::stop_direct_environment(
            ctx, &env, backend, authority, &svc,
        ))
        .await;
    }

    let mut hibernated_outcome = hibernate::HibernateStopOutcome::NotRequested;
    let claim = backend.as_ref().map(|b| workspace_claim(&env, b));
    if let (Some(backend), Some(claim)) = (backend.as_ref(), claim.as_ref()) {
        let runtime = ctx.require_runtime()?;
        if !backend.claim_name.trim().is_empty() {
            // Scale the sandbox down to 0 replicas (keeps the claim/sandbox, deletes pod).
            let stored_hibernate = hibernate::load_hibernate_state(&ctx.pool, env_id)
                .await
                .ok();
            let arm_outcome = hibernate::arm_pre_stop_hibernate(
                ctx,
                runtime,
                &env,
                &backend.namespace,
                &backend.pod_name,
                stored_hibernate
                    .as_ref()
                    .and_then(|s| s.stop_reason.as_deref()),
            )
            .await;
            hibernate::maybe_upload_metal_v2_uffd_hibernate(runtime, &env, &arm_outcome).await;
            let previous = authority
                .run_while_authoritative_for_states(
                    STOP_MUTATION_STATES,
                    runtime.members(&claim.placement, env_id, &backend.pod_name),
                )
                .await?;
            let _ = codewire_orchestration_core::volumes::mark_environment_volumes_detaching(
                &ctx.pool, env_id,
            )
            .await;
            if let Err(e) = authority
                .run_external_mutation(STOP_MUTATION_STATES, runtime.scale_down(claim))
                .await
            {
                record_environment_error(&svc, authority, env_id, &format!("{e:#}")).await?;
                return Err(anyhow::anyhow!("set replicas 0: {e:#}"));
            }
            let scaled_down_token = tokio_util::sync::CancellationToken::new();
            let (scale_down_result, outcome) = tokio::join!(
                async {
                    let result = authority
                        .run_while_authoritative_for_states(
                            STOP_MUTATION_STATES,
                            runtime.wait_scaled_down(
                                claim,
                                &backend.pod_name,
                                &previous,
                                hibernate::scale_down_timeout(arm_outcome.armed(), DELETED_TIMEOUT),
                            ),
                        )
                        .await;
                    scaled_down_token.cancel();
                    result
                },
                async {
                    match &arm_outcome {
                        hibernate::ArmHibernateOutcome::Armed(armed) => {
                            hibernate::observe_hibernate_during_scale_down(
                                runtime,
                                &claim.placement,
                                env_id,
                                armed,
                                scaled_down_token.clone(),
                            )
                            .await
                        }
                        hibernate::ArmHibernateOutcome::Fallback { reason } => {
                            hibernate::HibernateStopOutcome::Fallback {
                                reason: (*reason).to_owned(),
                            }
                        }
                        hibernate::ArmHibernateOutcome::NotRequested => {
                            hibernate::HibernateStopOutcome::NotRequested
                        }
                    }
                }
            );
            scale_down_result?;
            hibernated_outcome = outcome;
        }
        // Design §10: the Pod is observed absent, so its binding is released. A
        // later start binds the new Pod UID.
        release_workspace_binding(runtime, authority, STOP_MUTATION_STATES).await?;
    }
    if let Err(error) =
        codewire_orchestration_core::volumes::release_environment_volumes(&ctx.pool, env_id).await
    {
        tracing::warn!(
            environment_id = env_id,
            %error,
            "environment.stop: failed to release persistent volume leases"
        );
    }
    // B2c: with the Pod gone, a stopped confidential environment authorizes
    // no guest; the next start authorizes exactly what it boots.
    if env.isolation_tier == "confidential" {
        let Some(storage) = ctx.confidential_storage.as_ref() else {
            let error = anyhow::anyhow!("confidential storage providers are not configured");
            record_environment_error(&svc, authority, env_id, &format!("{error:#}")).await?;
            return Err(error);
        };
        if let Err(e) = authority
            .run_external_mutation(STOP_MUTATION_STATES, storage.revoke_init_data(env_id))
            .await
        {
            record_environment_error(&svc, authority, env_id, &format!("{e:#}")).await?;
            return Err(e);
        }
    }
    if let Some(claim) = claim.as_ref() {
        let runtime = ctx.require_runtime()?;
        if let Err(e) = authority
            .run_external_mutation(
                STOP_MUTATION_STATES,
                runtime.delete_access(&claim.placement, env_id),
            )
            .await
        {
            tracing::warn!(
                environment_id = env_id,
                error = %e,
                "environment.stop: failed to delete access stack, continuing"
            );
        }
    }

    // Record hibernate metadata (or discard a parked hibernate CA on fallback)
    // before transitioning state to `stopped`, so live SSE observers never
    // flash plain `stopped` ahead of `hibernated` (#7009, #7010).
    hibernate::finalize_stop_hibernate(ctx, authority, env_id, hibernated_outcome).await;
    if let Err(e) = svc.complete_stop(env_id).await {
        record_environment_error(&svc, authority, env_id, &format!("{e:#}")).await?;
        return Err(e);
    }

    if let Err(e) = svc.mark_stopped(env_id).await {
        authority.ensure().await?;
        tracing::warn!(environment_id = env_id, error = %e, "environment.stop: mark stopped failed");
    }
    let _ = authority
        .execute_for_states(
            &["stopped"],
            sqlx::query(
                "UPDATE sandbox_environment_backend SET pod_ip = NULL WHERE environment_id = $1",
            )
            .bind(env_id),
        )
        .await;

    // Clean up DNS records for ports (pods are gone, previews unreachable).
    if ctx.cloudflare.is_some()
        && let Err(e) = port_dns::delete_port_dns_records_authoritative(
            ctx,
            env_id,
            authority,
            &["stopped"],
            false,
        )
        .await
    {
        tracing::warn!(error = %e, "environment.stop: failed to clean up port DNS");
    }

    tracing::info!(environment_id = env_id, "environment.stop completed");
    Ok(())
}

/// Resume the durable source-change intent, never an implicit public Stop/Start
/// request. Temporal serializes this with the environment's existing command
/// queue/generation. The stopping -> stopped CAS selects the one activity that
/// may proceed to start; replayed signals cannot suspend a replacement runtime.
pub async fn handle_environment_restart_sources(
    ctx: &WorkerContext,
    payload: &JobPayload,
    authority: &ActivityAuthority,
    setup_identity: super::setup_lease::SetupActivityIdentity,
    activity_ctx: ActivityContext,
) -> anyhow::Result<()> {
    handle_environment_restart_sources_opt(
        ctx,
        payload,
        authority,
        setup_identity,
        Some(activity_ctx),
    )
    .await
}

/// Runs `handle_environment_restart_sources` without a Temporal
/// `ActivityContext` for native `orchestration_jobs` (`restart_sources`).
pub async fn handle_environment_restart_sources_native(
    ctx: &WorkerContext,
    payload: &JobPayload,
    authority: &ActivityAuthority,
    setup_identity: super::setup_lease::SetupActivityIdentity,
) -> anyhow::Result<()> {
    handle_environment_restart_sources_opt(ctx, payload, authority, setup_identity, None).await
}

async fn handle_environment_restart_sources_opt(
    ctx: &WorkerContext,
    payload: &JobPayload,
    authority: &ActivityAuthority,
    setup_identity: super::setup_lease::SetupActivityIdentity,
    activity_ctx: Option<ActivityContext>,
) -> anyhow::Result<()> {
    if activity_ctx.as_ref().is_some_and(|c| c.is_cancelled()) {
        return Err(super::setup::SetupActivityCancelled.into());
    }
    authority.ensure().await?;
    let env = load_environment(&ctx.pool, &payload.environment_id).await?;
    if !source_restart_pending(&env.state, &env.desired_state) {
        return Ok(());
    }
    authority.ensure_for_states(STOP_MUTATION_STATES).await?;
    let backend = load_backend_row(&ctx.pool, &env.id).await?;
    if let Some(runtime) = ctx.runtime.as_deref() {
        hint_backend_node(runtime, &env.id, &backend);
    }
    if crate::sandbox::direct_pool::is_direct_claim_name(&backend.claim_name) {
        let svc = Service::for_activity(ctx.pool.clone(), authority.clone());
        await_reconcile_or_cancel_opt(
            activity_ctx.as_ref(),
            Box::pin(direct::stop_direct_environment(
                ctx, &env, &backend, authority, &svc,
            )),
        )
        .await?;
        authority.ensure_for_states(&["stopped"]).await?;
        return Box::pin(handle_environment_start_opt(
            ctx,
            payload,
            authority,
            setup_identity,
            activity_ctx,
        ))
        .await;
    }
    let runtime = ctx.require_runtime()?;
    let claim = workspace_claim(&env, &backend);
    let previous = await_reconcile_or_cancel_opt(
        activity_ctx.as_ref(),
        authority.run_while_authoritative_for_states(
            STOP_MUTATION_STATES,
            runtime.members(&claim.placement, &env.id, &backend.pod_name),
        ),
    )
    .await?;
    await_reconcile_or_cancel_opt(
        activity_ctx.as_ref(),
        authority.run_external_mutation(STOP_MUTATION_STATES, runtime.scale_down(&claim)),
    )
    .await?;
    // An acknowledged suspend/delete is not evidence of Pod termination. Keep
    // state=stopping (and grants revoked) until the exact old UIDs are gone and
    // the environment has no replacement Pod. A timeout/error retains durable
    // restart intent for the normal reconciler; it must not reset setup history.
    await_reconcile_or_cancel_opt(
        activity_ctx.as_ref(),
        authority.run_while_authoritative_for_states(
            STOP_MUTATION_STATES,
            runtime.wait_scaled_down(&claim, &backend.pod_name, &previous, DELETED_TIMEOUT),
        ),
    )
    .await?;
    await_reconcile_or_cancel_opt(
        activity_ctx.as_ref(),
        authority.run_external_mutation(
            STOP_MUTATION_STATES,
            runtime.delete_access(&claim.placement, &env.id),
        ),
    )
    .await?;
    let svc = Service::for_activity(ctx.pool.clone(), authority.clone());
    if activity_ctx.as_ref().is_some_and(|c| c.is_cancelled()) {
        return Err(super::setup::SetupActivityCancelled.into());
    }
    authority.ensure_for_states(STOP_MUTATION_STATES).await?;
    if let Err(error) = svc.complete_stop(&env.id).await {
        // Another attempt or a newer lifecycle intention won the state CAS.
        // Never let this activity continue into a second start in that case.
        if error
            .to_string()
            .contains(crate::lifecycle::STATE_NOT_TRANSITIONED)
        {
            return Err(AuthorityLost.into());
        }
        return Err(error);
    }
    svc.mark_stopped(&env.id).await?;
    authority
        .execute_for_states(
            &["stopped"],
            sqlx::query(
                "UPDATE sandbox_environment_backend SET pod_ip=NULL WHERE environment_id=$1",
            )
            .bind(&env.id),
        )
        .await?;
    authority.ensure_for_states(&["stopped"]).await?;
    handle_environment_start_opt(ctx, payload, authority, setup_identity, activity_ctx).await
}

fn source_restart_pending(state: &str, desired: &str) -> bool {
    state == "stopping" && desired == "started"
}

/// One cold-bootstrap path for an explicit start and a stale-generation retry.
/// Neither setup completion/history nor workspace storage is reset. Retain the
/// exact suspended Sandbox across recipe publication and conditional resume.
pub(super) async fn restart_workspace_bootstrap(
    ctx: &WorkerContext,
    env: &super::env_data::EnvironmentRow,
    backend: &super::env_data::BackendRow,
    intent: &crate::runtime::RenderingIntent,
    authority: &ActivityAuthority,
    states: &[&str],
) -> anyhow::Result<()> {
    restart_workspace_bootstrap_with_restore(
        ctx,
        env,
        backend,
        intent,
        authority,
        states,
        &hibernate::StartRestorePlan::ColdStart,
    )
    .await
}

async fn restart_workspace_bootstrap_with_restore(
    ctx: &WorkerContext,
    env: &super::env_data::EnvironmentRow,
    backend: &super::env_data::BackendRow,
    intent: &crate::runtime::RenderingIntent,
    authority: &ActivityAuthority,
    states: &[&str],
    restore_plan: &hibernate::StartRestorePlan,
) -> anyhow::Result<()> {
    let runtime = ctx.require_runtime()?;
    let claim = workspace_claim(env, backend);
    // A Sandbox made before hosted egress moves to it in the bootstrap
    // refresh below, once it has no Pod (#4000).
    let rendering =
        super::create::authorize_confidential_runtime(ctx, intent.clone(), authority, states)
            .await?;
    let deadline = tokio::time::Instant::now() + DELETED_TIMEOUT;
    let suspended = within_workspace_deadline(deadline, async {
        let previous = authority
            .run_while_authoritative_for_states(
                states,
                runtime.members(&claim.placement, &env.id, &backend.pod_name),
            )
            .await?;
        authority
            .run_external_mutation(states, runtime.scale_down(&claim))
            .await?;
        authority
            .run_while_authoritative_for_states(
                states,
                runtime.wait_scaled_down(
                    &claim,
                    &backend.pod_name,
                    &previous,
                    deadline.saturating_duration_since(tokio::time::Instant::now()),
                ),
            )
            .await
    })
    .await?;
    // Every previous Pod is gone: release its binding before the resumed Pod
    // gets a new UID and its own binding.
    release_workspace_binding(ctx.require_runtime()?, authority, states).await?;
    refresh_workspace_bootstrap(
        runtime, env, backend, &rendering, &suspended, authority, states,
    )
    .await?;
    // Converge the identity labels for this generation before resume, so the
    // resumed Pod carries them and can be bound before Claim Ready (design
    // §10, amended). The post-ready reconcile repeats this idempotently.
    authority
        .run_external_mutation(states, runtime.reconcile_identity(&claim))
        .await?;
    if authority
        .run_external_mutation(
            states,
            hibernate::try_wake_metal_v2_uffd(runtime, env, restore_plan),
        )
        .await?
    {
        return Ok(());
    }
    let restore_generation =
        hibernate::prepare_start_restore_generation(&ctx.pool, &env.id, restore_plan).await;
    authority
        .run_external_mutation(
            states,
            runtime.set_vm_restore_generation(&claim.placement, &env.id, restore_generation),
        )
        .await?;
    run_template_mutation(
        authority,
        intent,
        states,
        runtime.scale_up(&claim, &suspended, ctx.sandbox_cfg.support_image()),
    )
    .await
}

async fn emit_start_log(
    authority: &ActivityAuthority,
    phase: &str,
    status: &str,
    message: &str,
    metadata: Option<serde_json::Value>,
) -> anyhow::Result<()> {
    emit_authoritative_environment_log_for_states(
        authority,
        START_MUTATION_STATES,
        phase,
        status,
        message,
        metadata,
    )
    .await
}

fn stage_meta(elapsed: Duration) -> serde_json::Value {
    serde_json::json!({ "duration_ms": duration_ms(elapsed) })
}

/// Observe a completed start stage after its durable log row committed, with
/// the duration that row carries.
fn observe_resume_stage(stage: StartStage, profile: StartProfile, elapsed: Duration) {
    start_metrics::observe_stage(stage, StartPath::Resume, profile, elapsed);
}

/// A start that finds the environment past `stopped` and `error` has
/// nothing to start. One that finds it running releases a claimed setup
/// owner another activity left, as a retry of its own (#6251).
async fn skip_start(
    env: &super::env_data::EnvironmentRow,
    authority: &ActivityAuthority,
    setup_identity: super::setup_lease::SetupActivityIdentity,
) -> anyhow::Result<()> {
    tracing::info!(
        environment_id = env.id,
        state = env.state,
        "environment.start: not in stopped/error state, skipping"
    );
    if requires_running_runtime_identity(&env.state, &env.desired_state) {
        release_stale_claimed_owner(authority, setup_identity).await?;
    }
    Ok(())
}

/// Mirrors `HandleEnvironmentStart`. A start resumes the environment's own
/// suspended Sandbox and records its stages under the `resume` start path:
/// `wait_for_ready`, `workspace_bind` (through the shared waits), the resumed
/// Pod's `pod_*` marks and `access_ready`.
pub async fn handle_environment_start(
    ctx: &WorkerContext,
    payload: &JobPayload,
    authority: &ActivityAuthority,
    setup_identity: super::setup_lease::SetupActivityIdentity,
    activity_ctx: ActivityContext,
) -> anyhow::Result<()> {
    handle_environment_start_opt(ctx, payload, authority, setup_identity, Some(activity_ctx)).await
}

/// Runs `handle_environment_start` without a Temporal `ActivityContext` for
/// native `orchestration_jobs` (`r2_uffd_wake`).
pub async fn handle_environment_start_native(
    ctx: &WorkerContext,
    payload: &JobPayload,
    authority: &ActivityAuthority,
    setup_identity: super::setup_lease::SetupActivityIdentity,
) -> anyhow::Result<()> {
    handle_environment_start_opt(ctx, payload, authority, setup_identity, None).await
}

async fn handle_environment_start_opt(
    ctx: &WorkerContext,
    payload: &JobPayload,
    authority: &ActivityAuthority,
    setup_identity: super::setup_lease::SetupActivityIdentity,
    activity_ctx: Option<ActivityContext>,
) -> anyhow::Result<()> {
    let env_id = &payload.environment_id;
    tracing::info!(environment_id = env_id, "environment.start received");
    let svc = Service::for_activity(ctx.pool.clone(), authority.clone());

    authority.ensure().await?;

    let mut env = load_environment(&ctx.pool, env_id).await?;
    let restore_plan = match hibernate::load_hibernate_state(&ctx.pool, env_id).await {
        Ok(stored) => {
            // Only the K8s `standard` profile validates against the cluster's
            // standard runtime Pod image digest here; `metal-v2` validates its
            // own node runtime digest on the worker during restore admission.
            let current_runtime_image_digest = (env.runtime_profile
                == crate::sandbox::template::RUNTIME_PROFILE_STANDARD)
                .then(|| {
                    ctx.sandbox_cfg
                        .standard_runtime
                        .as_ref()
                        .and_then(|rt| rt.runtime_image_digest())
                })
                .flatten();
            hibernate::plan_start_restore(
                &env.runtime_profile,
                &env.isolation_tier,
                &stored,
                current_runtime_image_digest,
                time::OffsetDateTime::now_utc(),
            )
        }
        Err(_) => hibernate::StartRestorePlan::ColdStart,
    };

    if env.state != "stopped" && env.state != "error" {
        tracing::info!(
            environment_id = env_id,
            state = env.state,
            "environment.start: evaluating lifecycle state"
        );
    }

    let proceed = svc
        .prepare_start(&snapshot(
            &env.id,
            &env.state,
            &env.desired_state,
            env.external_cleanup_completed_at.is_some(),
        ))
        .await?;
    if !proceed {
        return skip_start(&env, authority, setup_identity).await;
    }
    // Record the transition `prepare_start` just committed, so the shared
    // waits below observe their stages as this start's (`resume`).
    env.state = "starting".to_string();
    let profile = start_profile(&ctx.sandbox_cfg, &env);

    let backend = match load_backend_row(&ctx.pool, env_id).await {
        Ok(b) => b,
        Err(e) => {
            record_environment_error(&svc, authority, env_id, &format!("load backend: {e:#}"))
                .await?;
            return Err(e);
        }
    };
    if let Some(runtime) = ctx.runtime.as_deref() {
        hint_backend_node(runtime, env_id, &backend);
    }
    if crate::sandbox::direct_pool::is_direct_claim_name(&backend.claim_name) {
        return Box::pin(direct::start_direct_environment(
            ctx,
            &env,
            &backend,
            authority,
            &svc,
            payload,
            setup_identity,
            activity_ctx,
            &restore_plan,
        ))
        .await;
    }
    let ns = backend.namespace.clone();
    let runtime = ctx.require_runtime()?;
    let placement = Placement::new(&ns);

    let confidential_storage_manifest_uri = if env.isolation_tier == "confidential" {
        let Some(storage) = ctx.confidential_storage.as_ref() else {
            let error = anyhow::anyhow!("confidential storage providers are not configured");
            record_environment_error(&svc, authority, env_id, &format!("{error:#}")).await?;
            return Err(error);
        };
        // #4281: starting activates the volume again; wait for a slot.
        if let Err(error) = await_reconcile_or_cancel_opt(
            activity_ctx.as_ref(),
            super::confidential_slots::acquire(ctx, &ns, authority, START_MUTATION_STATES, env_id),
        )
        .await
        {
            if is_lifecycle_control_loss(&error) {
                return Err(error);
            }
            record_environment_error(
                &svc,
                authority,
                env_id,
                &format!("confidential capacity: {error:#}"),
            )
            .await?;
            return Err(error);
        }
        match await_reconcile_or_cancel_opt(
            activity_ctx.as_ref(),
            authority.run_external_mutation(
                START_MUTATION_STATES,
                storage.ensure_ready(env_id, env.disk_gb),
            ),
        )
        .await
        {
            Ok(manifest_uri) => Some(manifest_uri),
            Err(error) => {
                if is_lifecycle_control_loss(&error) {
                    return Err(error);
                }
                record_environment_error(
                    &svc,
                    authority,
                    env_id,
                    &format!("key reconciliation: {error:#}"),
                )
                .await?;
                return Err(error);
            }
        }
    } else {
        None
    };

    let ready_timeout = ready_timeout_for_environment(&ctx.sandbox_cfg, &env);
    let mut intent =
        load_environment_rendering_intent(ctx, &env, authority.operation_generation()).await?;
    intent.identity.confidential_storage_manifest_uri =
        confidential_storage_manifest_uri.unwrap_or_default();
    if let Err(error) = await_reconcile_or_cancel_opt(
        activity_ctx.as_ref(),
        Box::pin(restart_workspace_bootstrap_with_restore(
            ctx,
            &env,
            &backend,
            &intent,
            authority,
            START_MUTATION_STATES,
            &restore_plan,
        )),
    )
    .await
    {
        if is_lifecycle_control_loss(&error) {
            return Err(error);
        }
        record_environment_error(
            &svc,
            authority,
            env_id,
            "workspace bootstrap reconciliation failed",
        )
        .await?;
        return Err(error);
    }

    // The access objects come first, as create makes them with its Claim.
    // Stop removed them; made again only at the access wait, the daemon
    // Service would not yet route when the environment turns running, and
    // the credential relay's first epoch would not reach the daemon.
    if let Err(error) = await_reconcile_or_cancel_opt(
        activity_ctx.as_ref(),
        super::create::run_template_mutation(
            authority,
            &intent,
            START_MUTATION_STATES,
            runtime.ensure_access(&placement, &intent),
        ),
    )
    .await
    {
        if is_lifecycle_control_loss(&error) {
            return Err(error);
        }
        record_environment_error(
            &svc,
            authority,
            env_id,
            &format!("access objects: {error:#}"),
        )
        .await?;
        return Err(error);
    }

    // Wait for the sandbox to become ready again, binding an identity-free
    // Pod as soon as it is bind-ready (design §10, amended). The same
    // `wait_for_ready` stage as create's Claim readiness wait.
    let ready_started = std::time::Instant::now();
    emit_start_log(authority, "wait_for_ready", "started", "", None).await?;
    let confidential_observer = (env.isolation_tier == "confidential")
        .then(|| ctx.runtime.clone())
        .flatten()
        .map(|runtime| {
            super::confidential_progress::spawn_confidential_boot_observer(
                runtime,
                placement.clone(),
                env_id.to_owned(),
                None,
                authority.clone(),
                START_MUTATION_STATES,
            )
        });
    let ready_result = await_reconcile_or_cancel_opt(
        activity_ctx.as_ref(),
        super::create::wait_with_early_bind(
            ctx,
            &env,
            authority,
            START_MUTATION_STATES,
            authority.run_while_authoritative_for_states(
                START_MUTATION_STATES,
                front_door_hosts::wait_ready(ctx, &placement, env_id, ready_timeout),
            ),
        ),
    )
    .await;
    if let Some(observer) = confidential_observer {
        observer.finish().await;
    }
    let ready_elapsed = ready_started.elapsed();
    if let Err(e) = ready_result {
        if is_lifecycle_control_loss(&e) {
            return Err(e);
        }
        emit_start_log(
            authority,
            "wait_for_ready",
            "failed",
            &super::create::wait_failure_log(&e, false),
            Some(stage_meta(ready_elapsed)),
        )
        .await?;
        if let Some(refusal) = super::create::no_capacity_refusal(&e) {
            return super::create::refuse_for_no_capacity(
                ctx,
                &svc,
                authority,
                env_id,
                crate::lifecycle::NoCapacityRefusal::for_start_kind(refusal.kind),
                START_MUTATION_STATES,
                refusal,
            )
            .await;
        }
        record_environment_error(&svc, authority, env_id, &format!("{e:#}")).await?;
        return Err(anyhow::anyhow!("wait for sandbox ready: {e:#}"));
    }
    emit_start_log(
        authority,
        "wait_for_ready",
        "completed",
        "",
        Some(stage_meta(ready_elapsed)),
    )
    .await?;
    observe_resume_stage(StartStage::WaitForReady, profile, ready_elapsed);

    // Poll for pod IP — after scaling 0→1 the claim may still show
    // "Ready" (stale status) before the new pod exists.
    let deadline = tokio::time::Instant::now() + POD_IP_POLL_TIMEOUT;
    let (pod_ip, pod) = await_reconcile_or_cancel_opt(
        activity_ctx.as_ref(),
        authority.run_while_authoritative_for_states(START_MUTATION_STATES, async {
            loop {
                match runtime.probe(&placement, env_id).await {
                    Ok(probe) if start_runtime_is_ready(&probe) => {
                        break Ok((
                            probe.pod_ip,
                            Incarnation {
                                name: probe.pod_name,
                                uid: probe.pod_uid,
                            },
                        ));
                    }
                    result => {
                        if tokio::time::Instant::now() >= deadline {
                            let detail = result
                                .err()
                                .map(|error| format!("{error:#}"))
                                .unwrap_or_else(|| "workspace Pod identity is incomplete".into());
                            record_environment_error(&svc, authority, env_id, &detail).await?;
                            return Err(anyhow::anyhow!(
                                "get current running workspace Pod identity: {detail}"
                            ));
                        }
                        tracing::debug!(
                            env = env_id,
                            "waiting for current running Pod after scale-up"
                        );
                        tokio::time::sleep(jittered_duration(Duration::from_secs(2))).await;
                    }
                }
            }
        }),
    )
    .await?;

    reconcile_runtime_identity_for_pod(
        ctx,
        &env,
        &backend,
        authority,
        START_MUTATION_STATES,
        Some(&pod),
    )
    .await?;
    // #4281: the started member is ready, so its activation is over.
    if env.isolation_tier == "confidential" {
        super::confidential_slots::release_after_ready(&ctx.pool, env_id).await;
    }

    if let Err(e) = authority
        .execute_for_states(
            START_MUTATION_STATES,
            sqlx::query(
                "UPDATE sandbox_environment_backend SET pod_ip = $1, pod_name = $2 WHERE environment_id = $3",
            )
            .bind(&pod_ip)
            .bind(&pod.name)
            .bind(env_id),
        )
        .await
    {
        record_environment_error(&svc, authority, env_id, &format!("{e:#}")).await?;
        return Err(anyhow::anyhow!("update pod_ip/pod_name: {e:#}"));
    }

    if let Err(e) = ensure_access_stack_for_env(ctx, env_id, &ns, authority).await {
        record_environment_error(&svc, authority, env_id, &format!("gateway stack: {e:#}")).await?;
        return Err(e);
    }

    // Persist the current Pod name/IP only after observing a ready claim and
    // a running Pod with a nonempty UID. The backend schema does not persist
    // that UID, so this is a current-runtime check, not an exact UID binding.
    if let Err(e) = svc.complete_start(env_id).await {
        record_environment_error(&svc, authority, env_id, &format!("{e:#}")).await?;
        return Err(e);
    }

    if let Err(e) = svc.mark_started(env_id).await {
        authority.ensure().await?;
        tracing::warn!(environment_id = env_id, error = %e, "environment.start: mark started failed");
    }
    if crate::sandbox::template::supports_vm_sleep(&env.runtime_profile, &env.isolation_tier) {
        hibernate::finalize_start_restore(
            &ctx.pool,
            runtime,
            authority,
            &["running"],
            &placement,
            env_id,
            &pod.name,
            &restore_plan,
        )
        .await;
    }

    // The resumed Pod is a new incarnation with its own start marks, read
    // once it runs, as create reads a new Pod's at `mark_running`.
    match runtime.probe(&placement, env_id).await {
        Ok(probe) if probe.pod_uid == pod.uid => {
            // Timing is observational: the rows need `running`, which a
            // failed `mark_started` above leaves unset, and a failed write
            // must not fail a start that has already resumed the Pod.
            if let Err(error) = super::create::record_pod_start_marks(
                &ctx.pool,
                authority,
                super::create::volume_reader(ctx.runtime.as_deref(), &ns).as_ref(),
                &probe,
                StartPath::Resume,
                None,
                profile,
            )
            .await
            {
                tracing::warn!(
                    environment_id = env_id,
                    error = %error,
                    "environment.start: skip Pod start marks after a failed write"
                );
            }
        }
        Ok(_) => {}
        // Timing is observational; a failed read must not fail the start.
        Err(error) => tracing::warn!(
            environment_id = env_id,
            error = %error,
            "environment.start: skip Pod start marks after a failed probe"
        ),
    }

    if let Some(ttl) = env.ttl_seconds
        && let Err(e) = svc.schedule_shutdown_after_ttl(env_id, ttl).await
    {
        authority.ensure().await?;
        tracing::warn!(environment_id = env_id, error = %e, "environment.start: schedule shutdown failed");
    }

    // Gateway readiness + post-start configuration are best-effort,
    // post-running steps (the create path runs the equivalent work in the
    // Setup activity, which records errors on the backend row but never
    // flips the env to `error`). The env is already `running`; a transient
    // gateway hiccup here is a warning, not a lifecycle failure.
    let sidecar_started = std::time::Instant::now();
    let sidecar_result = if env.isolation_tier == "confidential" {
        Ok(())
    } else {
        await_reconcile_or_cancel_opt(
            activity_ctx.as_ref(),
            authority.run_while_authoritative_for_states(
                &["running"],
                wait_for_sidecar(ctx, &ns, env_id),
            ),
        )
        .await
    };
    let sidecar_elapsed = sidecar_started.elapsed();
    match sidecar_result {
        Ok(()) => {
            emit_authoritative_environment_log_for_states(
                authority,
                &["running"],
                "access_ready",
                "completed",
                "",
                Some(serde_json::json!({
                    "duration_ms": duration_ms(sidecar_elapsed),
                    "pod_ip": pod_ip,
                    "namespace": ns,
                })),
            )
            .await?;
            observe_resume_stage(StartStage::AccessReady, profile, sidecar_elapsed);
            tracing::info!(
                environment_id = env_id,
                pod_ip,
                duration_ms = duration_ms(sidecar_elapsed),
                "environment sidecar ready"
            );

            if let Err(error) = super::setup::handle_post_start_configuration_opt(
                ctx,
                payload,
                authority,
                setup_identity,
                activity_ctx.clone(),
            )
            .await
            {
                if is_post_start_control_loss(&error) {
                    return Err(error);
                }
                // A retry finds the environment running and skips, so this
                // row is what ends `cw start`'s wait (#3938).
                emit_authoritative_environment_log_for_states(
                    authority,
                    &["running"],
                    "configure_environment",
                    "failed",
                    &format!("{error:#}"),
                    None,
                )
                .await?;
                return Err(error);
            }
            // Git identity is set and the startup script has finished, so the
            // environment is usable: `cw start` waits for this row (#3938).
            emit_authoritative_environment_log_for_states(
                authority,
                &["running"],
                "complete",
                "completed",
                "Start complete",
                None,
            )
            .await?;
        }
        Err(e) => {
            if is_lifecycle_control_loss(&e) {
                return Err(e);
            }
            emit_authoritative_environment_log_for_states(
                authority,
                &["running"],
                "access_ready",
                "failed",
                &format!("{e:#}"),
                Some(serde_json::json!({
                    "duration_ms": duration_ms(sidecar_elapsed),
                    "pod_ip": pod_ip,
                    "namespace": ns,
                })),
            )
            .await?;
            tracing::warn!(
                environment_id = env_id,
                error = %e,
                "environment.start: gateway not ready yet; env is running, skipping post-start configuration"
            );
        }
    }

    tracing::info!(environment_id = env_id, "environment.start completed");
    Ok(())
}

/// Mirrors `HandleEnvironmentDestroy`.
#[tracing::instrument(level = "debug", skip_all, fields(environment_id = %payload.environment_id))]
pub async fn handle_environment_destroy(
    ctx: &WorkerContext,
    payload: &JobPayload,
    authority: &ActivityAuthority,
) -> anyhow::Result<()> {
    let env_id = &payload.environment_id;
    tracing::info!(environment_id = env_id, "environment.destroy received");
    let svc = Service::for_activity(ctx.pool.clone(), authority.clone());

    authority.ensure().await?;

    let env = load_environment(&ctx.pool, env_id).await?;

    let proceed = svc
        .prepare_destroy(&snapshot(
            &env.id,
            &env.state,
            &env.desired_state,
            env.external_cleanup_completed_at.is_some(),
        ))
        .await?;
    if !proceed {
        tracing::info!(
            environment_id = env_id,
            state = env.state,
            "environment.destroy: external cleanup already complete, skipping"
        );
        return Ok(());
    }

    // Every cleanup step below belongs to this attempt's runtime absence
    // proof; the marker resolves only ambiguity that settled before it began.
    let absence_proof = RuntimeAbsenceProof::begin(&ctx.pool).await?;
    let _ =
        codewire_orchestration_core::volumes::mark_environment_volumes_detaching(&ctx.pool, env_id)
            .await;

    port_dns::delete_port_dns_records_authoritative(
        ctx,
        env_id,
        authority,
        DESTROY_CLEANUP_MUTATION_STATES,
        true,
    )
    .await
    .map_err(|error| anyhow::anyhow!("delete port DNS records: {error:#}"))?;

    let backend = match load_backend_row(&ctx.pool, env_id).await {
        Ok(backend) => Some(backend),
        Err(error)
            if matches!(
                error.downcast_ref::<sqlx::Error>(),
                Some(sqlx::Error::RowNotFound)
            ) =>
        {
            None
        }
        Err(error) => {
            return Err(anyhow::anyhow!(
                "load environment backend discovery anchor: {error:#}"
            ));
        }
    };
    if let (Some(runtime), Some(backend)) = (ctx.runtime.as_deref(), backend.as_ref()) {
        hint_backend_node(runtime, env_id, backend);
    }
    let known_sandbox_name = backend
        .as_ref()
        .map(|row| row.pod_name.as_str())
        .unwrap_or_default();
    let mut namespaces = BTreeSet::from([ctx.sandbox_cfg.sandbox_namespace.clone()]);
    if let Some(backend) = &backend
        && !backend.namespace.trim().is_empty()
    {
        namespaces.insert(backend.namespace.clone());
    }
    let retained_session_namespaces: Vec<String> = sqlx::query_scalar(
        r#"SELECT DISTINCT runtime_namespace
           FROM sandbox_running_sessions
           WHERE environment_id = $1 AND btrim(runtime_namespace) <> ''"#,
    )
    .bind(env_id)
    .fetch_all(&ctx.pool)
    .await
    .map_err(|error| anyhow::anyhow!("load retained runtime namespaces: {error}"))?;
    namespaces.extend(retained_session_namespaces);

    let per_environment_template = destroy_template_hint(
        &ctx.pool,
        (env.isolation_tier == "standard")
            .then_some(ctx.sandbox_cfg.standard_runtime.as_ref())
            .flatten(),
        env.preset_id.as_deref(),
        &env.project_spec.image,
        env_id,
    )
    .await?;
    // The storage proof also counts the recorded workspace PVC UID (design
    // §12).
    let recorded_pvc_uid = backend
        .as_ref()
        .and_then(|row| row.workspace_pvc_uid.clone());

    for namespace in namespaces {
        if namespace.trim().is_empty() {
            continue;
        }
        let runtime = ctx.require_runtime()?;
        let placement = Placement::new(&namespace);
        // A namespace an older release recorded is outside orchestration's
        // authority (codewire#2282); one that no longer exists holds nothing
        // to delete. One that still exists fails the destroy visibly.
        if namespace != ctx.sandbox_cfg.sandbox_namespace
            && !runtime.placement_exists(&placement).await?
        {
            continue;
        }
        if let Err(error) = direct::run_destroy_external_step(
            authority,
            runtime.tear_down(
                &placement,
                &RuntimeTeardown {
                    environment_id: env_id,
                    known_member: known_sandbox_name,
                    per_environment_template: per_environment_template.as_deref(),
                    prove_confidential_storage_absent: env.isolation_tier == "confidential",
                    recorded_volume_uid: recorded_pvc_uid.as_deref(),
                    timeout: DELETED_TIMEOUT,
                },
            ),
        )
        .await
        {
            record_environment_error(&svc, authority, env_id, &format!("{error:#}")).await?;
            return Err(anyhow::anyhow!(
                "delete environment resources in {namespace}: {error:#}"
            ));
        }
    }

    // Design §10: release the binding only after its Pod is observed absent,
    // which the deletion above waited for and the release re-reads by UID.
    // Destroying is not a bindable state and neither the environment ID nor
    // a Pod UID is ever reused, so a recreated environment or Pod cannot meet
    // this binding; the cleanup marker below refuses while it is still live.
    if let Some(runtime) = ctx.runtime.as_deref()
        && let Err(error) =
            release_workspace_binding(runtime, authority, DESTROY_CLEANUP_MUTATION_STATES).await
    {
        record_environment_error(&svc, authority, env_id, &format!("{error:#}")).await?;
        return Err(anyhow::anyhow!("release workspace binding: {error:#}"));
    }
    if let Err(error) =
        codewire_orchestration_core::volumes::release_environment_volumes(&ctx.pool, env_id).await
    {
        record_environment_error(
            &svc,
            authority,
            env_id,
            &format!("release persistent volumes: {error:#}"),
        )
        .await?;
        return Err(anyhow::anyhow!("release persistent volumes: {error:#}"));
    }

    if backend
        .as_ref()
        .is_none_or(|row| crate::sandbox::direct_pool::is_direct_claim_name(&row.claim_name))
    {
        direct::cleanup_direct_slot_row(&ctx.pool_db, env_id).await;
    }

    if env.isolation_tier == "confidential" {
        let Some(storage) = ctx.confidential_storage.as_ref() else {
            let error = anyhow::anyhow!("confidential storage providers are not configured");
            record_environment_error(&svc, authority, env_id, &format!("{error:#}")).await?;
            return Err(error);
        };
        if let Err(error) = direct::run_destroy_external_step(
            authority,
            super::activity_authority::await_external_mutation(
                storage.delete_after_storage_absent(env_id),
            ),
        )
        .await
        {
            record_environment_error(&svc, authority, env_id, &format!("key deletion: {error:#}"))
                .await?;
            return Err(error);
        }
    }

    if let Err(error) = super::checkpoints::delete_environment_checkpoints(ctx, env_id).await {
        record_environment_error(
            &svc,
            authority,
            env_id,
            &format!("checkpoint cleanup: {error:#}"),
        )
        .await?;
        return Err(anyhow::anyhow!("delete environment checkpoints: {error:#}"));
    }

    if let Err(error) = super::forks::delete_environment_fork_captures(ctx, env_id).await {
        record_environment_error(
            &svc,
            authority,
            env_id,
            &format!("fork capture cleanup: {error:#}"),
        )
        .await?;
        return Err(anyhow::anyhow!(
            "delete environment fork captures: {error:#}"
        ));
    }

    if let Err(error) = codewire_orchestration_core::ram_blob::mark_environment_ram_blobs_deleting(
        &ctx.pool,
        &env.org_id,
        env_id,
    )
    .await
    {
        tracing::warn!(
            environment_id = env_id,
            %error,
            "environment.destroy: failed to mark checkpoint RAM blobs for deletion; orphan GC will reclaim after row removal"
        );
    }

    if let Err(e) = svc
        .complete_external_cleanup(env_id, env.state == "destroyed", absence_proof)
        .await
    {
        record_environment_error(&svc, authority, env_id, &format!("{e:#}")).await?;
        return Err(e);
    }

    tracing::info!(
        environment_id = env_id,
        "environment.destroy external cleanup completed"
    );
    Ok(())
}

/// Mirrors `HandleEnvironmentReconcile`.
#[tracing::instrument(level = "debug", skip_all, fields(environment_id = %payload.environment_id))]
pub async fn handle_environment_reconcile(
    ctx: &WorkerContext,
    payload: &JobPayload,
    authority: &ActivityAuthority,
    setup_identity: super::setup_lease::SetupActivityIdentity,
    activity_ctx: ActivityContext,
) -> anyhow::Result<ReconcileOutcome> {
    let env_id = &payload.environment_id;
    tracing::info!(environment_id = env_id, "environment.reconcile received");

    if activity_ctx.is_cancelled() {
        return Err(super::setup::SetupActivityCancelled.into());
    }

    authority.ensure().await?;
    let env = load_environment(&ctx.pool, env_id).await?;
    let svc = Service::for_activity(ctx.pool.clone(), authority.clone());
    let action = if resume_completed_workspace(&env.state, &env.desired_state) {
        let backend = load_backend_row(&ctx.pool, env_id).await?;
        if backend.setup_complete {
            // A source restart interrupted during Start must not re-enter
            // full Create/reset_for_retry and erase installation completion.
            Action::Start
        } else {
            svc.reconcile(&snapshot(
                &env.id,
                &env.state,
                &env.desired_state,
                env.external_cleanup_completed_at.is_some(),
            ))
            .await?
        }
    } else {
        svc.reconcile(&snapshot(
            &env.id,
            &env.state,
            &env.desired_state,
            env.external_cleanup_completed_at.is_some(),
        ))
        .await?
    };

    match action {
        Action::Noop if env.state == "destroyed" && env.desired_state == "destroyed" => {
            Ok(ReconcileOutcome::Destroyed)
        }
        Action::Noop => {
            reconcile_in_desired_state(
                ctx,
                &env,
                payload,
                authority,
                &svc,
                setup_identity,
                activity_ctx,
            )
            .await
        }
        Action::Create => {
            // D3 (Temporal-only): create chains setup inline rather than
            // publishing an env-setup NATS job. The primary create path runs
            // setup in the claim-and-create activity when there is no setup
            // work (#3684), and as a second activity otherwise; the reconcile
            // recovery path is a single activity, so it runs both here.
            await_reconcile_or_cancel(
                &activity_ctx,
                Box::pin(
                    super::create::handle_environment_create_without_setup_publish(
                        ctx, payload, authority,
                    ),
                ),
            )
            .await?;
            Box::pin(super::setup::handle_environment_setup(
                ctx,
                payload,
                authority,
                setup_identity,
                activity_ctx.clone(),
            ))
            .await?;
            Ok(ReconcileOutcome::Continue)
        }
        Action::Start => {
            await_reconcile_or_cancel(
                &activity_ctx,
                Box::pin(handle_environment_start(
                    ctx,
                    payload,
                    authority,
                    setup_identity,
                    activity_ctx.clone(),
                )),
            )
            .await?;
            Ok(ReconcileOutcome::Continue)
        }
        Action::Stop => {
            await_reconcile_or_cancel(
                &activity_ctx,
                Box::pin(handle_environment_stop(ctx, payload, authority)),
            )
            .await?;
            Ok(ReconcileOutcome::Continue)
        }
        Action::RestartSources => {
            Box::pin(handle_environment_restart_sources(
                ctx,
                payload,
                authority,
                setup_identity,
                activity_ctx,
            ))
            .await?;
            Ok(ReconcileOutcome::Continue)
        }
        Action::Resize => {
            let final_attempt = activity_ctx.info().attempt >= 3;
            await_reconcile_or_cancel(
                &activity_ctx,
                Box::pin(super::resize::run_environment_resize(
                    ctx,
                    env_id,
                    authority,
                    final_attempt,
                )),
            )
            .await?;
            Ok(ReconcileOutcome::Continue)
        }
        Action::Restore => {
            let final_attempt = activity_ctx.info().attempt >= 3;
            await_reconcile_or_cancel(
                &activity_ctx,
                Box::pin(super::restore::run_environment_restore(
                    ctx,
                    env_id,
                    authority,
                    final_attempt,
                )),
            )
            .await?;
            Ok(ReconcileOutcome::Continue)
        }
        Action::Destroy => {
            await_reconcile_or_cancel(
                &activity_ctx,
                Box::pin(handle_environment_destroy(ctx, payload, authority)),
            )
            .await?;
            Ok(ReconcileOutcome::Destroyed)
        }
        Action::Unhandled => {
            tracing::warn!(
                environment_id = env_id,
                state = env.state,
                desired_state = env.desired_state,
                "environment.reconcile: unhandled case"
            );
            Ok(ReconcileOutcome::Continue)
        }
    }
}

/// The reconcile of an environment already in its desired state. On a
/// running Sandbox it releases a claimed setup owner another activity left
/// (#6251) and checks the runtime identity; nothing else is done.
async fn reconcile_in_desired_state(
    ctx: &WorkerContext,
    env: &super::env_data::EnvironmentRow,
    payload: &JobPayload,
    authority: &ActivityAuthority,
    svc: &Service<PgLifecycleStore>,
    setup_identity: super::setup_lease::SetupActivityIdentity,
    activity_ctx: ActivityContext,
) -> anyhow::Result<ReconcileOutcome> {
    if !requires_running_runtime_identity(&env.state, &env.desired_state) {
        return Ok(ReconcileOutcome::Continue);
    }
    release_stale_claimed_owner(authority, setup_identity.clone()).await?;
    if direct::try_reconcile_direct_running(
        ctx,
        env,
        payload,
        authority,
        svc,
        setup_identity,
        &activity_ctx,
    )
    .await?
    {
        return Ok(ReconcileOutcome::Continue);
    }
    if let Err(error) = reconcile_running_runtime_identity(ctx, env, authority).await {
        if is_lifecycle_control_loss(&error) {
            return Err(error);
        }
        // Recovery brings it back on a new runtime, so running programs are
        // lost: a restart nobody asked for (#5997, #6104).
        svc.mark_running_failed(
            &env.id,
            &format!("environment runtime reconciliation failed: {error:#}"),
            RestartCause::RuntimeReplaced,
        )
        .await?;
    }
    Ok(ReconcileOutcome::Continue)
}

fn resume_completed_workspace(state: &str, desired: &str) -> bool {
    desired == "started" && matches!(state, "starting" | "error")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restart_and_completed_workspace_recovery_require_exact_durable_intent() {
        assert!(source_restart_pending("stopping", "started"));
        for state in [
            "pending",
            "creating",
            "starting",
            "running",
            "stopped",
            "error",
            "destroying",
            "destroyed",
        ] {
            assert!(!source_restart_pending(state, "started"));
        }
        for desired in ["stopped", "destroyed", "resized"] {
            assert!(!source_restart_pending("stopping", desired));
            assert!(!resume_completed_workspace("starting", desired));
        }
        assert!(resume_completed_workspace("starting", "started"));
        assert!(resume_completed_workspace("error", "started"));
        assert!(!resume_completed_workspace("pending", "started"));
    }

    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL"]
    async fn destroy_template_hint_allows_missing_creation_config_but_not_database_failure()
    -> anyhow::Result<()> {
        let pool = PgPool::connect(&std::env::var("TEST_DATABASE_URL")?).await?;
        let preset = format!("destroy-hint-{}", uuid::Uuid::new_v4());
        assert_eq!(
            destroy_template_hint(&pool, None, None, "", "env-test").await?,
            None
        );
        assert_eq!(
            destroy_template_hint(&pool, None, None, "example.test/workspace:test", "env-test")
                .await?,
            Some(environment_per_env_template_name(
                "example.test/workspace:test",
                "workspace-test",
                "env-test"
            ))
        );
        assert_eq!(
            destroy_template_hint(&pool, None, Some(&preset), "", "env-test").await?,
            None
        );
        sqlx::query(
            r#"INSERT INTO environment_presets (id, name, official, project_spec)
               VALUES ($1, $1, true, '{"schema_version":1,"working_directory":"/workspace"}'::jsonb)"#,
        )
        .bind(&preset).execute(&pool).await?;
        sqlx::query("INSERT INTO sandbox_template_config (preset_id, image_ref, sandbox_template_name) VALUES ($1, 'example.test/workspace:test', 'workspace-test')")
            .bind(&preset).execute(&pool).await?;
        assert_eq!(
            destroy_template_hint(&pool, None, Some(&preset), "", "env-test").await?,
            Some(environment_per_env_template_name(
                "example.test/workspace:test",
                "workspace-test",
                "env-test"
            ))
        );
        sqlx::query("DELETE FROM sandbox_template_config WHERE preset_id = $1")
            .bind(&preset)
            .execute(&pool)
            .await?;
        assert_eq!(
            destroy_template_hint(&pool, None, Some(&preset), "", "env-test").await?,
            None
        );
        sqlx::query("DELETE FROM environment_presets WHERE id = $1")
            .bind(&preset)
            .execute(&pool)
            .await?;
        pool.close().await;
        assert!(
            destroy_template_hint(&pool, None, Some(&preset), "", "env-test")
                .await
                .is_err()
        );
        Ok(())
    }

    fn ready_start_runtime() -> RuntimeProbe {
        RuntimeProbe {
            claim_exists: true,
            claim_ready: true,
            pod_exists: true,
            pod_phase: "Running".into(),
            pod_name: "workspace-current".into(),
            pod_uid: "workspace-uid-current".into(),
            pod_ip: "10.0.0.9".into(),
            ..Default::default()
        }
    }

    #[test]
    fn start_observes_its_stages_under_the_resume_path_only() {
        use prometheus::{Encoder, TextEncoder};

        use crate::sandbox::client::PodStartTimeline;

        let count = |stage: StartStage, path: &str| {
            prometheus::gather()
                .iter()
                .filter(|family| family.name() == "codewire_environment_start_stage_seconds")
                .flat_map(|family| family.get_metric().iter())
                .find(|metric| {
                    let labels: Vec<_> = metric
                        .get_label()
                        .iter()
                        .map(|label| (label.name(), label.value()))
                        .collect();
                    labels.contains(&("stage", stage.as_str()))
                        && labels.contains(&("path", path))
                        && labels.contains(&("profile", "none"))
                })
                .map_or(0, |metric| metric.get_histogram().get_sample_count())
        };
        let at = |seconds: i64| {
            Some(k8s_openapi::jiff::Timestamp::from_second(1_790_000_000 + seconds).unwrap())
        };
        let resumed_pod = PodStartTimeline {
            created_at: at(0),
            scheduled_at: at(1),
            initialized_at: at(9),
            running_at: at(10),
            containers_ready_at: at(14),
            ..Default::default()
        };
        let mut observed = vec![
            (StartStage::WaitForReady, Duration::from_millis(12_400)),
            (StartStage::AccessReady, Duration::from_millis(800)),
        ];
        observed.extend(
            super::super::start_timing::pod_stage_timings(&resumed_pod, StartPath::Resume)
                .into_iter()
                .map(|timing| (timing.stage, timing.duration)),
        );
        assert_eq!(observed.len(), 6, "every Pod mark of the resumed Pod");

        let before: Vec<_> = observed
            .iter()
            .map(|(stage, _)| {
                (
                    count(*stage, "cold"),
                    count(*stage, "warm"),
                    count(*stage, "resume"),
                )
            })
            .collect();
        for (stage, elapsed) in &observed {
            observe_resume_stage(*stage, StartProfile::None, *elapsed);
        }
        for ((stage, _), (cold, warm, resume)) in observed.iter().zip(before) {
            assert_eq!(
                (
                    count(*stage, "cold"),
                    count(*stage, "warm"),
                    count(*stage, "resume")
                ),
                (cold, warm, resume + 1),
                "{} is observed once, as a resume",
                stage.as_str()
            );
        }

        let mut rendered = Vec::new();
        TextEncoder::new()
            .encode(&prometheus::gather(), &mut rendered)
            .unwrap();
        let rendered = String::from_utf8(rendered).unwrap();
        for stage in [
            "wait_for_ready",
            "access_ready",
            "pod_scheduled",
            "pod_initialized",
            "pod_running",
            "pod_containers_ready",
        ] {
            assert!(
                rendered.contains(&format!(
                    "codewire_environment_start_stage_seconds_count{{path=\"resume\",profile=\"none\",stage=\"{stage}\"}}"
                )),
                "{stage} has no resume series"
            );
        }
        assert_eq!(
            stage_meta(Duration::from_millis(12_400)),
            serde_json::json!({"duration_ms": 12_400})
        );
    }

    #[test]
    fn start_requires_ready_claim_and_complete_running_pod_identity() {
        let ready = ready_start_runtime();
        assert!(start_runtime_is_ready(&ready));

        let mut probe = ready.clone();
        probe.claim_ready = false;
        assert!(!start_runtime_is_ready(&probe));

        let mut probe = ready.clone();
        probe.pod_phase = "Pending".into();
        assert!(!start_runtime_is_ready(&probe));

        let mut probe = ready.clone();
        probe.pod_uid.clear();
        assert!(!start_runtime_is_ready(&probe));

        let mut probe = ready;
        probe.pod_ip.clear();
        assert!(!start_runtime_is_ready(&probe));
    }
}
