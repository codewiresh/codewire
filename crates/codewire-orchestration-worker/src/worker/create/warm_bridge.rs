//! Environment access-stack helpers for `run_environment_create` and `restore`.

use super::{ActivityAuthority, EnvironmentRow, WorkerContext};
use crate::runtime::{Placement, RenderingIntent, RuntimeDriver};

/// Applies the environment's access objects (daemon Service, direct-UDP
/// LoadBalancer Service, NetworkPolicy) without waiting for daemon SSH
/// readiness, so `BindWorkspace` always observes `cw-udp-<env>` before any
/// early or post-ready bind commits (#6836, #6925).
pub(in crate::worker) async fn ensure_access_objects_for_intent(
    runtime: &dyn RuntimeDriver,
    placement: &Placement,
    intent: &RenderingIntent,
    authority: &ActivityAuthority,
    states: &[&str],
) -> anyhow::Result<()> {
    runtime.check_rendering(intent)?;
    runtime
        .check_runtime_profile(intent)
        .map_err(|e| anyhow::anyhow!("runtime profile: {e}"))?;
    super::run_template_mutation(
        authority,
        intent,
        states,
        runtime.ensure_access(placement, intent),
    )
    .await
}

/// Applies the environment's access objects during `CreateClaim`.
pub(super) async fn ensure_create_access(
    ctx: &WorkerContext,
    authority: &ActivityAuthority,
    intent: &RenderingIntent,
    placement: &Placement,
    states: &'static [&'static str],
    fresh_claim: bool,
) -> anyhow::Result<()> {
    let Some(runtime) = ctx.runtime.as_deref() else {
        return Ok(());
    };
    let ensure = async {
        if fresh_claim {
            runtime.ensure_access_for_create(placement, intent).await
        } else {
            runtime.ensure_access(placement, intent).await
        }
    };
    super::run_template_mutation(authority, intent, states, ensure).await
}

/// Loads rendering intent and applies access objects for `env` without waiting
/// for SSH readiness.
pub(super) async fn ensure_access_objects_for_environment(
    ctx: &WorkerContext,
    env: &EnvironmentRow,
    namespace: &str,
    authority: &ActivityAuthority,
    states: &[&str],
) -> anyhow::Result<()> {
    let (image_ref, template_base) = super::load_environment_template_config_for_runtime(
        &ctx.pool,
        ctx.sandbox_cfg.standard_runtime.as_ref(),
        env,
    )
    .await?;
    let intent = super::environment_rendering_intent(
        &image_ref,
        &template_base,
        env,
        authority.operation_generation(),
    )?;
    let runtime = ctx.require_runtime()?;
    let placement = Placement::new(namespace);
    ensure_access_objects_for_intent(runtime, &placement, &intent, authority, states).await
}

/// Waits for the environment's daemon SSH access to become ready after its
/// access objects and workspace binding are in place.
pub(super) async fn wait_access_ready_for_environment(
    ctx: &WorkerContext,
    env: &EnvironmentRow,
    env_id: &str,
    namespace: &str,
    authority: &ActivityAuthority,
    states: &[&str],
) -> anyhow::Result<()> {
    let placement = Placement::new(namespace);
    authority
        .run_while_authoritative_for_states(
            states,
            super::front_door_hosts::wait_access_ready(
                ctx,
                &placement,
                env_id,
                super::ready_timeout_for_environment(&ctx.sandbox_cfg, env),
                &crate::sandbox::host_keys::RecordedHostKeys(&ctx.pool),
            ),
        )
        .await
}

/// Pre-wait steps for `CreateAction::WaitForReady`: replaces a terminal Pod on
/// retry recovery and ensures the environment's access objects (including
/// `cw-udp-<env>`) exist before `wait_with_early_bind` can wake
/// `BindWorkspace` when this pass did not just run `CreateClaim` (#6925).
#[allow(clippy::too_many_arguments)]
pub(super) async fn prepare_wait_for_ready(
    ctx: &WorkerContext,
    svc: &crate::lifecycle::Service<crate::lifecycle::PgLifecycleStore>,
    env: &EnvironmentRow,
    authority: &ActivityAuthority,
    env_id: &str,
    runtime: &dyn RuntimeDriver,
    placement: &Placement,
    started: std::time::Instant,
) -> anyhow::Result<()> {
    if super::create_retry_recovery_required(&env.state)
        && let Err(e) = super::replace_terminal_workspace_pod(
            ctx,
            env,
            authority,
            env_id,
            &env.isolation_tier,
            runtime,
            placement,
        )
        .await
    {
        super::emit_authoritative_environment_log_for_states(
            authority,
            super::CREATE_MUTATION_STATES,
            "wait_for_ready",
            "failed",
            &format!("{e:#}"),
            super::duration_meta(started),
        )
        .await?;
        super::record_error(
            ctx,
            svc,
            authority,
            env_id,
            &format!("replace terminal workspace Pod: {e:#}"),
        )
        .await?;
        return Err(e);
    }
    if let Err(e) = ensure_access_objects_for_environment(
        ctx,
        env,
        &placement.namespace,
        authority,
        super::CREATE_MUTATION_STATES,
    )
    .await
    {
        super::emit_authoritative_environment_log_for_states(
            authority,
            super::CREATE_MUTATION_STATES,
            "wait_for_ready",
            "failed",
            &format!("{e:#}"),
            super::duration_meta(started),
        )
        .await?;
        super::record_error(
            ctx,
            svc,
            authority,
            env_id,
            &format!("gateway stack: {e:#}"),
        )
        .await?;
        return Err(e);
    }
    Ok(())
}
