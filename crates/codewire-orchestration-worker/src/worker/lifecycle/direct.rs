//! Stop, Start-from-stopped, Source-restart, and Running-reconcile lifecycle
//! handlers for direct warm-Pod environments (`direct-<env_id>`) (#7060).
//!
//! Direct warm-Pod environments have no `Sandbox` or `SandboxClaim` CRs:
//! - **Stop**: deletes the direct Pod (UID precondition) -> waits until absent
//!   -> releases workspace binding -> deletes access stack -> retains the 1:1
//!   workspace PVC (`workspace_pvc_name`/`workspace_pvc_uid`) and exact slot
//!   name (`pod_name = cw-dpool-...`).
//! - **Start**: verifies the retained PVC is live and bound with its recorded
//!   UID -> renders the environment's current template in Start-from-stopped
//!   mode (`existing`/`existing-subfolder`, `CODEWIRE_VM_STATE=existing`, all 3
//!   identity labels stamped at creation) -> ensures access stack -> creates
//!   the recreated Pod under the exact slot name -> waits Running+Ready ->
//!   re-verifies isolation/images/egress/PVC -> commits the new binding + wakes
//!   `BindWorkspace` -> proves SSH access -> transitions `starting -> running`.

use std::time::Duration;

use k8s_openapi::api::core::v1::{PersistentVolumeClaim, Pod};
use kube::api::{Api, DeleteParams, PostParams, Preconditions};
use temporalio_sdk::activities::ActivityContext;
use tokio::sync::watch;

use super::super::activity_authority::ActivityAuthority;
use super::super::create::{
    authorize_confidential_runtime, front_door_hosts, load_environment_rendering_intent,
    publish_backend_probe, ready_timeout_for_environment, run_template_mutation,
};
use super::super::env_data::{BackendRow, EnvironmentRow};
use super::super::env_log::emit_authoritative_environment_log_for_states;
use super::super::environment_auth::WorkspaceCredentialScope;
use super::super::loops::{CRASH_RECOVERY_MIN_RUNNING, enqueue_environment_reconcile};
use super::super::port_dns;
use super::super::setup::wait_for_sidecar;
use super::super::setup_lease::SetupActivityIdentity;
use super::super::start_timing::{duration_ms, start_profile};
use super::super::workspace_binding::{
    BindingRecord, pod_scope_capture, release_workspace_binding, write_binding,
};
use super::super::{JobPayload, WorkerContext};
use super::{
    DELETED_TIMEOUT, RUNNING_MUTATION_STATES, RUNNING_RUNTIME_RECOVERY_POLL,
    RUNNING_RUNTIME_RECOVERY_TIMEOUT, START_MUTATION_STATES, STOP_MUTATION_STATES,
    await_reconcile_or_cancel, await_reconcile_or_cancel_opt, hibernate, is_lifecycle_control_loss,
    is_post_start_control_loss, observe_resume_stage, record_environment_error, stage_meta,
    start_runtime_is_ready,
};
use crate::lifecycle::{PgLifecycleStore, RestartCause, Service, replacement_fuse_active};
use crate::runtime::kubernetes::observation::member_facts;
use crate::runtime::kubernetes::rendering::KubernetesRenderConfig;
use crate::runtime::{
    BoundPodHint, Isolation, Placement, RuntimeDriver, RuntimeFacts, RuntimeProbe,
};
use crate::sandbox::client::{
    DIRECT_NO_CAPACITY_GRACE, NoCapacity, SchedulingRefusalKind, WorkspacePvc, capacity_refusal,
};
use crate::sandbox::direct_pool::attest::{
    attest_bound_direct_pvc, attest_direct_member_security, expected_runtime_facts_from_template,
    is_confidential_opts, pod_is_ready, pod_is_started_with_images, pod_terminally_failed,
    workspace_pool_revision_env_matches,
};
use crate::sandbox::direct_pool::blank_pvc::is_blank_pvc_name;
use crate::sandbox::direct_pool::{
    DIRECT_SLOT_PREFIX, DirectSlotObjects, ISOLATION_TIER_CONFIDENTIAL, ISOLATION_TIER_LABEL,
    StartIdentity, pod_live_identity, pool_name_from_slot_name, render_direct_slot_objects,
    set_pod_target_node_affinity, set_pod_workspace_pvc_claim,
};
use crate::sandbox::host_keys::RecordedHostKeys;
use crate::sandbox::template::{TemplateOpts, render_sandbox_template};
use crate::sandbox::warm_pool::pool_revision;
use crate::sandbox::{
    DIRECT_WARM_POOL_LABEL, DIRECT_WARM_POOL_NETWORK_POLICY, LABEL_ENV_ID,
    LABEL_OPERATION_GENERATION, LABEL_ORG_ID,
};
use crate::start_metrics::StartStage;
use crate::worker::workspace_binding::checks::volume_matches;

const POD_POLL_INTERVAL: Duration = Duration::from_millis(250);

/// Stop a direct warm-Pod environment: delete Pod (fenced by UID), wait absent,
/// release binding, delete access stack, keep retained PVC and slot name.
pub(crate) async fn stop_direct_environment(
    ctx: &WorkerContext,
    env: &EnvironmentRow,
    backend: &BackendRow,
    authority: &ActivityAuthority,
    svc: &Service<PgLifecycleStore>,
) -> anyhow::Result<()> {
    let env_id = env.id.as_str();
    let runtime = ctx.require_runtime()?;
    let kube = ctx
        .kube
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("Kubernetes client is unavailable"))?;
    let placement = Placement::new(&backend.namespace);
    runtime.invalidate_environment_attestation(Some(&backend.namespace), env_id);
    crate::daemon_rpc::invalidate_daemon_channels_for_environment(env_id);
    if !backend.pod_name.trim().is_empty() {
        runtime.invalidate_pod_name_attestation(&backend.namespace, &backend.pod_name);
    }
    if let Some(pod_uid) = backend.pod_uid.as_deref() {
        runtime.invalidate_pod_attestation(pod_uid);
    }

    let stored_hibernate = hibernate::load_hibernate_state(&ctx.pool, env_id)
        .await
        .ok();
    let arm_outcome = hibernate::arm_pre_stop_hibernate(
        ctx,
        runtime,
        env,
        &backend.namespace,
        &backend.pod_name,
        stored_hibernate
            .as_ref()
            .and_then(|s| s.stop_reason.as_deref()),
    )
    .await;

    let hibernated_outcome = if !backend.pod_name.trim().is_empty() {
        let stop_timeout = hibernate::scale_down_timeout(arm_outcome.armed(), DELETED_TIMEOUT);
        let scaled_down_token = tokio_util::sync::CancellationToken::new();
        let (delete_result, outcome) = tokio::join!(
            async {
                let result = delete_direct_pod_and_wait_absent(
                    kube,
                    &backend.namespace,
                    &backend.pod_name,
                    backend.pod_uid.as_deref(),
                    env_id,
                    authority,
                    STOP_MUTATION_STATES,
                    stop_timeout,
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
                            &placement,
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
        if let Err(error) = delete_result {
            record_environment_error(svc, authority, env_id, &format!("{error:#}")).await?;
            return Err(error);
        }
        outcome
    } else {
        match arm_outcome {
            hibernate::ArmHibernateOutcome::Fallback { reason } => {
                hibernate::HibernateStopOutcome::Fallback {
                    reason: reason.to_owned(),
                }
            }
            hibernate::ArmHibernateOutcome::Armed(_)
            | hibernate::ArmHibernateOutcome::NotRequested => {
                hibernate::HibernateStopOutcome::NotRequested
            }
        }
    };

    release_workspace_binding(runtime, authority, STOP_MUTATION_STATES).await?;

    // With the Pod gone, a stopped confidential environment authorizes no
    // guest; the next start authorizes exactly what it boots.
    if env.isolation_tier == "confidential" {
        let Some(storage) = ctx.confidential_storage.as_ref() else {
            let error = anyhow::anyhow!("confidential storage providers are not configured");
            record_environment_error(svc, authority, env_id, &format!("{error:#}")).await?;
            return Err(error);
        };
        if let Err(error) = authority
            .run_external_mutation(STOP_MUTATION_STATES, storage.revoke_init_data(env_id))
            .await
        {
            record_environment_error(svc, authority, env_id, &format!("{error:#}")).await?;
            return Err(error);
        }
    }

    if let Err(error) = authority
        .run_external_mutation(
            STOP_MUTATION_STATES,
            runtime.delete_access(&placement, env_id),
        )
        .await
    {
        tracing::warn!(
            environment_id = env_id,
            error = %error,
            "environment.stop (direct): failed to delete access stack, continuing"
        );
    }

    // Record hibernate metadata (or discard any parked hibernate CA on fallback)
    // before transitioning to `stopped` so SSE observers never flash plain `stopped` (#7009, #7010).
    hibernate::finalize_stop_hibernate(ctx, authority, env_id, hibernated_outcome).await;

    if let Err(error) = svc.complete_stop(env_id).await {
        if error
            .to_string()
            .contains(crate::lifecycle::STATE_NOT_TRANSITIONED)
        {
            return Err(crate::worker::activity_authority::AuthorityLost.into());
        }
        record_environment_error(svc, authority, env_id, &format!("{error:#}")).await?;
        return Err(error);
    }
    if let Err(error) = svc.mark_stopped(env_id).await {
        authority.ensure().await?;
        tracing::warn!(
            environment_id = env_id,
            error = %error,
            "environment.stop (direct): mark stopped failed"
        );
    }
    // Best-effort clear of stale pod_ip after transitioning to stopped; Start overwrites pod_ip.
    let _ = authority
        .execute_for_states(
            &["stopped"],
            sqlx::query(
                "UPDATE sandbox_environment_backend SET pod_ip = NULL WHERE environment_id = $1",
            )
            .bind(env_id),
        )
        .await;

    if ctx.cloudflare.is_some()
        && let Err(error) = port_dns::delete_port_dns_records_authoritative(
            ctx,
            env_id,
            authority,
            &["stopped"],
            false,
        )
        .await
    {
        tracing::warn!(
            error = %error,
            "environment.stop (direct): failed to clean up port DNS"
        );
    }

    tracing::info!(
        environment_id = env_id,
        "environment.stop (direct) completed"
    );
    Ok(())
}

/// Outcome of recreating a direct warm-Pod on its retained slot + PVC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RecreatedDirectPod {
    pub slot_name: String,
    pub pod_uid: String,
    pub pod_ip: String,
}

/// Classification of a live probe for a `running` direct warm-Pod environment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DirectRunningProbeAction {
    /// Current direct Pod is Running, Ready, and matches the recorded UID and name.
    Healthy,
    /// Same Pod incarnation is still Running/Pending and not yet Ready; keep polling.
    Wait,
    /// Direct Pod entered terminal `Failed` phase on a live node (`pod_failed`).
    PodFailed,
    /// Direct Pod is absent, terminating, evicted, or replaced by a different
    /// incarnation (`runtime_replaced`).
    RuntimeReplaced,
    /// Direct Pod's node was lost or deleted (`node_lost`).
    NodeLost,
    /// Direct Pod exited unexpectedly without a recoverable node-local crash
    /// (`Succeeded`).
    UnexpectedExit,
}

/// Outcome of reconciling a `running` direct warm-Pod environment in desired state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DirectRunningOutcome {
    /// Runtime is healthy or was transitioned without needing an immediate recovery.
    Continue,
    /// Runtime was marked `sandbox_stopped` (after min running time) or
    /// `sandbox_replacing` and setup already completed: start replacement now.
    StartNow,
    /// Runtime was marked `sandbox_stopped` or `sandbox_replacing` before setup
    /// completed: enqueue a reconcile so the create+setup path recovers it.
    EnqueueReconcile(&'static str),
}

pub(crate) fn classify_direct_running_probe(
    backend: &BackendRow,
    probe: &RuntimeProbe,
) -> DirectRunningProbeAction {
    if start_runtime_is_ready(probe)
        && backend.pod_uid.as_deref() == Some(probe.pod_uid.as_str())
        && backend.pod_name == probe.pod_name
    {
        return DirectRunningProbeAction::Healthy;
    }
    if !probe.pod_exists || probe.pod_deleting_at.is_some() || probe.claim_reason == "Evicted" {
        return DirectRunningProbeAction::RuntimeReplaced;
    }
    if matches!(probe.claim_reason.as_str(), "NodeLost" | "NodeDeleted") {
        return DirectRunningProbeAction::NodeLost;
    }
    if probe.pod_phase == "Failed" || probe.claim_reason == "PodFailed" {
        return DirectRunningProbeAction::PodFailed;
    }
    if probe.pod_phase == "Succeeded" {
        return DirectRunningProbeAction::UnexpectedExit;
    }
    if probe.pod_uid.is_empty()
        || backend
            .pod_uid
            .as_deref()
            .is_some_and(|uid| uid != probe.pod_uid)
        || (!backend.pod_name.is_empty() && backend.pod_name != probe.pod_name)
    {
        return DirectRunningProbeAction::RuntimeReplaced;
    }
    DirectRunningProbeAction::Wait
}

/// Single-shot identity check for a running direct warm-Pod (used by `stop`
/// when it skips a `running` environment whose desired state is `started`).
pub(super) async fn check_direct_running_identity(
    ctx: &WorkerContext,
    environment: &EnvironmentRow,
    backend: &BackendRow,
) -> anyhow::Result<()> {
    let runtime = ctx
        .runtime
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("environment runtime is unavailable"))?;
    let probe = runtime
        .probe_known(
            &Placement::new(&backend.namespace),
            &environment.id,
            &backend.pod_name,
        )
        .await?;
    anyhow::ensure!(
        classify_direct_running_probe(backend, &probe) == DirectRunningProbeAction::Healthy,
        "direct warm-Pod runtime is not current for running environment"
    );
    Ok(())
}

/// Reconcile a `running` environment in its desired state when it is backed by
/// a direct warm-Pod (`direct-*`). Returns `Ok(true)` if handled as a direct
/// warm-Pod environment, `Ok(false)` for ordinary `SandboxClaim` environments.
#[allow(clippy::too_many_arguments)]
pub(super) async fn try_reconcile_direct_running(
    ctx: &WorkerContext,
    env: &EnvironmentRow,
    payload: &JobPayload,
    authority: &ActivityAuthority,
    svc: &Service<PgLifecycleStore>,
    setup_identity: SetupActivityIdentity,
    activity_ctx: &ActivityContext,
) -> anyhow::Result<bool> {
    let Ok(backend) = super::load_backend_row(&ctx.pool, &env.id).await else {
        return Ok(false);
    };
    if !crate::sandbox::direct_pool::is_direct_claim_name(&backend.claim_name) {
        return Ok(false);
    }
    let runtime = match ctx.runtime.as_deref() {
        Some(runtime) => runtime,
        None => {
            svc.mark_running_failed(
                &env.id,
                "environment runtime reconciliation failed: environment runtime is unavailable",
                RestartCause::RuntimeReplaced,
            )
            .await?;
            return Ok(true);
        }
    };
    match reconcile_direct_running_runtime(
        &ctx.pool,
        runtime,
        env,
        &backend,
        authority,
        svc,
        Some(activity_ctx),
    )
    .await
    {
        Ok(DirectRunningOutcome::Continue) => Ok(true),
        Ok(DirectRunningOutcome::StartNow) => {
            await_reconcile_or_cancel(
                activity_ctx,
                Box::pin(super::handle_environment_start(
                    ctx,
                    payload,
                    authority,
                    setup_identity,
                    activity_ctx.clone(),
                )),
            )
            .await?;
            Ok(true)
        }
        Ok(DirectRunningOutcome::EnqueueReconcile(reason)) => {
            enqueue_environment_reconcile(ctx, &env.id, true, reason).await?;
            Ok(true)
        }
        Err(error) => {
            if is_lifecycle_control_loss(&error) {
                return Err(error);
            }
            if environment_replacement_fuse_active(&ctx.pool, &env.id).await? {
                if svc.trip_replacement_fuse(&env.id).await? {
                    tracing::warn!(
                        environment_id = env.id,
                        error = %error,
                        "direct runtime reconcile: replacement fuse tripped on recovery timeout"
                    );
                }
                return Ok(true);
            }
            svc.mark_running_failed(
                &env.id,
                &format!("environment runtime reconciliation failed: {error:#}"),
                RestartCause::RuntimeReplaced,
            )
            .await?;
            Ok(true)
        }
    }
}

/// Checks whether the environment's outer Pod replacement fuse is armed
/// (an unrequested `pod_failed` or `runtime_replaced` recovery already
/// happened within the rolling 10-minute window, #5384).
async fn environment_replacement_fuse_active(
    pool: &sqlx::PgPool,
    env_id: &str,
) -> anyhow::Result<bool> {
    let row: Option<(Option<time::OffsetDateTime>, Option<String>)> =
        sqlx::query_as("SELECT restarted_at, restart_cause FROM environments WHERE id = $1")
            .bind(env_id)
            .fetch_optional(pool)
            .await?;
    Ok(row.is_some_and(|(restarted_at, restart_cause)| {
        replacement_fuse_active(
            restarted_at,
            restart_cause.as_deref(),
            time::OffsetDateTime::now_utc(),
        )
    }))
}

/// Reconcile a `running` direct warm-Pod environment whose desired state is
/// `started`. Polls transient unready states up to
/// [`RUNNING_RUNTIME_RECOVERY_TIMEOUT`], classifies terminal container crashes
/// (`pod_failed`) and deleted/replaced Pods (`runtime_replaced`) without
/// losing `#5997` restart accounting, and requests immediate replacement when
/// warranted.
pub(crate) async fn reconcile_direct_running_runtime(
    pool: &sqlx::PgPool,
    runtime: &dyn RuntimeDriver,
    env: &EnvironmentRow,
    backend: &BackendRow,
    authority: &ActivityAuthority,
    svc: &Service<PgLifecycleStore>,
    activity_ctx: Option<&ActivityContext>,
) -> anyhow::Result<DirectRunningOutcome> {
    let placement = Placement::new(&backend.namespace);
    let deadline = tokio::time::Instant::now() + RUNNING_RUNTIME_RECOVERY_TIMEOUT;

    let (action, probe) = await_or_cancel(
        activity_ctx,
        authority.run_while_authoritative_for_states(RUNNING_MUTATION_STATES, async {
            loop {
                match runtime
                    .probe_known(&placement, &env.id, &backend.pod_name)
                    .await
                {
                    Ok(probe) => {
                        let action = classify_direct_running_probe(backend, &probe);
                        if action != DirectRunningProbeAction::Wait {
                            break Ok((action, probe));
                        }
                        tracing::debug!(
                            environment_id = env.id,
                            claim_reason = probe.claim_reason,
                            pod_phase = probe.pod_phase,
                            "waiting for running direct warm-Pod runtime to settle"
                        );
                    }
                    Err(error) => {
                        tracing::debug!(
                            environment_id = env.id,
                            error = %error,
                            "retrying direct warm-Pod runtime probe"
                        );
                    }
                }
                if tokio::time::Instant::now() >= deadline {
                    anyhow::bail!("direct warm-Pod runtime recovery timed out");
                }
                tokio::time::sleep(RUNNING_RUNTIME_RECOVERY_POLL).await;
            }
        }),
    )
    .await?;

    match action {
        DirectRunningProbeAction::Healthy => {
            if !probe.pod_ip.is_empty() && probe.pod_ip != backend.pod_ip {
                publish_backend_probe(authority, RUNNING_MUTATION_STATES, &probe).await?;
            }
            Ok(DirectRunningOutcome::Continue)
        }
        DirectRunningProbeAction::PodFailed => {
            // Read `state_changed_at` and replacement-fuse state before
            // `mark_sandbox_stopped` or `trip_replacement_fuse` overwrites it.
            let state_row: Option<(
                time::PrimitiveDateTime,
                Option<time::OffsetDateTime>,
                Option<String>,
            )> = sqlx::query_as(
                "SELECT state_changed_at, restarted_at, restart_cause FROM environments WHERE id = $1",
            )
            .bind(&env.id)
            .fetch_optional(pool)
            .await?;
            let now = time::OffsetDateTime::now_utc();
            if state_row
                .as_ref()
                .is_some_and(|(_, restarted_at, restart_cause)| {
                    replacement_fuse_active(*restarted_at, restart_cause.as_deref(), now)
                })
            {
                if svc.trip_replacement_fuse(&env.id).await? {
                    tracing::warn!(
                        environment_id = env.id,
                        pod_phase = probe.pod_phase,
                        claim_reason = probe.claim_reason,
                        "direct runtime reconcile: replacement fuse tripped on repeated pod failure"
                    );
                }
                return Ok(DirectRunningOutcome::Continue);
            }
            let recover_now = state_row.is_some_and(|(changed, _, _)| {
                now - changed.assume_utc()
                    >= time::Duration::try_from(CRASH_RECOVERY_MIN_RUNNING).unwrap()
            });
            if !svc.mark_sandbox_stopped(&env.id).await? {
                return Ok(DirectRunningOutcome::Continue);
            }
            // Infra's unplanned-restart alert matches this line's text.
            tracing::warn!(
                environment_id = env.id,
                pod_phase = probe.pod_phase,
                claim_reason = probe.claim_reason,
                "direct runtime reconcile: running sandbox stopped unexpectedly"
            );
            if !recover_now {
                return Ok(DirectRunningOutcome::Continue);
            }
            if backend.setup_complete {
                Ok(DirectRunningOutcome::StartNow)
            } else {
                Ok(DirectRunningOutcome::EnqueueReconcile(
                    "sandbox stopped unexpectedly",
                ))
            }
        }
        DirectRunningProbeAction::RuntimeReplaced => {
            if environment_replacement_fuse_active(pool, &env.id).await? {
                if svc.trip_replacement_fuse(&env.id).await? {
                    tracing::warn!(
                        environment_id = env.id,
                        pod_exists = probe.pod_exists,
                        "direct runtime reconcile: replacement fuse tripped on repeated runtime replacement"
                    );
                }
                return Ok(DirectRunningOutcome::Continue);
            }
            if !svc.mark_sandbox_replacing(&env.id).await? {
                return Ok(DirectRunningOutcome::Continue);
            }
            // Infra's unplanned-restart alert matches this line's text.
            tracing::warn!(
                environment_id = env.id,
                pod_exists = probe.pod_exists,
                "direct runtime reconcile: running sandbox's runtime is being replaced"
            );
            if backend.setup_complete {
                Ok(DirectRunningOutcome::StartNow)
            } else {
                Ok(DirectRunningOutcome::EnqueueReconcile(
                    "workspace runtime is being replaced",
                ))
            }
        }
        DirectRunningProbeAction::NodeLost => {
            if svc
                .mark_running_failed(
                    &env.id,
                    &format!(
                        "direct warm-Pod node lost (phase={}, reason={})",
                        probe.pod_phase, probe.claim_reason
                    ),
                    RestartCause::NodeLost,
                )
                .await?
            {
                tracing::warn!(
                    environment_id = env.id,
                    pod_phase = probe.pod_phase,
                    claim_reason = probe.claim_reason,
                    "direct runtime reconcile: environment marked error after node loss"
                );
            }
            Ok(DirectRunningOutcome::Continue)
        }
        DirectRunningProbeAction::UnexpectedExit => {
            anyhow::bail!(
                "direct warm-Pod entered terminal state unexpectedly (phase={}, reason={})",
                probe.pod_phase,
                probe.claim_reason
            );
        }
        DirectRunningProbeAction::Wait => unreachable!("wait loops until settled or timed out"),
    }
}

async fn await_or_cancel<T, F>(
    activity_ctx: Option<&ActivityContext>,
    future: F,
) -> anyhow::Result<T>
where
    F: std::future::Future<Output = anyhow::Result<T>>,
{
    match activity_ctx {
        Some(ctx) => await_reconcile_or_cancel(ctx, future).await,
        None => future.await,
    }
}

pub(crate) struct DirectSlotAnchor<'a> {
    pub(crate) ns: &'a str,
    pub(crate) slot_name: &'a str,
    pub(crate) pvc_name: &'a str,
    pub(crate) pvc_uid: &'a str,
    pub(crate) target_node: Option<&'a str>,
}

pub(crate) struct PreparedDirectSlot {
    pub(crate) pool_name: String,
    pub(crate) revision: String,
    pub(crate) opts: TemplateOpts,
    pub(crate) expected_runtime: RuntimeFacts,
    pub(crate) objects: DirectSlotObjects,
    pub(crate) intent: crate::runtime::RenderingIntent,
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn render_and_prepare_direct_slot(
    ctx: &WorkerContext,
    kube: &kube::Client,
    runtime: &dyn RuntimeDriver,
    env: &EnvironmentRow,
    slot: &DirectSlotAnchor<'_>,
    authority: &ActivityAuthority,
    states: &[&str],
    activity_ctx: Option<&ActivityContext>,
    vm_restore_generation: Option<u64>,
    ram_blob_download: Option<&crate::sandbox::direct_pool::PodRamBlobDownloadEnv>,
) -> anyhow::Result<PreparedDirectSlot> {
    let pvcs_api: Api<PersistentVolumeClaim> = Api::namespaced(kube.clone(), slot.ns);
    let pvc = pvcs_api.get_opt(slot.pvc_name).await?.ok_or_else(|| {
        anyhow::anyhow!("retained direct workspace PVC {} is missing", slot.pvc_name)
    })?;
    if let Err(reason) = attest_bound_direct_pvc(&pvc, slot.pvc_name, slot.pvc_uid) {
        anyhow::bail!(
            "retained direct workspace PVC {} failed verification: {reason}",
            slot.pvc_name
        );
    }
    let pvc_is_confidential = pvc
        .metadata
        .labels
        .as_ref()
        .and_then(|l| l.get(ISOLATION_TIER_LABEL))
        .map(String::as_str)
        == Some(ISOLATION_TIER_CONFIDENTIAL);
    let pool_name = if let Some(label_pool) = pvc
        .metadata
        .labels
        .as_ref()
        .and_then(|l| l.get(DIRECT_WARM_POOL_LABEL))
        .filter(|s| !s.is_empty())
        .cloned()
    {
        label_pool
    } else if is_blank_pvc_name(slot.pvc_name) || pvc_is_confidential {
        pool_name_from_slot_name(slot.slot_name).ok_or_else(|| {
            anyhow::anyhow!(
                "direct slot {} cannot derive pool name for retained PVC {}",
                slot.slot_name,
                slot.pvc_name
            )
        })?
    } else {
        anyhow::bail!(
            "retained direct workspace PVC {} missing pool label",
            slot.pvc_name
        );
    };

    let confidential_storage_manifest_uri = if env.isolation_tier == "confidential" {
        let storage = ctx
            .confidential_storage
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("confidential storage providers are not configured"))?;
        await_or_cancel(
            activity_ctx,
            super::super::confidential_slots::acquire(ctx, slot.ns, authority, states, &env.id),
        )
        .await?;
        let manifest_uri = await_or_cancel(
            activity_ctx,
            authority.run_external_mutation(states, storage.ensure_ready(&env.id, env.disk_gb)),
        )
        .await?;
        Some(manifest_uri)
    } else {
        None
    };

    let mut intent =
        load_environment_rendering_intent(ctx, env, authority.operation_generation()).await?;
    intent.identity.confidential_storage_manifest_uri =
        confidential_storage_manifest_uri.unwrap_or_default();
    intent.identity.vm_restore_generation = vm_restore_generation;
    runtime.check_rendering(&intent)?;
    if let Err(reason) = runtime.check_runtime_profile(&intent) {
        anyhow::bail!(reason);
    }
    if env.isolation_tier == "confidential" {
        await_or_cancel(
            activity_ctx,
            authorize_confidential_runtime(ctx, intent.clone(), authority, states),
        )
        .await?;
    }

    let render_cfg = KubernetesRenderConfig::from(&ctx.sandbox_cfg);
    let opts = render_cfg.environment(&intent)?;
    let template = render_sandbox_template(slot.ns, &opts);
    let revision = pool_revision(&template["spec"]);
    let expected_runtime = expected_runtime_facts_from_template(&template);

    let mut objects = render_direct_slot_objects(
        slot.ns,
        &pool_name,
        &revision,
        slot.slot_name,
        &template,
        Some(StartIdentity {
            environment_id: &env.id,
            organization_id: &env.org_id,
            operation_generation: authority.operation_generation(),
        }),
    )?;
    if objects.pvc_name != slot.pvc_name {
        anyhow::ensure!(
            is_blank_pvc_name(slot.pvc_name),
            "direct slot PVC name mismatch: rendered {} vs recorded {}",
            objects.pvc_name,
            slot.pvc_name
        );
        set_pod_workspace_pvc_claim(&mut objects.pod, slot.pvc_name)?;
        objects.pvc_name = slot.pvc_name.to_owned();
    }
    if let Some(target_node) = slot.target_node {
        set_pod_target_node_affinity(&mut objects.pod, target_node)?;
    }
    if let Some(download) = ram_blob_download {
        crate::sandbox::direct_pool::set_pod_ram_blob_download_env(&mut objects.pod, download)?;
    }

    Ok(PreparedDirectSlot {
        pool_name,
        revision,
        opts,
        expected_runtime,
        objects,
        intent,
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn attest_and_bind_recreated_pod(
    ctx: &WorkerContext,
    runtime: &dyn RuntimeDriver,
    env: &EnvironmentRow,
    slot: &DirectSlotAnchor<'_>,
    new_pod_uid: &str,
    live_pod: &Pod,
    prepared: &PreparedDirectSlot,
    authority: &ActivityAuthority,
    states: &[&str],
) -> anyhow::Result<(String, String)> {
    let env_id = env.id.as_str();
    let slot_name = slot.slot_name;
    let pvc_name = slot.pvc_name;
    let pvc_uid = slot.pvc_uid;
    let placement = Placement::new(slot.ns);
    let (pod_uid, pod_ip) = pod_live_identity(live_pod)
        .filter(|(uid, _)| uid == new_pod_uid)
        .ok_or_else(|| anyhow::anyhow!("direct start Pod {slot_name} missing live UID/IP"))?;

    if let Some(target_node) = slot.target_node {
        let actual_node = live_pod
            .spec
            .as_ref()
            .and_then(|s| s.node_name.as_deref())
            .unwrap_or_default();
        anyhow::ensure!(
            actual_node == target_node,
            "recreated direct Pod {slot_name} scheduled on {actual_node:?} instead of target node {target_node:?}"
        );
    }

    let member = member_facts(live_pod)?;
    let is_confidential = is_confidential_opts(&prepared.opts);
    let hosted_egress = ctx.sandbox_cfg.hosted_egress.enabled;
    let direct_pool_policy_ok = if hosted_egress && !is_confidential {
        verify_direct_policy(runtime, &placement).await?
    } else {
        true
    };
    let expected_gen = authority.operation_generation().to_string();
    let tier_and_pool_labels_ok = if is_confidential {
        member.labels.get(ISOLATION_TIER_LABEL).map(String::as_str)
            == Some(ISOLATION_TIER_CONFIDENTIAL)
            && !member.labels.contains_key(DIRECT_WARM_POOL_LABEL)
    } else {
        member
            .labels
            .get(DIRECT_WARM_POOL_LABEL)
            .map(String::as_str)
            == Some(prepared.pool_name.as_str())
            && !member.labels.contains_key(ISOLATION_TIER_LABEL)
    };
    anyhow::ensure!(
        member.controllers.is_empty()
            && member.labels.get(LABEL_ENV_ID).map(String::as_str) == Some(env_id)
            && member.labels.get(LABEL_ORG_ID).map(String::as_str) == Some(env.org_id.as_str())
            && member
                .labels
                .get(LABEL_OPERATION_GENERATION)
                .map(String::as_str)
                == Some(expected_gen.as_str())
            && tier_and_pool_labels_ok
            && member
                .annotations
                .get(crate::sandbox::warm_pool::POOL_REVISION_ANNOTATION)
                .map(String::as_str)
                == Some(prepared.revision.as_str())
            && workspace_pool_revision_env_matches(&member, &prepared.opts, &prepared.revision),
        "recreated direct Pod {slot_name} identity labels, revision, or ownership mismatch"
    );
    if let Err(reason) = attest_direct_member_security(
        &member,
        &prepared.expected_runtime,
        &prepared.opts,
        hosted_egress,
        direct_pool_policy_ok,
    ) {
        anyhow::bail!("recreated direct Pod {slot_name} failed security attestation: {reason}");
    }
    let claimed_pvc = WorkspacePvc::Claim {
        name: pvc_name.to_owned(),
        uid: pvc_uid.to_owned(),
        bound: true,
    };
    anyhow::ensure!(
        volume_matches(&member, &claimed_pvc),
        "recreated direct Pod {slot_name} does not mount retained PVC {pvc_name}"
    );

    let mut tx = authority.pool().begin().await?;
    let locked_env = authority
        .lock_transaction_for_states_with_env(&mut tx, states)
        .await?;
    let captured = pod_scope_capture(&locked_env).ok_or_else(|| {
        anyhow::anyhow!("environment projection capture unavailable for direct start")
    })?;
    sqlx::query(
        r#"UPDATE sandbox_environment_backend
              SET sandbox_claim_uid = $1, pod_ip = $2, pod_name = $3
            WHERE environment_id = $4"#,
    )
    .bind(&pod_uid)
    .bind(&pod_ip)
    .bind(slot_name)
    .bind(env_id)
    .execute(&mut *tx)
    .await?;
    let record = BindingRecord {
        environment_id: env_id.to_owned(),
        organization_id: locked_env.org_id.clone(),
        pod_uid: pod_uid.clone(),
        namespace: slot.ns.to_owned(),
        pod_name: slot_name.to_owned(),
        claim_uid: pod_uid.clone(),
        sandbox_uid: pod_uid.clone(),
        workspace_pvc_uid: Some(pvc_uid.to_owned()),
        operation_generation: captured.operation_generation,
        projection_selection_sha256: captured.projection_selection_sha256,
        managed_credential_clients: captured.managed_credential_clients,
        credential_scope: WorkspaceCredentialScope::Pod,
    };
    write_binding(&mut tx, &record).await?;
    tx.commit().await?;

    Ok((pod_uid, pod_ip))
}

/// Recreate a direct warm-Pod under its retained slot name (`backend.pod_name`)
/// mounting its retained 1:1 PVC, verify full security invariants, commit the
/// updated backend pointer + Pod-scoped workspace binding, and prove SSH access.
/// When `target_node` is `Some`, pins scheduling via VAP-admitted `nodeAffinity`
/// (never `pod.spec.nodeName`) and attests the live Pod landed on `target_node`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn recreate_direct_pod_and_bind(
    ctx: &WorkerContext,
    env: &EnvironmentRow,
    backend: &BackendRow,
    authority: &ActivityAuthority,
    states: &[&str],
    activity_ctx: Option<&ActivityContext>,
    observe_resume: bool,
    vm_restore_generation: Option<u64>,
    ram_blob_download: Option<&crate::sandbox::direct_pool::PodRamBlobDownloadEnv>,
    target_node: Option<&str>,
) -> anyhow::Result<RecreatedDirectPod> {
    let env_id = env.id.as_str();
    let ns = backend.namespace.as_str();
    let runtime = ctx.require_runtime()?;
    let kube = ctx
        .kube
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("Kubernetes client is unavailable"))?;
    let placement = Placement::new(ns);
    let profile = start_profile(&ctx.sandbox_cfg, env);

    let slot_name = backend.pod_name.trim();
    anyhow::ensure!(
        slot_name.starts_with(DIRECT_SLOT_PREFIX),
        "direct start requires recorded slot name"
    );
    let pvc_name = backend
        .workspace_pvc_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("direct start requires recorded workspace_pvc_name"))?;
    let pvc_uid = backend
        .workspace_pvc_uid
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("direct start requires recorded workspace_pvc_uid"))?;

    runtime.invalidate_environment_attestation(Some(ns), env_id);
    crate::daemon_rpc::invalidate_daemon_channels_for_environment(env_id);
    runtime.invalidate_pod_name_attestation(ns, slot_name);
    if let Some(pod_uid) = backend.pod_uid.as_deref() {
        runtime.invalidate_pod_attestation(pod_uid);
    }

    await_or_cancel(
        activity_ctx,
        delete_direct_pod_and_wait_absent(
            kube,
            ns,
            slot_name,
            backend.pod_uid.as_deref(),
            env_id,
            authority,
            states,
            DELETED_TIMEOUT,
        ),
    )
    .await?;
    release_workspace_binding(runtime, authority, states).await?;

    let slot = DirectSlotAnchor {
        ns,
        slot_name,
        pvc_name,
        pvc_uid,
        target_node,
    };
    let prepared = render_and_prepare_direct_slot(
        ctx,
        kube,
        runtime,
        env,
        &slot,
        authority,
        states,
        activity_ctx,
        vm_restore_generation,
        ram_blob_download,
    )
    .await?;

    // Ensure access stack exists before creating/binding the Pod (#6836),
    // skipping per-environment cw-daemon-net-<env> when cw-direct-warm-claimed
    // already governs this direct Pod.
    await_or_cancel(
        activity_ctx,
        run_template_mutation(
            authority,
            &prepared.intent,
            states,
            runtime.ensure_direct_access(&placement, &prepared.intent),
        ),
    )
    .await
    .map_err(|error| {
        if is_lifecycle_control_loss(&error) {
            error
        } else {
            error.context("access objects")
        }
    })?;

    let ready_started = std::time::Instant::now();
    emit_authoritative_environment_log_for_states(
        authority,
        states,
        "wait_for_ready",
        "started",
        "",
        None,
    )
    .await?;
    let pods_api: Api<Pod> = Api::namespaced(kube.clone(), ns);
    let created_pod = await_or_cancel(
        activity_ctx,
        authority.run_external_mutation(states, async {
            pods_api
                .create(&PostParams::default(), &prepared.objects.pod)
                .await
                .map_err(|error| anyhow::anyhow!("create direct start Pod {slot_name}: {error}"))
        }),
    )
    .await?;
    let new_pod_uid = created_pod
        .metadata
        .uid
        .filter(|u| !u.is_empty())
        .ok_or_else(|| anyhow::anyhow!("created direct start Pod {slot_name} missing UID"))?;

    let ready_timeout = ready_timeout_for_environment(&ctx.sandbox_cfg, env);
    let live_pod = match await_or_cancel(
        activity_ctx,
        authority.run_while_authoritative_for_states(
            states,
            wait_direct_pod_ready(&pods_api, slot_name, &new_pod_uid, ready_timeout),
        ),
    )
    .await
    {
        Ok(pod) => pod,
        Err(error) => {
            if !is_lifecycle_control_loss(&error) {
                emit_authoritative_environment_log_for_states(
                    authority,
                    states,
                    "wait_for_ready",
                    "failed",
                    &format!("{error:#}"),
                    Some(stage_meta(ready_started.elapsed())),
                )
                .await?;
            }
            return Err(error);
        }
    };
    let ready_elapsed = ready_started.elapsed();
    emit_authoritative_environment_log_for_states(
        authority,
        states,
        "wait_for_ready",
        "completed",
        "",
        Some(stage_meta(ready_elapsed)),
    )
    .await?;
    if observe_resume {
        observe_resume_stage(StartStage::WaitForReady, profile, ready_elapsed);
    }

    let (pod_uid, pod_ip) = attest_and_bind_recreated_pod(
        ctx,
        runtime,
        env,
        &slot,
        &new_pod_uid,
        &live_pod,
        &prepared,
        authority,
        states,
    )
    .await?;

    let (_bound_tx, bound_rx) = watch::channel(Some(BoundPodHint {
        pod_name: slot_name.to_owned(),
        pod_uid: pod_uid.clone(),
        pod_ip: pod_ip.clone(),
    }));
    if let Some(notifications) = &ctx.binding_notifications {
        notifications.notify(&pod_uid);
    }

    let confidential_observer = (env.isolation_tier == "confidential")
        .then(|| ctx.runtime.clone())
        .flatten()
        .map(|runtime| {
            super::super::confidential_progress::spawn_confidential_boot_observer(
                runtime,
                placement.clone(),
                env_id.to_owned(),
                Some(slot_name.to_owned()),
                authority.clone(),
                states,
            )
        });
    let prove_res = await_or_cancel(
        activity_ctx,
        authority.run_while_authoritative_for_states(
            states,
            front_door_hosts::prove_access_fast(
                ctx,
                &placement,
                env_id,
                ready_timeout,
                &RecordedHostKeys(&ctx.pool),
                Some(bound_rx),
            ),
        ),
    )
    .await;
    if let Some(observer) = confidential_observer {
        observer.finish().await;
    }
    prove_res.map_err(|error| {
        if is_lifecycle_control_loss(&error) {
            error
        } else {
            error.context("gateway stack")
        }
    })?;

    if env.isolation_tier == "confidential" {
        super::super::confidential_slots::release_after_ready(&ctx.pool, env_id).await;
    }

    Ok(RecreatedDirectPod {
        slot_name: slot_name.to_owned(),
        pod_uid,
        pod_ip,
    })
}

/// Start a stopped or recovering direct warm-Pod environment by recreating the
/// Pod under the exact retained slot name (`backend.pod_name`) mounting the
/// retained 1:1 PVC.
#[allow(clippy::too_many_arguments)]
pub(super) async fn start_direct_environment(
    ctx: &WorkerContext,
    env: &EnvironmentRow,
    backend: &BackendRow,
    authority: &ActivityAuthority,
    svc: &Service<PgLifecycleStore>,
    payload: &JobPayload,
    setup_identity: SetupActivityIdentity,
    activity_ctx: Option<ActivityContext>,
    restore_plan: &hibernate::StartRestorePlan,
) -> anyhow::Result<()> {
    let env_id = env.id.as_str();
    let ns = backend.namespace.as_str();
    let placement = Placement::new(ns);
    let profile = start_profile(&ctx.sandbox_cfg, env);
    let (vm_restore_generation, ram_blob_download, effective_restore_plan) =
        hibernate::prepare_start_restore_for_direct(ctx, env, restore_plan.clone()).await;

    let recreated = match recreate_direct_pod_and_bind(
        ctx,
        env,
        backend,
        authority,
        START_MUTATION_STATES,
        activity_ctx.as_ref(),
        true,
        vm_restore_generation,
        ram_blob_download.as_ref(),
        None,
    )
    .await
    {
        Ok(recreated) => recreated,
        Err(error) => {
            if is_lifecycle_control_loss(&error) {
                return Err(error);
            }
            record_environment_error(svc, authority, env_id, &format!("{error:#}")).await?;
            return Err(error);
        }
    };
    let pod_ip = recreated.pod_ip;

    if let Err(error) = svc.complete_start(env_id).await {
        record_environment_error(svc, authority, env_id, &format!("{error:#}")).await?;
        return Err(error);
    }
    if let Err(error) = svc.mark_started(env_id).await {
        authority.ensure().await?;
        tracing::warn!(
            environment_id = env_id,
            error = %error,
            "environment.start (direct): mark started failed"
        );
    }
    if env.runtime_profile == crate::sandbox::template::RUNTIME_PROFILE_STANDARD
        && let Ok(runtime) = ctx.require_runtime()
    {
        hibernate::finalize_start_restore_direct(
            &ctx.pool,
            runtime,
            authority,
            &["running"],
            &placement,
            env_id,
            &recreated.slot_name,
            &effective_restore_plan,
        )
        .await;
    }
    if let Some(ttl) = env.ttl_seconds
        && let Err(error) = svc.schedule_shutdown_after_ttl(env_id, ttl).await
    {
        authority.ensure().await?;
        tracing::warn!(
            environment_id = env_id,
            error = %error,
            "environment.start (direct): schedule shutdown failed"
        );
    }

    let sidecar_started = std::time::Instant::now();
    let sidecar_result = await_reconcile_or_cancel_opt(
        activity_ctx.as_ref(),
        authority
            .run_while_authoritative_for_states(&["running"], wait_for_sidecar(ctx, ns, env_id)),
    )
    .await;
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
            if let Err(error) = super::super::setup::handle_post_start_configuration_opt(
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
        Err(error) => {
            if is_lifecycle_control_loss(&error) {
                return Err(error);
            }
            emit_authoritative_environment_log_for_states(
                authority,
                &["running"],
                "access_ready",
                "failed",
                &format!("{error:#}"),
                Some(serde_json::json!({
                    "duration_ms": duration_ms(sidecar_elapsed),
                    "pod_ip": pod_ip,
                    "namespace": ns,
                })),
            )
            .await?;
            tracing::warn!(
                environment_id = env_id,
                error = %error,
                "environment.start (direct): sidecar not ready yet; env is running"
            );
        }
    }

    tracing::info!(
        environment_id = env_id,
        "environment.start (direct) completed"
    );
    Ok(())
}

/// Remove any `warm_pool_slots` row owned by `env_id` after Destroy has proven
/// its Pod and PVC absent.
pub(crate) async fn cleanup_direct_slot_row(pool: &sqlx::PgPool, env_id: &str) {
    if let Err(error) = sqlx::query("DELETE FROM warm_pool_slots WHERE leased_environment_id = $1")
        .bind(env_id)
        .execute(pool)
        .await
    {
        tracing::warn!(
            environment_id = env_id,
            error = %error,
            "environment.destroy (direct): failed to delete warm_pool_slots row"
        );
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn delete_direct_pod_and_wait_absent(
    kube: &kube::Client,
    namespace: &str,
    pod_name: &str,
    expected_uid: Option<&str>,
    env_id: &str,
    authority: &ActivityAuthority,
    states: &[&str],
    timeout: Duration,
) -> anyhow::Result<()> {
    let pods_api: Api<Pod> = Api::namespaced(kube.clone(), namespace);
    let existing = pods_api.get_opt(pod_name).await?;
    if let Some(pod) = existing {
        let uid = pod.metadata.uid.as_deref().unwrap_or_default();
        let label_matches = pod
            .metadata
            .labels
            .as_ref()
            .and_then(|l| l.get(LABEL_ENV_ID))
            .map(String::as_str)
            == Some(env_id);
        let uid_matches = expected_uid.is_some_and(|expected| expected == uid);
        if label_matches || uid_matches {
            let params = DeleteParams {
                preconditions: (!uid.is_empty()).then(|| Preconditions {
                    uid: Some(uid.to_owned()),
                    resource_version: None,
                }),
                ..DeleteParams::default()
            };
            authority
                .run_external_mutation(states, async {
                    match pods_api.delete(pod_name, &params).await {
                        Ok(_) => Ok(()),
                        Err(kube::Error::Api(status))
                            if status.code == 404 || status.code == 409 =>
                        {
                            Ok(())
                        }
                        Err(error) => Err(anyhow::anyhow!("delete direct Pod {pod_name}: {error}")),
                    }
                })
                .await?;
        }
    }

    let deadline = tokio::time::Instant::now() + timeout;
    authority
        .run_while_authoritative_for_states(states, async {
            loop {
                match pods_api.get_opt(pod_name).await? {
                    None => return Ok(()),
                    Some(pod) => {
                        let uid = pod.metadata.uid.as_deref().unwrap_or_default();
                        let label_matches = pod
                            .metadata
                            .labels
                            .as_ref()
                            .and_then(|l| l.get(LABEL_ENV_ID))
                            .map(String::as_str)
                            == Some(env_id);
                        if !label_matches && expected_uid.is_some_and(|expected| expected != uid) {
                            return Ok(());
                        }
                        if tokio::time::Instant::now() >= deadline {
                            anyhow::bail!(
                                "timed out waiting for direct Pod {pod_name} to terminate"
                            );
                        }
                        tokio::time::sleep(POD_POLL_INTERVAL).await;
                    }
                }
            }
        })
        .await
}

pub(crate) async fn wait_direct_pod_ready(
    pods_api: &Api<Pod>,
    pod_name: &str,
    expected_uid: &str,
    timeout: Duration,
) -> anyhow::Result<Pod> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut refusal_since: Option<(SchedulingRefusalKind, tokio::time::Instant)> = None;
    loop {
        if let Some(pod) = pods_api.get_opt(pod_name).await? {
            if pod.metadata.uid.as_deref() != Some(expected_uid) {
                anyhow::bail!("direct start Pod {pod_name} was replaced during startup");
            }
            if pod_terminally_failed(&pod) {
                anyhow::bail!("direct start Pod {pod_name} failed to start");
            }
            if (pod_is_ready(&pod) || pod_is_started_with_images(&pod))
                && pod
                    .status
                    .as_ref()
                    .and_then(|s| s.pod_ip.as_deref())
                    .is_some_and(|ip| !ip.trim().is_empty())
            {
                return Ok(pod);
            }
            let now = tokio::time::Instant::now();
            match capacity_refusal(&pod) {
                Some((kind, message)) => {
                    let since = match refusal_since {
                        Some((seen, since)) if seen == kind => since,
                        _ => now,
                    };
                    refusal_since = Some((kind, since));
                    if now.saturating_duration_since(since) >= DIRECT_NO_CAPACITY_GRACE {
                        return Err(NoCapacity { kind, message }.into());
                    }
                }
                None => refusal_since = None,
            }
            if now >= deadline {
                if let Some((kind, message)) = capacity_refusal(&pod) {
                    return Err(NoCapacity { kind, message }.into());
                }
                anyhow::bail!("timed out waiting for direct start Pod {pod_name} to become ready");
            }
        } else {
            anyhow::bail!("direct start Pod {pod_name} disappeared during startup");
        }
        tokio::time::sleep(POD_POLL_INTERVAL).await;
    }
}

async fn verify_direct_policy(
    runtime: &dyn RuntimeDriver,
    placement: &Placement,
) -> anyhow::Result<bool> {
    let Some(expected) = runtime.rendered_direct_warm_pool_network_policy(Isolation::Standard)?
    else {
        return Ok(false);
    };
    let live = runtime
        .workspace_network_policies(&placement.namespace)
        .await?;
    Ok(live
        .iter()
        .find(|p| p.name == DIRECT_WARM_POOL_NETWORK_POLICY)
        .is_some_and(|p| p.facts == expected))
}

/// Runs one terminal destroy-cleanup external step without holding an open
/// Postgres transaction across K8s deletes or absence waits. `desired_state =
/// 'destroyed'` is monotonic and terminal, so verifying authority up front and
/// polling while in flight preserves fencing while keeping the DB pool free
/// under burst teardowns.
pub(crate) async fn run_destroy_external_step<F, T>(
    authority: &ActivityAuthority,
    future: F,
) -> anyhow::Result<T>
where
    F: std::future::Future<Output = anyhow::Result<T>>,
{
    authority
        .ensure_for_states(super::DESTROY_CLEANUP_MUTATION_STATES)
        .await?;
    authority
        .run_while_authoritative_for_states_after_commit(
            super::DESTROY_CLEANUP_MUTATION_STATES,
            future,
        )
        .await
}

#[cfg(test)]
#[path = "direct_tests.rs"]
mod tests;
