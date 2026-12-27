//! In-place Sandbox restore from a per-Sandbox VM checkpoint (#6819,
//! `docs/journeys/snapshots-and-forks.md` `ckpt-cloud-restore`).
//!
//! Performs a staged incarnation swap (`sandbox-<env_id>-r<gen>`):
//! 1. Preflights the kept `cw-ckpt-<id>` `VolumeSnapshot` before touching the
//!    running Pod; any failure here leaves the Sandbox untouched in its prior
//!    state.
//! 2. Stops ONLY the old Pod (keeping the old PVC intact) and releases its
//!    workspace binding (which parks its interception CA via #7009 if and only
//!    if the public cert SHA-256 matches `live_checkpoint_record.ca_cert_sha256`,
//!    otherwise deleting the old CA immediately).
//! 3. Stages a fresh `SandboxClaim` (`sandbox-<env_id>-r<gen>`) backed by
//!    `cw-ckpt-<id>` with `CODEWIRE_VM_RESTORE_GENERATION` when live-compatible
//!    (or `None` when `allow_cold_fallback = true`), binds the staged Pod, and
//!    verifies `vm-snapshot-record` (refusing unexpected cold fallback when
//!    `allow_cold_fallback = false`).
//! 4. Commits `sandbox_environment_backend`, `environments.state = 'running'`,
//!    `environment_restore_operations.state = 'succeeded'`, and audit
//!    `ACTION_RESTORED`, then deletes the old incarnation's claim, Pod, and PVC.
//! 5. On any pre-commit failure, deletes ONLY the staged incarnation, restores
//!    `sandbox_environment_backend` verbatim from `previous_backend` (untouched
//!    old PVC), marks the restore op `failed` (which discards any parked CA),
//!    and restores the prior state with zero data loss.

use std::time::Duration;

use anyhow::Context as _;
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgPool};
use tracing::Instrument as _;

use super::WorkerContext;
use super::activity_authority::{
    ActivityAuthority, await_external_mutation, await_external_mutation_with_timeout,
};
use super::create::{
    environment_claim_opts, environment_rendering_intent,
    load_environment_template_config_for_runtime, ready_timeout_for_environment,
    reconcile_runtime_identity, run_template_mutation, wait_with_early_bind,
};
use super::env_data::{BackendRow, EnvironmentRow, load_backend_row, load_environment};
use super::lifecycle::{DELETED_TIMEOUT, direct};
use super::workspace_binding::release_workspace_binding;
use crate::audit::{self, Actor, Event, Lifecycle, Role, What};
use crate::runtime::{CaptureKind, CaptureStage, ClaimRef, Placement, RuntimeDriver};
use crate::sandbox::restore_claim_name;
use crate::snapshot_records::{
    self, LiveRestoreTarget, SnapshotRecord, plan_checkpoint_live_restore,
};

pub(super) const RESTORE_MUTATION_STATES: &[&str] = &["restoring"];
const CHECKPOINT_PREFLIGHT_TIMEOUT: Duration = Duration::from_secs(30);

/// Durable snapshot of `sandbox_environment_backend` captured at restore
/// admission so rollback restores the untouched prior PVC pointers verbatim.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PreviousBackendSnapshot {
    pub namespace: String,
    pub claim_name: String,
    pub claim_uid: String,
    pub pod_name: String,
    pub pod_uid: Option<String>,
    pub pod_ip: Option<String>,
    pub workspace_pvc_name: Option<String>,
    pub workspace_pvc_uid: Option<String>,
}

impl PreviousBackendSnapshot {
    pub fn from_backend(row: &BackendRow) -> Self {
        Self {
            namespace: row.namespace.clone(),
            claim_name: row.claim_name.clone(),
            claim_uid: row.claim_uid.clone(),
            pod_name: row.pod_name.clone(),
            pod_uid: row.pod_uid.clone(),
            pod_ip: (!row.pod_ip.trim().is_empty()).then(|| row.pod_ip.clone()),
            workspace_pvc_name: row.workspace_pvc_name.clone(),
            workspace_pvc_uid: row.workspace_pvc_uid.clone(),
        }
    }
}

#[derive(Debug, Clone, FromRow)]
pub(super) struct ActiveRestoreOperation {
    pub(super) id: String,
    environment_id: String,
    org_id: String,
    checkpoint_id: String,
    requested_by: String,
    state: String,
    previous_state: String,
    allow_cold_fallback: bool,
    operation_generation: i64,
    previous_backend: Option<serde_json::Value>,
    pub(super) staged_claim_name: Option<String>,
    pub(super) staged_pvc_name: Option<String>,
}

#[derive(Debug, Clone, FromRow)]
struct CheckpointRestoreSource {
    name: String,
    state: String,
    live_checkpoint_record: Option<serde_json::Value>,
    storage_node: Option<String>,
}

#[derive(Debug)]
struct TerminalRestoreFailure {
    code: &'static str,
    message: String,
}

impl std::fmt::Display for TerminalRestoreFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for TerminalRestoreFailure {}

fn terminal_failure(error: &anyhow::Error) -> Option<&TerminalRestoreFailure> {
    error.downcast_ref::<TerminalRestoreFailure>()
}

pub(super) fn terminal_restore_failure_parts(
    error: &anyhow::Error,
) -> Option<(&'static str, &str)> {
    terminal_failure(error).map(|f| (f.code, f.message.as_str()))
}

#[derive(Debug, Clone, Copy)]
pub(super) struct RestoreOutcome {
    pub(super) restored_live: bool,
    pub(super) fallback_reason: Option<&'static str>,
}

/// Entrypoint run by `EnvironmentActivities::restore` inside
/// `EnvironmentWorkflow`. Boxed so the activity future stays well inside the
/// worker's stack-size bound.
pub async fn run_environment_restore(
    ctx: &WorkerContext,
    environment_id: &str,
    authority: &ActivityAuthority,
    final_attempt: bool,
) -> anyhow::Result<()> {
    Box::pin(run_environment_restore_inner(
        ctx,
        environment_id,
        authority,
        final_attempt,
    ))
    .await
}

async fn run_environment_restore_inner(
    ctx: &WorkerContext,
    environment_id: &str,
    authority: &ActivityAuthority,
    final_attempt: bool,
) -> anyhow::Result<()> {
    let Err(error) = execute_environment_restore(ctx, environment_id, authority, true).await else {
        return Ok(());
    };
    if crate::worker::activity_authority::is_authority_lost(&error) {
        return Err(error);
    }
    if let Some(failure) = terminal_failure(&error) {
        return rollback_environment_restore(
            ctx,
            environment_id,
            authority,
            failure.code,
            &failure.message,
        )
        .await;
    }
    if final_attempt {
        return rollback_environment_restore(
            ctx,
            environment_id,
            authority,
            "restore_failed",
            &format!("checkpoint restore did not converge: {error:#}"),
        )
        .await;
    }
    Err(error)
}

async fn load_active_restore(
    pool: &PgPool,
    environment_id: &str,
) -> anyhow::Result<Option<ActiveRestoreOperation>> {
    Ok(sqlx::query_as(
        "SELECT id, environment_id, org_id, checkpoint_id, requested_by, state,
                previous_state, allow_cold_fallback, operation_generation,
                previous_backend, staged_claim_name, staged_pvc_name
           FROM environment_restore_operations
          WHERE environment_id = $1
            AND state IN ('pending', 'stopping', 'staging', 'restoring')
          ORDER BY created_at DESC
          LIMIT 1",
    )
    .bind(environment_id)
    .fetch_optional(pool)
    .await?)
}

pub(super) async fn set_restore_state(
    authority: &ActivityAuthority,
    operation_id: &str,
    state: &str,
) -> anyhow::Result<()> {
    authority
        .execute_for_states(
            RESTORE_MUTATION_STATES,
            sqlx::query(
                "UPDATE environment_restore_operations
                    SET state = $2, updated_at = now()
                  WHERE id = $1
                    AND state IN ('pending', 'stopping', 'staging', 'restoring')",
            )
            .bind(operation_id)
            .bind(state),
        )
        .await?;
    Ok(())
}

fn require_runtime(ctx: &WorkerContext) -> anyhow::Result<&dyn RuntimeDriver> {
    ctx.runtime
        .as_deref()
        .context("hosted checkpoint restore requires Kubernetes")
}

/// Core restore implementation. `bind_via_cluster` is `true` in production
/// (runs `wait_with_early_bind` + `reconcile_runtime_identity`) and `false` in
/// disposable-DB unit tests driving `FakeRuntimeDriver`.
pub(super) async fn execute_environment_restore(
    ctx: &WorkerContext,
    environment_id: &str,
    authority: &ActivityAuthority,
    bind_via_cluster: bool,
) -> anyhow::Result<()> {
    let runtime = require_runtime(ctx)?;
    execute_environment_restore_with(
        &ctx.pool,
        &ctx.sandbox_cfg,
        ctx.kube.as_ref(),
        runtime,
        bind_via_cluster.then_some(ctx),
        environment_id,
        authority,
    )
    .await
}

pub(super) async fn execute_environment_restore_with(
    pool: &PgPool,
    sandbox_cfg: &super::create::SandboxWorkerCfg,
    kube: Option<&kube::Client>,
    runtime: &dyn RuntimeDriver,
    cluster_ctx: Option<&WorkerContext>,
    environment_id: &str,
    authority: &ActivityAuthority,
) -> anyhow::Result<()> {
    authority.ensure_for_states(RESTORE_MUTATION_STATES).await?;
    let Some(op) = load_active_restore(pool, environment_id).await? else {
        return Ok(());
    };
    let env = load_environment(pool, environment_id).await?;
    let previous = parse_previous_backend(pool, &op).await?;
    let placement = Placement::new(&previous.namespace);
    let checkpoint = load_ready_checkpoint(pool, &op).await?;

    let (image_ref, template_base) = load_environment_template_config_for_runtime(
        pool,
        sandbox_cfg.standard_runtime.as_ref(),
        &env,
    )
    .await?;
    let planned_live_gen =
        resolve_restore_generation(sandbox_cfg, &env, &image_ref, &checkpoint, &op)?;

    // Step 1 (pre-stop): verify `cw-ckpt-<id>` is ready before touching the old Pod.
    if op.state == "pending" {
        if let Err(error) = runtime
            .wait_snapshot_for(
                &placement,
                CaptureKind::Checkpoint,
                &op.checkpoint_id,
                CaptureStage::Kept,
                CHECKPOINT_PREFLIGHT_TIMEOUT,
            )
            .await
        {
            return Err(TerminalRestoreFailure {
                code: "checkpoint_volume_unavailable",
                message: format!("checkpoint volume snapshot is unavailable: {error}"),
            }
            .into());
        }
        set_restore_state(authority, &op.id, "stopping").await?;
    }

    // Step 2: stop ONLY the old Pod (keeping the untouched old PVC intact).
    if matches!(op.state.as_str(), "pending" | "stopping") {
        stop_previous_pod_only(kube, runtime, &placement, &env, &previous, authority).await?;
        set_restore_state(authority, &op.id, "staging").await?;
    }

    // Steps 3–4: stage a fresh direct Pod+PVC or `sandbox-<env_id>-r<gen>`
    // backed by `cw-ckpt-<id>`, wait for bind + readiness, and reconcile identity.
    let staged = stage_and_wait_restored_claim(
        pool,
        sandbox_cfg,
        kube,
        runtime,
        cluster_ctx,
        &placement,
        &env,
        &op,
        &image_ref,
        &template_base,
        planned_live_gen,
        checkpoint.storage_node.as_deref(),
        authority,
    )
    .await?;

    // Step 5: verify host-observed `vm-snapshot-record` and enforce `allow_cold_fallback`.
    let outcome = verify_restore_outcome(
        runtime,
        &placement,
        &staged.pod_name,
        planned_live_gen,
        op.allow_cold_fallback,
    )
    .await?;

    if !staged.is_direct
        && let Err(error) = authority
            .run_external_mutation(
                RESTORE_MUTATION_STATES,
                runtime.set_claim_vm_restore_generation(&placement, &staged.claim_name, None),
            )
            .await
    {
        tracing::warn!(
            environment_id,
            claim_name = %staged.claim_name,
            error = %error,
            "checkpoint restore: failed to clear CODEWIRE_VM_RESTORE_GENERATION after restore"
        );
    }

    let pod_ip = match staged.pod_ip {
        Some(ip) if !ip.trim().is_empty() => Some(ip),
        _ => runtime
            .claim_member_address(&placement, &staged.claim_name)
            .await
            .ok()
            .filter(|ip| !ip.trim().is_empty()),
    };

    // Step 6 (Commit): transition Sandbox -> running, op -> succeeded, emit audit.
    commit_restore(
        pool,
        authority,
        &op,
        &checkpoint.name,
        &staged.pod_name,
        pod_ip.as_deref(),
        staged.pvc_name.as_deref(),
        outcome,
    )
    .await?;

    // Step 7: best-effort cleanup of the OLD incarnation (claim, Pod, old PVC).
    cleanup_old_incarnation(pool, runtime, &placement, environment_id, &previous).await;
    Ok(())
}

pub(super) struct StagedRestoreIncarnation {
    pub(super) claim_name: String,
    pub(super) pod_name: String,
    pub(super) pod_ip: Option<String>,
    pub(super) pvc_name: Option<String>,
    pub(super) is_direct: bool,
}

#[allow(clippy::too_many_arguments)]
async fn stage_and_wait_restored_claim(
    pool: &PgPool,
    sandbox_cfg: &super::create::SandboxWorkerCfg,
    kube: Option<&kube::Client>,
    runtime: &dyn RuntimeDriver,
    cluster_ctx: Option<&WorkerContext>,
    placement: &Placement,
    env: &EnvironmentRow,
    op: &ActiveRestoreOperation,
    image_ref: &str,
    template_base: &str,
    planned_live_gen: Option<u64>,
    preferred_storage_node: Option<&str>,
    authority: &ActivityAuthority,
) -> anyhow::Result<StagedRestoreIncarnation> {
    let environment_id = env.id.as_str();
    let mut intent = environment_rendering_intent(
        image_ref,
        template_base,
        env,
        authority.operation_generation(),
    )?;
    intent.identity.source_snapshot_id = Some(op.checkpoint_id.clone());
    intent.identity.source_capture_kind = Some(CaptureKind::Checkpoint);
    intent.identity.vm_restore_generation = planned_live_gen;
    runtime.check_rendering(&intent)?;

    if let (Some(kube), Some(ctx)) = (kube, cluster_ctx)
        && super::create::direct_cold::can_direct_cold_create(sandbox_cfg, env, &intent)
    {
        return super::restore_direct::stage_and_wait_restored_direct_slot(
            ctx,
            kube,
            runtime,
            placement,
            env,
            op,
            &intent,
            preferred_storage_node,
            authority,
        )
        .await;
    }

    let staged_claim_name = op
        .staged_claim_name
        .clone()
        .unwrap_or_else(|| restore_claim_name(environment_id, op.operation_generation));
    // Persist the planned staged claim name BEFORE creating any K8s resource
    // so a crash or error mid-claim still cleans up the staged incarnation.
    if op.staged_claim_name.as_deref() != Some(staged_claim_name.as_str()) {
        record_planned_staged_claim(authority, &op.id, &staged_claim_name).await?;
    }

    let mut claim_opts = environment_claim_opts(
        image_ref,
        template_base,
        env,
        authority.operation_generation(),
    );
    claim_opts.claim_name_override = Some(staged_claim_name);

    run_template_mutation(
        authority,
        &intent,
        RESTORE_MUTATION_STATES,
        runtime.prepare_cold_claim(placement, &intent, &claim_opts, None),
    )
    .await?;

    let created = await_external_mutation_with_timeout(
        super::create::external_mutation_timeout_for_intent(&intent),
        runtime.claim_with_details(placement, &claim_opts),
    )
    .await?;
    let staged_claim = created.claim;
    if !created.freshly_created {
        await_external_mutation(runtime.reconcile_identity(&staged_claim)).await?;
    }
    record_staged_claim(authority, &op.id, environment_id, &staged_claim).await?;
    set_restore_state(authority, &op.id, "restoring").await?;

    let ready_timeout = ready_timeout_for_environment(sandbox_cfg, env);
    if let Some(ctx) = cluster_ctx {
        // Recreate access objects (including `cw-udp-<env>`) after
        // `stop_previous_pod_only` removed them, before `wait_with_early_bind`
        // can wake `BindWorkspace` (#6925).
        super::create::ensure_access_objects_for_intent(
            runtime,
            placement,
            &intent,
            authority,
            RESTORE_MUTATION_STATES,
        )
        .await?;
        wait_with_early_bind(
            ctx,
            env,
            authority,
            RESTORE_MUTATION_STATES,
            runtime.wait_claim_ready(placement, environment_id, &staged_claim.name, ready_timeout),
        )
        .await?;
    } else {
        runtime
            .wait_claim_ready(placement, environment_id, &staged_claim.name, ready_timeout)
            .await?;
    }

    let probe = runtime
        .probe_claim(placement, environment_id, &staged_claim.name)
        .await?;
    let pod_name = if probe.pod_name.trim().is_empty() {
        staged_claim.name.clone()
    } else {
        probe.pod_name.clone()
    };
    let pvc_name =
        (!probe.workspace_pvc_name.trim().is_empty()).then(|| probe.workspace_pvc_name.clone());
    // Persist the probed staged PVC name BEFORE verification or commit so any
    // pre-commit failure or crash deletes both the staged claim and staged PVC.
    if let Some(pvc) = pvc_name.as_deref() {
        record_staged_pvc_name(authority, &op.id, pvc).await?;
    }

    if let Some(ctx) = cluster_ctx {
        let staged_backend = load_backend_row(pool, environment_id).await?;
        reconcile_runtime_identity(
            ctx,
            env,
            &staged_backend,
            authority,
            RESTORE_MUTATION_STATES,
        )
        .instrument(
            tracing::debug_span!("restore_reconcile_identity", environment_id = %environment_id),
        )
        .await?;
    }

    Ok(StagedRestoreIncarnation {
        claim_name: staged_claim.name,
        pod_name,
        pod_ip: None,
        pvc_name,
        is_direct: false,
    })
}

async fn parse_previous_backend(
    pool: &PgPool,
    op: &ActiveRestoreOperation,
) -> anyhow::Result<PreviousBackendSnapshot> {
    if let Some(value) = op.previous_backend.as_ref() {
        return serde_json::from_value(value.clone())
            .context("invalid previous_backend snapshot on restore operation");
    }
    let backend = load_backend_row(pool, &op.environment_id).await?;
    Ok(PreviousBackendSnapshot::from_backend(&backend))
}

async fn load_ready_checkpoint(
    pool: &PgPool,
    op: &ActiveRestoreOperation,
) -> anyhow::Result<CheckpointRestoreSource> {
    let row: Option<CheckpointRestoreSource> = sqlx::query_as(
        "SELECT name, state, live_checkpoint_record, storage_node
           FROM environment_checkpoints
          WHERE id = $1 AND environment_id = $2 AND org_id = $3",
    )
    .bind(&op.checkpoint_id)
    .bind(&op.environment_id)
    .bind(&op.org_id)
    .fetch_optional(pool)
    .await?;
    let Some(row) = row else {
        return Err(TerminalRestoreFailure {
            code: "checkpoint_not_found",
            message: "checkpoint no longer exists".to_owned(),
        }
        .into());
    };
    if row.state != "ready" {
        return Err(TerminalRestoreFailure {
            code: "checkpoint_not_ready",
            message: format!("checkpoint is {}, not ready", row.state),
        }
        .into());
    }
    Ok(row)
}

fn resolve_restore_generation(
    sandbox_cfg: &super::create::SandboxWorkerCfg,
    env: &EnvironmentRow,
    image_ref: &str,
    checkpoint: &CheckpointRestoreSource,
    op: &ActiveRestoreOperation,
) -> anyhow::Result<Option<u64>> {
    let target = LiveRestoreTarget {
        runtime_profile: &env.runtime_profile,
        isolation_tier: &env.isolation_tier,
        image: image_ref,
        cpu_millicores: i64::from(env.cpu_millicores),
        memory_mib: i64::from(env.memory_mb),
        disk_gib: i64::from(env.disk_gb),
    };
    match plan_checkpoint_live_restore(
        &target,
        sandbox_cfg.standard_runtime.as_ref(),
        checkpoint.live_checkpoint_record.as_ref(),
    ) {
        Ok(restore_gen) => Ok(Some(restore_gen)),
        Err(reason) if op.allow_cold_fallback => {
            tracing::info!(
                environment_id = %env.id,
                checkpoint_id = %op.checkpoint_id,
                reason = reason.as_str(),
                "checkpoint restore: live memory restore unavailable; cold-booting disk per allow_cold_fallback"
            );
            Ok(None)
        }
        Err(reason) => Err(TerminalRestoreFailure {
            code: "checkpoint_not_live_restorable",
            message: format!(
                "checkpoint cannot be restored live ({}); pass allow_cold_fallback to restore disk via cold boot",
                reason.as_str()
            ),
        }
        .into()),
    }
}

async fn stop_previous_pod_only(
    kube: Option<&kube::Client>,
    runtime: &dyn RuntimeDriver,
    placement: &Placement,
    env: &EnvironmentRow,
    previous: &PreviousBackendSnapshot,
    authority: &ActivityAuthority,
) -> anyhow::Result<()> {
    if crate::sandbox::direct_pool::is_direct_claim_name(&previous.claim_name) {
        runtime.invalidate_environment_attestation(Some(&previous.namespace), &env.id);
        crate::daemon_rpc::invalidate_daemon_channels_for_environment(&env.id);
        if !previous.pod_name.trim().is_empty() {
            runtime.invalidate_pod_name_attestation(&previous.namespace, &previous.pod_name);
        }
        if let Some(pod_uid) = previous.pod_uid.as_deref() {
            runtime.invalidate_pod_attestation(pod_uid);
        }
        if !previous.pod_name.trim().is_empty()
            && let Some(kube) = kube
        {
            direct::delete_direct_pod_and_wait_absent(
                kube,
                &previous.namespace,
                &previous.pod_name,
                previous.pod_uid.as_deref(),
                &env.id,
                authority,
                RESTORE_MUTATION_STATES,
                DELETED_TIMEOUT,
            )
            .await?;
        }
    } else if !previous.claim_name.trim().is_empty() {
        let claim = ClaimRef {
            placement: placement.clone(),
            environment_id: env.id.clone(),
            organization_id: env.org_id.clone(),
            operation_generation: authority.operation_generation(),
            name: previous.claim_name.clone(),
            uid: previous.claim_uid.clone(),
        };
        let members = authority
            .run_while_authoritative_for_states(
                RESTORE_MUTATION_STATES,
                runtime.members(placement, &env.id, &previous.pod_name),
            )
            .await
            .unwrap_or_default();
        authority
            .run_external_mutation(RESTORE_MUTATION_STATES, runtime.scale_down(&claim))
            .await?;
        authority
            .run_while_authoritative_for_states(
                RESTORE_MUTATION_STATES,
                runtime.wait_scaled_down(&claim, &previous.pod_name, &members, DELETED_TIMEOUT),
            )
            .await?;
    }
    // Releasing the old binding fires `codewire_interception_ca_release`: when
    // `environments.state = 'restoring'` and the active CA public cert SHA-256
    // matches `checkpoint.live_checkpoint_record.ca_cert_sha256`, the trigger
    // parks the CA for the restoring Pod (#7009); otherwise it deletes it.
    release_workspace_binding(runtime, authority, RESTORE_MUTATION_STATES).await?;
    if let Err(error) = authority
        .run_external_mutation(
            RESTORE_MUTATION_STATES,
            runtime.delete_access(placement, &env.id),
        )
        .await
    {
        tracing::warn!(
            environment_id = %env.id,
            error = %error,
            "checkpoint restore: failed to delete previous access stack, continuing"
        );
    }
    Ok(())
}

async fn record_planned_staged_claim(
    authority: &ActivityAuthority,
    operation_id: &str,
    staged_claim_name: &str,
) -> anyhow::Result<()> {
    let mut guard = authority
        .begin_external_mutation(RESTORE_MUTATION_STATES)
        .await?;
    sqlx::query(
        "UPDATE environment_restore_operations
            SET staged_claim_name = $2, updated_at = now()
          WHERE id = $1",
    )
    .bind(operation_id)
    .bind(staged_claim_name)
    .execute(&mut **guard.transaction())
    .await?;
    guard.commit().await?;
    Ok(())
}

async fn record_staged_pvc_name(
    authority: &ActivityAuthority,
    operation_id: &str,
    staged_pvc_name: &str,
) -> anyhow::Result<()> {
    let mut guard = authority
        .begin_external_mutation(RESTORE_MUTATION_STATES)
        .await?;
    sqlx::query(
        "UPDATE environment_restore_operations
            SET staged_pvc_name = $2, updated_at = now()
          WHERE id = $1",
    )
    .bind(operation_id)
    .bind(staged_pvc_name)
    .execute(&mut **guard.transaction())
    .await?;
    guard.commit().await?;
    Ok(())
}

async fn record_staged_claim(
    authority: &ActivityAuthority,
    operation_id: &str,
    environment_id: &str,
    staged_claim: &ClaimRef,
) -> anyhow::Result<()> {
    let mut guard = authority
        .begin_external_mutation(RESTORE_MUTATION_STATES)
        .await?;
    sqlx::query(
        "UPDATE environment_restore_operations
            SET staged_claim_name = $2, updated_at = now()
          WHERE id = $1",
    )
    .bind(operation_id)
    .bind(&staged_claim.name)
    .execute(&mut **guard.transaction())
    .await?;
    // Point `sandbox_environment_backend` at the staged claim so `bind_before_ready`
    // accepts the staged PVC UID. `environment_restore_operations.previous_backend`
    // retains the untouched prior pointers for rollback.
    sqlx::query(
        "UPDATE sandbox_environment_backend
            SET sandbox_claim_name = $2,
                sandbox_claim_uid = $3,
                pod_name = $2,
                pod_uid = NULL,
                pod_ip = NULL,
                bound_at = NULL,
                workspace_pvc_name = NULL,
                workspace_pvc_uid = NULL
          WHERE environment_id = $1",
    )
    .bind(environment_id)
    .bind(&staged_claim.name)
    .bind(&staged_claim.uid)
    .execute(&mut **guard.transaction())
    .await?;
    guard.commit().await?;
    Ok(())
}

pub(super) async fn verify_restore_outcome(
    runtime: &dyn RuntimeDriver,
    placement: &Placement,
    staged_pod_name: &str,
    planned_live_gen: Option<u64>,
    allow_cold_fallback: bool,
) -> anyhow::Result<RestoreOutcome> {
    let Some(expected_gen) = planned_live_gen else {
        return Ok(RestoreOutcome {
            restored_live: false,
            fallback_reason: Some("cold_fallback_requested"),
        });
    };
    let log = runtime
        .runtime_log_since(
            placement,
            staged_pod_name,
            snapshot_records::READ_WINDOW,
            snapshot_records::READ_LIMIT_BYTES,
        )
        .await
        .context("read staged pod runtime log to verify live checkpoint restore")?;
    let parsed = snapshot_records::read(&log);
    match parsed.last_any_restore_outcome() {
        Some(SnapshotRecord::Restored(record)) if record.restore_generation == expected_gen => {
            Ok(RestoreOutcome {
                restored_live: true,
                fallback_reason: None,
            })
        }
        Some(SnapshotRecord::Fallback(record)) => {
            if !allow_cold_fallback {
                return Err(TerminalRestoreFailure {
                    code: "live_restore_fallback_refused",
                    message: format!(
                        "live VM restore fell back to cold boot ({}) and allow_cold_fallback is false",
                        record.reason
                    ),
                }
                .into());
            }
            Ok(RestoreOutcome {
                restored_live: false,
                fallback_reason: Some(leak_known_reason(&record.reason)),
            })
        }
        Some(SnapshotRecord::Restored(record)) => {
            if !allow_cold_fallback {
                return Err(TerminalRestoreFailure {
                    code: "live_restore_unconfirmed",
                    message: format!(
                        "host reported restore_generation {} instead of expected {expected_gen}",
                        record.restore_generation
                    ),
                }
                .into());
            }
            Ok(RestoreOutcome {
                restored_live: false,
                fallback_reason: Some("generation_mismatch"),
            })
        }
        None | Some(_) => {
            if !allow_cold_fallback {
                return Err(TerminalRestoreFailure {
                    code: "live_restore_unconfirmed",
                    message: "staged pod did not emit a host-confirmed vm-snapshot-record restore confirmation"
                        .to_owned(),
                }
                .into());
            }
            Ok(RestoreOutcome {
                restored_live: false,
                fallback_reason: Some("live_restore_unconfirmed"),
            })
        }
    }
}

fn leak_known_reason(reason: &str) -> &'static str {
    match reason {
        "generation-consumed" => "generation_consumed",
        "generation-mismatch" => "generation_mismatch",
        "vmm-digest-mismatch" => "vmm_digest_mismatch",
        "runtime-image-digest-mismatch" => "runtime_image_digest_mismatch",
        "image-disk-mismatch" => "image_disk_mismatch",
        "vm-config-mismatch" => "vm_config_mismatch",
        "damaged-memory-file" => "damaged_memory_file",
        "restore-failed" => "restore_failed",
        "rebind-failed" => "rebind_failed",
        _ => "cold_boot_fallback",
    }
}

#[allow(clippy::too_many_arguments)]
async fn commit_restore(
    pool: &PgPool,
    authority: &ActivityAuthority,
    op: &ActiveRestoreOperation,
    checkpoint_name: &str,
    staged_pod_name: &str,
    pod_ip: Option<&str>,
    staged_pvc_name: Option<&str>,
    outcome: RestoreOutcome,
) -> anyhow::Result<()> {
    let mut guard = authority
        .begin_external_mutation(RESTORE_MUTATION_STATES)
        .await?;
    sqlx::query(
        "UPDATE sandbox_environment_backend
            SET pod_name = $2,
                pod_ip = COALESCE($3, pod_ip),
                workspace_pvc_name = COALESCE($4, workspace_pvc_name)
          WHERE environment_id = $1",
    )
    .bind(&op.environment_id)
    .bind(staged_pod_name)
    .bind(pod_ip)
    .bind(staged_pvc_name)
    .execute(&mut **guard.transaction())
    .await?;
    sqlx::query(
        "UPDATE environments
            SET state = 'running',
                desired_state = 'started',
                state_changed_at = now(),
                started_at = now(),
                suspended_at = NULL,
                hibernated_at = NULL,
                hibernate_reason = NULL,
                hibernate_record = NULL,
                hibernate_fallback_reason = NULL,
                error_reason = NULL
          WHERE id = $1 AND state = 'restoring'",
    )
    .bind(&op.environment_id)
    .execute(&mut **guard.transaction())
    .await?;
    sqlx::query(
        "UPDATE environment_restore_operations
            SET state = 'succeeded',
                restored_live = $2,
                fallback_reason = $3,
                staged_pvc_name = COALESCE($4, staged_pvc_name),
                completed_at = now(),
                updated_at = now()
          WHERE id = $1",
    )
    .bind(&op.id)
    .bind(outcome.restored_live)
    .bind(outcome.fallback_reason)
    .bind(staged_pvc_name)
    .execute(&mut **guard.transaction())
    .await?;
    guard.commit().await?;

    record_restore_audit(pool, op, checkpoint_name, outcome.restored_live).await;
    Ok(())
}

async fn record_restore_audit(
    pool: &PgPool,
    op: &ActiveRestoreOperation,
    checkpoint_name: &str,
    restored_live: bool,
) {
    let result = async {
        let mut conn = pool.acquire().await?;
        let email: Option<String> = sqlx::query_scalar("SELECT email FROM users WHERE id = $1")
            .bind(&op.requested_by)
            .fetch_optional(&mut *conn)
            .await?;
        let org_role: Option<String> =
            sqlx::query_scalar("SELECT role FROM org_members WHERE org_id = $1 AND user_id = $2")
                .bind(&op.org_id)
                .bind(&op.requested_by)
                .fetch_optional(&mut *conn)
                .await?;
        let actor = Actor::User {
            id: op.requested_by.clone(),
            email: email.unwrap_or_default(),
            role: org_role
                .as_deref()
                .and_then(Role::from_org_role)
                .unwrap_or(Role::Member),
        };
        let event = Event::once(
            op.org_id.clone(),
            &op.environment_id,
            actor,
            time::OffsetDateTime::now_utc(),
            What::Lifecycle(Lifecycle::Restored {
                checkpoint: checkpoint_name.to_owned(),
                restored_live: Some(restored_live),
            }),
        );
        audit::record(&mut conn, &event).await
    }
    .await;
    if let Err(error) = result {
        tracing::warn!(
            environment_id = %op.environment_id,
            operation_id = %op.id,
            %error,
            "checkpoint restore: recording ACTION_RESTORED audit failed"
        );
    }
}

async fn cleanup_old_incarnation(
    pool: &PgPool,
    runtime: &dyn RuntimeDriver,
    placement: &Placement,
    environment_id: &str,
    previous: &PreviousBackendSnapshot,
) {
    if previous.claim_name.trim().is_empty() && previous.pod_name.trim().is_empty() {
        return;
    }
    if let Err(error) = runtime
        .delete_incarnation(
            placement,
            &previous.claim_name,
            &previous.pod_name,
            previous.workspace_pvc_name.as_deref(),
            DELETED_TIMEOUT,
        )
        .await
    {
        tracing::warn!(
            environment_id,
            previous_claim = %previous.claim_name,
            error = %error,
            "checkpoint restore: best-effort cleanup of previous incarnation failed"
        );
    }
    if crate::sandbox::direct_pool::is_direct_claim_name(&previous.claim_name) {
        direct::cleanup_direct_slot_row(pool, environment_id).await;
    }
}

/// Zero-data-loss rollback on any pre-commit failure: deletes ONLY the staged
/// `sandbox-<env_id>-r<gen>` incarnation, restores `sandbox_environment_backend`
/// verbatim from `previous_backend`, marks the restore op `failed` (which also
/// clears any parked CA via trigger), and restores the Sandbox's prior state.
pub(super) async fn rollback_environment_restore(
    ctx: &WorkerContext,
    environment_id: &str,
    authority: &ActivityAuthority,
    code: &str,
    message: &str,
) -> anyhow::Result<()> {
    rollback_environment_restore_with(
        &ctx.pool,
        &ctx.sandbox_cfg,
        ctx.runtime.as_deref(),
        environment_id,
        authority,
        code,
        message,
    )
    .await
}

pub(super) async fn rollback_environment_restore_with(
    pool: &PgPool,
    sandbox_cfg: &super::create::SandboxWorkerCfg,
    runtime: Option<&dyn RuntimeDriver>,
    environment_id: &str,
    authority: &ActivityAuthority,
    code: &str,
    message: &str,
) -> anyhow::Result<()> {
    let Some(op) = load_active_restore(pool, environment_id).await? else {
        return Ok(());
    };
    let previous = parse_previous_backend(pool, &op).await.ok();
    let placement = previous
        .as_ref()
        .map(|p| Placement::new(&p.namespace))
        .unwrap_or_else(|| Placement::new(&sandbox_cfg.sandbox_namespace));

    let stopped_old_pod = op.state != "pending";
    // Derive the staged claim name when rollback runs after Step 2 even if the
    // worker crashed before persisting `staged_claim_name`.
    let staged_claim = op.staged_claim_name.clone().or_else(|| {
        stopped_old_pod.then(|| restore_claim_name(environment_id, op.operation_generation))
    });

    if let (Some(runtime), Some(staged_claim)) = (runtime, staged_claim.as_deref()) {
        if let Err(error) = runtime
            .delete_incarnation(
                &placement,
                staged_claim,
                staged_claim,
                op.staged_pvc_name.as_deref(),
                DELETED_TIMEOUT,
            )
            .await
        {
            tracing::warn!(
                environment_id,
                staged_claim,
                error = %error,
                "checkpoint restore rollback: failed to delete staged incarnation"
            );
        }
        // Best-effort release of any workspace binding written for the staged Pod.
        let _ = release_workspace_binding(runtime, authority, RESTORE_MUTATION_STATES).await;
    }

    // If the restore failed BEFORE stopping the old Pod (Step 1 preflight), the
    // old Pod is still running, bound, and reachable, so preserve its exact
    // prior state. Once Step 2 has stopped the old Pod and removed its binding
    // and access stack, settle cleanly to `stopped` with the untouched old PVC
    // and claim pointers intact rather than advertising `running` without a
    // bound Pod or access stack.
    let (target_state, target_desired) = if !stopped_old_pod && op.previous_state == "running" {
        ("running", "started")
    } else {
        ("stopped", "stopped")
    };

    let mut guard = authority
        .begin_external_mutation(RESTORE_MUTATION_STATES)
        .await?;
    if let Some(prev) = previous.as_ref() {
        let (pod_uid, pod_ip, clear_bound) = if stopped_old_pod {
            (None, None, true)
        } else {
            (prev.pod_uid.as_deref(), prev.pod_ip.as_deref(), false)
        };
        sqlx::query(
            "UPDATE sandbox_environment_backend
                SET namespace = $2,
                    sandbox_claim_name = $3,
                    sandbox_claim_uid = $4,
                    pod_name = $5,
                    pod_uid = $6,
                    pod_ip = $7,
                    bound_at = CASE WHEN $8 THEN NULL ELSE bound_at END,
                    workspace_pvc_name = $9,
                    workspace_pvc_uid = $10
              WHERE environment_id = $1",
        )
        .bind(environment_id)
        .bind(&prev.namespace)
        .bind(&prev.claim_name)
        .bind(&prev.claim_uid)
        .bind(&prev.pod_name)
        .bind(pod_uid)
        .bind(pod_ip)
        .bind(clear_bound)
        .bind(&prev.workspace_pvc_name)
        .bind(&prev.workspace_pvc_uid)
        .execute(&mut **guard.transaction())
        .await?;
    }
    sqlx::query(
        "UPDATE environment_restore_operations
            SET state = 'failed',
                error_code = $2,
                error_message = $3,
                completed_at = now(),
                updated_at = now()
          WHERE id = $1",
    )
    .bind(&op.id)
    .bind(code)
    .bind(message)
    .execute(&mut **guard.transaction())
    .await?;
    sqlx::query(
        "UPDATE environments
            SET state = $2,
                desired_state = $3,
                state_changed_at = now()
          WHERE id = $1 AND state = 'restoring'",
    )
    .bind(environment_id)
    .bind(target_state)
    .bind(target_desired)
    .execute(&mut **guard.transaction())
    .await?;
    guard.commit().await?;
    Ok(())
}
