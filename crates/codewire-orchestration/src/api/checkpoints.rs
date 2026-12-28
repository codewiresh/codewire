//! Hosted per-Sandbox VM checkpoints (#6819): the shared logic behind
//! `CheckpointService`.
//!
//! A checkpoint is a live save point (memory + disk) belonging to one
//! `standard` Sandbox and private to its creator. Capture and deletion run in
//! Temporal workflows; this module validates, fences concurrency, records the
//! durable row, and starts the workflow.

use std::sync::atomic::{AtomicBool, Ordering};

use axum::http::StatusCode;
use codewire_server_core::auth::AuthUser;
use codewire_server_core::credit_enforcement::CreditEnforcement;
use codewire_server_core::org_deletion::{
    OrganizationRuntimeMutationError, run_environment_runtime_mutation,
    run_organization_runtime_mutation,
};
use codewire_server_core::{AppError, AppResult, rate_limit};
use sqlx::{FromRow, PgPool};
use time::OffsetDateTime;

use super::ApiState;
use super::environments::{
    EnvSummary, check_credit_in, check_not_suspended_in, coded, fetch_env_summary,
    require_environment_access, require_org_member, take_org_user_rate_limit, take_user_rate_limit,
};
use super::snapshots::{MAX_CAPTURING_PER_ORG, count_org_capturing_in, valid_snapshot_name};
use crate::sandbox::template::{
    RUNTIME_PROFILE_METAL_V2, RUNTIME_PROFILE_STANDARD, StandardRuntime,
};
use crate::worker::restore::PreviousBackendSnapshot;
use codewire_orchestration_core::snapshot_records::{
    LiveCheckpointMetadata, LiveRestoreTarget, plan_checkpoint_live_restore,
};

/// Maximum non-deleting checkpoints retained on a single Sandbox (#6819).
pub(crate) const MAX_CHECKPOINTS_PER_ENVIRONMENT: i64 = 10;

const COLUMNS: &str = "id, org_id, environment_id, name, state, failure_code, size_bytes, \
                       live_checkpoint_record, created_at, updated_at";
const RESTORE_COLUMNS: &str = "id, org_id, environment_id, checkpoint_id, state, previous_state, \
                               allow_cold_fallback, restored_live, fallback_reason, error_code, \
                               error_message, created_at, updated_at, completed_at";

#[derive(Clone, Debug, FromRow)]
pub struct CheckpointRestoreOperationRow {
    pub id: String,
    pub org_id: String,
    pub environment_id: String,
    pub checkpoint_id: String,
    pub state: String,
    pub previous_state: String,
    pub allow_cold_fallback: bool,
    pub restored_live: Option<bool>,
    pub fallback_reason: Option<String>,
    pub error_code: Option<String>,
    pub error_message: Option<String>,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
    pub completed_at: Option<OffsetDateTime>,
}

#[derive(Debug, FromRow)]
struct RestoreTargetEnv {
    state: String,
    deletion_requested: bool,
    isolation_tier: String,
    runtime_profile: String,
    cpu_millicores: i32,
    memory_mb: i32,
    disk_gb: i32,
    image: String,
    region: String,
    cell_id: String,
}

#[derive(Debug, FromRow)]
struct RestoreBackendSnapshotRow {
    namespace: String,
    sandbox_claim_name: String,
    sandbox_claim_uid: String,
    pod_name: String,
    pod_uid: Option<String>,
    pod_ip: Option<String>,
    workspace_pvc_name: Option<String>,
    workspace_pvc_uid: Option<String>,
    setup_complete: bool,
    setup_failed: bool,
    setup_owner_present: bool,
}

#[derive(Debug, FromRow)]
struct RestoreCheckpointRow {
    state: String,
    live_checkpoint_record: Option<serde_json::Value>,
    region: String,
    cell_id: String,
}

#[derive(Clone, Debug, FromRow)]
pub struct CheckpointRow {
    pub id: String,
    pub org_id: String,
    pub environment_id: String,
    pub name: String,
    pub state: String,
    pub failure_code: Option<String>,
    pub size_bytes: Option<i64>,
    pub live_checkpoint_record: Option<serde_json::Value>,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

fn not_found() -> AppError {
    coded(
        StatusCode::NOT_FOUND,
        "checkpoint_not_found",
        "checkpoint not found",
    )
}

/// Insert a capturing checkpoint row under the organization capture lock,
/// enforcing the shared org capture cap, per-Sandbox cap, active-restore fence,
/// and per-Sandbox unique name.
pub(crate) async fn insert_checkpoint(
    pool: &PgPool,
    credit_enforcement: CreditEnforcement,
    user_id: &str,
    org_id: &str,
    environment_id: &str,
    name: &str,
) -> AppResult<CheckpointRow> {
    // Share the organization advisory lock with `api::snapshots::insert_snapshot`
    // so snapshots, checkpoints, and live forks respect one combined org capture
    // concurrency limit.
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('hosted_snapshots:' || $1, 0))")
        .bind(org_id)
        .execute(&mut *tx)
        .await?;
    check_not_suspended_in(&mut tx, org_id).await?;
    if credit_enforcement.is_on() {
        check_credit_in(&mut tx, org_id).await?;
    }
    let restoring: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM environment_restore_operations
              WHERE environment_id = $1
                AND state IN ('pending', 'stopping', 'staging', 'restoring')
         )",
    )
    .bind(environment_id)
    .fetch_one(&mut *tx)
    .await?;
    if restoring {
        return Err(coded(
            StatusCode::CONFLICT,
            "restore_in_progress",
            "a checkpoint restore is already in progress for this environment",
        ));
    }
    let capturing = count_org_capturing_in(&mut tx, org_id).await?;
    if capturing >= MAX_CAPTURING_PER_ORG {
        return Err(coded(
            StatusCode::TOO_MANY_REQUESTS,
            "too_many_captures",
            "this organization has too many captures in progress; try again shortly",
        ));
    }
    let held: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM environment_checkpoints
          WHERE environment_id = $1 AND state <> 'deleting'",
    )
    .bind(environment_id)
    .fetch_one(&mut *tx)
    .await?;
    if held >= MAX_CHECKPOINTS_PER_ENVIRONMENT {
        return Err(coded(
            StatusCode::CONFLICT,
            "checkpoint_limit_reached",
            "this environment holds the most checkpoints it can; remove one first",
        ));
    }
    let inserted = sqlx::query_as::<_, CheckpointRow>(sqlx::AssertSqlSafe(format!(
        "INSERT INTO environment_checkpoints
             (org_id, environment_id, created_by, name, region, cell_id)
         VALUES ($1, $2, $3, $4,
                 COALESCE((SELECT region FROM environments WHERE id = $2), 'eu'),
                 COALESCE((SELECT cell_id FROM environments WHERE id = $2), 'eu-1'))
         ON CONFLICT (environment_id, name) DO NOTHING
         RETURNING {COLUMNS}"
    )))
    .bind(org_id)
    .bind(environment_id)
    .bind(user_id)
    .bind(name)
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    inserted.ok_or_else(|| {
        coded(
            StatusCode::CONFLICT,
            "checkpoint_name_taken",
            "this environment already has a checkpoint with this name",
        )
    })
}

async fn require_environment_creator(
    pool: &PgPool,
    user_id: &str,
    org_id: &str,
    environment_id: &str,
) -> AppResult<()> {
    let creator: Option<Option<String>> =
        sqlx::query_scalar("SELECT created_by FROM environments WHERE id = $1 AND org_id = $2")
            .bind(environment_id)
            .bind(org_id)
            .fetch_optional(pool)
            .await?;
    if creator.flatten().as_deref() == Some(user_id) {
        return Ok(());
    }
    Err(coded(
        StatusCode::FORBIDDEN,
        "access_denied",
        "only the environment's creator can checkpoint it",
    ))
}

/// Checkpoints always capture live VM memory + disk (#6819), so only running
/// (active or VM-paused) `standard` Sandboxes are eligible. Stopped Sandboxes
/// are directed to snapshots instead.
pub(crate) fn check_checkpoint_source(env: &EnvSummary) -> AppResult<()> {
    if env.isolation_tier == "confidential" {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "checkpoints_unavailable",
            "confidential environments do not support checkpoints",
        ));
    }
    if !matches!(
        env.runtime_profile.as_str(),
        RUNTIME_PROFILE_STANDARD | RUNTIME_PROFILE_METAL_V2
    ) {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "checkpoints_unavailable",
            "only standard and metal-v2 environments support checkpoints",
        ));
    }
    if env.state == "stopped" {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_state",
            "stopped sandboxes do not support checkpoints; create a snapshot instead",
        ));
    }
    if env.state != "running" {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_state",
            "environment must be running to checkpoint it",
        ));
    }
    Ok(())
}

/// Fail fast when the source Sandbox's live bound Pod does not run with
/// credential interception enabled (`interception = true`). The worker
/// re-verifies this under the row lock before capturing.
async fn check_source_interception(pool: &PgPool, environment_id: &str) -> AppResult<()> {
    let interception: Option<Option<bool>> = sqlx::query_scalar(
        "SELECT w.interception
           FROM sandbox_workspace_bindings w
           JOIN sandbox_environment_backend b
             ON b.environment_id = w.environment_id
            AND b.pod_uid = w.pod_uid
          WHERE w.environment_id = $1
            AND w.released_at IS NULL
            AND b.bound_at IS NOT NULL",
    )
    .bind(environment_id)
    .fetch_optional(pool)
    .await?;
    if matches!(interception, Some(Some(true))) {
        return Ok(());
    }
    Err(coded(
        StatusCode::BAD_REQUEST,
        "checkpoints_unavailable",
        "this sandbox cannot capture a live VM checkpoint",
    ))
}

pub(crate) fn check_checkpoint_storage_configured(
    volume_snapshot_class: &str,
    runtime_profile: &str,
) -> AppResult<()> {
    if volume_snapshot_class.is_empty() && runtime_profile != RUNTIME_PROFILE_METAL_V2 {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "checkpoints_unavailable",
            "this deployment does not offer hosted checkpoints",
        ));
    }
    Ok(())
}

#[tracing::instrument(
    level = "debug",
    name = "create_checkpoint",
    skip_all,
    fields(environment_id = %environment_id, checkpoint_id = tracing::field::Empty)
)]
pub async fn create_checkpoint_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    environment_id: &str,
    name: &str,
) -> AppResult<CheckpointRow> {
    require_org_member(&state.pool, user, org_id).await?;
    require_environment_access(
        &state.pool,
        user,
        environment_id,
        org_id,
        "owner",
        "only the environment's creator can checkpoint it",
    )
    .await?;
    require_environment_creator(&state.pool, &user.user_id, org_id, environment_id).await?;
    let env = fetch_env_summary(&state.pool, org_id, environment_id).await?;
    check_checkpoint_storage_configured(
        &state.sandbox_cfg.volume_snapshot_class,
        &env.runtime_profile,
    )?;
    if !valid_snapshot_name(name) {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_checkpoint_name",
            "a checkpoint name starts with a letter or digit and holds at most 128 letters, \
             digits, dots, underscores and hyphens",
        ));
    }
    take_org_user_rate_limit(
        &state.pool,
        org_id,
        &rate_limit::SNAPSHOT_CREATE,
        &user.user_id,
        "checkpoint creates",
    )
    .await?;
    check_checkpoint_source(&env)?;
    check_source_interception(&state.pool, environment_id).await?;

    let dispatch_ambiguous = AtomicBool::new(false);
    let owned_state = state.clone();
    let owned_user = user.clone();
    let owned_org_id = org_id.to_owned();
    let owned_environment_id = environment_id.to_owned();
    let owned_name = name.to_owned();
    let owned_runtime_profile = env.runtime_profile.clone();
    let owned_isolation_tier = env.isolation_tier.clone();
    run_environment_runtime_mutation(&state.pool, org_id, environment_id, async move {
        let result: AppResult<CheckpointRow> = async {
            let row = insert_checkpoint(
                &owned_state.pool,
                owned_state.credit_enforcement,
                &owned_user.user_id,
                &owned_org_id,
                &owned_environment_id,
                &owned_name,
            )
            .await?;
            tracing::Span::current().record("checkpoint_id", row.id.as_str());
            if let Some(wctx) = owned_state.inline_worker.as_deref()
                && Box::pin(
                    crate::worker::metal_inline_ops::capture_local_checkpoint_core(
                        wctx,
                        &owned_org_id,
                        &owned_runtime_profile,
                        &owned_isolation_tier,
                        &row.id,
                        crate::worker::metal_inline_ops::INLINE_CAPTURE_TIMEOUT,
                    ),
                )
                .await
                    == crate::worker::metal_inline_ops::InlineCaptureOutcome::Completed
            {
                return creators_checkpoint(
                    &owned_state.pool,
                    &owned_user.user_id,
                    &owned_org_id,
                    &owned_environment_id,
                    &row.id,
                )
                .await
                .or(Ok(row));
            }
            let job_req = crate::worker::jobs::EnqueueJobRequest::new(
                crate::worker::jobs::JobKind::CheckpointCapture,
                &row.id,
            )
            .with_environment_id(&owned_environment_id);
            if let Err(err) =
                crate::worker::jobs::store::enqueue_job(&owned_state.pool, &job_req).await
            {
                tracing::error!(
                    checkpoint_id = %row.id,
                    error = %err,
                    "failed to enqueue orchestration_jobs checkpoint_capture"
                );
                dispatch_ambiguous.store(true, Ordering::Release);
                return Err(coded(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    "failed to start the checkpoint",
                ));
            }
            Ok(row)
        }
        .await;
        match result {
            Ok(row) => Ok(row),
            Err(error) if dispatch_ambiguous.load(Ordering::Acquire) => {
                Err(OrganizationRuntimeMutationError::ambiguous(error))
            }
            Err(error) => Err(error.into()),
        }
    })
    .await
}

pub(crate) async fn creators_checkpoints(
    pool: &PgPool,
    user_id: &str,
    org_id: &str,
    environment_id: &str,
) -> AppResult<Vec<CheckpointRow>> {
    Ok(
        sqlx::query_as::<_, CheckpointRow>(sqlx::AssertSqlSafe(format!(
            "SELECT {COLUMNS} FROM environment_checkpoints
          WHERE org_id = $1 AND environment_id = $2 AND created_by = $3
          ORDER BY created_at DESC, id"
        )))
        .bind(org_id)
        .bind(environment_id)
        .bind(user_id)
        .fetch_all(pool)
        .await?,
    )
}

pub(crate) async fn creators_checkpoint(
    pool: &PgPool,
    user_id: &str,
    org_id: &str,
    environment_id: &str,
    checkpoint_id: &str,
) -> AppResult<CheckpointRow> {
    sqlx::query_as::<_, CheckpointRow>(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} FROM environment_checkpoints
          WHERE id = $1 AND environment_id = $2 AND org_id = $3 AND created_by = $4"
    )))
    .bind(checkpoint_id)
    .bind(environment_id)
    .bind(org_id)
    .bind(user_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(not_found)
}

/// Mark a settled checkpoint for deletion, refusing when an in-place restore
/// operation is actively using it.
pub(crate) async fn mark_deleting(
    pool: &PgPool,
    user_id: &str,
    org_id: &str,
    environment_id: &str,
    checkpoint_id: &str,
) -> AppResult<CheckpointRow> {
    let mut tx = pool.begin().await?;
    sqlx::query_scalar::<_, String>(
        "SELECT id FROM environment_checkpoints
          WHERE id = $1 AND environment_id = $2 AND org_id = $3 AND created_by = $4
            AND state IN ('ready', 'failed', 'deleting')
          FOR UPDATE",
    )
    .bind(checkpoint_id)
    .bind(environment_id)
    .bind(org_id)
    .bind(user_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(not_found)?;
    let in_use: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM environment_restore_operations
              WHERE checkpoint_id = $1
                AND state IN ('pending', 'stopping', 'staging', 'restoring')
         )",
    )
    .bind(checkpoint_id)
    .fetch_one(&mut *tx)
    .await?;
    if in_use {
        return Err(coded(
            StatusCode::CONFLICT,
            "checkpoint_in_use",
            "a restore is using this checkpoint; try again when it has finished",
        ));
    }
    let row = sqlx::query_as::<_, CheckpointRow>(sqlx::AssertSqlSafe(format!(
        "UPDATE environment_checkpoints SET state = 'deleting', updated_at = now()
          WHERE id = $1
          RETURNING {COLUMNS}"
    )))
    .bind(checkpoint_id)
    .fetch_one(&mut *tx)
    .await?;
    let job_req = crate::worker::jobs::EnqueueJobRequest::new(
        crate::worker::jobs::JobKind::CheckpointDelete,
        &row.id,
    )
    .with_environment_id(&row.environment_id);
    crate::worker::jobs::store::enqueue_job_in_tx(&mut tx, &job_req).await?;
    tx.commit().await?;
    Ok(row)
}

pub async fn list_checkpoints_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    environment_id: &str,
) -> AppResult<Vec<CheckpointRow>> {
    require_org_member(&state.pool, user, org_id).await?;
    creators_checkpoints(&state.pool, &user.user_id, org_id, environment_id).await
}

pub async fn get_checkpoint_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    environment_id: &str,
    checkpoint_id: &str,
) -> AppResult<CheckpointRow> {
    require_org_member(&state.pool, user, org_id).await?;
    creators_checkpoint(
        &state.pool,
        &user.user_id,
        org_id,
        environment_id,
        checkpoint_id,
    )
    .await
}

#[tracing::instrument(
    level = "debug",
    name = "delete_checkpoint",
    skip_all,
    fields(environment_id = %environment_id, checkpoint_id = %checkpoint_id)
)]
pub async fn delete_checkpoint_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    environment_id: &str,
    checkpoint_id: &str,
) -> AppResult<CheckpointRow> {
    let current = get_checkpoint_core(state, user, org_id, environment_id, checkpoint_id).await?;
    if current.state == "capturing" {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_state",
            "this checkpoint is still being captured",
        ));
    }

    let owned_state = state.clone();
    let owned_user_id = user.user_id.clone();
    let owned_org_id = org_id.to_owned();
    let owned_environment_id = environment_id.to_owned();
    let owned_checkpoint_id = checkpoint_id.to_owned();
    run_organization_runtime_mutation(&state.pool, org_id, async move {
        mark_deleting(
            &owned_state.pool,
            &owned_user_id,
            &owned_org_id,
            &owned_environment_id,
            &owned_checkpoint_id,
        )
        .await
        .map_err(Into::into)
    })
    .await
}

fn restore_op_not_found() -> AppError {
    coded(
        StatusCode::NOT_FOUND,
        "restore_operation_not_found",
        "checkpoint restore operation not found",
    )
}

async fn load_and_check_restore_target_in(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    org_id: &str,
    environment_id: &str,
) -> AppResult<(RestoreTargetEnv, Option<RestoreBackendSnapshotRow>)> {
    let env: RestoreTargetEnv = sqlx::query_as(
        "SELECT e.state,
                e.deletion_requested_at IS NOT NULL AS deletion_requested,
                e.isolation_tier,
                e.runtime_profile,
                e.cpu_millicores,
                e.memory_mb,
                e.disk_gb,
                e.region,
                e.cell_id,
                COALESCE(
                    NULLIF(btrim(stc.image_ref), ''),
                    NULLIF(btrim(e.project_spec->>'image'), ''),
                    NULLIF(btrim(p.project_spec->>'image'), ''),
                    ''
                ) AS image
           FROM environments e
           LEFT JOIN sandbox_template_config stc ON stc.preset_id = e.preset_id
           LEFT JOIN environment_presets p ON p.id = e.preset_id
          WHERE e.id = $1 AND e.org_id = $2
          FOR UPDATE OF e",
    )
    .bind(environment_id)
    .bind(org_id)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or_else(|| {
        coded(
            StatusCode::NOT_FOUND,
            "environment_not_found",
            "environment not found",
        )
    })?;

    if env.isolation_tier == "confidential" {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "checkpoints_unavailable",
            "confidential environments do not support checkpoints",
        ));
    }
    if !matches!(
        env.runtime_profile.as_str(),
        RUNTIME_PROFILE_STANDARD | RUNTIME_PROFILE_METAL_V2
    ) {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "checkpoints_unavailable",
            "only standard and metal-v2 environments support checkpoints",
        ));
    }
    if env.deletion_requested {
        return Err(coded(
            StatusCode::CONFLICT,
            "invalid_state",
            "environment is being deleted",
        ));
    }
    if !matches!(env.state.as_str(), "running" | "stopped") {
        return Err(coded(
            StatusCode::CONFLICT,
            "invalid_state",
            "environment must be running or stopped to restore a checkpoint",
        ));
    }

    let backend: Option<RestoreBackendSnapshotRow> = sqlx::query_as(
        "SELECT namespace,
                sandbox_claim_name,
                sandbox_claim_uid,
                pod_name,
                pod_uid,
                pod_ip,
                workspace_pvc_name,
                workspace_pvc_uid,
                setup_complete,
                COALESCE(btrim(setup_error), '') <> '' AS setup_failed,
                setup_owner_status IS NOT NULL AS setup_owner_present
           FROM sandbox_environment_backend
          WHERE environment_id = $1
          FOR UPDATE",
    )
    .bind(environment_id)
    .fetch_optional(&mut **tx)
    .await?;

    if env.state == "running"
        && backend
            .as_ref()
            .is_some_and(|b| b.setup_owner_present || (!b.setup_complete && !b.setup_failed))
    {
        return Err(coded(
            StatusCode::CONFLICT,
            "invalid_state",
            "environment setup is still in progress; try again when it finishes",
        ));
    }

    let active_restore: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM environment_restore_operations
              WHERE environment_id = $1
                AND state IN ('pending', 'stopping', 'staging', 'restoring')
         )",
    )
    .bind(environment_id)
    .fetch_one(&mut **tx)
    .await?;
    if active_restore {
        return Err(coded(
            StatusCode::CONFLICT,
            "restore_in_progress",
            "a checkpoint restore is already in progress for this environment",
        ));
    }

    let capturing: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM environment_checkpoints
              WHERE environment_id = $1 AND state = 'capturing'
         ) OR EXISTS (
             SELECT 1 FROM environment_fork_captures
              WHERE source_environment_id = $1 AND state = 'capturing'
         )",
    )
    .bind(environment_id)
    .fetch_one(&mut **tx)
    .await?;
    if capturing {
        return Err(coded(
            StatusCode::CONFLICT,
            "checkpoint_in_progress",
            "a capture is already in progress for this environment",
        ));
    }

    Ok((env, backend))
}

/// Admit an in-place checkpoint restore in a single transaction, validating
/// state, setup lease, disk sizing, and live compatibility before mutating
/// `environments.state` to `'restoring'` (#6819).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn admit_checkpoint_restore(
    pool: &PgPool,
    credit_enforcement: CreditEnforcement,
    standard_runtime: Option<&StandardRuntime>,
    user_id: &str,
    org_id: &str,
    environment_id: &str,
    checkpoint_id: &str,
    confirm_discard_state: bool,
    allow_cold_fallback: bool,
) -> AppResult<CheckpointRestoreOperationRow> {
    if !confirm_discard_state {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "confirmation_required",
            "restoring a checkpoint discards current sandbox state; confirm to proceed",
        ));
    }

    let mut tx = pool.begin().await?;
    check_not_suspended_in(&mut tx, org_id).await?;
    if credit_enforcement.is_on() {
        check_credit_in(&mut tx, org_id).await?;
    }

    let (env, backend) = load_and_check_restore_target_in(&mut tx, org_id, environment_id).await?;

    let checkpoint: RestoreCheckpointRow = sqlx::query_as(
        "SELECT state, live_checkpoint_record, region, cell_id
           FROM environment_checkpoints
          WHERE id = $1 AND environment_id = $2 AND org_id = $3 AND created_by = $4
          FOR SHARE",
    )
    .bind(checkpoint_id)
    .bind(environment_id)
    .bind(org_id)
    .bind(user_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(not_found)?;

    if checkpoint.state != "ready" {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "checkpoint_not_ready",
            "checkpoint is not ready to restore",
        ));
    }
    if checkpoint.region != env.region || checkpoint.cell_id != env.cell_id {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "cross_region_not_supported",
            "cannot restore a checkpoint from a different region or cell",
        ));
    }

    if let Some(meta) = checkpoint
        .live_checkpoint_record
        .as_ref()
        .and_then(LiveCheckpointMetadata::from_metadata_json)
        && i64::from(env.disk_gb) < i64::from(meta.disk_gib)
    {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "checkpoint_disk_too_small",
            "the sandbox disk is smaller than the checkpoint disk",
        ));
    }

    let target = LiveRestoreTarget {
        runtime_profile: &env.runtime_profile,
        isolation_tier: &env.isolation_tier,
        image: &env.image,
        cpu_millicores: i64::from(env.cpu_millicores),
        memory_mib: i64::from(env.memory_mb),
        disk_gib: i64::from(env.disk_gb),
    };
    if let Err(reason) = plan_checkpoint_live_restore(
        &target,
        standard_runtime,
        checkpoint.live_checkpoint_record.as_ref(),
    ) && !allow_cold_fallback
    {
        return Err(AppError::Coded {
            status: StatusCode::CONFLICT,
            code: "checkpoint_not_live_restorable",
            detail: format!(
                "checkpoint cannot be restored live ({}); set allow_cold_fallback to restore disk via cold boot",
                reason.as_str()
            )
            .into(),
        });
    }

    let previous_backend = backend
        .as_ref()
        .map(|row| {
            serde_json::to_value(PreviousBackendSnapshot {
                namespace: row.namespace.clone(),
                claim_name: row.sandbox_claim_name.clone(),
                claim_uid: row.sandbox_claim_uid.clone(),
                pod_name: row.pod_name.clone(),
                pod_uid: row.pod_uid.clone(),
                pod_ip: row.pod_ip.clone(),
                workspace_pvc_name: row.workspace_pvc_name.clone(),
                workspace_pvc_uid: row.workspace_pvc_uid.clone(),
            })
        })
        .transpose()
        .map_err(|error| {
            AppError::Internal(anyhow::anyhow!("serialize previous_backend: {error}"))
        })?;

    // Keep `environments.environment_operation_generation` owned strictly by
    // `ActivityAuthority` (`environment_operation_generation_claims`) so the
    // running `EnvironmentWorkflow` (or inline-create takeover) retains
    // authority to execute the restore. Use a monotonic per-environment
    // incarnation counter for `environment_restore_operations.operation_generation`
    // so each staged claim (`sandbox-<env_id>-r<n>`) is unique and positive.
    let restore_incarnation: i64 = sqlx::query_scalar(
        "SELECT COALESCE(MAX(operation_generation), 0) + 1
           FROM environment_restore_operations
          WHERE environment_id = $1",
    )
    .bind(environment_id)
    .fetch_one(&mut *tx)
    .await?;
    sqlx::query(
        "UPDATE environments
            SET state = 'restoring',
                desired_state = 'started',
                state_changed_at = NOW()
          WHERE id = $1",
    )
    .bind(environment_id)
    .execute(&mut *tx)
    .await?;

    let operation =
        sqlx::query_as::<_, CheckpointRestoreOperationRow>(sqlx::AssertSqlSafe(format!(
            "INSERT INTO environment_restore_operations
             (environment_id, org_id, checkpoint_id, requested_by, state, previous_state,
              allow_cold_fallback, operation_generation, previous_backend)
         VALUES ($1, $2, $3, $4, 'pending', $5, $6, $7, $8)
         RETURNING {RESTORE_COLUMNS}"
        )))
        .bind(environment_id)
        .bind(org_id)
        .bind(checkpoint_id)
        .bind(user_id)
        .bind(&env.state)
        .bind(allow_cold_fallback)
        .bind(restore_incarnation)
        .bind(previous_backend)
        .fetch_one(&mut *tx)
        .await?;

    tx.commit().await?;
    Ok(operation)
}

#[tracing::instrument(
    level = "debug",
    name = "restore_checkpoint",
    skip_all,
    fields(environment_id = %environment_id, checkpoint_id = %checkpoint_id, operation_id = tracing::field::Empty)
)]
pub async fn restore_checkpoint_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    environment_id: &str,
    checkpoint_id: &str,
    confirm_discard_state: bool,
    allow_cold_fallback: bool,
) -> AppResult<CheckpointRestoreOperationRow> {
    require_org_member(&state.pool, user, org_id).await?;
    require_environment_access(
        &state.pool,
        user,
        environment_id,
        org_id,
        "owner",
        "only the environment's creator can restore a checkpoint",
    )
    .await?;
    require_environment_creator(&state.pool, &user.user_id, org_id, environment_id).await?;
    let env = fetch_env_summary(&state.pool, org_id, environment_id).await?;
    check_checkpoint_storage_configured(
        &state.sandbox_cfg.volume_snapshot_class,
        &env.runtime_profile,
    )?;
    take_user_rate_limit(
        &state.pool,
        &rate_limit::ENVIRONMENT_RESTORE,
        &user.user_id,
        "checkpoint restores",
    )
    .await?;

    let dispatch_ambiguous = AtomicBool::new(false);
    let owned_state = state.clone();
    let owned_user_id = user.user_id.clone();
    let owned_org_id = org_id.to_owned();
    let owned_environment_id = environment_id.to_owned();
    let owned_checkpoint_id = checkpoint_id.to_owned();
    let owned_runtime_profile = env.runtime_profile.clone();
    let owned_isolation_tier = env.isolation_tier.clone();
    run_environment_runtime_mutation(&state.pool, org_id, environment_id, async move {
        let result: AppResult<CheckpointRestoreOperationRow> = async {
            let op = admit_checkpoint_restore(
                &owned_state.pool,
                owned_state.credit_enforcement,
                owned_state.sandbox_cfg.standard_runtime.as_ref(),
                &owned_user_id,
                &owned_org_id,
                &owned_environment_id,
                &owned_checkpoint_id,
                confirm_discard_state,
                allow_cold_fallback,
            )
            .await?;
            tracing::Span::current().record("operation_id", op.id.as_str());
            if let Some(wctx) = owned_state.inline_worker.as_deref()
                && Box::pin(
                    crate::worker::metal_inline_ops::restore_local_metal_checkpoint_core(
                        wctx,
                        &owned_org_id,
                        &owned_runtime_profile,
                        &owned_isolation_tier,
                        &owned_environment_id,
                        crate::worker::metal_inline_ops::INLINE_CHECKPOINT_RESTORE_TIMEOUT,
                    ),
                )
                .await
                    == crate::worker::metal_inline_ops::InlineRestoreOutcome::Completed
            {
                return creators_restore_operation(
                    &owned_state.pool,
                    &owned_user_id,
                    &owned_org_id,
                    &owned_environment_id,
                    &op.id,
                )
                .await
                .or(Ok(op));
            }
            if owned_runtime_profile == RUNTIME_PROFILE_METAL_V2
                && owned_isolation_tier != "confidential"
            {
                let job_req = crate::worker::jobs::EnqueueJobRequest::new(
                    crate::worker::jobs::JobKind::CheckpointRestore,
                    &owned_environment_id,
                )
                .with_environment_id(&owned_environment_id);
                if let Err(err) =
                    crate::worker::jobs::store::enqueue_job(&owned_state.pool, &job_req).await
                {
                    tracing::error!(
                        environment_id = %owned_environment_id,
                        error = %err,
                        "failed to enqueue orchestration_jobs checkpoint_restore"
                    );
                    dispatch_ambiguous.store(true, Ordering::Release);
                    return Err(coded(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "internal_error",
                        "failed to start the checkpoint restore",
                    ));
                }
                return Ok(op);
            }
            if super::environments::trigger_environment(
                &owned_state,
                &owned_environment_id,
                "restore",
            )
            .await
            .is_err()
            {
                dispatch_ambiguous.store(true, Ordering::Release);
                return Err(coded(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    "failed to start the checkpoint restore",
                ));
            }
            Ok(op)
        }
        .await;
        match result {
            Ok(op) => Ok(op),
            Err(error) if dispatch_ambiguous.load(Ordering::Acquire) => {
                Err(OrganizationRuntimeMutationError::ambiguous(error))
            }
            Err(error) => Err(error.into()),
        }
    })
    .await
}

pub(crate) async fn creators_restore_operation(
    pool: &PgPool,
    user_id: &str,
    org_id: &str,
    environment_id: &str,
    operation_id: &str,
) -> AppResult<CheckpointRestoreOperationRow> {
    sqlx::query_as::<_, CheckpointRestoreOperationRow>(sqlx::AssertSqlSafe(format!(
        "SELECT {RESTORE_COLUMNS} FROM environment_restore_operations
          WHERE id = $1 AND environment_id = $2 AND org_id = $3 AND requested_by = $4"
    )))
    .bind(operation_id)
    .bind(environment_id)
    .bind(org_id)
    .bind(user_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(restore_op_not_found)
}

pub async fn get_checkpoint_restore_operation_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    environment_id: &str,
    operation_id: &str,
) -> AppResult<CheckpointRestoreOperationRow> {
    require_org_member(&state.pool, user, org_id).await?;
    creators_restore_operation(
        &state.pool,
        &user.user_id,
        org_id,
        environment_id,
        operation_id,
    )
    .await
}

#[cfg(test)]
mod tests;
