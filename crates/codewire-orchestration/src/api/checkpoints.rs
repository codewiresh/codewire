//! Hosted per-Sandbox VM checkpoints (#6819): the shared logic behind
//! `CheckpointService`.
//!
//! A checkpoint is a live save point (memory + disk) belonging to one
//! `standard` Sandbox and private to its creator. Capture and deletion run in
//! Temporal workflows; this module validates, fences concurrency, records the
//! durable row, and starts the workflow.

use std::sync::atomic::{AtomicBool, Ordering};

use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use codewire_server_core::auth::AuthUser;
use codewire_server_core::credit_enforcement::CreditEnforcement;
use codewire_server_core::org_deletion::{
    OrganizationRuntimeMutationError, run_environment_runtime_mutation,
    run_organization_runtime_mutation,
};
use codewire_server_core::{AppError, AppResult, rate_limit};
use sqlx::{FromRow, PgPool};

use super::ApiState;
use super::environments::{
    EnvSummary, check_credit_in, check_not_suspended_in, coded, fetch_env_summary,
    require_environment_access, require_org_member, take_user_rate_limit,
};
use super::snapshots::{MAX_CAPTURING_PER_ORG, count_org_capturing_in, valid_snapshot_name};
use crate::sandbox::template::RUNTIME_PROFILE_STANDARD;

/// Maximum non-deleting checkpoints retained on a single Sandbox (#6819).
pub(crate) const MAX_CHECKPOINTS_PER_ENVIRONMENT: i64 = 10;

const COLUMNS: &str = "id, org_id, environment_id, name, state, failure_code, size_bytes, \
                       live_checkpoint_record, created_at, updated_at";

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
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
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
    let inserted = sqlx::query_as::<_, CheckpointRow>(&format!(
        "INSERT INTO environment_checkpoints (org_id, environment_id, created_by, name)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (environment_id, name) DO NOTHING
         RETURNING {COLUMNS}"
    ))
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
    if env.runtime_profile != RUNTIME_PROFILE_STANDARD {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "checkpoints_unavailable",
            "only standard environments support checkpoints",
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
    if state.sandbox_cfg.volume_snapshot_class.is_empty() {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "checkpoints_unavailable",
            "this deployment does not offer hosted checkpoints",
        ));
    }
    if !valid_snapshot_name(name) {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_checkpoint_name",
            "a checkpoint name starts with a letter or digit and holds at most 128 letters, \
             digits, dots, underscores and hyphens",
        ));
    }
    take_user_rate_limit(
        &state.pool,
        &rate_limit::SNAPSHOT_CREATE,
        &user.user_id,
        "checkpoint creates",
    )
    .await?;
    let env = fetch_env_summary(&state.pool, org_id, environment_id).await?;
    check_checkpoint_source(&env)?;
    check_source_interception(&state.pool, environment_id).await?;

    let dispatch_ambiguous = AtomicBool::new(false);
    let owned_state = state.clone();
    let owned_user = user.clone();
    let owned_org_id = org_id.to_owned();
    let owned_environment_id = environment_id.to_owned();
    let owned_name = name.to_owned();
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
            if owned_state
                .temporal_trigger
                .trigger_checkpoint_capture(&row.id)
                .await
                .is_err()
            {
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
    Ok(sqlx::query_as::<_, CheckpointRow>(&format!(
        "SELECT {COLUMNS} FROM environment_checkpoints
          WHERE org_id = $1 AND environment_id = $2 AND created_by = $3
          ORDER BY created_at DESC, id"
    ))
    .bind(org_id)
    .bind(environment_id)
    .bind(user_id)
    .fetch_all(pool)
    .await?)
}

pub(crate) async fn creators_checkpoint(
    pool: &PgPool,
    user_id: &str,
    org_id: &str,
    environment_id: &str,
    checkpoint_id: &str,
) -> AppResult<CheckpointRow> {
    sqlx::query_as::<_, CheckpointRow>(&format!(
        "SELECT {COLUMNS} FROM environment_checkpoints
          WHERE id = $1 AND environment_id = $2 AND org_id = $3 AND created_by = $4"
    ))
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
    let row = sqlx::query_as::<_, CheckpointRow>(&format!(
        "UPDATE environment_checkpoints SET state = 'deleting', updated_at = now()
          WHERE id = $1
          RETURNING {COLUMNS}"
    ))
    .bind(checkpoint_id)
    .fetch_one(&mut *tx)
    .await?;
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

    let dispatch_ambiguous = AtomicBool::new(false);
    let owned_state = state.clone();
    let owned_user_id = user.user_id.clone();
    let owned_org_id = org_id.to_owned();
    let owned_environment_id = environment_id.to_owned();
    let owned_checkpoint_id = checkpoint_id.to_owned();
    run_organization_runtime_mutation(&state.pool, org_id, async move {
        let result: AppResult<CheckpointRow> = async {
            let row = mark_deleting(
                &owned_state.pool,
                &owned_user_id,
                &owned_org_id,
                &owned_environment_id,
                &owned_checkpoint_id,
            )
            .await?;
            if owned_state
                .temporal_trigger
                .trigger_checkpoint_delete(&row.id)
                .await
                .is_err()
            {
                dispatch_ambiguous.store(true, Ordering::Release);
                return Err(coded(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    "failed to start the checkpoint's deletion",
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
