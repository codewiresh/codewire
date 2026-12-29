//! Customer-facing orchestration operation inspection and idempotent recovery
//! over `public.orchestration_jobs` (#9012).

use axum::http::StatusCode;
use codewire_server_core::auth::AuthUser;
use codewire_server_core::{AppError, AppResult};

use crate::api::ApiState;
use crate::api::environments::{coded, require_environment_access, require_org_member};
use crate::worker::jobs::operations::{
    CancelOperationOutcome, OperationView, ResumeOperationOutcome, cancel_operation,
    get_org_operation, list_org_operations, resume_operation,
};

/// Result of [`resume_operation_core`].
#[derive(Debug, Clone)]
pub struct ResumeOperationResult {
    pub operation: OperationView,
    pub already_active: bool,
}

/// Result of [`cancel_operation_core`].
#[derive(Debug, Clone)]
pub struct CancelOperationResult {
    pub operation: OperationView,
    pub already_cancelled: bool,
}

/// Fetch one organization-scoped operation, verifying environment viewer access.
pub async fn get_operation_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    operation_id: &str,
) -> AppResult<OperationView> {
    require_org_member(&state.pool, user, org_id).await?;
    let trimmed = operation_id.trim();
    if trimmed.is_empty() {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_operation_id",
            "operation_id is required",
        ));
    }
    let Some(row) = get_org_operation(&state.pool, org_id, trimmed)
        .await
        .map_err(|err| {
            tracing::error!(error = %err, operation_id = trimmed, "get_operation_core failed");
            AppError::InternalMsg("failed to load operation".into())
        })?
    else {
        return Err(coded(
            StatusCode::NOT_FOUND,
            "operation_not_found",
            "operation not found",
        ));
    };
    if let Some(env_id) = row.environment_id.as_deref() {
        require_environment_access(&state.pool, user, env_id, org_id, "viewer", "access denied")
            .await?;
    }
    Ok(OperationView::from_org_row(row))
}

/// List recent organization-scoped operations, optionally filtered by an
/// environment ID or name. Only environments the caller can view are returned.
pub async fn list_operations_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    environment_filter: Option<&str>,
    limit: i64,
) -> AppResult<Vec<OperationView>> {
    require_org_member(&state.pool, user, org_id).await?;
    let resolved_env_id = match environment_filter.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => {
            let env_id: Option<String> = sqlx::query_scalar(
                "SELECT id
                   FROM public.environments
                  WHERE org_id = $1
                    AND (id = $2 OR name = $2)
                  ORDER BY CASE WHEN id = $2 THEN 0 ELSE 1 END
                  LIMIT 1",
            )
            .bind(org_id)
            .bind(raw)
            .fetch_optional(&state.pool)
            .await
            .map_err(|err| {
                tracing::error!(error = %err, filter = raw, "list_operations_core env lookup failed");
                AppError::InternalMsg("failed to resolve environment".into())
            })?;
            let Some(env_id) = env_id else {
                return Err(coded(
                    StatusCode::NOT_FOUND,
                    "environment_not_found",
                    "environment not found",
                ));
            };
            require_environment_access(
                &state.pool,
                user,
                &env_id,
                org_id,
                "viewer",
                "access denied",
            )
            .await?;
            Some(env_id)
        }
        None => None,
    };

    let rows = list_org_operations(&state.pool, org_id, resolved_env_id.as_deref(), limit)
        .await
        .map_err(|err| {
            tracing::error!(error = %err, org_id, "list_operations_core failed");
            AppError::InternalMsg("failed to list operations".into())
        })?;

    let mut visible = Vec::with_capacity(rows.len());
    for row in rows {
        if let Some(env_id) = row.environment_id.as_deref()
            && require_environment_access(
                &state.pool,
                user,
                env_id,
                org_id,
                "viewer",
                "access denied",
            )
            .await
            .is_err()
        {
            continue;
        }
        visible.push(OperationView::from_org_row(row));
    }
    Ok(visible)
}

/// Idempotently resume a failed or cancelled operation in place (#9012).
pub async fn resume_operation_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    operation_id: &str,
) -> AppResult<ResumeOperationResult> {
    require_org_member(&state.pool, user, org_id).await?;
    let trimmed = operation_id.trim();
    if trimmed.is_empty() {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_operation_id",
            "operation_id is required",
        ));
    }
    let Some(existing) = get_org_operation(&state.pool, org_id, trimmed)
        .await
        .map_err(|err| {
            tracing::error!(error = %err, operation_id = trimmed, "resume_operation_core lookup failed");
            AppError::InternalMsg("failed to load operation".into())
        })?
    else {
        return Err(coded(
            StatusCode::NOT_FOUND,
            "operation_not_found",
            "operation not found",
        ));
    };
    if let Some(env_id) = existing.environment_id.as_deref() {
        require_environment_access(
            &state.pool,
            user,
            env_id,
            org_id,
            "operator",
            "access denied",
        )
        .await?;
    }

    match resume_operation(&state.pool, org_id, trimmed)
        .await
        .map_err(|err| {
            tracing::error!(error = %err, operation_id = trimmed, "resume_operation_core failed");
            AppError::InternalMsg("failed to resume operation".into())
        })? {
        ResumeOperationOutcome::Resumed(row) => Ok(ResumeOperationResult {
            operation: OperationView::from_org_row(row),
            already_active: false,
        }),
        ResumeOperationOutcome::AlreadyActive(row) => Ok(ResumeOperationResult {
            operation: OperationView::from_org_row(row),
            already_active: true,
        }),
        ResumeOperationOutcome::AlreadyCompleted(_) => Err(coded(
            StatusCode::PRECONDITION_FAILED,
            "operation_already_completed",
            "operation has already completed",
        )),
        ResumeOperationOutcome::NotResumable(kind) => Err(AppError::Coded {
            status: StatusCode::PRECONDITION_FAILED,
            code: "operation_not_resumable",
            detail: format!("operation kind '{kind}' cannot be resumed").into(),
        }),
        ResumeOperationOutcome::NotFound => Err(coded(
            StatusCode::NOT_FOUND,
            "operation_not_found",
            "operation not found",
        )),
    }
}

/// Safely cancel an in-flight or failed operation without mutating or deleting
/// the workspace disk (#9012).
pub async fn cancel_operation_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    operation_id: &str,
) -> AppResult<CancelOperationResult> {
    require_org_member(&state.pool, user, org_id).await?;
    let trimmed = operation_id.trim();
    if trimmed.is_empty() {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_operation_id",
            "operation_id is required",
        ));
    }
    let Some(existing) = get_org_operation(&state.pool, org_id, trimmed)
        .await
        .map_err(|err| {
            tracing::error!(error = %err, operation_id = trimmed, "cancel_operation_core lookup failed");
            AppError::InternalMsg("failed to load operation".into())
        })?
    else {
        return Err(coded(
            StatusCode::NOT_FOUND,
            "operation_not_found",
            "operation not found",
        ));
    };
    if let Some(env_id) = existing.environment_id.as_deref() {
        require_environment_access(
            &state.pool,
            user,
            env_id,
            org_id,
            "operator",
            "access denied",
        )
        .await?;
    }

    match cancel_operation(&state.pool, org_id, trimmed)
        .await
        .map_err(|err| {
            tracing::error!(error = %err, operation_id = trimmed, "cancel_operation_core failed");
            AppError::InternalMsg("failed to cancel operation".into())
        })? {
        CancelOperationOutcome::Cancelled(row) => Ok(CancelOperationResult {
            operation: OperationView::from_org_row(row),
            already_cancelled: false,
        }),
        CancelOperationOutcome::AlreadyCancelled(row) => Ok(CancelOperationResult {
            operation: OperationView::from_org_row(row),
            already_cancelled: true,
        }),
        CancelOperationOutcome::AlreadyCompleted(_) => Err(coded(
            StatusCode::PRECONDITION_FAILED,
            "operation_already_completed",
            "operation has already completed",
        )),
        CancelOperationOutcome::NotFound => Err(coded(
            StatusCode::NOT_FOUND,
            "operation_not_found",
            "operation not found",
        )),
    }
}
