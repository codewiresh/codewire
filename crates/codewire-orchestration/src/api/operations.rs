//! Customer-facing orchestration operation inspection and idempotent recovery
//! over `public.orchestration_jobs` (#9012).

use axum::http::StatusCode;
use codewire_server_core::auth::AuthUser;
use codewire_server_core::org::user_org_role;
use codewire_server_core::org_deletion::run_environment_runtime_mutation;
use codewire_server_core::{AppError, AppResult};
use sqlx::PgPool;

use crate::api::ApiState;
use crate::api::environments::{
    admission_quota, coded, require_environment_access, require_org_member,
};
use crate::worker::jobs::JobKind;
use crate::worker::jobs::operations::{
    CancelOperationOutcome, OperationView, OrgOperationRow, ResumeOperationAdmission,
    ResumeOperationOutcome, cancel_operation, get_org_operation, list_org_operations,
    resume_operation,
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

fn operation_not_found() -> AppError {
    coded(
        StatusCode::NOT_FOUND,
        "operation_not_found",
        "operation not found",
    )
}

/// Private capture, restore, and fork operations carry creator-only artifacts
/// and metadata; non-creators (including shared environment operators and org
/// admins) must not inspect, list, resume, or cancel them.
const fn is_private_operation_kind(kind: JobKind) -> bool {
    matches!(
        kind,
        JobKind::SnapshotCapture
            | JobKind::SnapshotDelete
            | JobKind::CheckpointCapture
            | JobKind::CheckpointDelete
            | JobKind::CheckpointRestore
            | JobKind::ForkCapture
            | JobKind::ForkDelete
    )
}

async fn operation_private_owner(
    pool: &PgPool,
    org_id: &str,
    kind: JobKind,
    subject_id: &str,
) -> AppResult<Option<String>> {
    let owner: Option<String> = match kind {
        JobKind::SnapshotCapture | JobKind::SnapshotDelete => {
            sqlx::query_scalar(
                "SELECT created_by FROM public.hosted_snapshots WHERE id = $1 AND org_id = $2",
            )
            .bind(subject_id)
            .bind(org_id)
            .fetch_optional(pool)
            .await?
        }
        JobKind::CheckpointCapture | JobKind::CheckpointDelete => {
            sqlx::query_scalar(
                "SELECT created_by FROM public.environment_checkpoints WHERE id = $1 AND org_id = $2",
            )
            .bind(subject_id)
            .bind(org_id)
            .fetch_optional(pool)
            .await?
        }
        JobKind::CheckpointRestore => {
            sqlx::query_scalar(
                "SELECT requested_by FROM public.environment_restore_operations WHERE id = $1 AND org_id = $2",
            )
            .bind(subject_id)
            .bind(org_id)
            .fetch_optional(pool)
            .await?
        }
        JobKind::ForkCapture | JobKind::ForkDelete => {
            sqlx::query_scalar(
                "SELECT created_by FROM public.environment_fork_captures WHERE id = $1 AND org_id = $2",
            )
            .bind(subject_id)
            .bind(org_id)
            .fetch_optional(pool)
            .await?
        }
        _ => None,
    };
    Ok(owner)
}

async fn can_view_operation(
    pool: &PgPool,
    user: &AuthUser,
    org_id: &str,
    row: &OrgOperationRow,
) -> AppResult<bool> {
    if let Some(env_id) = row.environment_id.as_deref()
        && require_environment_access(pool, user, env_id, org_id, "viewer", "access denied")
            .await
            .is_err()
    {
        return Ok(false);
    }
    if let Some(kind) = JobKind::parse(&row.kind)
        && is_private_operation_kind(kind)
    {
        let owner = operation_private_owner(pool, org_id, kind, &row.subject_id).await?;
        return Ok(owner.as_deref() == Some(user.user_id.as_str()));
    }
    Ok(true)
}

const fn required_mutation_role(kind: Option<JobKind>) -> Option<&'static str> {
    match kind {
        Some(JobKind::DestroyGc | JobKind::R2Hibernate) => Some("owner"),
        Some(
            JobKind::ColdOciPull
            | JobKind::SevSnpBoot
            | JobKind::R2UffdWake
            | JobKind::EnvironmentResize
            | JobKind::RetrySetup
            | JobKind::RestartSources,
        ) => Some("operator"),
        _ => None,
    }
}

async fn authorize_operation_mutation(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    row: &OrgOperationRow,
) -> AppResult<()> {
    let kind = JobKind::parse(&row.kind);

    // Hide operations on environments the caller cannot see (and private
    // captures owned by another user) behind a uniform 404.
    if let Some(env_id) = row.environment_id.as_deref()
        && require_environment_access(&state.pool, user, env_id, org_id, "viewer", "access denied")
            .await
            .is_err()
    {
        return Err(operation_not_found());
    }
    if let Some(kind) = kind
        && is_private_operation_kind(kind)
    {
        let owner = operation_private_owner(&state.pool, org_id, kind, &row.subject_id).await?;
        if owner.as_deref() != Some(user.user_id.as_str()) {
            return Err(operation_not_found());
        }
        return Ok(());
    }

    let Some(required_role) = required_mutation_role(kind) else {
        return Err(coded(
            StatusCode::FORBIDDEN,
            "access_denied",
            "access denied",
        ));
    };

    if let Some(env_id) = row.environment_id.as_deref() {
        require_environment_access(
            &state.pool,
            user,
            env_id,
            org_id,
            required_role,
            "access denied",
        )
        .await?;
        let isolation_tier: Option<String> = sqlx::query_scalar(
            "SELECT isolation_tier FROM public.environments WHERE id = $1 AND org_id = $2",
        )
        .bind(env_id)
        .bind(org_id)
        .fetch_optional(&state.pool)
        .await?;
        if matches!(kind, Some(JobKind::SevSnpBoot))
            || isolation_tier.as_deref() == Some("confidential")
        {
            crate::confidential_storage::require_confidential_access(
                &state.pool,
                state.confidential_storage_flags,
                user,
                org_id,
                "confidential",
            )
            .await?;
        }
    } else if matches!(kind, Some(JobKind::SevSnpBoot)) {
        crate::confidential_storage::require_confidential_access(
            &state.pool,
            state.confidential_storage_flags,
            user,
            org_id,
            "confidential",
        )
        .await?;
    }

    Ok(())
}

/// Fetch one organization-scoped operation, verifying environment viewer access
/// and creator-only access for private captures/restores.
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
        return Err(operation_not_found());
    };
    if !can_view_operation(&state.pool, user, org_id, &row).await? {
        return Err(operation_not_found());
    }
    Ok(OperationView::from_org_row(row))
}

/// List recent organization-scoped operations, optionally filtered by an
/// environment ID or name. Only operations the caller is authorized to view
/// are returned; private environment names that the caller cannot view return
/// a uniform `404 environment_not_found`.
pub async fn list_operations_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    environment_filter: Option<&str>,
    limit: i64,
) -> AppResult<Vec<OperationView>> {
    let Some(role) = user_org_role(&state.pool, user, org_id).await? else {
        return Err(coded(
            StatusCode::NOT_FOUND,
            "org_not_found",
            "organization not found",
        ));
    };
    let is_org_admin = matches!(role.as_str(), "owner" | "admin");
    let resolved_env_id = match environment_filter.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => {
            let env_id: Option<String> = if is_org_admin {
                sqlx::query_scalar(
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
            } else {
                sqlx::query_scalar(
                    "SELECT e.id
                       FROM public.environments e
                      WHERE e.org_id = $1
                        AND (e.id = $2 OR e.name = $2)
                        AND (
                            e.visibility = 'organization'
                            OR e.created_by = $3
                            OR EXISTS (
                                SELECT 1
                                  FROM public.environment_access a
                                 WHERE a.environment_id = e.id
                                   AND a.user_id = $3
                            )
                        )
                      ORDER BY CASE WHEN e.id = $2 THEN 0 ELSE 1 END
                      LIMIT 1",
                )
                .bind(org_id)
                .bind(raw)
                .bind(&user.user_id)
                .fetch_optional(&state.pool)
                .await
            }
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
        if can_view_operation(&state.pool, user, org_id, &row).await? {
            visible.push(OperationView::from_org_row(row));
        }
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
        return Err(operation_not_found());
    };
    authorize_operation_mutation(state, user, org_id, &existing).await?;

    let quota = admission_quota(&state.pool, org_id).await?;
    let admission = ResumeOperationAdmission {
        credit_enforcement: state.credit_enforcement,
        quota,
    };
    let pool = state.pool.clone();
    let owned_org_id = org_id.to_owned();
    let owned_op_id = trimmed.to_owned();
    let outcome = if let Some(env_id) = existing.environment_id.as_deref() {
        run_environment_runtime_mutation(&state.pool, org_id, env_id, async move {
            resume_operation(&pool, &owned_org_id, &owned_op_id, admission)
                .await
                .map_err(Into::into)
        })
        .await?
    } else {
        resume_operation(&pool, &owned_org_id, &owned_op_id, admission).await?
    };

    match outcome {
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
        ResumeOperationOutcome::NotFound => Err(operation_not_found()),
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
        return Err(operation_not_found());
    };
    authorize_operation_mutation(state, user, org_id, &existing).await?;

    let pool = state.pool.clone();
    let owned_org_id = org_id.to_owned();
    let owned_op_id = trimmed.to_owned();
    let outcome = if let Some(env_id) = existing.environment_id.as_deref() {
        run_environment_runtime_mutation(&state.pool, org_id, env_id, async move {
            cancel_operation(&pool, &owned_org_id, &owned_op_id)
                .await
                .map_err(|err| {
                    tracing::error!(
                        error = %err,
                        operation_id = %owned_op_id,
                        "cancel_operation_core failed"
                    );
                    AppError::InternalMsg("failed to cancel operation".into()).into()
                })
        })
        .await?
    } else {
        cancel_operation(&pool, &owned_org_id, &owned_op_id)
            .await
            .map_err(|err| {
                tracing::error!(error = %err, operation_id = trimmed, "cancel_operation_core failed");
                AppError::InternalMsg("failed to cancel operation".into())
            })?
    };

    match outcome {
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
        CancelOperationOutcome::NotFound => Err(operation_not_found()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_operation_kinds_and_mutation_roles_fail_closed() {
        for kind in [
            JobKind::SnapshotCapture,
            JobKind::SnapshotDelete,
            JobKind::CheckpointCapture,
            JobKind::CheckpointDelete,
            JobKind::CheckpointRestore,
            JobKind::ForkCapture,
            JobKind::ForkDelete,
        ] {
            assert!(
                is_private_operation_kind(kind),
                "{kind:?} must be creator-only private"
            );
        }
        assert!(!is_private_operation_kind(JobKind::ColdOciPull));
        assert!(!is_private_operation_kind(JobKind::R2UffdWake));
        assert!(!is_private_operation_kind(JobKind::DestroyGc));

        assert_eq!(
            required_mutation_role(Some(JobKind::DestroyGc)),
            Some("owner")
        );
        assert_eq!(
            required_mutation_role(Some(JobKind::R2Hibernate)),
            Some("owner")
        );
        assert_eq!(
            required_mutation_role(Some(JobKind::ColdOciPull)),
            Some("operator")
        );
        assert_eq!(
            required_mutation_role(Some(JobKind::SevSnpBoot)),
            Some("operator")
        );
        for internal in [
            Some(JobKind::LiveMigration),
            Some(JobKind::NodeDrain),
            Some(JobKind::OrganizationDeletion),
            Some(JobKind::AccountDeletion),
            Some(JobKind::OrgBillingTeardown),
            None,
        ] {
            assert_eq!(
                required_mutation_role(internal),
                None,
                "{internal:?} must not be customer-mutable"
            );
        }
    }
}
