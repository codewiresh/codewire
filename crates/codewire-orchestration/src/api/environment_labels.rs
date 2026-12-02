//! An environment's labels in the database: the one change of them after
//! create, and how a refusal is reported (SPEC.md, "Environments", #5804).
//! Their limits are `codewire_project::labels`, shared with local VMs.

use std::borrow::Cow;

use axum::http::StatusCode;
use codewire_server_core::auth::AuthUser;
use codewire_server_core::org_deletion::run_organization_database_mutation;
use codewire_server_core::{AppError, AppResult, ValidationIssue};

use super::ApiState;
use super::environments::{coded, require_environment_access, require_org_member};

pub use codewire_project::labels::{LabelChange, LabelError, Labels, validate_labels};

/// A label refusal as the API reports it: a field violation naming the label
/// and the limit, on `remove` when the change contradicts itself.
pub(crate) fn label_refusal(error: LabelError) -> AppError {
    let path = match error {
        LabelError::SetAndRemoved(_) | LabelError::ReplaceWithRemove => "/remove",
        _ => "/labels",
    };
    AppError::Validation {
        errors: vec![ValidationIssue {
            path: Cow::Borrowed(path),
            message: Cow::Owned(error.to_string()),
        }],
    }
}

/// Applies `change` to the environment's labels and returns the result. The
/// row is locked from the read to the write, so two changes of different keys
/// both survive; a result over a limit changes nothing.
pub(crate) async fn update_environment_labels_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    env_id: &str,
    change: LabelChange,
) -> AppResult<Labels> {
    require_org_member(&state.pool, user, org_id).await?;
    require_environment_access(
        &state.pool,
        user,
        env_id,
        org_id,
        "owner",
        "only environment owners can change labels",
    )
    .await?;
    change.check().map_err(label_refusal)?;

    run_organization_database_mutation(&state.pool, org_id, async {
        let mut transaction = state.pool.begin().await?;
        let current: Option<sqlx::types::Json<Labels>> = sqlx::query_scalar(
            "SELECT labels FROM environments \
             WHERE id = $1 AND org_id = $2 AND state NOT IN ('destroyed', 'destroying') \
             FOR UPDATE",
        )
        .bind(env_id)
        .bind(org_id)
        .fetch_optional(&mut *transaction)
        .await?;
        let Some(sqlx::types::Json(current)) = current else {
            return Err(coded(
                StatusCode::BAD_REQUEST,
                "invalid_state",
                "environment is already destroyed or not found",
            ));
        };
        let labels = change.apply(current);
        validate_labels(&labels).map_err(label_refusal)?;
        sqlx::query("UPDATE environments SET labels = $1 WHERE id = $2")
            .bind(sqlx::types::Json(&labels))
            .bind(env_id)
            .execute(&mut *transaction)
            .await?;
        transaction.commit().await?;
        Ok(labels)
    })
    .await
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod database_tests;
