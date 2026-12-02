//! An environment's labels: their limits, and the one change of them after
//! create (SPEC.md, "Environments", #5804). Codewire stores and returns them
//! and never reads them to decide anything.

use std::borrow::Cow;
use std::collections::BTreeMap;

use axum::http::StatusCode;
use codewire_server_core::auth::AuthUser;
use codewire_server_core::org_deletion::run_organization_database_mutation;
use codewire_server_core::{AppError, AppResult, ValidationIssue};

use super::ApiState;
use super::environments::{coded, require_environment_access, require_org_member};

/// An environment's labels, in key order.
pub type Labels = BTreeMap<String, String>;

pub(crate) const MAX_LABELS: usize = 64;
pub(crate) const MAX_KEY_CHARS: usize = 63;
pub(crate) const MAX_VALUE_CHARS: usize = 256;

/// Why a set of labels, or a change to them, is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LabelError {
    #[error("an environment has at most {MAX_LABELS} labels; this would leave {0}")]
    TooMany(usize),
    #[error("label key {0:?} is not 1 to {MAX_KEY_CHARS} characters long")]
    KeyLength(String),
    #[error("label key {0:?} must start with a letter or a digit")]
    KeyStart(String),
    #[error("label key {0:?} holds {1:?}; a key holds only letters, digits, '-', '_', '.' and '/'")]
    KeyCharacter(String, char),
    #[error("label {0:?} has a value longer than {MAX_VALUE_CHARS} characters")]
    ValueLength(String),
    #[error("label {0:?} has a control character in its value")]
    ValueControl(String),
    #[error("label {0:?} is both set and removed")]
    SetAndRemoved(String),
    #[error("a replace can't also remove labels")]
    ReplaceWithRemove,
}

impl From<LabelError> for AppError {
    fn from(error: LabelError) -> Self {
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
}

/// Checks a whole set of labels against the limits: what a create names, or
/// what an update would leave.
pub fn validate_labels(labels: &Labels) -> Result<(), LabelError> {
    if labels.len() > MAX_LABELS {
        return Err(LabelError::TooMany(labels.len()));
    }
    for (key, value) in labels {
        validate_key(key)?;
        if value.chars().count() > MAX_VALUE_CHARS {
            return Err(LabelError::ValueLength(key.clone()));
        }
        if value.chars().any(char::is_control) {
            return Err(LabelError::ValueControl(key.clone()));
        }
    }
    Ok(())
}

fn validate_key(key: &str) -> Result<(), LabelError> {
    if key.is_empty() || key.chars().count() > MAX_KEY_CHARS {
        return Err(LabelError::KeyLength(key.to_owned()));
    }
    if !key.starts_with(|first: char| first.is_ascii_alphanumeric()) {
        return Err(LabelError::KeyStart(key.to_owned()));
    }
    match key
        .chars()
        .find(|c| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/')))
    {
        Some(c) => Err(LabelError::KeyCharacter(key.to_owned(), c)),
        None => Ok(()),
    }
}

/// One `UpdateEnvironmentLabels` request: keys to set and keys to remove, or
/// with `replace`, the whole new set.
#[derive(Debug, Clone, Default)]
pub struct LabelChange {
    pub set: Labels,
    pub remove: Vec<String>,
    pub replace: bool,
}

impl LabelChange {
    /// Refuses a change that contradicts itself, before anything is read.
    pub fn check(&self) -> Result<(), LabelError> {
        if self.replace && !self.remove.is_empty() {
            return Err(LabelError::ReplaceWithRemove);
        }
        match self.remove.iter().find(|key| self.set.contains_key(*key)) {
            Some(key) => Err(LabelError::SetAndRemoved(key.clone())),
            None => Ok(()),
        }
    }

    /// The labels this change leaves on an environment that has `current`.
    pub fn apply(&self, current: Labels) -> Labels {
        let mut labels = if self.replace { Labels::new() } else { current };
        for key in &self.remove {
            labels.remove(key);
        }
        labels.extend(self.set.clone());
        labels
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
    change.check()?;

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
        validate_labels(&labels)?;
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
