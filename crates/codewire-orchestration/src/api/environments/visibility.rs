//! Sandbox visibility (`private` vs `organization`) authorization and updates
//! (`SPEC.md` "Sandbox visibility"; `docs/journeys/sandbox-settings.md`
//! `sandbox-visibility`).

use std::borrow::Cow;

use axum::http::StatusCode;
use buffa::EnumValue;
use codewire_proto::codewire::v1 as proto;
use codewire_server_core::auth::AuthUser;
use codewire_server_core::org::user_org_role;
use codewire_server_core::org_deletion::run_organization_database_mutation;
use codewire_server_core::{AppError, AppResult, ValidationIssue};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;

use super::{ApiState, coded, log_audit_event, require_environment_access, require_org_member};

/// Who in the Sandbox's organization can implicitly see and use it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnvironmentVisibility {
    #[default]
    Private,
    Organization,
}

impl EnvironmentVisibility {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Private => "private",
            Self::Organization => "organization",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "private" => Some(Self::Private),
            "organization" => Some(Self::Organization),
            _ => None,
        }
    }

    /// Parses visibility on `CreateEnvironmentRequest`, where unspecified
    /// defaults to `private`.
    pub fn from_create_proto(value: EnumValue<proto::EnvironmentVisibility>) -> AppResult<Self> {
        match value.as_known() {
            Some(proto::EnvironmentVisibility::Unspecified)
            | Some(proto::EnvironmentVisibility::Private) => Ok(Self::Private),
            Some(proto::EnvironmentVisibility::Organization) => Ok(Self::Organization),
            None => Err(invalid_visibility_error()),
        }
    }

    /// Parses visibility on `SetEnvironmentVisibilityRequest`, where an
    /// explicit choice is required.
    pub fn from_set_proto(value: EnumValue<proto::EnvironmentVisibility>) -> AppResult<Self> {
        match value.as_known() {
            Some(proto::EnvironmentVisibility::Private) => Ok(Self::Private),
            Some(proto::EnvironmentVisibility::Organization) => Ok(Self::Organization),
            Some(proto::EnvironmentVisibility::Unspecified) | None => {
                Err(invalid_visibility_error())
            }
        }
    }

    pub const fn to_proto(self) -> proto::EnvironmentVisibility {
        match self {
            Self::Private => proto::EnvironmentVisibility::Private,
            Self::Organization => proto::EnvironmentVisibility::Organization,
        }
    }
}

fn invalid_visibility_error() -> AppError {
    AppError::Validation {
        errors: vec![ValidationIssue {
            path: Cow::Borrowed("/visibility"),
            message: Cow::Borrowed("must be private or organization"),
        }],
    }
}

#[derive(Debug, sqlx::FromRow)]
pub(super) struct EnvironmentAccessRow {
    pub(super) org_id: String,
    pub(super) created_by: Option<String>,
    pub(super) visibility: String,
}

pub(super) fn permission_level(permission: &str) -> u8 {
    match permission {
        "viewer" => 1,
        "operator" => 2,
        "owner" => 3,
        _ => 0,
    }
}

/// Implicit access before checking `environment_access` grants.
///
/// The caller must already be verified as a current member of the
/// environment's organization.
pub(super) fn implicit_access_allowed(
    is_creator: bool,
    org_role: &str,
    visibility: EnvironmentVisibility,
    min_permission: &str,
) -> bool {
    let required = permission_level(min_permission);
    if required == 0 {
        return false;
    }
    if is_creator {
        return true;
    }
    let is_org_admin = matches!(org_role, "owner" | "admin");
    match visibility {
        EnvironmentVisibility::Organization => {
            is_org_admin || required <= permission_level("operator")
        }
        EnvironmentVisibility::Private => is_org_admin && required <= permission_level("viewer"),
    }
}

/// Billing and lifecycle governance gate for `stop` and `delete`.
///
/// Organization owners and admins may stop or delete any Sandbox in their
/// organization—including another member's `private` Sandbox—for billing and
/// cleanup, without gaining interactive or runtime access to it.
pub(crate) async fn require_environment_lifecycle_access(
    pool: &PgPool,
    user: &AuthUser,
    env_id: &str,
    org_id: &str,
    denied: &'static str,
) -> Result<(), AppError> {
    if !user.permits_organization(org_id) {
        return Err(coded(StatusCode::FORBIDDEN, "access_denied", denied));
    }

    let environment: Option<EnvironmentAccessRow> =
        sqlx::query_as("SELECT org_id, created_by, visibility FROM environments WHERE id = $1")
            .bind(env_id)
            .fetch_optional(pool)
            .await?;
    let Some(environment) = environment else {
        return Err(coded(StatusCode::FORBIDDEN, "access_denied", denied));
    };
    if environment.org_id != org_id {
        return Err(coded(StatusCode::FORBIDDEN, "access_denied", denied));
    }
    let Some(role) = user_org_role(pool, user, org_id).await? else {
        log_audit_event(
            pool,
            "environment.access.denied",
            &user.user_id,
            serde_json::json!({
                "environment_id": env_id, "org_id": org_id,
                "required": "owner", "reason": "not a member",
            }),
        )
        .await;
        return Err(coded(StatusCode::FORBIDDEN, "access_denied", denied));
    };
    if environment.created_by.as_deref() == Some(user.user_id.as_str())
        || matches!(role.as_str(), "owner" | "admin")
    {
        return Ok(());
    }

    let grant: Option<String> = sqlx::query_scalar(
        "SELECT permission FROM environment_access WHERE environment_id = $1 AND user_id = $2",
    )
    .bind(env_id)
    .bind(&user.user_id)
    .fetch_optional(pool)
    .await?;
    match grant.as_deref() {
        Some("owner") => Ok(()),
        Some(actual) => {
            log_audit_event(
                pool,
                "environment.access.denied",
                &user.user_id,
                serde_json::json!({
                    "environment_id": env_id, "org_id": org_id,
                    "required": "owner", "actual": actual,
                }),
            )
            .await;
            Err(coded(StatusCode::FORBIDDEN, "access_denied", denied))
        }
        None => {
            log_audit_event(
                pool,
                "environment.access.denied",
                &user.user_id,
                serde_json::json!({
                    "environment_id": env_id, "org_id": org_id,
                    "required": "owner", "reason": "no grant",
                }),
            )
            .await;
            Err(coded(StatusCode::FORBIDDEN, "access_denied", denied))
        }
    }
}

/// Changes a Sandbox's visibility between `private` and `organization`.
///
/// Requires `owner` environment access (creator or explicit `owner` grant on
/// `private`; creator, org owner/admin, or explicit `owner` grant on
/// `organization`). Switching `organization` to `private` triggers the database
/// stream-revocation fence (`environments_revoke_streams_on_private`) so active
/// non-creator streams on this Sandbox terminate immediately.
pub(crate) async fn set_environment_visibility_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    env_id: &str,
    visibility: EnvironmentVisibility,
) -> AppResult<EnvironmentVisibility> {
    require_org_member(&state.pool, user, org_id).await?;
    require_environment_access(
        &state.pool,
        user,
        env_id,
        org_id,
        "owner",
        "only environment owners can change environment visibility",
    )
    .await?;

    run_organization_database_mutation(&state.pool, org_id, async {
        let mut tx = state.pool.begin().await?;
        if visibility == EnvironmentVisibility::Organization {
            // Switching a grouped Sandbox to organization visibility grants
            // implicit operator access to every org member, which requires an
            // organization owner or admin (same boundary as operator grants).
            crate::api::identity::groups::admit_grant(
                &mut tx,
                &state.pool,
                user,
                org_id,
                env_id,
                "operator",
            )
            .await?;
        }
        let updated: Option<String> = sqlx::query_scalar(
            "UPDATE environments SET visibility = $3 \
             WHERE id = $1 AND org_id = $2 AND state NOT IN ('destroyed', 'destroying') \
             RETURNING id",
        )
        .bind(env_id)
        .bind(org_id)
        .bind(visibility.as_str())
        .fetch_optional(&mut *tx)
        .await?;
        if updated.is_none() {
            return Err(coded(
                StatusCode::BAD_REQUEST,
                "invalid_state",
                "environment is already destroyed or not found",
            ));
        }
        tx.commit().await?;
        let id = uuid::Uuid::new_v4().simple().to_string();
        if let Err(error) = sqlx::query(
            "INSERT INTO audit_logs (id, timestamp, action, user_id, ip_address, user_agent, metadata, severity) \
             VALUES ($1, NOW(), 'environment.visibility.changed', $2, '', '', $3, 'info')",
        )
        .bind(&id)
        .bind(&user.user_id)
        .bind(serde_json::json!({
            "org_id": org_id,
            "environment_id": env_id,
            "visibility": visibility.as_str(),
        }))
        .execute(&state.pool)
        .await
        {
            tracing::error!(%error, env_id, "failed to log environment visibility change");
        }
        Ok(())
    })
    .await?;

    Ok(visibility)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn visibility_matrix_matches_product_rules() {
        // Creator always has full access on both visibilities.
        for vis in [
            EnvironmentVisibility::Private,
            EnvironmentVisibility::Organization,
        ] {
            for role in ["member", "viewer", "admin", "owner"] {
                for perm in ["viewer", "operator", "owner"] {
                    assert!(
                        implicit_access_allowed(true, role, vis, perm),
                        "creator should have {perm} on {vis:?} as {role}"
                    );
                }
            }
        }

        // Private sandbox: org admins get viewer only (Stop/Delete use lifecycle gate).
        for role in ["owner", "admin"] {
            assert!(implicit_access_allowed(
                false,
                role,
                EnvironmentVisibility::Private,
                "viewer"
            ));
            assert!(!implicit_access_allowed(
                false,
                role,
                EnvironmentVisibility::Private,
                "operator"
            ));
            assert!(!implicit_access_allowed(
                false,
                role,
                EnvironmentVisibility::Private,
                "owner"
            ));
        }

        // Private sandbox: regular org members get nothing implicitly.
        for perm in ["viewer", "operator", "owner"] {
            assert!(!implicit_access_allowed(
                false,
                "member",
                EnvironmentVisibility::Private,
                perm
            ));
        }

        // Organization sandbox: org admins get full access; members get viewer + operator.
        for role in ["owner", "admin"] {
            for perm in ["viewer", "operator", "owner"] {
                assert!(implicit_access_allowed(
                    false,
                    role,
                    EnvironmentVisibility::Organization,
                    perm
                ));
            }
        }
        assert!(implicit_access_allowed(
            false,
            "member",
            EnvironmentVisibility::Organization,
            "viewer"
        ));
        assert!(implicit_access_allowed(
            false,
            "member",
            EnvironmentVisibility::Organization,
            "operator"
        ));
        assert!(!implicit_access_allowed(
            false,
            "member",
            EnvironmentVisibility::Organization,
            "owner"
        ));

        // Unknown permission always denied.
        assert!(!implicit_access_allowed(
            true,
            "owner",
            EnvironmentVisibility::Organization,
            "bogus"
        ));
    }

    #[test]
    fn visibility_proto_round_trip() {
        assert_eq!(
            EnvironmentVisibility::from_create_proto(
                proto::EnvironmentVisibility::Unspecified.into()
            )
            .unwrap(),
            EnvironmentVisibility::Private
        );
        assert_eq!(
            EnvironmentVisibility::from_create_proto(
                proto::EnvironmentVisibility::Organization.into()
            )
            .unwrap(),
            EnvironmentVisibility::Organization
        );
        assert!(
            EnvironmentVisibility::from_set_proto(proto::EnvironmentVisibility::Unspecified.into())
                .is_err()
        );
        assert_eq!(
            EnvironmentVisibility::Private.to_proto(),
            proto::EnvironmentVisibility::Private
        );
        assert_eq!(
            EnvironmentVisibility::Organization.to_proto(),
            proto::EnvironmentVisibility::Organization
        );
    }
}
