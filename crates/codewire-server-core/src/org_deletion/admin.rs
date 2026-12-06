//! Platform-admin organization deletion (#4541, journey `org-admin-delete`).
//!
//! A global administrator can delete any organization—including orphaned or
//! abusive organizations they do not belong to—through the same durable
//! organization-deletion fence, outbox and workflow used by organization
//! owners. The caller checks the admin's fresh second factor in the same
//! transaction; this module re-checks that the actor is still an enabled
//! global admin while holding the actor row lock before locking the
//! organization row, so a concurrent demotion cannot slip through and lock
//! ordering matches account deletion and runtime admission.

use sqlx::{FromRow, PgPool, Postgres, Transaction};

use crate::error::AppError;

use super::{
    INITIAL_PHASE, LockedOrganization, OrganizationDeletionOperation,
    begin_locked_organization_deletion, require_safe_deletion_phase,
};

/// Closed set of organization deletion states recorded on `organizations`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OrganizationDeletionState {
    Active,
    Deleting,
    DeleteFailed,
}

impl OrganizationDeletionState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Deleting => "deleting",
            Self::DeleteFailed => "delete_failed",
        }
    }

    pub fn is_deleting(self) -> bool {
        matches!(self, Self::Deleting)
    }

    pub fn parse(value: &str) -> Result<Self, AppError> {
        match value {
            "active" => Ok(Self::Active),
            "deleting" => Ok(Self::Deleting),
            "delete_failed" => Ok(Self::DeleteFailed),
            other => Err(AppError::Internal(anyhow::anyhow!(
                "organization has unknown deletion state {other}"
            ))),
        }
    }
}

/// Summary of what deleting an organization affects, shown to a global
/// administrator before confirming. Deliberately names no money (#3013).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OrganizationDeletionPlan {
    pub id: String,
    pub name: String,
    pub slug: String,
    pub member_count: i64,
    pub sandbox_count: i64,
    pub deletion_state: OrganizationDeletionState,
    pub deletion_operation_id: Option<String>,
}

#[derive(FromRow)]
struct OrganizationDeletionPlanRow {
    id: String,
    name: String,
    slug: String,
    member_count: i64,
    sandbox_count: i64,
    deletion_state: String,
    deletion_operation_id: Option<String>,
}

#[derive(FromRow)]
struct LockedAdminActor {
    enabled: bool,
    is_admin: bool,
}

#[derive(FromRow)]
struct LockedAdminOrganization {
    slug: String,
    deletion_state: String,
    deletion_generation: i64,
    deletion_operation_id: Option<String>,
}

/// Read what deleting an organization would affect. Read-only; changes
/// nothing.
pub async fn organization_deletion_plan(
    pool: &PgPool,
    org_id: &str,
) -> Result<OrganizationDeletionPlan, AppError> {
    let row = sqlx::query_as::<_, OrganizationDeletionPlanRow>(
        r#"
        SELECT o.id,
               o.name,
               o.slug,
               (SELECT count(*) FROM org_members m WHERE m.org_id = o.id) AS member_count,
               (SELECT count(*) FROM environments e
                 WHERE e.org_id = o.id AND e.state <> 'destroyed') AS sandbox_count,
               o.deletion_state,
               o.deletion_operation_id
        FROM organizations o
        WHERE o.id = $1
        "#,
    )
    .bind(org_id)
    .fetch_optional(pool)
    .await
    .map_err(AppError::from)?
    .ok_or_else(|| AppError::NotFound("organization not found".into()))?;

    let deletion_state = OrganizationDeletionState::parse(&row.deletion_state)?;
    Ok(OrganizationDeletionPlan {
        id: row.id,
        name: row.name,
        slug: row.slug,
        member_count: row.member_count,
        sandbox_count: row.sandbox_count,
        deletion_state,
        deletion_operation_id: row.deletion_operation_id,
    })
}

/// Request an organization's deletion on behalf of a global administrator
/// inside the caller's transaction.
///
/// Locks the actor row first, then the organization row, so a concurrent
/// demotion or disablement fails closed and lock order matches account
/// deletion and environment runtime admission. `confirm_slug` must match the
/// organization's slug case-insensitively before any deletion starts or an
/// existing running operation is returned.
pub async fn begin_admin_organization_deletion_in(
    tx: &mut Transaction<'_, Postgres>,
    org_id: &str,
    actor_user_id: &str,
    confirm_slug: &str,
) -> Result<OrganizationDeletionOperation, AppError> {
    let initial_phase = require_safe_deletion_phase(INITIAL_PHASE)?;

    let actor = sqlx::query_as::<_, LockedAdminActor>(
        r#"
        SELECT enabled, COALESCE(is_admin, false) AS is_admin
        FROM users
        WHERE id = $1
        FOR UPDATE
        "#,
    )
    .bind(actor_user_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(AppError::from)?;
    match actor {
        Some(actor) if actor.enabled && actor.is_admin => {}
        _ => return Err(AppError::Forbidden),
    }

    let locked = sqlx::query_as::<_, LockedAdminOrganization>(
        r#"
        SELECT slug,
               deletion_state,
               deletion_generation,
               deletion_operation_id
        FROM organizations
        WHERE id = $1
        FOR UPDATE
        "#,
    )
    .bind(org_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(AppError::from)?
    .ok_or_else(|| AppError::NotFound("organization not found".into()))?;

    if !confirm_slug.trim().eq_ignore_ascii_case(&locked.slug) {
        return Err(AppError::BadRequest(
            "type the organization's slug to confirm".into(),
        ));
    }

    let locked_org = LockedOrganization {
        deletion_state: locked.deletion_state,
        deletion_generation: locked.deletion_generation,
        deletion_operation_id: locked.deletion_operation_id,
        role: None,
    };
    begin_locked_organization_deletion(
        tx,
        org_id,
        actor_user_id,
        &locked_org,
        initial_phase,
        Some("admin"),
    )
    .await
}
