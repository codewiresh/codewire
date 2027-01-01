//! Shared organization service logic. Organization deletion is an asynchronous,
//! durable Temporal operation.

use codewire_server_core::auth::{AuthUser, hash_oauth_token};
use codewire_server_core::org::{can_admin, masked_email, user_assignments, user_org_role};
use codewire_server_core::org_deletion::{
    begin_organization_deletion, run_organization_database_mutation,
};
use codewire_server_core::rate_limit;
use codewire_server_core::{AppError, AppResult};
use serde::Serialize;
use sqlx::Row;

use super::ApiState;
use super::environments::{coded_owned, format_time};
use super::secrets::{forbidden, log_audit};

mod accept;
mod address_proof;
mod create;
mod invitation_limits;
mod nested_kvm_access;

pub use accept::AcceptInvitationResult;
#[cfg(test)]
pub(crate) use accept::accept_invitation;
pub(crate) use accept::{AcceptInvitationBy, accept_invitation_core};
#[cfg(test)]
use accept::{InvitationKey, accept_invitation_transaction};
use address_proof::AddressProof;
#[cfg(test)]
pub(crate) use create::create_organization;
pub(crate) use create::create_organization_core;
pub(crate) use nested_kvm_access::{
    get_nested_kvm_access_status_core, request_nested_kvm_access_core,
};

#[derive(Debug)]
pub struct OrgMember {
    pub id: String,
    pub org_id: String,
    pub user_id: String,
    pub role: String,
    pub email: String,
    pub name: Option<String>,
    pub image: Option<String>,
    pub assignments: Vec<String>,
    pub created_at: String,
}

/// `GET /organizations/{org_id}/members` — mirrors `listMembers`.
///
/// Any member may read. Non-members get `404 organization not found`
/// (Go's literal detail; non-members can't probe org IDs).
pub(crate) async fn list_members_core(
    state: ApiState,
    user: AuthUser,
    org_id: String,
) -> AppResult<Vec<OrgMember>> {
    user_org_role(&state.pool, &user, &org_id)
        .await?
        .ok_or_else(|| AppError::NotFound("organization not found".into()))?;

    let rows = sqlx::query(
        r#"SELECT m.id, m.org_id, m.user_id, m.role, u.email, u.name, u.image, m.created_at,
                  COALESCE(array_agg(a.assignment ORDER BY a.assignment)
                           FILTER (WHERE a.assignment IS NOT NULL), '{}') AS assignments
           FROM org_members m
           INNER JOIN users u ON u.id = m.user_id
           LEFT JOIN org_member_assignments a ON a.org_member_id = m.id
           WHERE m.org_id = $1
           GROUP BY m.id, m.org_id, m.user_id, m.role, u.email, u.name, u.image, m.created_at
           ORDER BY m.created_at ASC"#,
    )
    .bind(&org_id)
    .fetch_all(&state.pool)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "organizations: list members failed");
        AppError::InternalMsg("failed to list members".into())
    })?;

    let mut members = Vec::with_capacity(rows.len());
    for r in &rows {
        let created_at: time::PrimitiveDateTime =
            r.try_get("created_at").map_err(AppError::from)?;
        members.push(OrgMember {
            id: r.try_get("id").map_err(AppError::from)?,
            org_id: r.try_get("org_id").map_err(AppError::from)?,
            user_id: r.try_get("user_id").map_err(AppError::from)?,
            role: r.try_get("role").map_err(AppError::from)?,
            email: r.try_get("email").map_err(AppError::from)?,
            name: r.try_get("name").map_err(AppError::from)?,
            image: r.try_get("image").map_err(AppError::from)?,
            assignments: r.try_get("assignments").map_err(AppError::from)?,
            created_at: format_time(created_at),
        });
    }
    Ok(members)
}

/// Organization lifecycle state exposed while an asynchronous deletion is
/// retained. Successful deletion has no terminal enum value because the
/// organization then becomes `404 Not Found`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrganizationDeletionState {
    Active,
    Deleting,
    DeleteFailed,
}

impl OrganizationDeletionState {
    fn from_database(value: &str) -> AppResult<Self> {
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

/// Accepted asynchronous organization deletion.
#[derive(Debug, PartialEq, Eq)]
pub struct OrganizationDeletionResponse {
    pub operation_id: String,
    pub state: OrganizationDeletionState,
}

/// Mirrors `api.OrgWithMembers` — the embedded `api.Organization`
/// fields flattened (Go struct embedding) plus the member list. The optional
/// deletion fields allow mixed-version consumers during the asynchronous
/// deletion rollout.
#[derive(Debug)]
pub struct OrgWithMembers {
    pub id: String,
    pub name: String,
    pub slug: String,
    pub created_by: String,
    pub created_at: String,
    pub updated_at: String,
    pub members: Vec<OrgMember>,
    pub deletion_state: Option<OrganizationDeletionState>,
    pub deletion_operation_id: Option<String>,
    pub deletion_failure_code: Option<String>,
    pub agent_chat: bool,
    pub automations: bool,
    pub cloud_activation_pending: bool,
    pub gvisor_environments: bool,
    pub assistant_channels: bool,
    pub tailscale: bool,
    pub artifacts: bool,
    pub rex_hub: bool,
    pub mesh_inbox: bool,
    pub otel_export: bool,
    pub nested_kvm: bool,
}

pub(crate) async fn get_organization_core(
    state: ApiState,
    user: AuthUser,
    org_id: String,
) -> AppResult<OrgWithMembers> {
    user_org_role(&state.pool, &user, &org_id)
        .await?
        .ok_or_else(|| AppError::NotFound("organization not found".into()))?;

    let org_row = sqlx::query(
        r#"SELECT id, name, slug, created_by, created_at, updated_at,
                  deletion_state, deletion_operation_id, deletion_failure_code,
                  agent_chat, automations_enabled, gvisor_environments_enabled,
                  assistant_channels_enabled, artifacts_enabled,
                  rex_hub_enabled, mesh_inbox_enabled, otel_export_enabled, nested_kvm_enabled,
                  cloud_activated_at IS NULL AS cloud_activation_pending
           FROM organizations WHERE id = $1"#,
    )
    .bind(&org_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "organizations: get organization failed");
        AppError::InternalMsg("failed to get organization".into())
    })?
    .ok_or_else(|| AppError::NotFound("organization not found".into()))?;

    let created_at: time::PrimitiveDateTime =
        org_row.try_get("created_at").map_err(AppError::from)?;
    let updated_at: time::PrimitiveDateTime =
        org_row.try_get("updated_at").map_err(AppError::from)?;

    let member_rows = sqlx::query(
        r#"SELECT m.id, m.org_id, m.user_id, m.role, u.email, u.name, u.image, m.created_at
           FROM org_members m
           INNER JOIN users u ON u.id = m.user_id
           WHERE m.org_id = $1
           ORDER BY m.created_at ASC"#,
    )
    .bind(&org_id)
    .fetch_all(&state.pool)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "organizations: list members failed");
        AppError::InternalMsg("failed to list members".into())
    })?;

    let mut members = Vec::with_capacity(member_rows.len());
    for r in &member_rows {
        let member_created_at: time::PrimitiveDateTime =
            r.try_get("created_at").map_err(AppError::from)?;
        members.push(OrgMember {
            id: r.try_get("id").map_err(AppError::from)?,
            org_id: r.try_get("org_id").map_err(AppError::from)?,
            user_id: r.try_get("user_id").map_err(AppError::from)?,
            role: r.try_get("role").map_err(AppError::from)?,
            email: r.try_get("email").map_err(AppError::from)?,
            name: r.try_get("name").map_err(AppError::from)?,
            image: r.try_get("image").map_err(AppError::from)?,
            assignments: Vec::new(),
            created_at: format_time(member_created_at),
        });
    }

    Ok(OrgWithMembers {
        id: org_row.try_get("id").map_err(AppError::from)?,
        name: org_row.try_get("name").map_err(AppError::from)?,
        slug: org_row.try_get("slug").map_err(AppError::from)?,
        created_by: org_row.try_get("created_by").map_err(AppError::from)?,
        created_at: format_time(created_at),
        updated_at: format_time(updated_at),
        members,
        deletion_state: Some(OrganizationDeletionState::from_database(
            &org_row
                .try_get::<String, _>("deletion_state")
                .map_err(AppError::from)?,
        )?),
        deletion_operation_id: org_row
            .try_get("deletion_operation_id")
            .map_err(AppError::from)?,
        deletion_failure_code: org_row
            .try_get("deletion_failure_code")
            .map_err(AppError::from)?,
        agent_chat: org_row.try_get("agent_chat").map_err(AppError::from)?,
        automations: org_row
            .try_get("automations_enabled")
            .map_err(AppError::from)?,
        cloud_activation_pending: org_row
            .try_get("cloud_activation_pending")
            .map_err(AppError::from)?,
        gvisor_environments: org_row
            .try_get("gvisor_environments_enabled")
            .map_err(AppError::from)?,
        assistant_channels: org_row
            .try_get("assistant_channels_enabled")
            .map_err(AppError::from)?,
        tailscale: true,
        artifacts: org_row
            .try_get("artifacts_enabled")
            .map_err(AppError::from)?,
        rex_hub: org_row.try_get("rex_hub_enabled").map_err(AppError::from)?,
        mesh_inbox: org_row
            .try_get("mesh_inbox_enabled")
            .map_err(AppError::from)?,
        otel_export: org_row
            .try_get("otel_export_enabled")
            .map_err(AppError::from)?,
        nested_kvm: org_row
            .try_get("nested_kvm_enabled")
            .map_err(AppError::from)?,
    })
}

pub(crate) async fn delete_organization_core(
    state: ApiState,
    user: AuthUser,
    org_id: String,
) -> AppResult<OrganizationDeletionResponse> {
    let operation = begin_organization_deletion(&state.pool, &user, &org_id).await?;
    crate::api::create::admission_cache::invalidate_org_selector_cache(&org_id);
    Ok(OrganizationDeletionResponse {
        operation_id: operation.id,
        state: OrganizationDeletionState::Deleting,
    })
}

/// Mirrors `isValidRole`.
fn is_valid_role(role: &str) -> bool {
    matches!(role, "owner" | "admin" | "member")
}

/// Target member's role by `(org_id, user_id)`. Unlike `user_org_role`
/// this is not AuthUser-scoped: by the time it runs the caller has already
/// passed their own membership gate, so Go's `getUserOrgRole` api-key check
/// on the target is a no-op (the caller's key is nil or matches org_id).
async fn target_member_role(
    state: &ApiState,
    org_id: &str,
    user_id: &str,
) -> AppResult<Option<String>> {
    sqlx::query_scalar(r#"SELECT role FROM org_members WHERE org_id = $1 AND user_id = $2"#)
        .bind(org_id)
        .bind(user_id)
        .fetch_optional(&state.pool)
        .await
        .map_err(AppError::from)
}

#[derive(Debug)]
pub struct UpdateRoleBody {
    pub role: String,
}

pub(crate) async fn update_member_role_core(
    state: ApiState,
    user: AuthUser,
    org_id: String,
    user_id: String,
    body: UpdateRoleBody,
) -> AppResult<()> {
    let caller_role = user_org_role(&state.pool, &user, &org_id)
        .await?
        .ok_or_else(|| AppError::NotFound("organization not found".into()))?;
    let caller_assignments = user_assignments(&state.pool, &org_id, &user.user_id)
        .await
        .unwrap_or_default();
    if !can_admin(&caller_role, &caller_assignments) {
        return Err(forbidden("only owner or admin can update member roles"));
    }
    if !is_valid_role(&body.role) {
        return Err(AppError::BadRequest(
            "role must be 'owner', 'admin', or 'member'".into(),
        ));
    }

    run_organization_database_mutation(&state.pool, &org_id, async {
        target_member_role(&state, &org_id, &user_id)
            .await?
            .ok_or_else(|| AppError::NotFound("member not found".into()))?;

        if !caller_is_owner(&caller_role) && body.role == "owner" {
            return Err(forbidden("only owners can promote to owner"));
        }

        set_member_role(&state.pool, &org_id, &user_id, &body.role, &caller_role).await?;

        log_audit(
            &state,
            "member.role_changed",
            &user.user_id,
            serde_json::json!({"org_id": org_id, "target_user_id": user_id, "new_role": body.role}),
            "info",
        )
        .await;
        Ok(())
    })
    .await
}

pub(crate) async fn remove_member_core(
    state: ApiState,
    user: AuthUser,
    org_id: String,
    user_id: String,
) -> AppResult<()> {
    let caller_role = user_org_role(&state.pool, &user, &org_id)
        .await?
        .ok_or_else(|| AppError::NotFound("organization not found".into()))?;
    let caller_assignments = user_assignments(&state.pool, &org_id, &user.user_id)
        .await
        .unwrap_or_default();

    if user.user_id != user_id && !can_admin(&caller_role, &caller_assignments) {
        return Err(forbidden("only owner or admin can remove members"));
    }
    run_organization_database_mutation(&state.pool, &org_id, async {
        let target_role = target_member_role(&state, &org_id, &user_id)
            .await?
            .ok_or_else(|| AppError::NotFound("member not found".into()))?;

        let leaving = user.user_id == user_id;
        if target_role == "owner" && !leaving {
            return Err(AppError::BadRequest("cannot remove the owner".into()));
        }
        if !caller_is_owner(&caller_role) && target_role == "admin" && !leaving {
            return Err(forbidden("only owners can remove admins"));
        }

        if target_role == "owner" {
            leave_as_owner(&state.pool, &org_id, &user_id).await?;
        } else {
            delete_membership(&state.pool, &org_id, &user_id, &user.user_id)
                .await
                .map_err(|e| {
                    tracing::error!(error = %e, "organizations: remove member failed");
                    AppError::InternalMsg("failed to remove member".into())
                })?;
        }

        log_audit(
            &state,
            "member.removed",
            &user.user_id,
            serde_json::json!({"org_id": org_id, "target_user_id": user_id}),
            "warn",
        )
        .await;
        Ok(())
    })
    .await
}

/// Deletes a membership, clears the saved startup scripts of the
/// environments the member created there (#5949), deletes the member's
/// grants on that organization's environments (#3586) and disables the
/// member's API keys for that organization in one transaction. A key or a
/// grant must not outlive the membership, and a later re-add does not revive
/// it (#3254). `actor` is who ended it: the member when they leave.
pub(crate) async fn delete_membership(
    pool: &sqlx::PgPool,
    org_id: &str,
    user_id: &str,
    actor: &str,
) -> sqlx::Result<()> {
    let mut tx = pool.begin().await?;
    delete_membership_in(&mut tx, org_id, user_id, actor).await?;
    tx.commit().await
}

async fn delete_membership_in(
    conn: &mut sqlx::PgConnection,
    org_id: &str,
    user_id: &str,
    actor: &str,
) -> sqlx::Result<()> {
    sqlx::query(r#"DELETE FROM org_members WHERE org_id = $1 AND user_id = $2"#)
        .bind(org_id)
        .bind(user_id)
        .execute(&mut *conn)
        .await?;
    codewire_server_core::org::clear_departed_creator_startup_scripts(conn, org_id, user_id)
        .await?;
    codewire_server_core::org::delete_departed_member_grants(conn, org_id, user_id, actor).await?;
    #[derive(sqlx::FromRow)]
    struct DisabledApiKeyRow {
        id: String,
        key_hash: String,
    }
    let disabled_keys: Vec<DisabledApiKeyRow> = sqlx::query_as(
        r#"UPDATE api_keys SET disabled_at = NOW()
           WHERE org_id = $1 AND user_id = $2 AND disabled_at IS NULL
           RETURNING id, key_hash"#,
    )
    .bind(org_id)
    .bind(user_id)
    .fetch_all(&mut *conn)
    .await?;
    let mut disabled_key_hashes = Vec::with_capacity(disabled_keys.len());
    for key in disabled_keys {
        disabled_key_hashes.push(key.key_hash);
        crate::api::api_keys::audit::record_lifecycle(
            conn,
            crate::api::api_keys::audit::KeyLifecycleEvent::Disabled,
            actor,
            user_id,
            &key.id,
            org_id,
            Some("membership_ended"),
        )
        .await?;
    }
    codewire_server_core::hot_cache::invalidate_api_key_hashes(&disabled_key_hashes).await;
    codewire_server_core::hot_cache::invalidate_org_member(org_id, user_id).await;
    crate::api::create::admission_cache::invalidate_org_selector_cache(org_id);
    Ok(())
}

/// An owner leaves while another owner remains; the last owner is refused
/// (#4519).
async fn leave_as_owner(pool: &sqlx::PgPool, org_id: &str, user_id: &str) -> AppResult<()> {
    let mut tx = pool.begin().await?;
    lock_organization(&mut tx, org_id).await?;
    refuse_only_owner(
        &mut tx,
        org_id,
        user_id,
        "you are the organization's only owner; make someone else an owner first, or delete the organization",
    )
    .await?;
    // Only the owner themself leaves this way.
    delete_membership_in(&mut tx, org_id, user_id, user_id).await?;
    tx.commit().await?;
    Ok(())
}

/// Sets a member's role. Any change away from owner locks the organization's
/// row and reads the member's current role under that lock, so the admin
/// rules and a demotion's owner check (the same as leaving) see the role the
/// update replaces, even when the member was promoted a moment before
/// (#4519).
async fn set_member_role(
    pool: &sqlx::PgPool,
    org_id: &str,
    user_id: &str,
    role: &str,
    caller_role: &str,
) -> AppResult<()> {
    let mut tx = pool.begin().await?;
    if role != "owner" {
        lock_organization(&mut tx, org_id).await?;
        let current: Option<String> = sqlx::query_scalar(
            "SELECT role FROM org_members WHERE org_id = $1 AND user_id = $2 FOR UPDATE",
        )
        .bind(org_id)
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await?;
        if !caller_is_owner(caller_role) && matches!(current.as_deref(), Some("owner" | "admin")) {
            return Err(forbidden("only owners can change owner or admin roles"));
        }
        if current.as_deref() == Some("owner") {
            refuse_only_owner(
                &mut tx,
                org_id,
                user_id,
                "this member is the organization's only owner; make someone else an owner first",
            )
            .await?;
        }
    }
    sqlx::query(
        r#"UPDATE org_members SET role = $1, updated_at = NOW() WHERE org_id = $2 AND user_id = $3"#,
    )
    .bind(role)
    .bind(org_id)
    .bind(user_id)
    .execute(&mut *tx)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "organizations: update role failed");
        AppError::InternalMsg("failed to update role".into())
    })?;
    tx.commit().await?;
    codewire_server_core::hot_cache::invalidate_org_member(org_id, user_id).await;
    Ok(())
}

/// Locks the organization's row until the caller's transaction ends. Every
/// change that can take away an owner holds it while it counts the owners, so
/// owners leaving or demoted at once cannot each count the other and leave
/// the organization with none.
async fn lock_organization(conn: &mut sqlx::PgConnection, org_id: &str) -> AppResult<()> {
    sqlx::query("SELECT 1 FROM organizations WHERE id = $1 FOR UPDATE")
        .bind(org_id)
        .fetch_optional(&mut *conn)
        .await?;
    Ok(())
}

/// Refuses when `user_id` is the organization's only owner. The caller holds
/// `lock_organization` in the same transaction.
async fn refuse_only_owner(
    conn: &mut sqlx::PgConnection,
    org_id: &str,
    user_id: &str,
    message: &str,
) -> AppResult<()> {
    let other_owners: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM org_members WHERE org_id = $1 AND role = 'owner' AND user_id <> $2",
    )
    .bind(org_id)
    .bind(user_id)
    .fetch_one(&mut *conn)
    .await?;
    if other_owners == 0 {
        return Err(coded_owned(
            axum::http::StatusCode::BAD_REQUEST,
            "last_owner",
            message.to_owned(),
        ));
    }
    Ok(())
}

// ── Invitations (org-scoped CRUD) ────────────────────────────────────────

/// The invitation hand-off stays a permanent browser-facing JSON route.
#[derive(Debug, Serialize)]
pub struct OrgInvitation {
    pub id: String,
    pub org_id: String,
    pub org_name: String,
    pub email: String,
    pub role: String,
    pub invited_by: String,
    pub inviter_name: Option<String>,
    pub status: String,
    pub expires_at: String,
    pub created_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub accepted_at: Option<String>,
    /// Set only by the authenticated listings; empty elsewhere.
    pub org_slug: String,
    /// Set only by the authenticated listings; empty elsewhere.
    pub assignments: Vec<String>,
    /// The invitation email's outcome, for the organization's owners and
    /// admins: set by CreateInvitation (pending) and by ListInvitations when
    /// the invitation has an email row.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_status: Option<InvitationEmailState>,
    /// Why the email failed or its last attempt did. Set only by
    /// ListInvitations.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_error: Option<String>,
}

/// The state of an invitation's email in the outbox idp sends from (#3847).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InvitationEmailState {
    /// Not sent yet, including after a failed attempt that will be retried.
    Pending,
    Sent,
    /// Every attempt failed.
    Failed,
    /// Not sent: the invitation was no longer pending.
    Skipped,
}

impl InvitationEmailState {
    fn from_database(value: &str) -> AppResult<Self> {
        match value {
            "pending" => Ok(Self::Pending),
            "sent" => Ok(Self::Sent),
            "failed" => Ok(Self::Failed),
            "skipped" => Ok(Self::Skipped),
            other => Err(AppError::Internal(anyhow::anyhow!(
                "invitation email has unknown status {other}"
            ))),
        }
    }
}

/// A newly created invitation plus the one-time bearer capability returned to
/// its creator. Stored and list/read invitation models never carry this value.
pub struct CreatedInvitation {
    pub invitation: OrgInvitation,
    pub token: String,
}

impl std::fmt::Debug for CreatedInvitation {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CreatedInvitation")
            .field("invitation", &self.invitation)
            .field("token", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug)]
pub struct InviteMemberBody {
    pub email: String,
    pub role: String,
    pub assignments: Vec<String>,
}

/// owner/admin gate after membership; the 403 detail varies by route.
async fn require_org_admin(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    detail: &'static str,
) -> AppResult<String> {
    let role = user_org_role(&state.pool, user, org_id)
        .await?
        .ok_or_else(|| AppError::NotFound("organization not found".into()))?;
    let assignments = user_assignments(&state.pool, org_id, &user.user_id)
        .await
        .unwrap_or_default();
    if !can_admin(&role, &assignments) {
        return Err(forbidden(detail));
    }
    Ok(role)
}

fn invitation_row(r: &sqlx::postgres::PgRow) -> Result<OrgInvitation, AppError> {
    let expires_at: time::PrimitiveDateTime = r.try_get("expires_at").map_err(AppError::from)?;
    let created_at: time::PrimitiveDateTime = r.try_get("created_at").map_err(AppError::from)?;
    let accepted_at: Option<time::PrimitiveDateTime> =
        r.try_get("accepted_at").map_err(AppError::from)?;
    Ok(OrgInvitation {
        id: r.try_get("id").map_err(AppError::from)?,
        org_id: r.try_get("org_id").map_err(AppError::from)?,
        org_name: r
            .try_get::<Option<String>, _>("org_name")
            .map_err(AppError::from)?
            .unwrap_or_default(),
        email: r.try_get("email").map_err(AppError::from)?,
        role: r.try_get("role").map_err(AppError::from)?,
        invited_by: r.try_get("invited_by").map_err(AppError::from)?,
        inviter_name: r.try_get("inviter_name").map_err(AppError::from)?,
        status: r.try_get("status").map_err(AppError::from)?,
        expires_at: format_time(expires_at),
        created_at: format_time(created_at),
        accepted_at: accepted_at.map(format_time),
        org_slug: String::new(),
        assignments: Vec::new(),
        email_status: None,
        email_error: None,
    })
}

/// An invitation row from an authenticated listing, which also selects the
/// organization's slug and the invitation's assignments.
fn listed_invitation_row(r: &sqlx::postgres::PgRow) -> Result<OrgInvitation, AppError> {
    Ok(OrgInvitation {
        org_slug: r
            .try_get::<Option<String>, _>("org_slug")
            .map_err(AppError::from)?
            .unwrap_or_default(),
        assignments: r.try_get("assignments").map_err(AppError::from)?,
        ..invitation_row(r)?
    })
}

/// The public view of an invitation by its token (#3840): the CreateInvitation
/// hand-off token the copied link carries. Only a
/// pending, unexpired invitation answers, and only with what its page shows:
/// the organization's name, the inviter's name, the role, the expiry, and the
/// invited address masked. Every other token gets the same not-found answer,
/// so the response says nothing about why. Lookups are limited per client
/// address.
pub(crate) async fn get_invitation_by_token_core(
    state: ApiState,
    token: String,
    client_address: Option<std::net::IpAddr>,
) -> AppResult<OrgInvitation> {
    invitation_by_token(&state.pool, &token, client_address).await
}

async fn invitation_by_token(
    pool: &sqlx::PgPool,
    token: &str,
    client_address: Option<std::net::IpAddr>,
) -> AppResult<OrgInvitation> {
    let address =
        client_address.map_or_else(|| "unknown".to_owned(), |address| address.to_string());
    let mut connection = pool.acquire().await.map_err(|e| {
        tracing::error!(error = %e, "organizations: invitation lookup connection failed");
        AppError::InternalMsg("failed to get invitation".into())
    })?;
    let decision = rate_limit::take(&mut connection, &rate_limit::INVITATION_LOOKUP, &address)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "organizations: invitation lookup limit failed");
            AppError::InternalMsg("failed to get invitation".into())
        })?;
    if !decision.allowed {
        return Err(AppError::Coded {
            status: axum::http::StatusCode::TOO_MANY_REQUESTS,
            code: "rate_limited",
            detail: decision
                .refusal("invitation lookups", &rate_limit::INVITATION_LOOKUP)
                .into(),
        });
    }
    let row = sqlx::query(
        r#"SELECT o.name AS org_name, i.email, i.role, u.name AS inviter_name, i.expires_at
           FROM org_invitations i
           LEFT JOIN users u ON u.id = i.invited_by
           LEFT JOIN organizations o ON o.id = i.org_id
           WHERE i.token_hash = $1
             AND i.status = 'pending'
             AND i.expires_at > NOW()"#,
    )
    .bind(hash_oauth_token(token))
    .fetch_optional(&mut *connection)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "organizations: get invitation by token failed");
        AppError::InternalMsg("failed to get invitation".into())
    })?
    .ok_or_else(|| AppError::NotFound("invitation not found".into()))?;
    let email: String = row.try_get("email").map_err(AppError::from)?;
    let expires_at: time::PrimitiveDateTime = row.try_get("expires_at").map_err(AppError::from)?;
    Ok(OrgInvitation {
        id: String::new(),
        org_id: String::new(),
        org_name: row
            .try_get::<Option<String>, _>("org_name")
            .map_err(AppError::from)?
            .unwrap_or_default(),
        email: masked_email(&email),
        role: row.try_get("role").map_err(AppError::from)?,
        invited_by: String::new(),
        inviter_name: row.try_get("inviter_name").map_err(AppError::from)?,
        status: "pending".to_owned(),
        expires_at: format_time(expires_at),
        created_at: format_time(expires_at),
        accepted_at: None,
        org_slug: String::new(),
        assignments: Vec::new(),
        email_status: None,
        email_error: None,
    })
}

/// `GET /organizations/{org_id}/invitations` — mirrors `listInvitations`.
pub(crate) async fn list_invitations_core(
    state: ApiState,
    user: AuthUser,
    org_id: String,
) -> AppResult<Vec<OrgInvitation>> {
    require_org_admin(
        &state,
        &user,
        &org_id,
        "only owner or admin can view invitations",
    )
    .await?;

    list_invitations(&state.pool, &org_id).await
}

/// An organization's invitations with their email outcome (#3847), which
/// only this admin listing shows: the inviter needs it to know whether to
/// share the link by hand.
async fn list_invitations(pool: &sqlx::PgPool, org_id: &str) -> AppResult<Vec<OrgInvitation>> {
    let rows = sqlx::query(
        r#"SELECT i.id, i.org_id, o.name AS org_name, o.slug AS org_slug, i.email, i.role,
                  i.invited_by, u.name AS inviter_name, i.status, i.expires_at, i.created_at,
                  i.accepted_at, i.assignments, e.status AS email_status,
                  e.last_error AS email_error
           FROM org_invitations i
           LEFT JOIN users u ON u.id = i.invited_by
           LEFT JOIN organizations o ON o.id = i.org_id
           LEFT JOIN org_invitation_emails e ON e.invitation_id = i.id
           WHERE i.org_id = $1
           ORDER BY i.created_at DESC"#,
    )
    .bind(org_id)
    .fetch_all(pool)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "organizations: list invitations failed");
        AppError::InternalMsg("failed to list invitations".into())
    })?;

    rows.iter()
        .map(|r| {
            Ok(OrgInvitation {
                email_status: r
                    .try_get::<Option<String>, _>("email_status")
                    .map_err(AppError::from)?
                    .as_deref()
                    .map(InvitationEmailState::from_database)
                    .transpose()?,
                email_error: r.try_get("email_error").map_err(AppError::from)?,
                ..listed_invitation_row(r)?
            })
        })
        .collect()
}

pub(crate) async fn list_my_invitations_core(
    state: ApiState,
    user: AuthUser,
) -> AppResult<Vec<OrgInvitation>> {
    list_my_invitations(&state.pool, &user).await
}

/// The pending, unexpired invitations addressed to the caller's own email
/// address, compared with SQL `lower()` on both sides as accepting compares
/// it (`caller_address`), and none while that address is
/// unverified: an unverified address proves nothing about who reads its mail.
/// It acts for the account, so an organization API key may not call it.
async fn list_my_invitations(
    pool: &sqlx::PgPool,
    user: &AuthUser,
) -> AppResult<Vec<OrgInvitation>> {
    user.require_account_credential()?;
    let rows = sqlx::query(
        r#"SELECT i.id, i.org_id, o.name AS org_name, o.slug AS org_slug, i.email, i.role,
                  i.invited_by, u.name AS inviter_name, i.status, i.expires_at, i.created_at,
                  i.accepted_at, i.assignments
           FROM users me
           INNER JOIN org_invitations i ON lower(i.email) = lower(me.email)
           INNER JOIN organizations o ON o.id = i.org_id
           LEFT JOIN users u ON u.id = i.invited_by
           WHERE me.id = $1
             AND COALESCE(me.email_verified, false)
             AND i.status = 'pending'
             AND i.expires_at > NOW()
           ORDER BY i.created_at DESC, i.id"#,
    )
    .bind(&user.user_id)
    .fetch_all(pool)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "organizations: list my invitations failed");
        AppError::InternalMsg("failed to list invitations".into())
    })?;
    rows.iter().map(listed_invitation_row).collect()
}

pub(crate) async fn create_invitation_core(
    state: ApiState,
    user: AuthUser,
    org_id: String,
    body: InviteMemberBody,
) -> AppResult<CreatedInvitation> {
    let caller_role = require_org_admin(
        &state,
        &user,
        &org_id,
        "only owner or admin can invite members",
    )
    .await?;
    let created = run_organization_database_mutation(
        &state.pool,
        &org_id,
        create_invitation(&state.pool, &user, &org_id, &caller_role, body),
    )
    .await?;
    log_audit(
        &state,
        "member.invited",
        &user.user_id,
        serde_json::json!({
            "org_id": org_id,
            "email": created.invitation.email,
            "role": created.invitation.role,
        }),
        "info",
    )
    .await;
    Ok(created)
}

/// The inviting account, as its invitation email names it.
#[derive(sqlx::FromRow)]
struct Inviter {
    name: Option<String>,
    email: String,
}

impl Inviter {
    /// The display name, or the address when the account has none.
    fn display(&self) -> &str {
        self.name
            .as_deref()
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .unwrap_or(&self.email)
    }
}

/// Creates an invitation and, in the same transaction, the outbox row idp
/// sends its email from (#3847), so an invitation never lacks its email and
/// an email never names an invitation that was not created. The row holds
/// what the email shows and no token: the email links to signing in, and
/// the invitee accepts by invitation id with a verified address. The
/// inviter's verified address and the invitation limits are checked in the
/// same transaction first (#4457).
/// Enforces the organization's monthly plan team-member cap under an
/// organization row lock (`FOR UPDATE OF o`) for both invitation creation
/// (`count_pending_invitations = true`) and invitation acceptance
/// (`count_pending_invitations = false`) (#6659). Unlimited rate-card
/// organizations are exempt; inactive subscriptions are refused rather than
/// treated as unlimited.
pub(super) async fn enforce_plan_team_member_cap_in(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    org_id: &str,
    count_pending_invitations: bool,
) -> AppResult<()> {
    type PlanMemberCapRow = (String, Option<String>, Option<String>, Option<i32>);
    let row: Option<PlanMemberCapRow> = sqlx::query_as(
        r#"SELECT o.rate_card, os.status, d.display_name, d.max_team_members
           FROM organizations o
           LEFT JOIN org_subscriptions os ON os.org_id = o.id
           LEFT JOIN billing_plan_definitions d ON d.plan_key = os.plan
           WHERE o.id = $1
           FOR UPDATE OF o"#,
    )
    .bind(org_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "organizations: check plan team member cap failed");
        AppError::InternalMsg("failed to check organization plan limits".into())
    })?;
    let Some((rate_card, sub_status, plan_name, max_members)) = row else {
        return Ok(());
    };
    if rate_card == "unlimited" {
        return Ok(());
    }
    if matches!(
        sub_status.as_deref(),
        Some("canceled" | "unpaid" | "incomplete" | "incomplete_expired" | "paused")
    ) {
        return Err(coded_owned(
            axum::http::StatusCode::FORBIDDEN,
            "team_member_limit_reached",
            "this organization's plan is not active; reactivate a plan on Billing before adding team members"
                .to_owned(),
        ));
    }
    if let (Some(plan_name), Some(max_members)) = (plan_name, max_members) {
        let count: i64 = if count_pending_invitations {
            sqlx::query_scalar(
                r#"SELECT (SELECT COUNT(*) FROM org_members WHERE org_id = $1)
                        + (SELECT COUNT(*) FROM org_invitations
                           WHERE org_id = $1 AND status = 'pending' AND expires_at > NOW())"#,
            )
            .bind(org_id)
            .fetch_one(&mut **tx)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "organizations: count team members failed");
                AppError::InternalMsg("failed to check organization member count".into())
            })?
        } else {
            sqlx::query_scalar("SELECT COUNT(*) FROM org_members WHERE org_id = $1")
                .bind(org_id)
                .fetch_one(&mut **tx)
                .await
                .map_err(|e| {
                    tracing::error!(error = %e, "organizations: count team members failed");
                    AppError::InternalMsg("failed to check organization member count".into())
                })?
        };
        if count >= i64::from(max_members) {
            let noun = if max_members == 1 {
                "member"
            } else {
                "members"
            };
            return Err(coded_owned(
                axum::http::StatusCode::FORBIDDEN,
                "team_member_limit_reached",
                format!(
                    "{plan_name} allows up to {max_members} team {noun}; upgrade your plan on Billing to add more teammates"
                ),
            ));
        }
    }
    Ok(())
}

pub(crate) async fn create_invitation(
    pool: &sqlx::PgPool,
    user: &AuthUser,
    org_id: &str,
    caller_role: &str,
    body: InviteMemberBody,
) -> AppResult<CreatedInvitation> {
    let email = body.email.to_lowercase();
    let email = email.trim();
    if email.is_empty() {
        return Err(AppError::BadRequest("email is required".into()));
    }
    let role = if body.role.is_empty() {
        "member"
    } else {
        body.role.as_str()
    };
    if !is_valid_role(role) {
        return Err(AppError::BadRequest(
            "role must be 'owner', 'admin', or 'member'".into(),
        ));
    }
    if !caller_is_owner(caller_role) && role == "owner" {
        return Err(forbidden("only owners can invite as owner"));
    }

    let mut assignments = body.assignments;
    for a in &assignments {
        if !super::assignments::is_valid_assignment(a) {
            return Err(AppError::BadRequest(
                format!("invalid assignment: {a}").into(),
            ));
        }
    }
    if !assignments.iter().any(|a| a == "viewer") {
        assignments.insert(0, "viewer".to_string());
    }

    let failed = |action: &'static str, message: &'static str| {
        move |e: sqlx::Error| {
            tracing::error!(error = %e, "organizations: {action} failed");
            AppError::InternalMsg(message.into())
        }
    };
    let mut tx = pool
        .begin()
        .await
        .map_err(failed("begin invitation", "failed to create invitation"))?;

    let existing: i64 = sqlx::query_scalar(
        r#"SELECT COUNT(*) FROM org_members m INNER JOIN users u ON u.id = m.user_id
           WHERE m.org_id = $1 AND u.email = $2"#,
    )
    .bind(org_id)
    .bind(email)
    .fetch_one(&mut *tx)
    .await
    .map_err(failed(
        "check membership",
        "failed to check existing membership",
    ))?;
    if existing > 0 {
        return Err(AppError::Conflict(
            "user is already a member of this organization".into(),
        ));
    }

    let pending: i64 = sqlx::query_scalar(
        r#"SELECT COUNT(*) FROM org_invitations
           WHERE org_id = $1 AND email = $2 AND status = 'pending' AND expires_at > NOW()"#,
    )
    .bind(org_id)
    .bind(email)
    .fetch_one(&mut *tx)
    .await
    .map_err(failed(
        "check invitations",
        "failed to check existing invitations",
    ))?;
    if pending > 0 {
        return Err(AppError::Conflict(
            "a pending invitation already exists for this email".into(),
        ));
    }
    invitation_limits::check(&mut tx, &user.user_id, org_id).await?;

    enforce_plan_team_member_cap_in(&mut tx, org_id, true).await?;

    let inv_id = uuid::Uuid::new_v4().simple().to_string();
    let token = uuid::Uuid::new_v4().simple().to_string();
    let token_hash = hash_oauth_token(&token);
    let now = codewire_orchestration_core::time_util::utc_naive_now();
    let expires_at = now + time::Duration::days(7);

    #[cfg(test)]
    invitation_refusals::fail_if_refused(&mut tx, invitation_refusals::Step::Invitation, email)
        .await
        .map_err(failed("create invitation", "failed to create invitation"))?;
    sqlx::query(
        r#"INSERT INTO org_invitations
            (id, org_id, email, role, invited_by, token_hash, status, expires_at, created_at, assignments)
           VALUES ($1, $2, $3, $4, $5, $6, 'pending', $7, $8, $9)"#,
    )
    .bind(&inv_id)
    .bind(org_id)
    .bind(email)
    .bind(role)
    .bind(&user.user_id)
    .bind(&token_hash)
    .bind(expires_at)
    .bind(now)
    .bind(&assignments)
    .execute(&mut *tx)
    .await
    .map_err(failed("create invitation", "failed to create invitation"))?;

    let inviter: Inviter = sqlx::query_as(r#"SELECT name, email FROM users WHERE id = $1"#)
        .bind(&user.user_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(failed("load inviter", "failed to create invitation"))?;
    let inviter_name = inviter.name.clone();
    #[cfg(test)]
    invitation_refusals::fail_if_refused(&mut tx, invitation_refusals::Step::Outbox, email)
        .await
        .map_err(failed(
            "queue invitation email",
            "failed to create invitation",
        ))?;
    let queued = sqlx::query(
        r#"INSERT INTO org_invitation_emails
               (invitation_id, recipient, org_id, org_name, org_slug, inviter, role)
           SELECT $1, $2, o.id, o.name, o.slug, $3, $4
             FROM organizations o
            WHERE o.id = $5"#,
    )
    .bind(&inv_id)
    .bind(email)
    .bind(inviter.display())
    .bind(role)
    .bind(org_id)
    .execute(&mut *tx)
    .await
    .map_err(failed(
        "queue invitation email",
        "failed to create invitation",
    ))?;
    // The invitation's foreign key already proved the organization exists.
    if queued.rows_affected() != 1 {
        return Err(AppError::InternalMsg("failed to create invitation".into()));
    }

    tx.commit()
        .await
        .map_err(failed("commit invitation", "failed to create invitation"))?;

    Ok(CreatedInvitation {
        invitation: OrgInvitation {
            id: inv_id,
            org_id: org_id.to_owned(),
            org_name: String::new(),
            email: email.to_string(),
            role: role.to_string(),
            invited_by: user.user_id.clone(),
            inviter_name,
            status: "pending".to_string(),
            expires_at: format_time(expires_at),
            created_at: format_time(now),
            accepted_at: None,
            org_slug: String::new(),
            assignments: Vec::new(),
            email_status: Some(InvitationEmailState::Pending),
            email_error: None,
        },
        token,
    })
}

pub(crate) async fn revoke_invitation_core(
    state: ApiState,
    user: AuthUser,
    org_id: String,
    invitation_id: String,
) -> AppResult<()> {
    require_org_admin(
        &state,
        &user,
        &org_id,
        "only owner or admin can revoke invitations",
    )
    .await?;

    run_organization_database_mutation(&state.pool, &org_id, async {
        let result = sqlx::query(
            r#"UPDATE org_invitations SET status = 'revoked'
               WHERE id = $1 AND org_id = $2 AND status = 'pending'"#,
        )
        .bind(&invitation_id)
        .bind(&org_id)
        .execute(&state.pool)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "organizations: revoke invitation failed");
            AppError::InternalMsg("failed to revoke invitation".into())
        })?;
        if result.rows_affected() == 0 {
            return Err(AppError::NotFound(
                "invitation not found or already processed".into(),
            ));
        }
        Ok(())
    })
    .await
}

// ── Org list / create (#38) ──────────────────────────────────────────────

#[derive(Debug)]
pub struct OrgWithRole {
    pub id: String,
    pub name: String,
    pub slug: String,
    pub created_by: String,
    pub created_at: String,
    pub updated_at: String,
    pub role: String,
    pub assignments: Vec<String>,
    pub billing_plan: String,
    pub billing_status: String,
    pub trial_ends_at: Option<String>,
    /// When the caller joined (#4519).
    pub joined_at: Option<String>,
    /// The caller is the only owner, so cannot leave (#4519).
    pub only_owner: bool,
    pub agent_chat: bool,
    pub automations: bool,
    pub cloud_activation_pending: bool,
    pub gvisor_environments: bool,
    pub assistant_channels: bool,
    pub tailscale: bool,
    pub artifacts: bool,
    pub rex_hub: bool,
    pub mesh_inbox: bool,
    pub otel_export: bool,
    pub nested_kvm: bool,
}

#[derive(Debug)]
pub struct Organization {
    pub id: String,
    pub name: String,
    pub slug: String,
    pub created_by: String,
    pub created_at: String,
    pub updated_at: String,
    pub agent_chat: bool,
    pub cloud_activation_pending: bool,
}

#[derive(Debug)]
pub struct CreateOrgBody {
    pub name: String,
    pub slug: String,
}

pub(crate) async fn list_organizations_core(
    state: ApiState,
    user: AuthUser,
) -> AppResult<Vec<OrgWithRole>> {
    list_memberships(&state.pool, &user).await
}

/// The organization of a request that doesn't name it by ID (#3747):
/// `selector` as an ID or slug, or when empty the caller's only one. An API
/// key sees only its own organization.
///
/// Always reads live `org_members` rows from Postgres without L1 caching.
/// Callers that do not re-lock `org_members` inside a write transaction (such
/// as `artifacts::*` and `ForkEnvironment`) rely on this as their live
/// membership gate.
pub(crate) async fn resolve_create_organization(
    pool: &sqlx::PgPool,
    user: &AuthUser,
    selector: &str,
) -> AppResult<String> {
    select_create_organization(&list_memberships(pool, user).await?, selector.trim())
}

/// `CreateEnvironment`-only organization resolver fronted by a short-TTL
/// in-process L1 cache keyed by `(user_id, api_key_org_scope, selector)` so
/// repeated creates passing an org slug or default selector skip
/// `list_memberships`.
///
/// Never caches errors, and `CreateEnvironment`'s `TX1` still locks
/// `organizations` and `org_members` atomically so revoked membership or org
/// deletion fails closed on write. Callers without that transactional re-lock
/// must use [`resolve_create_organization`] instead.
pub(crate) async fn resolve_create_organization_for_environment_create(
    pool: &sqlx::PgPool,
    user: &AuthUser,
    selector: &str,
) -> AppResult<String> {
    resolve_create_organization_with_l1(
        pool,
        user,
        selector,
        crate::api::create::admission_cache::global_org_selector_l1_cache(),
    )
    .await
}

async fn resolve_create_organization_with_l1(
    pool: &sqlx::PgPool,
    user: &AuthUser,
    selector: &str,
    l1: Option<&crate::api::create::admission_cache::OrgSelectorL1Cache>,
) -> AppResult<String> {
    let trimmed = selector.trim();
    let api_key_org = user
        .via_api_key
        .then_some(user.org_id.as_deref())
        .flatten()
        .filter(|org| !org.is_empty());
    if let Some(org_id) = l1.and_then(|cache| cache.get(&user.user_id, api_key_org, trimmed))
        && user.permits_organization(&org_id)
    {
        return Ok(org_id);
    }
    let org_id = resolve_create_organization(pool, user, trimmed).await?;
    if let Some(cache) = l1
        && user.permits_organization(&org_id)
    {
        cache.insert(&user.user_id, api_key_org, trimmed, org_id.clone());
    }
    Ok(org_id)
}

fn select_create_organization(orgs: &[OrgWithRole], selector: &str) -> AppResult<String> {
    let selector = selector.trim();
    let refused = |code, detail| {
        Err(crate::api::environments::coded(
            axum::http::StatusCode::CONFLICT,
            code,
            detail,
        ))
    };
    if !selector.is_empty() {
        return match orgs
            .iter()
            .find(|org| org.id == selector || org.slug == selector)
        {
            Some(org) => Ok(org.id.clone()),
            None => refused(
                "organization_not_available",
                "the organization is not available to the caller",
            ),
        };
    }
    match orgs {
        [] => refused("no_organizations", "the caller has no organizations"),
        [org] => Ok(org.id.clone()),
        _ => refused(
            "organization_not_selected",
            "the caller has several organizations and selected none",
        ),
    }
}

/// The caller's organizations with their role and assignments in each, read
/// in one statement: one database round trip whatever the number of
/// organizations.
async fn list_memberships(pool: &sqlx::PgPool, user: &AuthUser) -> AppResult<Vec<OrgWithRole>> {
    let scoped = user.via_api_key && user.org_id.as_deref().is_some_and(|o| !o.is_empty());

    let base = r#"SELECT o.id, o.name, o.slug, o.created_by, o.created_at, o.updated_at,
                         m.role, m.created_at AS joined_at, o.billing_plan,
                         (m.role = 'owner' AND NOT EXISTS (
                             SELECT 1 FROM org_members other
                             WHERE other.org_id = o.id AND other.role = 'owner'
                               AND other.user_id <> m.user_id)) AS only_owner,
                         o.billing_status, o.trial_ends_at, o.agent_chat, o.automations_enabled,
                         o.gvisor_environments_enabled,
                         o.cloud_activated_at IS NULL AS cloud_activation_pending,
                         o.assistant_channels_enabled,
                         o.artifacts_enabled, o.rex_hub_enabled, o.mesh_inbox_enabled,
                         o.otel_export_enabled, o.nested_kvm_enabled,
                         ARRAY(SELECT a.assignment FROM org_member_assignments a
                                WHERE a.org_member_id = m.id) AS assignments
                  FROM organizations o
                  INNER JOIN org_members m ON m.org_id = o.id
                  WHERE m.user_id = $1"#;
    let q = if scoped {
        format!("{base} AND o.id = $2 ORDER BY o.created_at DESC")
    } else {
        format!("{base} ORDER BY o.created_at DESC")
    };
    let mut query = sqlx::query(sqlx::AssertSqlSafe(q.as_str())).bind(&user.user_id);
    if scoped {
        query = query.bind(user.org_id.as_deref().unwrap());
    }
    let rows = query.fetch_all(pool).await.map_err(|e| {
        tracing::error!(error = %e, "organizations: list failed");
        AppError::InternalMsg("failed to list organizations".into())
    })?;

    let mut result = Vec::with_capacity(rows.len());
    for r in &rows {
        let created_at: time::PrimitiveDateTime =
            r.try_get("created_at").map_err(AppError::from)?;
        let updated_at: time::PrimitiveDateTime =
            r.try_get("updated_at").map_err(AppError::from)?;
        let trial_ends_at: Option<time::PrimitiveDateTime> =
            r.try_get("trial_ends_at").map_err(AppError::from)?;
        let joined_at: Option<time::PrimitiveDateTime> =
            r.try_get("joined_at").map_err(AppError::from)?;
        result.push(OrgWithRole {
            id: r.try_get("id").map_err(AppError::from)?,
            name: r.try_get("name").map_err(AppError::from)?,
            slug: r.try_get("slug").map_err(AppError::from)?,
            created_by: r.try_get("created_by").map_err(AppError::from)?,
            created_at: format_time(created_at),
            updated_at: format_time(updated_at),
            role: r.try_get("role").map_err(AppError::from)?,
            assignments: r.try_get("assignments").map_err(AppError::from)?,
            billing_plan: r.try_get("billing_plan").map_err(AppError::from)?,
            billing_status: r.try_get("billing_status").map_err(AppError::from)?,
            trial_ends_at: trial_ends_at.map(format_time),
            joined_at: joined_at.map(format_time),
            only_owner: r.try_get("only_owner").map_err(AppError::from)?,
            agent_chat: r.try_get("agent_chat").map_err(AppError::from)?,
            automations: r.try_get("automations_enabled").map_err(AppError::from)?,
            cloud_activation_pending: r
                .try_get("cloud_activation_pending")
                .map_err(AppError::from)?,
            gvisor_environments: r
                .try_get("gvisor_environments_enabled")
                .map_err(AppError::from)?,
            assistant_channels: r
                .try_get("assistant_channels_enabled")
                .map_err(AppError::from)?,
            tailscale: true,
            artifacts: r.try_get("artifacts_enabled").map_err(AppError::from)?,
            rex_hub: r.try_get("rex_hub_enabled").map_err(AppError::from)?,
            mesh_inbox: r.try_get("mesh_inbox_enabled").map_err(AppError::from)?,
            otel_export: r.try_get("otel_export_enabled").map_err(AppError::from)?,
            nested_kvm: r.try_get("nested_kvm_enabled").map_err(AppError::from)?,
        });
    }
    Ok(result)
}

/// Test-only refusals (#4613): an invitation test makes one step of
/// CreateInvitation fail for one recipient. The step runs a statement
/// PostgreSQL rejects inside the real transaction, so the rollback and the
/// error path are the production ones, and no DDL locks the tables that
/// parallel tests use.
#[cfg(test)]
pub(crate) mod invitation_refusals {
    use std::sync::Mutex;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum Step {
        Invitation,
        Outbox,
    }

    static REFUSED: Mutex<Vec<(Step, String)>> = Mutex::new(Vec::new());

    pub(crate) fn refuse(step: Step, recipient: &str) {
        REFUSED.lock().unwrap().push((step, recipient.to_owned()));
    }

    pub(crate) fn clear(recipient: &str) {
        REFUSED
            .lock()
            .unwrap()
            .retain(|(_, refused)| refused != recipient);
    }

    pub(super) async fn fail_if_refused(
        conn: &mut sqlx::PgConnection,
        step: Step,
        recipient: &str,
    ) -> sqlx::Result<()> {
        let refused = REFUSED
            .lock()
            .unwrap()
            .iter()
            .any(|(at, refused)| *at == step && refused == recipient);
        if refused {
            sqlx::query("SELECT 1 / 0").execute(conn).await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod departure_database_tests;
#[cfg(test)]
mod invitation_database_tests;
#[cfg(test)]
mod invitation_limit_database_tests;
#[cfg(test)]
mod membership_database_tests;
#[cfg(test)]
mod signup_credit_database_tests;

fn caller_is_owner(caller_role: &str) -> bool {
    caller_role == "owner"
}

#[cfg(test)]
mod tests {
    use super::*;

    fn membership(id: &str, slug: &str) -> OrgWithRole {
        OrgWithRole {
            id: id.into(),
            slug: slug.into(),
            name: String::new(),
            created_by: String::new(),
            created_at: String::new(),
            updated_at: String::new(),
            role: "member".into(),
            assignments: Vec::new(),
            billing_plan: String::new(),
            billing_status: String::new(),
            trial_ends_at: None,
            joined_at: None,
            only_owner: false,
            agent_chat: false,
            automations: false,
            cloud_activation_pending: false,
            gvisor_environments: false,
            assistant_channels: false,
            tailscale: false,
            artifacts: false,
            rex_hub: false,
            mesh_inbox: false,
            otel_export: false,
            nested_kvm: false,
        }
    }

    /// #3747: the same choices and refusals the CLI made after listing.
    #[test]
    fn a_create_resolves_its_organization_by_the_clis_rules() {
        let one = [membership("org-1", "first")];
        let two = [membership("org-1", "first"), membership("org-2", "second")];
        let chosen = |orgs: &[OrgWithRole], selector: &str| {
            select_create_organization(orgs, selector).unwrap()
        };
        assert_eq!(chosen(&one, ""), "org-1");
        assert_eq!(chosen(&two, "org-2"), "org-2");
        assert_eq!(chosen(&two, " second "), "org-2");
    }

    /// #3747: the CLI tells these apart by reason, and none can be mistaken
    /// for the `org_not_found` an older server answers.
    #[test]
    fn its_refusals_render_as_failed_preconditions() {
        use codewire_server_core::connect_error::{ConnectCode, ConnectError, ConnectErrorDetail};
        let two = [membership("org-1", "first"), membership("org-2", "second")];
        for (orgs, selector, reason) in [
            (&[][..], "", "NO_ORGANIZATIONS"),
            (&[][..], "first", "ORGANIZATION_NOT_AVAILABLE"),
            (&two[..], "absent", "ORGANIZATION_NOT_AVAILABLE"),
            (&two[..], "", "ORGANIZATION_NOT_SELECTED"),
        ] {
            let error = select_create_organization(orgs, selector).unwrap_err();
            let rendered = ConnectError::from_app_error(&error, None);
            assert_eq!(rendered.code, ConnectCode::FailedPrecondition);
            let ConnectErrorDetail::ErrorInfo(info) = &rendered.details[0] else {
                panic!("expected ErrorInfo detail, got {:?}", rendered.details);
            };
            assert_eq!(info.reason, reason);
        }
    }

    #[test]
    fn created_invitation_debug_redacts_one_time_capability() {
        let created = CreatedInvitation {
            invitation: OrgInvitation {
                id: "invitation".into(),
                org_id: "org".into(),
                org_name: "Organization".into(),
                email: "invitee@example.test".into(),
                role: "member".into(),
                invited_by: "owner".into(),
                inviter_name: None,
                status: "pending".into(),
                expires_at: "2026-09-06T00:00:00Z".into(),
                created_at: "2026-09-05T00:00:00Z".into(),
                accepted_at: None,
                org_slug: String::new(),
                assignments: Vec::new(),
                email_status: None,
                email_error: None,
            },
            token: "invitation-capability-marker".into(),
        };

        let diagnostic = format!("{created:?}");
        assert!(!diagnostic.contains("invitation-capability-marker"));
        assert!(diagnostic.contains("[REDACTED]"));
    }

    #[test]
    fn owner_only_management_refuses_admin_and_super_admin_members() {
        assert!(caller_is_owner("owner"));
        assert!(!caller_is_owner("admin"));
        assert!(!caller_is_owner("member"));
    }

    #[tokio::test]
    async fn resolve_create_organization_bypasses_org_selector_l1_cache() {
        use std::time::Duration;

        let pool = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(Duration::from_millis(200))
            .connect_lazy("postgres://synthetic@127.0.0.1:1/synthetic")
            .unwrap();
        let user = AuthUser {
            user_id: "user-1".into(),
            org_id: None,
            is_admin: false,
            via_api_key: false,
        };
        let cache = crate::api::create::admission_cache::OrgSelectorL1Cache::new(
            Duration::from_secs(60),
            8,
        );
        cache.insert(&user.user_id, None, "acme", "org-1".to_owned());

        // CreateEnvironment's L1-backed helper serves the cached selector without querying Postgres.
        assert_eq!(
            resolve_create_organization_with_l1(&pool, &user, "acme", Some(&cache))
                .await
                .unwrap(),
            "org-1"
        );

        // Live resolve_create_organization (used by artifacts::* and ForkEnvironment)
        // never reads OrgSelectorL1Cache and must hit Postgres.
        let err = resolve_create_organization(&pool, &user, "acme")
            .await
            .unwrap_err();
        assert!(
            matches!(err, AppError::InternalMsg(ref msg) if msg == "failed to list organizations"),
            "expected live list_memberships DB query failure, got {err:?}"
        );
    }
}
