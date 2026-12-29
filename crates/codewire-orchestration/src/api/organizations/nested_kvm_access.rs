//! Organization-side nested KVM access status and self-serve request flow
//! (#9010).

use axum::http::StatusCode;
use codewire_server_core::auth::AuthUser;
use codewire_server_core::org::{can_admin, user_org_role};
use codewire_server_core::{AppError, AppResult};
use sqlx::Row;

use crate::api::ApiState;
use crate::api::admin::NestedKvmAccessRequestRecord;
use crate::api::environments::{coded_owned, format_time};
use crate::api::secrets::{forbidden, log_audit};

const MAX_REASON_LEN: usize = 2000;

#[derive(Debug, Clone)]
pub struct OrgNestedKvmAccessStatus {
    pub nested_kvm_enabled: bool,
    pub latest_request: Option<NestedKvmAccessRequestRecord>,
    pub requests: Vec<NestedKvmAccessRequestRecord>,
}

fn map_row(row: &sqlx::postgres::PgRow) -> AppResult<NestedKvmAccessRequestRecord> {
    let created_at: time::OffsetDateTime = row.try_get("created_at").map_err(AppError::from)?;
    let reviewed_at: Option<time::OffsetDateTime> =
        row.try_get("reviewed_at").map_err(AppError::from)?;
    let updated_at: time::OffsetDateTime = row.try_get("updated_at").map_err(AppError::from)?;
    Ok(NestedKvmAccessRequestRecord {
        id: row.try_get("id").map_err(AppError::from)?,
        organization_id: row.try_get("org_id").map_err(AppError::from)?,
        organization_name: row.try_get("org_name").map_err(AppError::from)?,
        organization_slug: row.try_get("org_slug").map_err(AppError::from)?,
        requester_user_id: row.try_get("requester_user_id").map_err(AppError::from)?,
        requester_email: row.try_get("requester_email").map_err(AppError::from)?,
        reason: row.try_get("reason").map_err(AppError::from)?,
        status: row.try_get("status").map_err(AppError::from)?,
        reviewer_user_id: row.try_get("reviewer_user_id").map_err(AppError::from)?,
        review_note: row.try_get("review_note").map_err(AppError::from)?,
        created_at: format_time(time::PrimitiveDateTime::new(
            created_at.date(),
            created_at.time(),
        )),
        reviewed_at: reviewed_at
            .map(|ts| format_time(time::PrimitiveDateTime::new(ts.date(), ts.time()))),
        updated_at: format_time(time::PrimitiveDateTime::new(
            updated_at.date(),
            updated_at.time(),
        )),
        organization_nested_kvm_enabled: row
            .try_get("organization_nested_kvm_enabled")
            .map_err(AppError::from)?,
    })
}

/// Returns whether the organization has nested KVM enabled and its access
/// request history. Any organization member may read.
pub(crate) async fn get_nested_kvm_access_status_core(
    state: ApiState,
    user: AuthUser,
    org_id: String,
) -> AppResult<OrgNestedKvmAccessStatus> {
    user_org_role(&state.pool, &user, &org_id)
        .await?
        .ok_or_else(|| AppError::NotFound("organization not found".into()))?;

    let enabled: Option<bool> =
        sqlx::query_scalar("SELECT nested_kvm_enabled FROM organizations WHERE id = $1")
            .bind(&org_id)
            .fetch_optional(&state.pool)
            .await
            .map_err(|error| {
                tracing::error!(error = %error, "organizations: read nested_kvm status");
                AppError::InternalMsg("failed to read nested KVM access status".into())
            })?;
    let nested_kvm_enabled =
        enabled.ok_or_else(|| AppError::NotFound("organization not found".into()))?;

    let rows = sqlx::query(
        r#"SELECT r.id, r.org_id, o.name AS org_name, o.slug AS org_slug,
                  r.requester_user_id, u.email AS requester_email,
                  r.reason, r.status, r.reviewer_user_id, r.review_note,
                  r.created_at, r.reviewed_at, r.updated_at,
                  o.nested_kvm_enabled AS organization_nested_kvm_enabled
           FROM nested_kvm_access_requests r
           INNER JOIN organizations o ON o.id = r.org_id
           LEFT JOIN users u ON u.id = r.requester_user_id
           WHERE r.org_id = $1
           ORDER BY r.created_at DESC
           LIMIT 50"#,
    )
    .bind(&org_id)
    .fetch_all(&state.pool)
    .await
    .map_err(|error| {
        tracing::error!(error = %error, "organizations: list nested_kvm requests");
        AppError::InternalMsg("failed to read nested KVM access requests".into())
    })?;

    let requests: Vec<NestedKvmAccessRequestRecord> =
        rows.iter().map(map_row).collect::<AppResult<Vec<_>>>()?;
    let latest_request = requests.first().cloned();
    Ok(OrgNestedKvmAccessStatus {
        nested_kvm_enabled,
        latest_request,
        requests,
    })
}

/// Submits a pending nested KVM access request for an organization. Restricted
/// to organization owners and admins.
pub(crate) async fn request_nested_kvm_access_core(
    state: ApiState,
    user: AuthUser,
    org_id: String,
    reason: String,
) -> AppResult<NestedKvmAccessRequestRecord> {
    let role = user_org_role(&state.pool, &user, &org_id)
        .await?
        .ok_or_else(|| AppError::NotFound("organization not found".into()))?;
    if !can_admin(&role, &[]) {
        return Err(forbidden(
            "only organization owners and admins can request nested KVM access",
        ));
    }

    let trimmed = reason.trim();
    if trimmed.is_empty() || trimmed.chars().count() > MAX_REASON_LEN {
        return Err(AppError::BadRequest(
            format!("reason is required and must be at most {MAX_REASON_LEN} characters").into(),
        ));
    }

    let mut tx = state.pool.begin().await.map_err(|error| {
        tracing::error!(error = %error, "organizations: start nested_kvm request");
        AppError::InternalMsg("failed to submit nested KVM access request".into())
    })?;

    let org_row: Option<(String, bool)> = sqlx::query_as(
        "SELECT deletion_state, nested_kvm_enabled FROM organizations WHERE id = $1 FOR UPDATE",
    )
    .bind(&org_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|error| {
        tracing::error!(error = %error, "organizations: lock org for nested_kvm request");
        AppError::InternalMsg("failed to submit nested KVM access request".into())
    })?;
    let (deletion_state, nested_kvm_enabled) =
        org_row.ok_or_else(|| AppError::NotFound("organization not found".into()))?;
    if deletion_state != "active" {
        return Err(coded_owned(
            StatusCode::PRECONDITION_FAILED,
            "organization_deleting",
            "cannot request nested KVM access while the organization is being deleted".into(),
        ));
    }
    if nested_kvm_enabled {
        return Err(coded_owned(
            StatusCode::CONFLICT,
            "nested_kvm_already_enabled",
            "nested KVM access is already enabled for this organization".into(),
        ));
    }

    let request_id = uuid::Uuid::new_v4().to_string();
    let insert_result = sqlx::query(
        r#"INSERT INTO nested_kvm_access_requests (id, org_id, requester_user_id, reason, status)
           VALUES ($1, $2, $3, $4, 'pending')"#,
    )
    .bind(&request_id)
    .bind(&org_id)
    .bind(&user.user_id)
    .bind(trimmed)
    .execute(&mut *tx)
    .await;

    if let Err(error) = insert_result {
        if let Some(db_err) = error.as_database_error()
            && db_err.code().as_deref() == Some("23505")
        {
            return Err(coded_owned(
                StatusCode::CONFLICT,
                "nested_kvm_request_already_pending",
                "this organization already has a pending nested KVM access request".into(),
            ));
        }
        tracing::error!(error = %error, "organizations: insert nested_kvm request");
        return Err(AppError::InternalMsg(
            "failed to submit nested KVM access request".into(),
        ));
    }

    let row = sqlx::query(
        r#"SELECT r.id, r.org_id, o.name AS org_name, o.slug AS org_slug,
                  r.requester_user_id, u.email AS requester_email,
                  r.reason, r.status, r.reviewer_user_id, r.review_note,
                  r.created_at, r.reviewed_at, r.updated_at,
                  o.nested_kvm_enabled AS organization_nested_kvm_enabled
           FROM nested_kvm_access_requests r
           INNER JOIN organizations o ON o.id = r.org_id
           LEFT JOIN users u ON u.id = r.requester_user_id
           WHERE r.id = $1"#,
    )
    .bind(&request_id)
    .fetch_one(&mut *tx)
    .await
    .map_err(|error| {
        tracing::error!(error = %error, "organizations: read inserted nested_kvm request");
        AppError::InternalMsg("failed to submit nested KVM access request".into())
    })?;
    let record = map_row(&row)?;

    tx.commit().await.map_err(|error| {
        tracing::error!(error = %error, "organizations: commit nested_kvm request");
        AppError::InternalMsg("failed to submit nested KVM access request".into())
    })?;

    log_audit(
        &state,
        "organization.nested_kvm.access_requested",
        &user.user_id,
        serde_json::json!({
            "organization_id": org_id,
            "request_id": record.id,
        }),
        "info",
    )
    .await;

    Ok(record)
}
