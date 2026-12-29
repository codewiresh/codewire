//! Admin toggle and review queue for per-organization hosted Metal V2 nested
//! KVM opt-in (#8818, #9010).

use codewire_server_core::{AppError, AppResult};
use sqlx::{Postgres, Row, Transaction};

use crate::api::environments::format_time;

const MAX_REVIEW_NOTE_LEN: usize = 2000;
const DEFAULT_LIST_LIMIT: i64 = 100;
const MAX_LIST_LIMIT: i64 = 500;

/// One row from `nested_kvm_access_requests` joined with organization and
/// requester display fields.
#[derive(Debug, Clone)]
pub struct NestedKvmAccessRequestRecord {
    pub id: String,
    pub organization_id: String,
    pub organization_name: String,
    pub organization_slug: String,
    pub requester_user_id: Option<String>,
    pub requester_email: Option<String>,
    pub reason: String,
    pub status: String,
    pub reviewer_user_id: Option<String>,
    pub review_note: Option<String>,
    pub created_at: String,
    pub reviewed_at: Option<String>,
    pub updated_at: String,
    pub organization_nested_kvm_enabled: bool,
}

fn validate_review_note(review_note: &str) -> AppResult<Option<String>> {
    let trimmed = review_note.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().count() > MAX_REVIEW_NOTE_LEN {
        return Err(AppError::BadRequest(
            format!("review note must be at most {MAX_REVIEW_NOTE_LEN} characters").into(),
        ));
    }
    Ok(Some(trimmed.to_owned()))
}

fn map_request_row(row: &sqlx::postgres::PgRow) -> AppResult<NestedKvmAccessRequestRecord> {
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

async fn fetch_request_by_id_in_tx(
    transaction: &mut Transaction<'_, Postgres>,
    request_id: &str,
) -> AppResult<NestedKvmAccessRequestRecord> {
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
    .bind(request_id)
    .fetch_optional(&mut **transaction)
    .await
    .map_err(|error| {
        tracing::error!(error = %error, "admin: fetch nested_kvm access request");
        AppError::InternalMsg("failed to read the nested KVM access request".into())
    })?
    .ok_or_else(|| AppError::NotFound("nested KVM access request not found".into()))?;
    map_request_row(&row)
}

pub(crate) async fn set_organization_nested_kvm_in_tx(
    transaction: &mut Transaction<'_, Postgres>,
    actor_user_id: &str,
    organization_id: &str,
    nested_kvm: bool,
) -> AppResult<bool> {
    let failure = |action: &'static str| {
        move |error| {
            tracing::error!(error = %error, action, "admin: organization nested_kvm");
            AppError::InternalMsg("failed to update the organization's nested KVM setting".into())
        }
    };
    let previous: Option<bool> =
        sqlx::query_scalar("SELECT nested_kvm_enabled FROM organizations WHERE id = $1 FOR UPDATE")
            .bind(organization_id)
            .fetch_optional(&mut **transaction)
            .await
            .map_err(failure("read the organization"))?;
    let previous = previous.ok_or_else(|| AppError::NotFound("organization not found".into()))?;
    if previous == nested_kvm {
        return Ok(previous);
    }
    sqlx::query(
        "UPDATE organizations SET nested_kvm_enabled = $2, updated_at = NOW() WHERE id = $1",
    )
    .bind(organization_id)
    .bind(nested_kvm)
    .execute(&mut **transaction)
    .await
    .map_err(failure("update the organization"))?;
    sqlx::query(
        r#"INSERT INTO audit_logs (id, timestamp, action, user_id, metadata, severity)
           VALUES (gen_random_uuid()::text, NOW(), 'admin.organization.nested_kvm_set', $1, $2, 'warn')"#,
    )
    .bind(actor_user_id)
    .bind(serde_json::json!({
        "organization_id": organization_id,
        "previous": previous,
        "nested_kvm": nested_kvm,
    }))
    .execute(&mut **transaction)
    .await
    .map_err(failure("record the audit entry"))?;
    Ok(previous)
}

/// Updates the organization nested KVM opt-in switch and its audit entry in one
/// transaction. Strictly defaults to `false`; enabling it grants nested KVM
/// only on non-confidential `metal-v2` sandboxes.
pub async fn set_organization_nested_kvm_core(
    pool: &sqlx::PgPool,
    actor_user_id: &str,
    organization_id: &str,
    nested_kvm: bool,
) -> AppResult<bool> {
    let mut transaction = pool.begin().await.map_err(|error| {
        tracing::error!(error = %error, "admin: start organization nested_kvm update");
        AppError::InternalMsg("failed to update the organization's nested KVM setting".into())
    })?;
    let previous = set_organization_nested_kvm_in_tx(
        &mut transaction,
        actor_user_id,
        organization_id,
        nested_kvm,
    )
    .await?;
    transaction.commit().await.map_err(|error| {
        tracing::error!(error = %error, "admin: commit organization nested_kvm update");
        AppError::InternalMsg("failed to update the organization's nested KVM setting".into())
    })?;
    codewire_server_core::hot_cache::invalidate_org_entitlements(organization_id).await;
    Ok(previous)
}

/// Lists nested KVM access requests newest first, optionally filtered by status
/// (`pending`, `approved`, `denied`, `revoked`) and/or `organization_id`.
pub async fn list_nested_kvm_access_requests_core(
    pool: &sqlx::PgPool,
    status: Option<&str>,
    organization_id: Option<&str>,
    limit: i32,
) -> AppResult<Vec<NestedKvmAccessRequestRecord>> {
    let status = status.map(str::trim).filter(|s| !s.is_empty());
    if let Some(status) = status
        && !matches!(status, "pending" | "approved" | "denied" | "revoked")
    {
        return Err(AppError::BadRequest(
            "status must be pending, approved, denied, or revoked".into(),
        ));
    }
    let organization_id = organization_id.map(str::trim).filter(|s| !s.is_empty());
    let limit = if limit <= 0 {
        DEFAULT_LIST_LIMIT
    } else {
        i64::from(limit).min(MAX_LIST_LIMIT)
    };
    let rows = sqlx::query(
        r#"SELECT r.id, r.org_id, o.name AS org_name, o.slug AS org_slug,
                  r.requester_user_id, u.email AS requester_email,
                  r.reason, r.status, r.reviewer_user_id, r.review_note,
                  r.created_at, r.reviewed_at, r.updated_at,
                  o.nested_kvm_enabled AS organization_nested_kvm_enabled
           FROM nested_kvm_access_requests r
           INNER JOIN organizations o ON o.id = r.org_id
           LEFT JOIN users u ON u.id = r.requester_user_id
           WHERE ($1::text IS NULL OR r.status = $1)
             AND ($2::text IS NULL OR r.org_id = $2)
           ORDER BY CASE WHEN r.status = 'pending' THEN 0 ELSE 1 END,
                    r.created_at DESC
           LIMIT $3"#,
    )
    .bind(status)
    .bind(organization_id)
    .bind(limit)
    .fetch_all(pool)
    .await
    .map_err(|error| {
        tracing::error!(error = %error, "admin: list nested_kvm access requests");
        AppError::InternalMsg("failed to list nested KVM access requests".into())
    })?;
    rows.iter().map(map_request_row).collect()
}

/// Approves a pending nested KVM access request and atomically enables
/// `organizations.nested_kvm_enabled = true` with audit logging.
pub async fn approve_nested_kvm_access_request_core(
    pool: &sqlx::PgPool,
    actor_user_id: &str,
    request_id: &str,
    review_note: &str,
) -> AppResult<NestedKvmAccessRequestRecord> {
    let review_note = validate_review_note(review_note)?;
    let mut transaction = pool.begin().await.map_err(|error| {
        tracing::error!(error = %error, "admin: start nested_kvm approve");
        AppError::InternalMsg("failed to approve nested KVM access request".into())
    })?;
    let row: Option<(String, String)> = sqlx::query_as(
        "SELECT org_id, status FROM nested_kvm_access_requests WHERE id = $1 FOR UPDATE",
    )
    .bind(request_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|error| {
        tracing::error!(error = %error, "admin: lock nested_kvm request");
        AppError::InternalMsg("failed to approve nested KVM access request".into())
    })?;
    let (org_id, status) =
        row.ok_or_else(|| AppError::NotFound("nested KVM access request not found".into()))?;
    if status != "pending" {
        return Err(AppError::Conflict(
            format!("nested KVM access request is already {status}").into(),
        ));
    }
    sqlx::query(
        r#"UPDATE nested_kvm_access_requests
              SET status = 'approved',
                  reviewer_user_id = $2,
                  review_note = $3,
                  reviewed_at = NOW(),
                  updated_at = NOW()
            WHERE id = $1"#,
    )
    .bind(request_id)
    .bind(actor_user_id)
    .bind(review_note.as_deref())
    .execute(&mut *transaction)
    .await
    .map_err(|error| {
        tracing::error!(error = %error, "admin: update approved nested_kvm request");
        AppError::InternalMsg("failed to approve nested KVM access request".into())
    })?;
    set_organization_nested_kvm_in_tx(&mut transaction, actor_user_id, &org_id, true).await?;
    sqlx::query(
        r#"INSERT INTO audit_logs (id, timestamp, action, user_id, metadata, severity)
           VALUES (gen_random_uuid()::text, NOW(), 'admin.organization.nested_kvm_request_approved', $1, $2, 'warn')"#,
    )
    .bind(actor_user_id)
    .bind(serde_json::json!({
        "request_id": request_id,
        "organization_id": org_id,
        "review_note": review_note,
    }))
    .execute(&mut *transaction)
    .await
    .map_err(|error| {
        tracing::error!(error = %error, "admin: audit approved nested_kvm request");
        AppError::InternalMsg("failed to approve nested KVM access request".into())
    })?;
    let record = fetch_request_by_id_in_tx(&mut transaction, request_id).await?;
    transaction.commit().await.map_err(|error| {
        tracing::error!(error = %error, "admin: commit approved nested_kvm request");
        AppError::InternalMsg("failed to approve nested KVM access request".into())
    })?;
    codewire_server_core::hot_cache::invalidate_org_entitlements(&org_id).await;
    Ok(record)
}

/// Denies a pending nested KVM access request with an optional review note and
/// audit entry.
pub async fn deny_nested_kvm_access_request_core(
    pool: &sqlx::PgPool,
    actor_user_id: &str,
    request_id: &str,
    review_note: &str,
) -> AppResult<NestedKvmAccessRequestRecord> {
    let review_note = validate_review_note(review_note)?;
    let mut transaction = pool.begin().await.map_err(|error| {
        tracing::error!(error = %error, "admin: start nested_kvm deny");
        AppError::InternalMsg("failed to deny nested KVM access request".into())
    })?;
    let row: Option<(String, String)> = sqlx::query_as(
        "SELECT org_id, status FROM nested_kvm_access_requests WHERE id = $1 FOR UPDATE",
    )
    .bind(request_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(|error| {
        tracing::error!(error = %error, "admin: lock nested_kvm request for deny");
        AppError::InternalMsg("failed to deny nested KVM access request".into())
    })?;
    let (org_id, status) =
        row.ok_or_else(|| AppError::NotFound("nested KVM access request not found".into()))?;
    if status != "pending" {
        return Err(AppError::Conflict(
            format!("nested KVM access request is already {status}").into(),
        ));
    }
    sqlx::query(
        r#"UPDATE nested_kvm_access_requests
              SET status = 'denied',
                  reviewer_user_id = $2,
                  review_note = $3,
                  reviewed_at = NOW(),
                  updated_at = NOW()
            WHERE id = $1"#,
    )
    .bind(request_id)
    .bind(actor_user_id)
    .bind(review_note.as_deref())
    .execute(&mut *transaction)
    .await
    .map_err(|error| {
        tracing::error!(error = %error, "admin: update denied nested_kvm request");
        AppError::InternalMsg("failed to deny nested KVM access request".into())
    })?;
    sqlx::query(
        r#"INSERT INTO audit_logs (id, timestamp, action, user_id, metadata, severity)
           VALUES (gen_random_uuid()::text, NOW(), 'admin.organization.nested_kvm_request_denied', $1, $2, 'warn')"#,
    )
    .bind(actor_user_id)
    .bind(serde_json::json!({
        "request_id": request_id,
        "organization_id": org_id,
        "review_note": review_note,
    }))
    .execute(&mut *transaction)
    .await
    .map_err(|error| {
        tracing::error!(error = %error, "admin: audit denied nested_kvm request");
        AppError::InternalMsg("failed to deny nested KVM access request".into())
    })?;
    let record = fetch_request_by_id_in_tx(&mut transaction, request_id).await?;
    transaction.commit().await.map_err(|error| {
        tracing::error!(error = %error, "admin: commit denied nested_kvm request");
        AppError::InternalMsg("failed to deny nested KVM access request".into())
    })?;
    Ok(record)
}

/// Revokes an organization's nested KVM access atomically: sets
/// `organizations.nested_kvm_enabled = false`, transitions any approved
/// requests to `revoked`, and writes an audit entry.
pub async fn revoke_organization_nested_kvm_access_core(
    pool: &sqlx::PgPool,
    actor_user_id: &str,
    organization_id: &str,
    review_note: &str,
) -> AppResult<bool> {
    let review_note = validate_review_note(review_note)?;
    let mut transaction = pool.begin().await.map_err(|error| {
        tracing::error!(error = %error, "admin: start nested_kvm revoke");
        AppError::InternalMsg("failed to revoke nested KVM access".into())
    })?;
    let previous =
        set_organization_nested_kvm_in_tx(&mut transaction, actor_user_id, organization_id, false)
            .await?;
    sqlx::query(
        r#"UPDATE nested_kvm_access_requests
              SET status = 'revoked',
                  reviewer_user_id = $2,
                  review_note = COALESCE($3, review_note),
                  reviewed_at = NOW(),
                  updated_at = NOW()
            WHERE org_id = $1 AND status = 'approved'"#,
    )
    .bind(organization_id)
    .bind(actor_user_id)
    .bind(review_note.as_deref())
    .execute(&mut *transaction)
    .await
    .map_err(|error| {
        tracing::error!(error = %error, "admin: mark nested_kvm requests revoked");
        AppError::InternalMsg("failed to revoke nested KVM access".into())
    })?;
    sqlx::query(
        r#"INSERT INTO audit_logs (id, timestamp, action, user_id, metadata, severity)
           VALUES (gen_random_uuid()::text, NOW(), 'admin.organization.nested_kvm_revoked', $1, $2, 'warn')"#,
    )
    .bind(actor_user_id)
    .bind(serde_json::json!({
        "organization_id": organization_id,
        "previous_nested_kvm": previous,
        "review_note": review_note,
    }))
    .execute(&mut *transaction)
    .await
    .map_err(|error| {
        tracing::error!(error = %error, "admin: audit nested_kvm revoke");
        AppError::InternalMsg("failed to revoke nested KVM access".into())
    })?;
    transaction.commit().await.map_err(|error| {
        tracing::error!(error = %error, "admin: commit nested_kvm revoke");
        AppError::InternalMsg("failed to revoke nested KVM access".into())
    })?;
    codewire_server_core::hot_cache::invalidate_org_entitlements(organization_id).await;
    Ok(previous)
}
