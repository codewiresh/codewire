//! Organization-scoped sandbox identity audit view (#7467;
//! docs/dev/SANDBOX-IDENTITY.md, "Audit").
//!
//! Only organization owners and admins (`can_admin`) read these records.

use axum::http::StatusCode;
use codewire_server_core::AppResult;
use codewire_server_core::auth::AuthUser;
use sqlx::PgPool;
use time::{OffsetDateTime, PrimitiveDateTime};

use super::require_org_admin;
use crate::api::environments::coded;

pub const DEFAULT_AUDIT_LIMIT: i32 = 50;
pub const MAX_AUDIT_LIMIT: i32 = 200;

#[derive(Debug, Clone, Default)]
pub struct ListIdentityAuditParams<'a> {
    pub environment_id: Option<&'a str>,
    pub action: Option<&'a str>,
    pub limit: i32,
    pub offset: i32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityAuditEntry {
    pub id: String,
    pub timestamp: OffsetDateTime,
    pub action: String,
    pub actor_user_id: String,
    pub actor_email: String,
    pub environment_id: String,
    pub group: String,
    pub operation: String,
    pub expires_at: Option<OffsetDateTime>,
    pub metadata_json: String,
}

#[derive(sqlx::FromRow)]
struct AuditRow {
    id: String,
    timestamp: PrimitiveDateTime,
    action: String,
    user_id: Option<String>,
    actor_email: Option<String>,
    metadata: Option<serde_json::Value>,
}

pub async fn list_identity_audit_logs(
    pool: &PgPool,
    user: &AuthUser,
    org_id: &str,
    params: ListIdentityAuditParams<'_>,
) -> AppResult<Vec<IdentityAuditEntry>> {
    require_org_admin(pool, user, org_id).await?;
    let limit = if params.limit == 0 {
        DEFAULT_AUDIT_LIMIT
    } else {
        params.limit
    };
    if !(1..=MAX_AUDIT_LIMIT).contains(&limit) || params.offset < 0 {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_pagination",
            "limit must be between 1 and 200 and offset must be non-negative",
        ));
    }

    let rows: Vec<AuditRow> = sqlx::query_as(
        "SELECT a.id, a.timestamp, a.action, a.user_id, u.email AS actor_email, a.metadata \
           FROM audit_logs a \
           LEFT JOIN users u ON u.id = a.user_id \
          WHERE a.metadata->>'org_id' = $1 \
            AND (a.action LIKE 'identity.%' OR a.action = 'environment.access.granted') \
            AND ($2::text IS NULL OR a.metadata->>'environment_id' = $2) \
            AND ($3::text IS NULL OR a.action = $3) \
          ORDER BY a.timestamp DESC, a.id DESC \
          LIMIT $4 OFFSET $5",
    )
    .bind(org_id)
    .bind(params.environment_id)
    .bind(params.action)
    .bind(i64::from(limit))
    .bind(i64::from(params.offset))
    .fetch_all(pool)
    .await?;

    Ok(rows.into_iter().map(row_to_entry).collect())
}

fn row_to_entry(row: AuditRow) -> IdentityAuditEntry {
    let metadata = row.metadata.unwrap_or(serde_json::Value::Null);
    let field = |name: &str| {
        metadata
            .get(name)
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    let expires_at = metadata
        .get("expires_at")
        .and_then(serde_json::Value::as_str)
        .and_then(|raw| codewire_orchestration_core::time_util::parse_rfc3339_utc(raw).ok());
    let metadata_json = if metadata.is_null() {
        String::new()
    } else {
        serde_json::to_string(&metadata).unwrap_or_default()
    };
    IdentityAuditEntry {
        id: row.id,
        timestamp: row.timestamp.assume_utc(),
        action: row.action,
        actor_user_id: row.user_id.unwrap_or_default(),
        actor_email: row.actor_email.unwrap_or_default(),
        environment_id: field("environment_id"),
        group: field("group"),
        operation: field("operation"),
        expires_at,
        metadata_json,
    }
}
