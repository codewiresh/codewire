//! Transport-independent API-key operations used by Connect.
//!
//! Connect prevalidates the same predicates into typed validation details,
//! while these operations still reject invalid direct calls defensively.

use axum::http::StatusCode;
use codewire_server_core::auth::{
    ApiKeyPermission, ApiKeyPermissions, AuthUser, api_key_prefix, generate_api_key, hash_api_key,
};
use codewire_server_core::org::{can_admin, user_assignments, user_org_role};
use codewire_server_core::org_deletion::run_organization_database_mutation;
use codewire_server_core::{AppError, AppResult};
use time::{Duration, OffsetDateTime, PrimitiveDateTime};

use super::audit::{self, KeyLifecycleEvent};
use super::permissions::permissions_for_creator;
use sqlx::{PgPool, Row};

pub(crate) const MAX_API_KEY_EXPIRES_IN_DAYS: i32 = 3650;

const LIST_API_KEYS_QUERY: &str = r#"SELECT ak.id, ak.user_id, ak.org_id, ak.name, ak.key_prefix, ak.scopes,
              ak.permissions, ak.last_used_at, ak.expires_at, ak.disabled_at, ak.created_at,
              COALESCE(u.name, '')  AS created_by_name,
              COALESCE(u.email, '') AS created_by_email
         FROM api_keys ak
         LEFT JOIN users u ON u.id = ak.user_id
        WHERE ak.org_id = $1
        ORDER BY ak.created_at DESC"#;

/// Transport-independent representation of an API-key row.
#[derive(Debug)]
pub(crate) struct ApiKeyRecord {
    pub(crate) id: String,
    pub(crate) user_id: String,
    pub(crate) org_id: String,
    pub(crate) name: String,
    pub(crate) key_prefix: String,
    pub(crate) scopes: Vec<String>,
    /// Every permission the key holds; all of them for a key stored with
    /// none recorded.
    pub(crate) permissions: Vec<ApiKeyPermission>,
    pub(crate) last_used_at: Option<PrimitiveDateTime>,
    pub(crate) expires_at: Option<PrimitiveDateTime>,
    pub(crate) disabled_at: Option<PrimitiveDateTime>,
    pub(crate) created_at: PrimitiveDateTime,
    pub(crate) created_by_name: String,
    pub(crate) created_by_email: String,
}

pub(crate) struct CreatedApiKey {
    pub(crate) record: ApiKeyRecord,
    pub(crate) raw_key: String,
}

impl std::fmt::Debug for CreatedApiKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CreatedApiKey")
            .field("record", &self.record)
            .field("raw_key", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug)]
pub(crate) struct CreateApiKeyParams {
    pub(crate) name: String,
    pub(crate) scopes: Option<Vec<String>>,
    pub(crate) expires_in_days: Option<i32>,
    /// The permissions asked for, which may be none; `None` means every one
    /// the creator's role allows.
    pub(crate) permissions: Option<Vec<ApiKeyPermission>>,
}

#[derive(Debug)]
pub(crate) struct UpdateApiKeyParams {
    pub(crate) disabled: Option<bool>,
}

/// Shared semantic predicate used by REST's legacy error path and Connect's
/// typed validation path.
pub(crate) fn name_is_valid(name: &str) -> bool {
    !name.trim().is_empty()
}

/// Shared semantic predicate used by REST's legacy error path and Connect's
/// typed validation path.
pub(crate) fn expires_in_days_is_valid(expires_in_days: Option<i32>) -> bool {
    expires_in_days.is_none_or(|days| (1..=MAX_API_KEY_EXPIRES_IN_DAYS).contains(&days))
}

/// Shared semantic predicate used by REST's legacy error path and Connect's
/// typed validation path.
pub(crate) fn disabled_is_present(disabled: Option<bool>) -> bool {
    disabled.is_some()
}

/// `getUserOrgRole` → `huma.Error404NotFound("organization not found")`.
/// Unlike the environments' `require_org_member`, the huma 404 carries no
/// machine-readable code.
async fn require_org_role(pool: &PgPool, user: &AuthUser, org_id: &str) -> AppResult<String> {
    user_org_role(pool, user, org_id)
        .await?
        .ok_or_else(|| AppError::NotFound("organization not found".into()))
}

fn forbidden(detail: &'static str) -> AppError {
    // huma.Error403Forbidden(detail): status + detail, no code.
    AppError::Coded {
        status: StatusCode::FORBIDDEN,
        code: "",
        detail: detail.into(),
    }
}

pub(crate) fn api_key_expires_at(
    expires_in_days: Option<i32>,
) -> AppResult<Option<PrimitiveDateTime>> {
    if !expires_in_days_is_valid(expires_in_days) {
        return Err(AppError::BadRequest(
            format!("expires_in_days must be between 1 and {MAX_API_KEY_EXPIRES_IN_DAYS}").into(),
        ));
    }
    let Some(days) = expires_in_days else {
        return Ok(None);
    };
    OffsetDateTime::now_utc()
        .checked_add(Duration::days(i64::from(days)))
        .map(|t| Some(codewire_orchestration_core::time_util::to_primitive_utc(t)))
        .ok_or_else(|| AppError::BadRequest("expires_in_days is out of range".into()))
}

/// Scans the shared `APIKey` column list (the SELECT/RETURNING order is
/// identical across list/update).
fn scan_api_key(row: &sqlx::postgres::PgRow) -> Result<ApiKeyRecord, sqlx::Error> {
    let permissions = ApiKeyPermissions::from_stored(row.try_get("permissions")?)
        .map_err(|unknown| sqlx::Error::Decode(Box::new(unknown)))?
        .held();
    Ok(ApiKeyRecord {
        id: row.try_get("id")?,
        user_id: row.try_get("user_id")?,
        org_id: row.try_get("org_id")?,
        name: row.try_get("name")?,
        key_prefix: row.try_get("key_prefix")?,
        scopes: row.try_get("scopes")?,
        permissions,
        last_used_at: row.try_get("last_used_at")?,
        expires_at: row.try_get("expires_at")?,
        disabled_at: row.try_get("disabled_at")?,
        created_at: row.try_get("created_at")?,
        created_by_name: row.try_get("created_by_name").unwrap_or_default(),
        created_by_email: row.try_get("created_by_email").unwrap_or_default(),
    })
}

pub(crate) async fn create(
    pool: &PgPool,
    user: &AuthUser,
    org_id: &str,
    params: CreateApiKeyParams,
) -> AppResult<CreatedApiKey> {
    // A key is made only from a sign-in; a key can never make another.
    user.require_account_credential()?;
    let role = require_org_role(pool, user, org_id).await?;

    let name = params.name.trim();
    if !name_is_valid(name) {
        return Err(AppError::BadRequest("name is required".into()));
    }

    let raw = generate_api_key();
    let key_hash = hash_api_key(&raw);
    let key_prefix = api_key_prefix(&raw).to_string();
    let scopes = params.scopes.unwrap_or_default();

    let expires_at = api_key_expires_at(params.expires_in_days)?;
    let assignments = user_assignments(pool, org_id, &user.user_id).await?;
    let permissions = permissions_for_creator(
        params.permissions.as_deref(),
        can_admin(&role, &assignments),
    )?;
    let stored_permissions: Vec<&str> = permissions
        .iter()
        .map(|permission| permission.as_str())
        .collect();

    run_organization_database_mutation(pool, org_id, async {
        let mut tx = pool.begin().await.map_err(AppError::from)?;
        let row = sqlx::query(
            r#"INSERT INTO api_keys (user_id, org_id, name, key_hash, key_prefix, scopes, permissions, expires_at, created_at)
               VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW())
               RETURNING id, created_at, expires_at"#,
        )
        .bind(&user.user_id)
        .bind(org_id)
        .bind(name)
        .bind(&key_hash)
        .bind(&key_prefix)
        .bind(&scopes)
        .bind(&stored_permissions)
        .bind(expires_at)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "create api key failed");
            AppError::InternalMsg("failed to create api key".into())
        })?;

        let id: String = row.try_get("id").map_err(AppError::from)?;
        let created_at: PrimitiveDateTime = row.try_get("created_at").map_err(AppError::from)?;
        let stored_expires: Option<PrimitiveDateTime> =
            row.try_get("expires_at").map_err(AppError::from)?;

        audit::record_created(
            &mut tx,
            &user.user_id,
            &id,
            org_id,
            &stored_permissions,
            stored_expires,
        )
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "record api_key.created audit failed");
            AppError::InternalMsg("failed to create api key".into())
        })?;

        // created_by_* come from the authenticated user's record, like Go's
        // user.Name/user.Email (loaded by the auth middleware).
        let (created_by_name, created_by_email): (String, String) = sqlx::query_as(
            "SELECT COALESCE(name, ''), COALESCE(email, '') FROM users WHERE id = $1",
        )
        .bind(&user.user_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(AppError::from)?
        .unwrap_or_default();

        tx.commit().await.map_err(AppError::from)?;

        Ok(CreatedApiKey {
            record: ApiKeyRecord {
                id,
                user_id: user.user_id.clone(),
                org_id: org_id.to_string(),
                name: name.to_string(),
                key_prefix,
                scopes,
                permissions,
                last_used_at: None,
                expires_at: stored_expires,
                disabled_at: None,
                created_at,
                created_by_name,
                created_by_email,
            },
            raw_key: raw,
        })
    })
    .await
}

pub(crate) async fn list(
    pool: &PgPool,
    user: &AuthUser,
    org_id: &str,
) -> AppResult<Vec<ApiKeyRecord>> {
    require_org_role(pool, user, org_id).await?;

    let rows = sqlx::query(LIST_API_KEYS_QUERY)
        .bind(org_id)
        .fetch_all(pool)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "list api keys failed");
            AppError::InternalMsg("failed to list api keys".into())
        })?;

    rows.iter()
        .map(scan_api_key)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| {
            tracing::error!(error = %e, "scan api key failed");
            AppError::InternalMsg("failed to scan api key".into())
        })
}

pub(crate) async fn update(
    pool: &PgPool,
    user: &AuthUser,
    org_id: &str,
    key_id: &str,
    params: UpdateApiKeyParams,
) -> AppResult<ApiKeyRecord> {
    let role = require_org_role(pool, user, org_id).await?;
    let assignments = user_assignments(pool, org_id, &user.user_id)
        .await
        .unwrap_or_default();
    let is_admin = can_admin(&role, &assignments);

    if !disabled_is_present(params.disabled) {
        return Err(AppError::BadRequest("disabled field is required".into()));
    }
    let disabled = params
        .disabled
        .expect("disabled presence checked by shared invariant");
    let disabled_at: Option<PrimitiveDateTime> =
        disabled.then(codewire_orchestration_core::time_util::utc_naive_now);

    run_organization_database_mutation(pool, org_id, async {
        let mut tx = pool.begin().await.map_err(AppError::from)?;
        let owner: Option<(String, bool)> = sqlx::query_as(
            r#"
            SELECT user_account.id, user_account.enabled
            FROM users AS user_account
            WHERE user_account.id = (
                SELECT user_id FROM api_keys WHERE id = $1 AND org_id = $2
            )
            FOR SHARE
            "#,
        )
        .bind(key_id)
        .bind(org_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(AppError::from)?;
        let Some((owner_id, enabled)) = owner else {
            tx.rollback().await.map_err(AppError::from)?;
            return Err(AppError::NotFound("api key not found".into()));
        };
        if !caller_may_update_api_key(is_admin, &user.user_id, &owner_id) {
            tx.rollback().await.map_err(AppError::from)?;
            return Err(forbidden(
                "only owner or admin can manage other members' api keys",
            ));
        }
        if !disabled && !enabled {
            // Reactivation changes an existing bearer from disabled to active.
            // Lock its owner before the key row, matching account-disablement's
            // user -> API-key order. The migration trigger retains the same
            // check for rolling predecessor/raw writers.
            tx.rollback().await.map_err(AppError::from)?;
            return Err(AppError::Coded {
                status: StatusCode::FORBIDDEN,
                code: "account_disabled",
                detail: "Account access is disabled".into(),
            });
        }
        let row = sqlx::query(
            r#"UPDATE api_keys SET disabled_at = $1
                WHERE id = $2 AND org_id = $3
            RETURNING id, user_id, org_id, name, key_prefix, key_hash, scopes, permissions,
                      last_used_at, expires_at, disabled_at, created_at,
                      '' AS created_by_name, '' AS created_by_email"#,
        )
        .bind(disabled_at)
        .bind(key_id)
        .bind(org_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(AppError::from)?
        .ok_or_else(|| AppError::NotFound("api key not found".into()));
        let row = match row {
            Ok(row) => row,
            Err(error) => {
                tx.rollback().await.map_err(AppError::from)?;
                return Err(error);
            }
        };
        let key_hash: String = row.try_get("key_hash").map_err(|e| {
            tracing::error!(error = %e, "read api key hash failed");
            AppError::InternalMsg("failed to scan api key".into())
        })?;
        let record = scan_api_key(&row).map_err(|e| {
            tracing::error!(error = %e, "scan api key failed");
            AppError::InternalMsg("failed to scan api key".into())
        })?;
        let event = if disabled {
            KeyLifecycleEvent::Disabled
        } else {
            KeyLifecycleEvent::Enabled
        };
        audit::record_lifecycle(
            &mut tx,
            event,
            &user.user_id,
            &record.user_id,
            &record.id,
            org_id,
            None,
        )
        .await
        .map_err(AppError::from)?;
        tx.commit().await.map_err(AppError::from)?;
        codewire_server_core::hot_cache::invalidate_api_key_hash(&key_hash).await;

        Ok(record)
    })
    .await
}

pub(crate) async fn delete(
    pool: &PgPool,
    user: &AuthUser,
    org_id: &str,
    key_id: &str,
) -> AppResult<()> {
    let role = require_org_role(pool, user, org_id).await?;
    let assignments = user_assignments(pool, org_id, &user.user_id)
        .await
        .unwrap_or_default();
    if !can_admin(&role, &assignments) {
        return Err(forbidden("only owner or admin can revoke api keys"));
    }
    run_organization_database_mutation(pool, org_id, async {
        #[derive(sqlx::FromRow)]
        struct DeletedApiKeyRow {
            user_id: String,
            key_hash: String,
        }
        let mut tx = pool.begin().await.map_err(AppError::from)?;
        let deleted: Option<DeletedApiKeyRow> = sqlx::query_as(
            "DELETE FROM api_keys WHERE id = $1 AND org_id = $2 RETURNING user_id, key_hash",
        )
        .bind(key_id)
        .bind(org_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "delete api key failed");
            AppError::InternalMsg("failed to delete api key".into())
        })?;
        let Some(deleted) = deleted else {
            tx.rollback().await.map_err(AppError::from)?;
            return Err(AppError::NotFound("api key not found".into()));
        };
        audit::record_lifecycle(
            &mut tx,
            KeyLifecycleEvent::Deleted,
            &user.user_id,
            &deleted.user_id,
            key_id,
            org_id,
            None,
        )
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "record api_key.deleted audit failed");
            AppError::InternalMsg("failed to delete api key".into())
        })?;
        tx.commit().await.map_err(AppError::from)?;
        codewire_server_core::hot_cache::invalidate_api_key_hash(&deleted.key_hash).await;

        Ok(())
    })
    .await
}

fn caller_may_update_api_key(is_admin: bool, caller_user_id: &str, key_owner_id: &str) -> bool {
    is_admin || caller_user_id == key_owner_id
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_create_predicates_preserve_rest_semantics() {
        assert!(!name_is_valid(""));
        assert!(!name_is_valid(" \t\n"));
        assert!(name_is_valid(" deploy "));

        assert!(expires_in_days_is_valid(None));
        assert!(expires_in_days_is_valid(Some(1)));
        assert!(expires_in_days_is_valid(Some(MAX_API_KEY_EXPIRES_IN_DAYS)));
        for days in [0, -1, MAX_API_KEY_EXPIRES_IN_DAYS + 1] {
            assert!(!expires_in_days_is_valid(Some(days)));
        }
    }

    #[test]
    fn shared_update_predicate_checks_presence_not_value() {
        assert!(!disabled_is_present(None));
        assert!(disabled_is_present(Some(false)));
        assert!(disabled_is_present(Some(true)));
    }

    #[test]
    fn shared_list_query_is_org_scoped_and_unbounded() {
        let normalized = LIST_API_KEYS_QUERY
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_ascii_lowercase();
        assert!(normalized.contains("where ak.org_id = $1"));
        assert!(!normalized.contains(" limit "));
    }

    #[test]
    fn created_api_key_debug_redacts_the_one_use_raw_key() {
        const MARKER: &str = "cw_synthetic-one-use-api-key-canary";
        let created = CreatedApiKey {
            record: ApiKeyRecord {
                id: "key-alpha".into(),
                user_id: "user-alpha".into(),
                org_id: "org-alpha".into(),
                name: "automation".into(),
                key_prefix: "synthet".into(),
                scopes: Vec::new(),
                permissions: Vec::new(),
                last_used_at: None,
                expires_at: None,
                disabled_at: None,
                created_at: codewire_orchestration_core::time_util::utc_naive_now(),
                created_by_name: "Synthetic User".into(),
                created_by_email: "synthetic@example.test".into(),
            },
            raw_key: MARKER.into(),
        };

        let debug = format!("{created:?}");
        assert!(debug.contains("[REDACTED]"));
        assert!(!debug.contains(MARKER));
    }

    #[test]
    fn non_admin_member_can_only_update_own_api_keys() {
        assert!(caller_may_update_api_key(false, "user-a", "user-a"));
        assert!(!caller_may_update_api_key(false, "user-a", "user-b"));
        assert!(caller_may_update_api_key(true, "user-a", "user-b"));
    }
}
