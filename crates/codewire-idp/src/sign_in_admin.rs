//! Global-administrator audited native sign-in inventory and revocation
//! (`docs/dev/AUTH-POLICY.md`, "Native sign-in inventory and revocation";
//! `docs/journeys/account-access.md`, `access-native-sign-ins`).
//!
//! `GET /api/admin/accounts/{user_id}/sign-ins` lists an account's active native
//! OAuth sign-ins (`sign_in_id`, client, timestamps, user-token count) and never
//! exposes any token or digest.
//!
//! `POST /api/admin/accounts/{user_id}/sign-ins/revoke` ends one exact sign-in
//! for one exact user, writes `admin.account.sign_in_revoked` in the same
//! transaction, and returns deleted token counts.

use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{DefaultBodyLimit, Extension, Path, Query, State};
use axum::http::{HeaderMap, header};
use axum::middleware;
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Json, Router};
use codewire_server_core::AppError;
use codewire_server_core::account_deletion::DELETED_USER_ID;
use codewire_server_core::auth::{AuthState, AuthUser, require_session_auth};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::PgPool;

use crate::auth_session::{
    SessionInventoryBounds, bounded_transaction_within, database_unavailable, exact_origin, hex_id,
    private, request_info, unavailable, valid_id,
};
use crate::native_sign_ins::{
    NativeSignInMetadata, list_native_sign_ins_in_tx, revoke_native_sign_in_in_tx,
};

const BODY_LIMIT_BYTES: usize = 2_048;
const MAX_REASON_CHARS: usize = 500;

#[derive(Clone)]
struct SignInAdminState {
    pool: PgPool,
    frontend_url: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListQuery {
    cursor: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AdminRevokeRequest {
    sign_in_id: String,
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Serialize)]
struct AdminSignInInventory {
    user_id: String,
    sign_ins: Vec<NativeSignInMetadata>,
    next_cursor: Option<String>,
}

#[derive(Serialize)]
struct AdminRevokedSignIn {
    revoked: bool,
    user_id: String,
    sign_in_id: String,
    client_id: String,
    access_tokens_revoked: i64,
    refresh_tokens_revoked: i64,
    user_tokens_revoked: i64,
}

pub fn router(pool: PgPool, frontend_url: String, auth: AuthState) -> Router {
    Router::new()
        .route("/api/admin/accounts/{user_id}/sign-ins", get(list_sign_ins))
        .route(
            "/api/admin/accounts/{user_id}/sign-ins/revoke",
            post(revoke_sign_in),
        )
        .layer(DefaultBodyLimit::max(BODY_LIMIT_BYTES))
        .route_layer(middleware::from_fn_with_state(auth, require_session_auth))
        .with_state(SignInAdminState { pool, frontend_url })
}

fn reject_mixed_bearer(headers: &HeaderMap) -> Result<(), AppError> {
    if headers.contains_key(header::AUTHORIZATION) {
        return Err(AppError::Unauthorized);
    }
    Ok(())
}

fn normalize_reason(reason: Option<String>) -> Result<Option<String>, AppError> {
    let Some(reason) = reason else {
        return Ok(None);
    };
    let trimmed = reason.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().count() > MAX_REASON_CHARS {
        return Err(AppError::BadRequest(
            "Reason must be 500 characters or fewer".into(),
        ));
    }
    Ok(Some(trimmed.to_owned()))
}

fn budget_elapsed(route: &'static str) -> AppError {
    tracing::warn!(route, "admin native sign-in request exceeded its budget");
    unavailable()
}

async fn list_sign_ins(
    State(state): State<SignInAdminState>,
    bounds: Option<Extension<SessionInventoryBounds>>,
    Path(user_id): Path<String>,
    headers: HeaderMap,
    actor: AuthUser,
    query: Result<Query<ListQuery>, QueryRejection>,
) -> Response {
    let bounds = bounds.map(|Extension(bounds)| bounds).unwrap_or_default();
    let result = async {
        reject_mixed_bearer(&headers)?;
        actor.require_global_admin()?;
        let Query(query) =
            query.map_err(|_| AppError::BadRequest("Invalid sign-in query".into()))?;
        if query.cursor.as_deref().is_some_and(|id| !valid_id(id)) {
            return Err(AppError::BadRequest("Invalid sign-in query".into()));
        }
        if !valid_id(&user_id) || user_id == DELETED_USER_ID {
            return Err(AppError::NotFound("Account not found".into()));
        }

        let mut tx = state
            .pool
            .begin()
            .await
            .map_err(database_unavailable("begin"))?;
        bounded_transaction_within(&mut tx, bounds.statement).await?;

        let actor_ok: Option<(bool, bool)> = sqlx::query_as(
            "SELECT enabled, COALESCE(is_admin, false) FROM users WHERE id = $1 FOR SHARE",
        )
        .bind(&actor.user_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(database_unavailable("verify admin actor"))?;
        if !matches!(actor_ok, Some((true, true))) {
            return Err(AppError::Forbidden);
        }

        let target_exists: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM users WHERE id = $1)")
                .bind(&user_id)
                .fetch_one(&mut *tx)
                .await
                .map_err(database_unavailable("check target account"))?;
        if !target_exists {
            return Err(AppError::NotFound("Account not found".into()));
        }

        let (sign_ins, next_cursor) =
            list_native_sign_ins_in_tx(&mut tx, &user_id, query.cursor.as_deref()).await?;
        tx.commit().await.map_err(database_unavailable("commit"))?;

        Ok::<_, AppError>(AdminSignInInventory {
            user_id,
            sign_ins,
            next_cursor,
        })
    };
    match tokio::time::timeout(bounds.request, result).await {
        Ok(Ok(inventory)) => private(Json(inventory)),
        Ok(Err(error)) => private(error),
        Err(_) => private(budget_elapsed("admin_list")),
    }
}

async fn revoke_sign_in(
    State(state): State<SignInAdminState>,
    bounds: Option<Extension<SessionInventoryBounds>>,
    Path(user_id): Path<String>,
    headers: HeaderMap,
    actor: AuthUser,
    request: Result<Json<AdminRevokeRequest>, JsonRejection>,
) -> Response {
    let bounds = bounds.map(|Extension(bounds)| bounds).unwrap_or_default();
    let result = async {
        reject_mixed_bearer(&headers)?;
        actor.require_global_admin()?;
        exact_origin(&headers, &state.frontend_url)?;
        if !valid_id(&user_id) || user_id == DELETED_USER_ID {
            return Err(AppError::NotFound("Account not found".into()));
        }
        let Json(request) =
            request.map_err(|_| AppError::BadRequest("Invalid sign-in revoke request".into()))?;
        if !valid_id(&request.sign_in_id) {
            return Err(AppError::BadRequest(
                "Invalid sign-in revoke request".into(),
            ));
        }
        let reason = normalize_reason(request.reason)?;
        let (ip, user_agent) = request_info(&headers);

        let mut tx = state
            .pool
            .begin()
            .await
            .map_err(database_unavailable("begin"))?;
        bounded_transaction_within(&mut tx, bounds.statement).await?;

        // Lock actor and target rows in deterministic id order so concurrent
        // admin operations on each other never deadlock.
        let locked: Vec<(String, bool, bool)> = sqlx::query_as(
            "SELECT id, enabled, COALESCE(is_admin, false) FROM users \
             WHERE id IN ($1, $2) ORDER BY id COLLATE \"C\" FOR UPDATE",
        )
        .bind(&actor.user_id)
        .bind(&user_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(database_unavailable("lock admin and target accounts"))?;

        let actor_row = locked.iter().find(|(id, _, _)| id == &actor.user_id);
        if !matches!(actor_row, Some((_, true, true))) {
            return Err(AppError::Forbidden);
        }
        if !locked.iter().any(|(id, _, _)| id == &user_id) {
            return Err(AppError::NotFound("Account not found".into()));
        }

        let revoked = revoke_native_sign_in_in_tx(&mut tx, &user_id, &request.sign_in_id)
            .await?
            .ok_or_else(|| AppError::NotFound("Active sign-in not found".into()))?;

        sqlx::query(
            r#"INSERT INTO audit_logs
                   (id, timestamp, action, user_id, target_user_id, ip_address,
                    user_agent, metadata, severity)
               VALUES ($1, NOW(), 'admin.account.sign_in_revoked', $2, $3, $4, $5, $6, 'info')"#,
        )
        .bind(hex_id())
        .bind(&actor.user_id)
        .bind(&user_id)
        .bind(&ip)
        .bind(&user_agent)
        .bind(json!({
            "sign_in_id": request.sign_in_id,
            "client_id": revoked.client_id,
            "reason": reason,
            "access_tokens_revoked": revoked.access_tokens_revoked,
            "refresh_tokens_revoked": revoked.refresh_tokens_revoked,
            "user_tokens_revoked": revoked.user_tokens_revoked,
        }))
        .execute(&mut *tx)
        .await
        .map_err(database_unavailable("audit admin sign-in revocation"))?;

        tx.commit().await.map_err(database_unavailable("commit"))?;

        Ok::<_, AppError>(AdminRevokedSignIn {
            revoked: true,
            user_id,
            sign_in_id: request.sign_in_id,
            client_id: revoked.client_id,
            access_tokens_revoked: revoked.access_tokens_revoked,
            refresh_tokens_revoked: revoked.refresh_tokens_revoked,
            user_tokens_revoked: revoked.user_tokens_revoked,
        })
    };
    match tokio::time::timeout(bounds.request, result).await {
        Ok(Ok(revoked)) => private(Json(revoked)),
        Ok(Err(error)) => private(error),
        Err(_) => private(budget_elapsed("admin_revoke")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closed_admin_revoke_request_and_reason_bounds() {
        assert!(
            serde_json::from_value::<AdminRevokeRequest>(serde_json::json!({
                "sign_in_id": "0123456789abcdef0123456789abcdef",
                "token": "must-not-be-accepted"
            }))
            .is_err()
        );
        assert_eq!(normalize_reason(None).unwrap(), None);
        assert_eq!(normalize_reason(Some("   ".into())).unwrap(), None);
        assert_eq!(
            normalize_reason(Some("  lost laptop  ".into())).unwrap(),
            Some("lost laptop".into())
        );
        let too_long = "a".repeat(MAX_REASON_CHARS + 1);
        assert!(normalize_reason(Some(too_long)).is_err());
    }
}
