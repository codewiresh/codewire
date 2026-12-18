//! Cookie-only, capability-free native sign-in inventory and revocation
//! (`docs/dev/AUTH-POLICY.md`, "Native sign-in inventory and revocation";
//! `docs/journeys/account-access.md`, `access-native-sign-ins`).
//!
//! Shares the exact boundary of `session_inventory` and `user_token_inventory`:
//! one browser-session cookie and never a bearer, exact public `Origin` on
//! mutations, owner locked before actor, bounded private transactions, and
//! indistinguishable `404` for foreign, expired, and absent sign-ins.

use axum::extract::{DefaultBodyLimit, Extension, Query, State};
use axum::http::HeaderMap;
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Json, Router};
use codewire_server_core::AppError;
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::session_inventory::{
    SessionInventoryBounds, actor, bounded_transaction_within, cookie_digest, database_unavailable,
    exact_origin, private, unavailable, valid_id, validate_actor,
};
use super::{SessionAuthState, hex_id};
use crate::native_sign_ins::{
    NativeSignInMetadata, list_native_sign_ins_in_tx, revoke_native_sign_in_in_tx,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InventoryQuery {
    account_id: String,
    cursor: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokeRequest {
    account_id: String,
    sign_in_id: String,
}

#[derive(Serialize)]
struct Inventory {
    account_id: String,
    sign_ins: Vec<NativeSignInMetadata>,
    next_cursor: Option<String>,
}

#[derive(Serialize)]
struct Revoked {
    revoked: bool,
    access_tokens_revoked: i64,
    refresh_tokens_revoked: i64,
    user_tokens_revoked: i64,
}

pub(super) fn router() -> Router<SessionAuthState> {
    Router::new()
        .route("/api/auth/sign-ins", get(list))
        .route("/api/auth/sign-ins/revoke", post(revoke))
        .layer(DefaultBodyLimit::max(2_048))
}

fn budget_elapsed(route: &'static str) -> AppError {
    tracing::warn!(route, "native sign-in request exceeded its budget");
    unavailable()
}

async fn list(
    State(state): State<SessionAuthState>,
    bounds: Option<Extension<SessionInventoryBounds>>,
    headers: HeaderMap,
    query: Result<Query<InventoryQuery>, axum::extract::rejection::QueryRejection>,
) -> Response {
    let bounds = bounds.map(|Extension(bounds)| bounds).unwrap_or_default();
    let result = async {
        let Query(query) =
            query.map_err(|_| AppError::BadRequest("Invalid sign-in query".into()))?;
        if !valid_id(&query.account_id) || query.cursor.as_deref().is_some_and(|id| !valid_id(id)) {
            return Err(AppError::BadRequest("Invalid sign-in query".into()));
        }
        let digest = cookie_digest(&headers)?;
        let mut tx = state
            .pool
            .begin()
            .await
            .map_err(database_unavailable("begin"))?;
        bounded_transaction_within(&mut tx, bounds.statement).await?;
        let (account_id, _) = actor(&mut tx, &digest, &query.account_id, false).await?;
        let (sign_ins, next_cursor) =
            list_native_sign_ins_in_tx(&mut tx, &account_id, query.cursor.as_deref()).await?;
        validate_actor(&mut tx, &digest, &account_id).await?;
        tx.commit().await.map_err(database_unavailable("commit"))?;
        Ok::<_, AppError>(Inventory {
            account_id,
            sign_ins,
            next_cursor,
        })
    };
    match tokio::time::timeout(bounds.request, result).await {
        Ok(Ok(inventory)) => private(Json(inventory)),
        Ok(Err(error)) => private(error),
        Err(_) => private(budget_elapsed("list")),
    }
}

async fn revoke(
    State(state): State<SessionAuthState>,
    bounds: Option<Extension<SessionInventoryBounds>>,
    headers: HeaderMap,
    request: Result<Json<RevokeRequest>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let bounds = bounds.map(|Extension(bounds)| bounds).unwrap_or_default();
    let result = async {
        exact_origin(&headers, &state.frontend_url)?;
        let Json(request) =
            request.map_err(|_| AppError::BadRequest("Invalid sign-in request".into()))?;
        if !valid_id(&request.account_id) || !valid_id(&request.sign_in_id) {
            return Err(AppError::BadRequest("Invalid sign-in request".into()));
        }
        let digest = cookie_digest(&headers)?;
        let mut tx = state
            .pool
            .begin()
            .await
            .map_err(database_unavailable("begin"))?;
        bounded_transaction_within(&mut tx, bounds.statement).await?;
        let (account_id, _) = actor(&mut tx, &digest, &request.account_id, true).await?;
        let revoked = revoke_native_sign_in_in_tx(&mut tx, &account_id, &request.sign_in_id)
            .await?
            .ok_or_else(|| AppError::NotFound("Active sign-in not found".into()))?;
        validate_actor(&mut tx, &digest, &account_id).await?;
        sqlx::query(
            r#"INSERT INTO audit_logs
                   (id, timestamp, action, user_id, metadata, severity)
               VALUES ($1, NOW(), 'user.sign_in.revoked', $2, $3, 'info')"#,
        )
        .bind(hex_id())
        .bind(&account_id)
        .bind(json!({
            "sign_in_id": request.sign_in_id,
            "client_id": revoked.client_id,
            "access_tokens_revoked": revoked.access_tokens_revoked,
            "refresh_tokens_revoked": revoked.refresh_tokens_revoked,
            "user_tokens_revoked": revoked.user_tokens_revoked,
        }))
        .execute(&mut *tx)
        .await
        .map_err(database_unavailable("audit sign-in revocation"))?;
        tx.commit().await.map_err(database_unavailable("commit"))?;
        Ok::<_, AppError>(Revoked {
            revoked: true,
            access_tokens_revoked: revoked.access_tokens_revoked,
            refresh_tokens_revoked: revoked.refresh_tokens_revoked,
            user_tokens_revoked: revoked.user_tokens_revoked,
        })
    };
    match tokio::time::timeout(bounds.request, result).await {
        Ok(Ok(revoked)) => private(Json(revoked)),
        Ok(Err(error)) => private(error),
        Err(_) => private(budget_elapsed("revoke")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closed_revoke_request_rejects_unknown_fields() {
        assert!(
            serde_json::from_value::<RevokeRequest>(serde_json::json!({
                "account_id": "owner",
                "sign_in_id": "0123456789abcdef0123456789abcdef",
                "token": "must-not-be-accepted"
            }))
            .is_err()
        );
    }

    #[tokio::test]
    async fn database_failure_is_private_and_never_reports_success() {
        use tower::ServiceExt;
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://synthetic:synthetic@127.0.0.1:9/synthetic")
            .unwrap();
        pool.close().await;
        let app = super::super::router_with_signup_delivery(
            pool,
            true,
            super::super::SignupInvitePolicy::open(),
            "https://app.codewire.test".into(),
            codewire_email::EmailClient::disabled(),
            String::new(),
            String::new(),
            "synthetic-client-address-key".to_owned(),
        );
        for (method, path, body) in [
            ("GET", "/api/auth/sign-ins?account_id=owner", "null"),
            (
                "POST",
                "/api/auth/sign-ins/revoke",
                r#"{"account_id":"owner","sign_in_id":"0123456789abcdef0123456789abcdef"}"#,
            ),
        ] {
            let request = axum::http::Request::builder()
                .method(method)
                .uri(path)
                .header("cookie", "codewire.session_token=synthetic-cookie-canary")
                .header("origin", "https://app.codewire.test")
                .header("content-type", "application/json")
                .body(axum::body::Body::from(body))
                .unwrap();
            let response = app.clone().oneshot(request).await.unwrap();
            assert_eq!(
                response.status(),
                axum::http::StatusCode::SERVICE_UNAVAILABLE
            );
            assert_eq!(response.headers().get("cache-control").unwrap(), "no-store");
            assert!(response.headers().get("set-cookie").is_none());
            let bytes = axum::body::to_bytes(response.into_body(), 2048)
                .await
                .unwrap();
            let text = String::from_utf8(bytes.to_vec()).unwrap();
            for forbidden in [
                "synthetic-cookie-canary",
                "postgres://",
                "revoked",
                "PoolClosed",
            ] {
                assert!(!text.contains(forbidden));
            }
        }
    }
}
