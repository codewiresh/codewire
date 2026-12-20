//! Signed-in user preference endpoint for product-updates newsletter opt-in
//! (`POST /api/auth/marketing-opt-in`).
//!
//! Updating `users.marketing_opt_in` fires `trg_users_audience_sync_outbox` in
//! the same database transaction so Liminal CMS stays in sync without blocking
//! the HTTP response on external network calls.

use axum::Json;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::Response;
use codewire_server_core::AppError;
use codewire_server_core::auth::hash_session_token;
use serde::{Deserialize, Serialize};

use super::{SessionAuthState, session_cookie, session_inventory};

#[derive(Debug, Deserialize)]
pub(super) struct SetMarketingOptInRequest {
    pub(super) marketing_opt_in: bool,
}

#[derive(Debug, Serialize)]
pub(super) struct SetMarketingOptInResponse {
    pub(super) marketing_opt_in: bool,
}

pub(super) async fn set_marketing_opt_in(
    State(state): State<SessionAuthState>,
    headers: HeaderMap,
    Json(body): Json<SetMarketingOptInRequest>,
) -> Response {
    session_inventory::private(set_marketing_opt_in_inner(&state, &headers, body).await)
}

async fn set_marketing_opt_in_inner(
    state: &SessionAuthState,
    headers: &HeaderMap,
    body: SetMarketingOptInRequest,
) -> Result<Json<SetMarketingOptInResponse>, AppError> {
    session_inventory::exact_origin(headers, &state.frontend_url)?;
    let token = session_cookie(headers).ok_or(AppError::Unauthorized)?;
    let token_hash = hash_session_token(&token);
    let user_id: Option<String> = sqlx::query_scalar(
        r#"
        SELECT s.user_id
          FROM sessions s
          JOIN users u ON u.id = s.user_id
         WHERE s.token_hash = $1
           AND s.expires_at > NOW()
           AND u.enabled
           AND (u.locked_until IS NULL OR u.locked_until <= NOW())
        "#,
    )
    .bind(&token_hash)
    .fetch_optional(&state.pool)
    .await
    .map_err(|error| {
        tracing::error!(%error, "failed to resolve session for marketing-opt-in");
        AppError::InternalMsg("Failed to update email preferences".into())
    })?;
    let Some(user_id) = user_id else {
        return Err(AppError::Unauthorized);
    };

    sqlx::query(
        r#"
        UPDATE users
           SET marketing_opt_in = $1,
               marketing_opt_in_at = CASE WHEN $1 THEN NOW() ELSE marketing_opt_in_at END,
               marketing_unsubscribed_at = CASE WHEN $1 THEN NULL ELSE COALESCE(marketing_unsubscribed_at, NOW()) END,
               updated_at = NOW()
         WHERE id = $2
        "#,
    )
    .bind(body.marketing_opt_in)
    .bind(&user_id)
    .execute(&state.pool)
    .await
    .map_err(|error| {
        tracing::error!(%error, user_id = %user_id, "failed to update marketing_opt_in");
        AppError::InternalMsg("Failed to update email preferences".into())
    })?;

    Ok(Json(SetMarketingOptInResponse {
        marketing_opt_in: body.marketing_opt_in,
    }))
}
