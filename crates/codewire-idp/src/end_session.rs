//! Host-aware RP-initiated OIDC logout (`/api/oauth/end_session`).
//!
//! Replaces the generic `codewire_oidc::transport` handler (which has no
//! session store) so RP-initiated logout safely tears down Codewire's
//! PostgreSQL browser session row and clears `codewire.session_token` while
//! preventing cross-site logout CSRF (OIDC RP-Initiated Logout 1.0 §2 & §5).
//!
//! Behaviour by caller state after `Provider::end_session` validates the
//! OIDC parameters (`id_token_hint`, `client_id`, `post_logout_redirect_uri`):
//! - No `codewire.session_token` cookie: complete the validated redirect or
//!   signed-out page cleanly without deleting or auditing a missing session.
//! - Cookie does not resolve to an active `sessions` row: clear the stale
//!   cookie and complete the validated redirect or signed-out page cleanly.
//! - Active browser session AND a validated `id_token_hint` whose `sub`
//!   matches `sessions.user_id`: delete that cookie's `sessions` row, write
//!   the `user.signout` audit log entry, clear the cookie, and complete the
//!   validated redirect (`302`) or signed-out page (`200`).
//! - Active browser session WITHOUT a matching `id_token_hint`: refuse to
//!   silently sign out on `GET` or an unconfirmed `POST`, and never claim
//!   "You are now signed out." while keeping the session alive; instead
//!   render a framed-denied, CSRF-bound `POST` confirmation page. Confirmed
//!   `POST` verifies `Sec-Fetch-Site` and the constant-time session-and-
//!   request-bound CSRF token before tearing down the session and completing
//!   any validated `post_logout_redirect_uri`.

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use axum::{
    Json,
    extract::{Form, Query, State, rejection::FormRejection},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use codewire_oidc::{EndSessionOutcome, ErrorCode, OAuthError, Provider, RawEndSessionParams};
use codewire_server_core::auth::{SESSION_COOKIE_NAME, hash_session_token};
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::PgPool;

use crate::auth_session::{clear_cookie_string, log_audit, request_info};
use crate::consent::{escape_html, redirect_csp_target};

const END_SESSION_CSRF_DOMAIN: &[u8] = b"codewire/idp/oidc-end-session/v1\0";

/// Errors returned by [`BrowserSessionStore`].
#[derive(Debug, thiserror::Error)]
pub enum BrowserSessionError {
    /// The backing session store failed to read or delete the session row.
    #[error("browser session store error: {0}")]
    Store(String),
}

/// Host session storage required by [`end_session_get`] and [`end_session_post`].
#[async_trait]
pub trait BrowserSessionStore: Send + Sync {
    /// Resolve an active (unexpired) browser session's `user_id` by its
    /// `token_hash`.
    async fn active_session_user(
        &self,
        token_hash: &str,
    ) -> Result<Option<String>, BrowserSessionError>;

    /// Delete the single `sessions` row identified by `token_hash`.
    async fn delete_session(&self, token_hash: &str) -> Result<(), BrowserSessionError>;

    /// Best-effort `user.signout` audit log write.
    async fn record_signout_audit(&self, user_id: &str, ip: &str, user_agent: &str);
}

/// PostgreSQL-backed [`BrowserSessionStore`] for `codewire-idp`.
#[derive(Clone)]
pub struct PgBrowserSessionStore {
    pool: PgPool,
}

impl PgBrowserSessionStore {
    /// Build a Postgres-backed browser session store.
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl BrowserSessionStore for PgBrowserSessionStore {
    async fn active_session_user(
        &self,
        token_hash: &str,
    ) -> Result<Option<String>, BrowserSessionError> {
        sqlx::query_scalar(
            "SELECT user_id FROM sessions \
             WHERE token_hash = $1 \
               AND expires_at > NOW()",
        )
        .bind(token_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(|error| BrowserSessionError::Store(error.to_string()))
    }

    async fn delete_session(&self, token_hash: &str) -> Result<(), BrowserSessionError> {
        sqlx::query("DELETE FROM sessions WHERE token_hash = $1")
            .bind(token_hash)
            .execute(&self.pool)
            .await
            .map(|_| ())
            .map_err(|error| BrowserSessionError::Store(error.to_string()))
    }

    async fn record_signout_audit(&self, user_id: &str, ip: &str, user_agent: &str) {
        log_audit(
            &self.pool,
            "user.signout",
            user_id,
            ip,
            user_agent,
            json!(null),
            "info",
        )
        .await;
    }
}

/// Axum state for the host-aware `/api/oauth/end_session` routes.
#[derive(Clone)]
pub struct EndSessionState {
    pub provider: Provider,
    pub sessions: Arc<dyn BrowserSessionStore>,
    pub secure: bool,
}

struct ConfirmationSubmission {
    csrf_token: Option<String>,
    decision: Option<String>,
}

/// Derive a deterministic, stateless CSRF token bound to the secret browser
/// session digest, authenticated `user_id`, and exact logout parameters.
pub fn end_session_csrf_token(
    session_token_hash: &str,
    user_id: &str,
    params: &RawEndSessionParams,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(END_SESSION_CSRF_DOMAIN);
    update_len_prefixed(&mut hasher, session_token_hash.as_bytes());
    update_len_prefixed(&mut hasher, user_id.as_bytes());
    update_opt_len_prefixed(&mut hasher, params.id_token_hint.as_deref());
    update_opt_len_prefixed(&mut hasher, params.client_id.as_deref());
    update_opt_len_prefixed(&mut hasher, params.post_logout_redirect_uri.as_deref());
    update_opt_len_prefixed(&mut hasher, params.state.as_deref());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn update_len_prefixed(hasher: &mut Sha256, bytes: &[u8]) {
    let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    hasher.update(len.to_be_bytes());
    hasher.update(bytes);
}

fn update_opt_len_prefixed(hasher: &mut Sha256, value: Option<&str>) {
    match value {
        Some(v) => {
            hasher.update([1u8]);
            update_len_prefixed(hasher, v.as_bytes());
        }
        None => hasher.update([0u8]),
    }
}

/// Constant-time verification of a presented logout CSRF token.
pub fn verify_end_session_csrf(presented: &str, expected: &str) -> bool {
    if presented.len() != expected.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&a, &b) in presented.as_bytes().iter().zip(expected.as_bytes().iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

/// Handle `GET /api/oauth/end_session`.
pub async fn end_session_get(
    State(state): State<EndSessionState>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let params = params_from_map(&q, None);
    handle_end_session(&state, &headers, params, None).await
}

/// Handle `POST /api/oauth/end_session` (both RP-initiated form POSTs and
/// submissions of the logout confirmation form).
pub async fn end_session_post(
    State(state): State<EndSessionState>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
    form: Result<Form<HashMap<String, String>>, FormRejection>,
) -> Response {
    let form_map = form.ok().map(|Form(m)| m);
    let params = params_from_map(&q, form_map.as_ref());
    let confirmation = form_map.as_ref().and_then(|f| {
        let csrf_token = f.get("csrf_token").cloned();
        let decision = f.get("decision").cloned();
        (csrf_token.is_some() || decision.is_some()).then_some(ConfirmationSubmission {
            csrf_token,
            decision,
        })
    });
    handle_end_session(&state, &headers, params, confirmation).await
}

fn params_from_map(
    query: &HashMap<String, String>,
    form: Option<&HashMap<String, String>>,
) -> RawEndSessionParams {
    let get = |key: &str| {
        form.and_then(|f| f.get(key))
            .or_else(|| query.get(key))
            .cloned()
    };
    RawEndSessionParams {
        id_token_hint: get("id_token_hint"),
        client_id: get("client_id"),
        post_logout_redirect_uri: get("post_logout_redirect_uri"),
        state: get("state"),
    }
}

async fn handle_end_session(
    state: &EndSessionState,
    headers: &HeaderMap,
    params: RawEndSessionParams,
    confirmation: Option<ConfirmationSubmission>,
) -> Response {
    let (redirect_url, hint_subject) = match state.provider.end_session(params.clone()).await {
        Ok(EndSessionOutcome::Redirect { url, subject }) => (Some(url), subject),
        Ok(EndSessionOutcome::LoggedOut { subject }) => (None, subject),
        Ok(EndSessionOutcome::Fail(e)) => return oauth_error(&e),
        Err(_) => return private_no_store(StatusCode::INTERNAL_SERVER_ERROR.into_response()),
    };

    if confirmation.is_some() && is_cross_site_fetch(headers) {
        return private_no_store(
            (
                StatusCode::FORBIDDEN,
                "cross-site logout submission refused",
            )
                .into_response(),
        );
    }

    let Some(session_token) = extract_session_cookie(headers) else {
        // No browser session cookie is present; complete cleanly without
        // claiming to revoke a missing session.
        return complete_logout(redirect_url.as_deref(), StatusCode::FOUND, None);
    };

    let token_hash = hash_session_token(&session_token);
    let active_user = match state.sessions.active_session_user(&token_hash).await {
        Ok(user) => user,
        Err(error) => {
            tracing::error!(%error, "failed to resolve browser session for end_session");
            return private_no_store(StatusCode::INTERNAL_SERVER_ERROR.into_response());
        }
    };

    let Some(session_user_id) = active_user else {
        // Cookie does not correspond to a live session; clear the stale cookie
        // and complete without writing a sign-out audit event.
        return complete_logout(
            redirect_url.as_deref(),
            StatusCode::FOUND,
            Some(clear_cookie_string(state.secure)),
        );
    };

    let hint_matches_session = hint_subject
        .as_ref()
        .is_some_and(|s| !s.0.is_empty() && s.0 == session_user_id);

    if hint_matches_session && confirmation.is_none() {
        return teardown_and_complete(
            state,
            headers,
            &token_hash,
            &session_user_id,
            redirect_url.as_deref(),
            StatusCode::FOUND,
        )
        .await;
    }

    let Some(submission) = confirmation else {
        let csrf = end_session_csrf_token(&token_hash, &session_user_id, &params);
        let action_path = &state.provider.config().paths.end_session;
        return render_confirmation_page(action_path, &params, redirect_url.as_deref(), &csrf);
    };

    let expected_csrf = end_session_csrf_token(&token_hash, &session_user_id, &params);
    let presented_csrf = submission.csrf_token.as_deref().unwrap_or("");
    if !verify_end_session_csrf(presented_csrf, &expected_csrf) {
        return private_no_store(
            (
                StatusCode::FORBIDDEN,
                "invalid or missing logout CSRF token",
            )
                .into_response(),
        );
    }

    match submission.decision.as_deref() {
        Some("sign_out") => {
            teardown_and_complete(
                state,
                headers,
                &token_hash,
                &session_user_id,
                redirect_url.as_deref(),
                StatusCode::SEE_OTHER,
            )
            .await
        }
        Some("cancel") => {
            let csp = build_end_session_csp(None);
            with_security_headers(
                (StatusCode::OK, "You are still signed in.").into_response(),
                &csp,
            )
        }
        _ => private_no_store((StatusCode::BAD_REQUEST, "invalid decision").into_response()),
    }
}

async fn teardown_and_complete(
    state: &EndSessionState,
    headers: &HeaderMap,
    token_hash: &str,
    user_id: &str,
    redirect_url: Option<&str>,
    redirect_status: StatusCode,
) -> Response {
    if let Err(error) = state.sessions.delete_session(token_hash).await {
        tracing::error!(%error, user_id = %user_id, "failed to delete browser session on end_session");
        return private_no_store(StatusCode::INTERNAL_SERVER_ERROR.into_response());
    }
    let (ip, ua) = request_info(headers);
    state.sessions.record_signout_audit(user_id, &ip, &ua).await;
    complete_logout(
        redirect_url,
        redirect_status,
        Some(clear_cookie_string(state.secure)),
    )
}

fn complete_logout(
    redirect_url: Option<&str>,
    redirect_status: StatusCode,
    clear_cookie: Option<String>,
) -> Response {
    let mut resp = match redirect_url {
        Some(url) => match HeaderValue::from_str(url) {
            Ok(v) => (redirect_status, [(header::LOCATION, v)]).into_response(),
            Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        },
        None => (StatusCode::OK, "You are now signed out.").into_response(),
    };
    if let Some(cookie) = clear_cookie
        && let Ok(val) = HeaderValue::from_str(&cookie)
    {
        resp.headers_mut().append(header::SET_COOKIE, val);
    }
    private_no_store(resp)
}

fn render_confirmation_page(
    action_path: &str,
    params: &RawEndSessionParams,
    redirect_url: Option<&str>,
    csrf_token: &str,
) -> Response {
    let action_escaped = escape_html(action_path);
    let csrf_escaped = escape_html(csrf_token);
    let mut hidden_inputs =
        format!("<input type=\"hidden\" name=\"csrf_token\" value=\"{csrf_escaped}\">");
    for (name, value) in [
        ("id_token_hint", params.id_token_hint.as_deref()),
        ("client_id", params.client_id.as_deref()),
        (
            "post_logout_redirect_uri",
            params.post_logout_redirect_uri.as_deref(),
        ),
        ("state", params.state.as_deref()),
    ] {
        if let Some(v) = value {
            hidden_inputs.push_str(&format!(
                "<input type=\"hidden\" name=\"{name}\" value=\"{}\">",
                escape_html(v)
            ));
        }
    }

    let redirect_notice = match redirect_url.and_then(redirect_csp_target) {
        Some(target) => format!(
            "<p>After signing out, you will return to <code>{}</code>.</p>",
            escape_html(&target)
        ),
        None => String::new(),
    };

    let html = format!(
        "<!doctype html>\
<html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<title>Sign out - Codewire</title>\
<style>\
body{{font-family:system-ui,-apple-system,sans-serif;background:#0b0d10;color:#e6edf3;margin:0;padding:2rem 1rem;display:flex;justify-content:center}}\
main{{max-width:30rem;width:100%;background:#14181f;border:1px solid #2a313c;border-radius:12px;padding:1.75rem}}\
h1{{font-size:1.25rem;margin:0 0 .75rem}}\
p{{font-size:.9375rem;line-height:1.5;color:#b6c0cd;margin:.5rem 0}}\
code{{background:#1d232d;padding:.15rem .35rem;border-radius:4px;font-size:.85rem;color:#e6edf3;word-break:break-all}}\
.actions{{display:flex;gap:.75rem;margin-top:1.5rem}}\
button{{flex:1;padding:.65rem 1rem;border-radius:8px;font-size:.9375rem;font-weight:600;cursor:pointer;border:1px solid transparent}}\
.signout{{background:#f0f6fc;color:#0b0d10}}\
.cancel{{background:transparent;color:#c9d1d9;border-color:#30363d}}\
</style></head>\
<body><main>\
<h1>Sign out of Codewire?</h1>\
<p>Confirm that you want to end your current Codewire browser session.</p>\
{redirect_notice}\
<form method=\"post\" action=\"{action_escaped}\">\
{hidden_inputs}\
<div class=\"actions\">\
<button class=\"cancel\" type=\"submit\" name=\"decision\" value=\"cancel\">Stay signed in</button>\
<button class=\"signout\" type=\"submit\" name=\"decision\" value=\"sign_out\">Sign out</button>\
</div></form></main></body></html>"
    );

    let csp = build_end_session_csp(redirect_url);
    let resp = (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        html,
    )
        .into_response();
    with_security_headers(resp, &csp)
}

/// Build a narrow `Content-Security-Policy` whose `form-action` permits only
/// `'self'` and, when present, the exact validated `post_logout_redirect_uri`
/// origin or custom scheme.
pub fn build_end_session_csp(redirect_url: Option<&str>) -> String {
    let target = redirect_url
        .and_then(redirect_csp_target)
        .map(|t| format!(" {t}"))
        .unwrap_or_default();
    format!(
        "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'{target}; frame-ancestors 'none'; base-uri 'none'"
    )
}

fn with_security_headers(mut resp: Response, csp: &str) -> Response {
    let headers = resp.headers_mut();
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    if let Ok(val) = HeaderValue::from_str(csp) {
        headers.insert(header::CONTENT_SECURITY_POLICY, val);
    }
    private_no_store(resp)
}

fn private_no_store(mut resp: Response) -> Response {
    let headers = resp.headers_mut();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, private"),
    );
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    headers.remove(header::ETAG);
    headers.remove(header::LAST_MODIFIED);
    resp
}

fn oauth_error(e: &OAuthError) -> Response {
    let status = if e.code == ErrorCode::InvalidClient {
        StatusCode::UNAUTHORIZED
    } else {
        StatusCode::BAD_REQUEST
    };
    let body = json!({
        "error": e.code.as_str(),
        "error_description": e.description,
    });
    let mut resp = (status, Json(body)).into_response();
    if e.code == ErrorCode::InvalidClient {
        resp.headers_mut()
            .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Basic"));
    }
    private_no_store(resp)
}

fn is_cross_site_fetch(headers: &HeaderMap) -> bool {
    headers
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("cross-site"))
}

fn extract_session_cookie(headers: &HeaderMap) -> Option<String> {
    for raw in headers.get_all(header::COOKIE) {
        let Ok(raw) = raw.to_str() else {
            continue;
        };
        for pair in raw.split(';') {
            let pair = pair.trim_start();
            if let Some(rest) = pair.strip_prefix(SESSION_COOKIE_NAME) {
                let rest = rest.trim_start();
                if let Some(value) = rest.strip_prefix('=') {
                    let trimmed = value.trim_end_matches(char::is_whitespace);
                    if !trimmed.is_empty() {
                        return Some(trimmed.to_string());
                    }
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csrf_token_binds_session_user_and_logout_params() {
        let base = RawEndSessionParams {
            id_token_hint: None,
            client_id: Some("client-a".into()),
            post_logout_redirect_uri: Some("https://rp.example/after".into()),
            state: Some("state-1".into()),
        };
        let token = end_session_csrf_token("hash-a", "user-1", &base);
        assert_eq!(token.len(), 64);
        assert!(verify_end_session_csrf(&token, &token));

        assert!(!verify_end_session_csrf(
            &end_session_csrf_token("hash-b", "user-1", &base),
            &token
        ));
        assert!(!verify_end_session_csrf(
            &end_session_csrf_token("hash-a", "user-2", &base),
            &token
        ));
        let mut changed_uri = base.clone();
        changed_uri.post_logout_redirect_uri = Some("https://rp.example/other".into());
        assert!(!verify_end_session_csrf(
            &end_session_csrf_token("hash-a", "user-1", &changed_uri),
            &token
        ));
        let mut changed_state = base.clone();
        changed_state.state = Some("state-2".into());
        assert!(!verify_end_session_csrf(
            &end_session_csrf_token("hash-a", "user-1", &changed_state),
            &token
        ));
        assert!(!verify_end_session_csrf("short", &token));
    }

    #[test]
    fn csp_scopes_form_action_to_self_and_optional_redirect_origin() {
        let plain = build_end_session_csp(None);
        assert!(plain.contains("form-action 'self';"));
        assert!(plain.contains("frame-ancestors 'none'"));

        let with_redirect =
            build_end_session_csp(Some("https://rp.example:8443/signed-out?state=abc"));
        assert!(with_redirect.contains("form-action 'self' https://rp.example:8443;"));
        assert!(with_redirect.contains("frame-ancestors 'none'"));
    }

    #[test]
    fn extract_session_cookie_handles_multiple_cookies_and_ignores_empty() {
        let mut headers = HeaderMap::new();
        headers.append(
            header::COOKIE,
            HeaderValue::from_static("other=1; codewire.session_token=tok_abc; extra=2"),
        );
        assert_eq!(extract_session_cookie(&headers).as_deref(), Some("tok_abc"));

        let mut empty = HeaderMap::new();
        empty.append(
            header::COOKIE,
            HeaderValue::from_static("codewire.session_token="),
        );
        assert_eq!(extract_session_cookie(&empty), None);
    }
}
