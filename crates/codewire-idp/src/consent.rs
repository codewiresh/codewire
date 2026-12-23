//! Interactive OAuth 2.1 consent confirmation for public MCP clients
//! (`mcp_dcr_*`, CIMD `https://...`, and `skip_consent = false` product-scoped
//! clients), served on the approved `/api/oidc/callback` boundary.
//!
//! `GET /api/oauth/authorize` never silently issues an authorization code to a
//! client requiring interactive consent even when a valid browser session
//! cookie is present; instead [`crate::PgUserAuthenticator`] redirects the user
//! agent to `GET /api/oidc/callback?id=<authRequestID>`. After verifying the
//! browser session, `GET /api/oidc/callback` renders an explicit consent page
//! protected against framing (`X-Frame-Options: DENY`, `frame-ancestors 'none'`)
//! and restricted to `form-action 'self' <validated_redirect_origin>`.
//! `POST /api/oidc/callback` verifies `Sec-Fetch-Site` and a constant-time,
//! session-and-request-bound CSRF token before minting the authorization code
//! or returning `access_denied`.

use std::collections::HashMap;

use axum::{
    extract::{Form, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use codewire_oidc::{
    AuthOutcome, AuthRequestId, AuthorizeOutcome, Client, Provider, RawAuthorizeParams,
    RequestContext, Scopes, StoredAuthRequest,
};
use codewire_server_core::auth::hash_session_token;
use sha2::{Digest, Sha256};

const SESSION_COOKIE: &str = "codewire.session_token";
const CONSENT_CSRF_DOMAIN: &[u8] = b"codewire/idp/oauth-consent/v1\0";

/// Returns `true` when an authorization request must obtain explicit
/// interactive end-user approval before an authorization code is issued.
pub fn requires_interactive_consent(
    client_id: &str,
    skip_consent: bool,
    scopes: &Scopes,
    prompt: Option<&str>,
) -> bool {
    if prompt.is_some_and(|p| p.split_whitespace().any(|v| v == "consent")) {
        return true;
    }
    if skip_consent {
        return false;
    }
    client_id.starts_with("mcp_dcr_")
        || client_id.starts_with("https://")
        || scopes.contains("codewire.api")
}

/// Derive a deterministic, stateless CSRF token bound to the secret browser
/// session digest, authenticated `user_id`, and `auth_request_id`.
pub fn consent_csrf_token(
    session_token_hash: &str,
    user_id: &str,
    auth_request_id: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(CONSENT_CSRF_DOMAIN);
    update_len_prefixed(&mut hasher, session_token_hash.as_bytes());
    update_len_prefixed(&mut hasher, user_id.as_bytes());
    update_len_prefixed(&mut hasher, auth_request_id.as_bytes());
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

/// Constant-time verification of a presented consent CSRF token.
pub fn verify_consent_csrf(presented: &str, expected: &str) -> bool {
    if presented.len() != expected.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&a, &b) in presented.as_bytes().iter().zip(expected.as_bytes().iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

/// Handle `GET /api/oidc/callback?id=<authRequestID>`: resume login directly
/// for trusted `skip_consent` clients, or render the interactive consent
/// confirmation screen for MCP / third-party clients.
pub async fn callback_get(
    State(p): State<Provider>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let Some(id) = q.get("id") else {
        return private_no_store((StatusCode::BAD_REQUEST, "missing id parameter").into_response());
    };
    let stored = match p.auth_requests().get(&AuthRequestId(id.clone())).await {
        Ok(Some(s)) => s,
        Ok(None) => {
            return private_no_store(
                (StatusCode::BAD_REQUEST, "invalid or expired auth request").into_response(),
            );
        }
        Err(_) => return private_no_store(StatusCode::INTERNAL_SERVER_ERROR.into_response()),
    };

    let client = match p.clients().get(&stored.request.client_id).await {
        Ok(Some(c)) if !c.disabled => c,
        Ok(_) => {
            // The request references an unknown or disabled client; drop it.
            let _ = p.auth_requests().delete(&stored.id).await;
            return private_no_store(
                (StatusCode::BAD_REQUEST, "unknown or disabled client").into_response(),
            );
        }
        Err(_) => return private_no_store(StatusCode::INTERNAL_SERVER_ERROR.into_response()),
    };

    let raw_cookie = raw_cookie_header(&headers);
    if !requires_interactive_consent(
        &client.id,
        client.skip_consent,
        &stored.request.scopes,
        stored.request.prompt.as_deref(),
    ) {
        return resume_without_consent(&p, stored, raw_cookie).await;
    }

    if !client.allows_redirect_uri(&stored.request.redirect_uri) {
        // Never reflect or render consent for an unregistered redirect URI.
        let _ = p.auth_requests().delete(&stored.id).await;
        return private_no_store(
            (StatusCode::BAD_REQUEST, "redirect_uri not registered").into_response(),
        );
    }

    let auth_ctx = RequestContext {
        cookie: raw_cookie.clone(),
        consent_approved: true,
    };
    match p.authenticator().authenticate(&auth_ctx, &stored).await {
        Ok(AuthOutcome::NeedsLogin(login_url)) => redirect_response(StatusCode::FOUND, &login_url),
        Ok(AuthOutcome::Denied(reason)) => {
            // End-user authentication denied; drop the pending request.
            let _ = p.auth_requests().delete(&stored.id).await;
            let url = access_denied_redirect(
                &stored.request.redirect_uri,
                &reason,
                stored.request.state.as_deref(),
            );
            redirect_response(StatusCode::FOUND, &url)
        }
        Ok(AuthOutcome::Authenticated { subject, .. }) => {
            let Some(session_token) = raw_cookie
                .as_deref()
                .and_then(|c| cookie_value(c, SESSION_COOKIE))
            else {
                return private_no_store(StatusCode::UNAUTHORIZED.into_response());
            };
            let csrf = consent_csrf_token(
                &hash_session_token(&session_token),
                &subject.0,
                &stored.id.0,
            );
            render_consent_page(&client, &stored, &csrf)
        }
        Err(_) => private_no_store(StatusCode::INTERNAL_SERVER_ERROR.into_response()),
    }
}

/// Handle `POST /api/oidc/callback`: validate CSRF + session and approve or
/// deny an interactive consent request.
pub async fn callback_post(
    State(p): State<Provider>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    if headers
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("cross-site"))
    {
        return private_no_store(
            (
                StatusCode::FORBIDDEN,
                "cross-site consent submission refused",
            )
                .into_response(),
        );
    }

    let Some(id) = form.get("id").or_else(|| q.get("id")) else {
        return private_no_store((StatusCode::BAD_REQUEST, "missing id parameter").into_response());
    };
    let stored = match p.auth_requests().get(&AuthRequestId(id.clone())).await {
        Ok(Some(s)) => s,
        Ok(None) => {
            return private_no_store(
                (StatusCode::BAD_REQUEST, "invalid or expired auth request").into_response(),
            );
        }
        Err(_) => return private_no_store(StatusCode::INTERNAL_SERVER_ERROR.into_response()),
    };

    let client = match p.clients().get(&stored.request.client_id).await {
        Ok(Some(c)) if !c.disabled => c,
        Ok(_) => {
            // Unknown or disabled client; drop the request.
            let _ = p.auth_requests().delete(&stored.id).await;
            return private_no_store(
                (StatusCode::BAD_REQUEST, "unknown or disabled client").into_response(),
            );
        }
        Err(_) => return private_no_store(StatusCode::INTERNAL_SERVER_ERROR.into_response()),
    };

    let raw_cookie = raw_cookie_header(&headers);
    if !requires_interactive_consent(
        &client.id,
        client.skip_consent,
        &stored.request.scopes,
        stored.request.prompt.as_deref(),
    ) {
        return resume_without_consent(&p, stored, raw_cookie).await;
    }

    if !client.allows_redirect_uri(&stored.request.redirect_uri) {
        // Unregistered redirect URI; drop the request.
        let _ = p.auth_requests().delete(&stored.id).await;
        return private_no_store(
            (StatusCode::BAD_REQUEST, "redirect_uri not registered").into_response(),
        );
    }

    let Some(session_token) = raw_cookie
        .as_deref()
        .and_then(|c| cookie_value(c, SESSION_COOKIE))
    else {
        return private_no_store(StatusCode::UNAUTHORIZED.into_response());
    };

    let auth_ctx = RequestContext {
        cookie: raw_cookie.clone(),
        consent_approved: true,
    };
    let subject = match p.authenticator().authenticate(&auth_ctx, &stored).await {
        Ok(AuthOutcome::Authenticated { subject, .. }) => subject,
        Ok(AuthOutcome::NeedsLogin(_)) | Ok(AuthOutcome::Denied(_)) => {
            return private_no_store(StatusCode::UNAUTHORIZED.into_response());
        }
        Err(_) => return private_no_store(StatusCode::INTERNAL_SERVER_ERROR.into_response()),
    };

    let expected_csrf = consent_csrf_token(
        &hash_session_token(&session_token),
        &subject.0,
        &stored.id.0,
    );
    let presented_csrf = form.get("csrf_token").map(String::as_str).unwrap_or("");
    if !verify_consent_csrf(presented_csrf, &expected_csrf) {
        return private_no_store(
            (
                StatusCode::FORBIDDEN,
                "invalid or missing consent CSRF token",
            )
                .into_response(),
        );
    }

    let decision = form.get("decision").map(String::as_str).unwrap_or("");
    if decision != "approve" && decision != "deny" {
        return private_no_store((StatusCode::BAD_REQUEST, "invalid decision").into_response());
    }

    // Validated user decision: consume the pending auth request before issuing
    // the redirect response.
    let _ = p.auth_requests().delete(&stored.id).await;

    let csp = build_consent_csp(&stored.request.redirect_uri);
    if decision == "deny" {
        let url = access_denied_redirect(
            &stored.request.redirect_uri,
            "access denied by end-user",
            stored.request.state.as_deref(),
        );
        return with_consent_security_headers(redirect_response(StatusCode::SEE_OTHER, &url), &csp);
    }

    let params = params_from_stored(&stored, true);
    match p.authorize(&auth_ctx, params).await {
        Ok(AuthorizeOutcome::Redirect(url)) | Ok(AuthorizeOutcome::RedirectToLogin(url)) => {
            with_consent_security_headers(redirect_response(StatusCode::SEE_OTHER, &url), &csp)
        }
        Ok(AuthorizeOutcome::Fail(e)) => {
            private_no_store((StatusCode::BAD_REQUEST, e.to_string()).into_response())
        }
        Err(_) => private_no_store(StatusCode::INTERNAL_SERVER_ERROR.into_response()),
    }
}

async fn resume_without_consent(
    p: &Provider,
    stored: StoredAuthRequest,
    cookie: Option<String>,
) -> Response {
    let params = params_from_stored(&stored, false);
    // The resumed authorize() creates its own request row if re-challenged; drop the original.
    let _ = p.auth_requests().delete(&stored.id).await;
    let ctx = RequestContext {
        cookie,
        consent_approved: false,
    };
    match p.authorize(&ctx, params).await {
        Ok(AuthorizeOutcome::Redirect(url)) | Ok(AuthorizeOutcome::RedirectToLogin(url)) => {
            redirect_response(StatusCode::FOUND, &url)
        }
        Ok(AuthorizeOutcome::Fail(e)) => {
            private_no_store((StatusCode::BAD_REQUEST, e.to_string()).into_response())
        }
        Err(_) => private_no_store(StatusCode::INTERNAL_SERVER_ERROR.into_response()),
    }
}

fn params_from_stored(
    stored: &StoredAuthRequest,
    strip_consent_prompt: bool,
) -> RawAuthorizeParams {
    let req = &stored.request;
    let prompt = if strip_consent_prompt {
        req.prompt.as_deref().and_then(|p| {
            let rest: Vec<&str> = p.split_whitespace().filter(|v| *v != "consent").collect();
            (!rest.is_empty()).then(|| rest.join(" "))
        })
    } else {
        req.prompt.clone()
    };
    RawAuthorizeParams {
        client_id: Some(req.client_id.clone()),
        redirect_uri: Some(req.redirect_uri.clone()),
        response_type: Some("code".into()),
        scope: Some(req.scopes.to_space_delimited()),
        state: req.state.clone(),
        nonce: req.nonce.clone(),
        code_challenge: req.code_challenge.clone(),
        code_challenge_method: req.code_challenge_method.clone(),
        prompt,
        max_age: req.max_age,
        resource: req.resource.clone(),
    }
}

fn render_consent_page(client: &Client, stored: &StoredAuthRequest, csrf_token: &str) -> Response {
    let req = &stored.request;
    let client_name = escape_html(&client.name);
    let client_id = escape_html(&client.id);
    let redirect_target = redirect_display_origin(&req.redirect_uri);
    let redirect_escaped = escape_html(&redirect_target);
    let request_id = escape_html(&stored.id.0);
    let csrf_escaped = escape_html(csrf_token);

    let mut scope_items = String::new();
    for scope in &req.scopes.0 {
        let desc = match scope.as_str() {
            "codewire.api" => {
                "Create, inspect, run commands in, transfer files with, and manage cloud Sandboxes in your organizations"
            }
            "offline_access" => "Stay connected without re-prompting until revoked",
            "openid" => "Verify your Codewire account identity",
            "email" => "Read your account email address",
            "profile" => "Read your account display name",
            other => other,
        };
        scope_items.push_str(&format!(
            "<li><code>{}</code> &mdash; {}</li>",
            escape_html(scope),
            escape_html(desc)
        ));
    }

    let html = format!(
        "<!doctype html>\
<html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<title>Authorize {client_name} - Codewire</title>\
<style>\
body{{font-family:system-ui,-apple-system,sans-serif;background:#0b0d10;color:#e6edf3;margin:0;padding:2rem 1rem;display:flex;justify-content:center}}\
main{{max-width:30rem;width:100%;background:#14181f;border:1px solid #2a313c;border-radius:12px;padding:1.75rem}}\
h1{{font-size:1.25rem;margin:0 0 .75rem}}\
p{{font-size:.9375rem;line-height:1.5;color:#b6c0cd;margin:.5rem 0}}\
code{{background:#1d232d;padding:.15rem .35rem;border-radius:4px;font-size:.85rem;color:#e6edf3;word-break:break-all}}\
ul{{margin:1rem 0;padding-left:1.25rem;color:#c9d1d9;font-size:.9rem;line-height:1.5}}\
li{{margin:.4rem 0}}\
.actions{{display:flex;gap:.75rem;margin-top:1.5rem}}\
button{{flex:1;padding:.65rem 1rem;border-radius:8px;font-size:.9375rem;font-weight:600;cursor:pointer;border:1px solid transparent}}\
.allow{{background:#f0f6fc;color:#0b0d10}}\
.deny{{background:transparent;color:#c9d1d9;border-color:#30363d}}\
</style></head>\
<body><main>\
<h1>Authorize {client_name}?</h1>\
<p>Client <code>{client_id}</code> wants to connect to your Codewire account and redirect back to <code>{redirect_escaped}</code>.</p>\
<ul>{scope_items}</ul>\
<form method=\"post\" action=\"/api/oidc/callback\">\
<input type=\"hidden\" name=\"id\" value=\"{request_id}\">\
<input type=\"hidden\" name=\"csrf_token\" value=\"{csrf_escaped}\">\
<div class=\"actions\">\
<button class=\"deny\" type=\"submit\" name=\"decision\" value=\"deny\">Deny</button>\
<button class=\"allow\" type=\"submit\" name=\"decision\" value=\"approve\">Allow access</button>\
</div></form></main></body></html>"
    );

    let csp = build_consent_csp(&req.redirect_uri);
    let mut resp = (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        html,
    )
        .into_response();
    resp = with_consent_security_headers(resp, &csp);
    resp
}

/// Build a narrow `Content-Security-Policy` whose `form-action` permits only
/// `'self'` and the exact validated `redirect_uri` origin or custom scheme.
pub fn build_consent_csp(redirect_uri: &str) -> String {
    let target = redirect_csp_target(redirect_uri)
        .map(|t| format!(" {t}"))
        .unwrap_or_default();
    format!(
        "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'{target}; frame-ancestors 'none'; base-uri 'none'"
    )
}

pub(crate) fn redirect_csp_target(redirect_uri: &str) -> Option<String> {
    let parsed = url::Url::parse(redirect_uri).ok()?;
    let candidate = match parsed.scheme() {
        "http" | "https" => {
            let host = parsed.host_str()?;
            match parsed.port() {
                Some(port) => format!("{}://{host}:{port}", parsed.scheme()),
                None => format!("{}://{host}", parsed.scheme()),
            }
        }
        scheme if !scheme.is_empty() => format!("{scheme}:"),
        _ => return None,
    };
    if candidate
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || matches!(c, ';' | '\'' | '"'))
    {
        return None;
    }
    Some(candidate)
}

fn redirect_display_origin(redirect_uri: &str) -> String {
    redirect_csp_target(redirect_uri).unwrap_or_else(|| redirect_uri.to_string())
}

fn with_consent_security_headers(mut resp: Response, csp: &str) -> Response {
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

fn redirect_response(status: StatusCode, location: &str) -> Response {
    let resp = match HeaderValue::from_str(location) {
        Ok(v) => (status, [(header::LOCATION, v)]).into_response(),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    private_no_store(resp)
}

fn private_no_store(mut resp: Response) -> Response {
    let headers = resp.headers_mut();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, private"),
    );
    headers.remove(header::ETAG);
    headers.remove(header::LAST_MODIFIED);
    resp
}

fn access_denied_redirect(redirect_uri: &str, description: &str, state: Option<&str>) -> String {
    let sep = if redirect_uri.contains('?') { '&' } else { '?' };
    let mut url = format!(
        "{redirect_uri}{sep}error=access_denied&error_description={}",
        urlencoding::encode(description)
    );
    if let Some(s) = state {
        url.push_str(&format!("&state={}", urlencoding::encode(s)));
    }
    url
}

fn raw_cookie_header(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
}

fn cookie_value(header: &str, name: &str) -> Option<String> {
    header.split(';').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        (k.trim() == name).then(|| v.trim().to_string())
    })
}

pub(crate) fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn consent_required_for_dcr_cimd_and_untrusted_product_clients_only() {
        assert!(requires_interactive_consent(
            "mcp_dcr_0123456789abcdef",
            false,
            &Scopes::parse("openid"),
            None,
        ));
        assert!(requires_interactive_consent(
            "https://app.example.com/oauth/client.json",
            false,
            &Scopes::parse("openid"),
            None,
        ));
        assert!(requires_interactive_consent(
            "third-party-static",
            false,
            &Scopes::parse("codewire.api"),
            None,
        ));
        assert!(!requires_interactive_consent(
            "codewire-desktop",
            true,
            &Scopes::parse("openid codewire.api"),
            None,
        ));
        assert!(!requires_interactive_consent(
            "codewire-desktop",
            false,
            &Scopes::parse("openid"),
            None,
        ));
        assert!(requires_interactive_consent(
            "codewire-desktop",
            true,
            &Scopes::parse("openid"),
            Some("consent"),
        ));
    }

    #[test]
    fn consent_csrf_binds_session_user_and_request_id() {
        let tok = consent_csrf_token("sess_hash_a", "user_1", "req_1");
        assert_eq!(tok.len(), 64);
        assert!(verify_consent_csrf(&tok, &tok));
        assert!(!verify_consent_csrf(
            &consent_csrf_token("sess_hash_b", "user_1", "req_1"),
            &tok
        ));
        assert!(!verify_consent_csrf(
            &consent_csrf_token("sess_hash_a", "user_2", "req_1"),
            &tok
        ));
        assert!(!verify_consent_csrf(
            &consent_csrf_token("sess_hash_a", "user_1", "req_2"),
            &tok
        ));
        assert!(!verify_consent_csrf("short", &tok));
    }

    #[test]
    fn consent_csp_scopes_form_action_to_exact_redirect_origin() {
        let loopback = build_consent_csp("http://127.0.0.1:41234/oauth/callback?foo=1");
        assert!(loopback.contains("form-action 'self' http://127.0.0.1:41234;"));
        assert!(loopback.contains("frame-ancestors 'none'"));

        let https = build_consent_csp("https://claude.ai/api/mcp/auth_callback");
        assert!(https.contains("form-action 'self' https://claude.ai;"));

        let custom = build_consent_csp("sh.codewire.ios:/oauth/callback");
        assert!(custom.contains("form-action 'self' sh.codewire.ios:;"));
    }

    #[test]
    fn escape_html_neutralizes_markup_characters() {
        assert_eq!(
            escape_html("<script>alert(\"x\" & 'y')</script>"),
            "&lt;script&gt;alert(&quot;x&quot; &amp; &#x27;y&#x27;)&lt;/script&gt;"
        );
    }
}
