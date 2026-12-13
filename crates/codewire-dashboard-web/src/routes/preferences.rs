use axum::{
    Form, Router,
    extract::State,
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Redirect, Response},
    routing::post,
};
use serde::Deserialize;

use crate::{
    i18n::{Locale, locale_cookie_header},
    response::HTMX_REQUEST,
    security,
    state::AppState,
};

pub(crate) const LOCALE_ACTION_PATH: &str = "/preferences/_actions/locale";

#[derive(Debug, Deserialize)]
pub(crate) struct SetLocaleForm {
    pub(crate) csrf_token: String,
    pub(crate) locale: String,
    #[serde(default)]
    pub(crate) return_to: String,
}

pub(crate) fn router() -> Router<AppState> {
    Router::new().route(LOCALE_ACTION_PATH, post(set_locale))
}

async fn set_locale(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<SetLocaleForm>,
) -> Response {
    let csrf_ok = security::valid_csrf_token(&headers, &form.csrf_token);
    let same_origin_ok = is_same_origin(&headers, &state.public_origin);
    if !csrf_ok && !same_origin_ok {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Some(locale) = Locale::from_code(&form.locale) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let target = sanitize_return_to(&form.return_to);
    let secure = state.public_origin.starts_with("https://");
    let cookie = locale_cookie_header(locale, secure);

    // Best-effort cross-device persistence on the user profile when signed in.
    if let Ok(session_cookie) = security::canonical_cookie(&headers) {
        let _ = persist_preferred_locale(&state, session_cookie, locale).await;
    }

    let mut response = if headers.contains_key(HTMX_REQUEST) {
        let mut resp = StatusCode::NO_CONTENT.into_response();
        if let Ok(value) = HeaderValue::from_str(&target) {
            resp.headers_mut()
                .insert(header::HeaderName::from_static("hx-redirect"), value);
        }
        resp
    } else {
        Redirect::to(&target).into_response()
    };

    if let Ok(value) = HeaderValue::from_str(&cookie) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
    response
}

/// If a signed-in user has no saved `preferred_locale` on their profile yet
/// (`users.preferred_locale IS NULL`) and their browser holds an explicit
/// `codewire_locale` cookie from before sign-in, persist it to their profile
/// in the background so it syncs across devices.
pub(crate) fn sync_logged_out_cookie_to_profile(
    state: &AppState,
    headers: &HeaderMap,
    profile_locale: Option<Locale>,
) {
    if profile_locale.is_some() {
        return;
    }
    let Some(cookie_locale) = crate::i18n::locale_from_cookie(headers) else {
        return;
    };
    let Ok(session_cookie) = security::canonical_cookie(headers) else {
        return;
    };
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        let state = state.clone();
        handle.spawn(async move {
            let _ = persist_preferred_locale(&state, session_cookie, cookie_locale).await;
        });
    }
}

async fn persist_preferred_locale(
    state: &AppState,
    session_cookie: HeaderValue,
    locale: Locale,
) -> Result<(), ()> {
    let url = format!(
        "{}/api/auth/preferred-locale",
        state.identity_origin_string.trim_end_matches('/')
    );
    let _ = state
        .http
        .post(url)
        .header(header::COOKIE, session_cookie)
        .header(header::ORIGIN, &state.public_origin)
        .json(&serde_json::json!({ "locale": locale.code() }))
        .send()
        .await
        .map_err(|_| ())?;
    Ok(())
}

/// Verify that a browser POST originated from this site's `public_origin`
/// (used on public cached pages like `/` that intentionally omit CSRF cookies).
fn is_same_origin(headers: &HeaderMap, public_origin: &str) -> bool {
    let expected = public_origin.trim_end_matches('/');
    if let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        return origin.trim_end_matches('/') == expected;
    }
    if let Some(referer) = headers.get(header::REFERER).and_then(|v| v.to_str().ok()) {
        return referer == expected
            || referer
                .strip_prefix(expected)
                .is_some_and(|rest| rest.starts_with('/'));
    }
    false
}

/// Only allow same-origin relative paths (`/...`, never `//...`, `/\...`, or schemes).
fn sanitize_return_to(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.starts_with('/')
        && !trimmed.starts_with("//")
        && !trimmed.contains('\\')
        && !trimmed.contains('\r')
        && !trimmed.contains('\n')
    {
        trimmed.to_owned()
    } else {
        "/".to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_return_to_rejects_external_urls() {
        assert_eq!(sanitize_return_to("/dashboard/"), "/dashboard/");
        assert_eq!(sanitize_return_to("/settings/?tab=1"), "/settings/?tab=1");
        assert_eq!(sanitize_return_to("//evil.example/"), "/");
        assert_eq!(sanitize_return_to("/\\evil.example/"), "/");
        assert_eq!(sanitize_return_to("https://evil.example/"), "/");
        assert_eq!(sanitize_return_to(""), "/");
    }
}
