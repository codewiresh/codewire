//! `/admin/accounts/{user_id}/sign-ins`: audited global-administrator view and
//! per-sign-in revocation of an account's active CLI, desktop, and iOS OAuth
//! sign-ins (#6180). Prints token counts and never a token.

use axum::{
    Form,
    extract::{Path, Query, State, rejection::FormRejection},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::Response,
};
use serde::Deserialize;

use super::{ACCOUNTS_PATH, admin_context};
use crate::{
    account_native_sign_ins::{self, MAX_ADMIN_REASON_CHARS},
    account_sessions::{self, Failure, valid_id},
    error::WebError,
    response::{error_page, login_redirect, redirect, render_template},
    routes::native_sign_ins::rows_from_metadata,
    security::{csrf_cookie, page_csrf_token, valid_csrf_token, with_csrf_cookie},
    state::AppState,
    templates::AdminAccountSignInsTemplate,
    view::AdminAccountSignInsView,
};

#[derive(Debug, Default, Deserialize)]
pub(in crate::routes) struct AdminSignInsQuery {
    #[serde(default)]
    org: String,
    cursor: Option<String>,
    #[serde(default)]
    revoked: String,
    access: Option<u64>,
    refresh: Option<u64>,
    user_tokens: Option<u64>,
    #[serde(default)]
    error: String,
}

// No Debug: the CSRF field is request authority.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::routes) struct AdminRevokeSignInForm {
    #[serde(rename = "_csrf")]
    csrf: String,
    user_id: String,
    sign_in_id: String,
    #[serde(default)]
    reason: String,
}

fn page_path(user_id: &str) -> String {
    format!("{ACCOUNTS_PATH}{user_id}/sign-ins")
}

pub(in crate::routes) async fn page(
    State(state): State<AppState>,
    Path(user_id): Path<String>,
    Query(query): Query<AdminSignInsQuery>,
    headers: HeaderMap,
) -> Response {
    if !valid_id(&user_id) {
        return private(error_page(WebError::NotFound));
    }
    let continuation = page_path(&user_id);
    if !account_sessions::cookie_authority_is_unique(&headers) {
        return private(login_redirect(&continuation, &headers));
    }
    let (dashboard, cookie) = match admin_context(&state, &headers, &continuation, &query.org).await
    {
        Ok(context) => context,
        Err(response) => return private(response),
    };
    if query.cursor.as_deref().is_some_and(|c| !valid_id(c)) {
        return private(error_redirect(&user_id, "invalid-page", &headers));
    }

    let inventory =
        account_native_sign_ins::admin_inventory(&state, cookie, &user_id, query.cursor.as_deref())
            .await;
    let inventory = match inventory {
        Ok(inventory) => Some(inventory),
        Err(Failure::Unauthorized) => return private(login_redirect(&continuation, &headers)),
        Err(Failure::Forbidden) => return private(error_page(WebError::Forbidden)),
        Err(Failure::NoLongerAvailable) => return private(error_page(WebError::NotFound)),
        Err(_) => None,
    };

    let csrf_token = page_csrf_token(&headers);
    let mut page_view = AdminAccountSignInsView {
        user_id: user_id.clone(),
        csrf_token: csrf_token.clone(),
        first_page_url: page_path(&user_id),
        message: revoked_message(&query),
        error: approved_error(&query.error).to_owned(),
        ..Default::default()
    };
    if let Some(inventory) = inventory {
        page_view.available = true;
        page_view.sign_ins = rows_from_metadata(inventory.sign_ins);
        page_view.later_page = query.cursor.as_deref().is_some_and(|c| !c.is_empty());
        if let Some(next) = inventory.next_cursor {
            let mut qs = url::form_urlencoded::Serializer::new(String::new());
            qs.append_pair("cursor", &next);
            page_view.next_page_url = format!("{}?{}", page_path(&user_id), qs.finish());
        }
    }

    private(with_csrf_cookie(
        render_template(
            StatusCode::OK,
            AdminAccountSignInsTemplate {
                view: &dashboard,
                page: &page_view,
            },
        ),
        csrf_cookie(&state.public_origin, &csrf_token),
    ))
}

pub(in crate::routes) async fn revoke(
    State(state): State<AppState>,
    Query(query): Query<AdminSignInsQuery>,
    headers: HeaderMap,
    form: Result<Form<AdminRevokeSignInForm>, FormRejection>,
) -> Response {
    let Ok(Form(form)) = form else {
        return private(error_page(WebError::Forbidden));
    };
    if !account_sessions::cookie_authority_is_unique(&headers) {
        return private(login_redirect(ACCOUNTS_PATH, &headers));
    }
    if !account_sessions::mutation_origin_is_exact(&headers, &state.public_origin)
        || !valid_csrf_token(&headers, &form.csrf)
    {
        return private(error_page(WebError::CsrfRejected));
    }
    if !valid_id(&form.user_id) {
        return private(error_page(WebError::NotFound));
    }
    let continuation = page_path(&form.user_id);
    let (_dashboard, cookie) =
        match admin_context(&state, &headers, &continuation, &query.org).await {
            Ok(context) => context,
            Err(response) => return private(response),
        };
    if !valid_id(&form.sign_in_id) {
        return private(error_redirect(&form.user_id, "not-found", &headers));
    }
    let trimmed_reason = form.reason.trim();
    if trimmed_reason.chars().count() > MAX_ADMIN_REASON_CHARS {
        return private(error_redirect(&form.user_id, "reason-too-long", &headers));
    }
    let reason = (!trimmed_reason.is_empty()).then_some(trimmed_reason);

    match account_native_sign_ins::admin_revoke(
        &state,
        cookie,
        &form.user_id,
        &form.sign_in_id,
        reason,
    )
    .await
    {
        Ok(revoked) => {
            let mut qs = url::form_urlencoded::Serializer::new(String::new());
            qs.append_pair("revoked", "1");
            qs.append_pair("access", &revoked.access_tokens_revoked.to_string());
            qs.append_pair("refresh", &revoked.refresh_tokens_revoked.to_string());
            qs.append_pair("user_tokens", &revoked.user_tokens_revoked.to_string());
            private(redirect(
                format!("{}?{}", page_path(&form.user_id), qs.finish()),
                &headers,
            ))
        }
        Err(Failure::Unauthorized) => private(login_redirect(&continuation, &headers)),
        Err(Failure::Forbidden) => private(error_page(WebError::Forbidden)),
        Err(Failure::NoLongerAvailable) => {
            private(error_redirect(&form.user_id, "not-found", &headers))
        }
        Err(_) => private(error_redirect(&form.user_id, "outcome-unknown", &headers)),
    }
}

fn error_redirect(user_id: &str, code: &str, headers: &HeaderMap) -> Response {
    let mut qs = url::form_urlencoded::Serializer::new(String::new());
    qs.append_pair("error", code);
    redirect(format!("{}?{}", page_path(user_id), qs.finish()), headers)
}

fn revoked_message(query: &AdminSignInsQuery) -> String {
    if query.revoked != "1" {
        return String::new();
    }
    let access = query.access.unwrap_or(0);
    let refresh = query.refresh.unwrap_or(0);
    let user_tokens = query.user_tokens.unwrap_or(0);
    format!(
        "Sign-in ended and audited: revoked {access} access token(s), {refresh} refresh token(s), and {user_tokens} user token(s)."
    )
}

fn approved_error(code: &str) -> &'static str {
    match code {
        "invalid-page" => "That sign-in page is invalid. Review the first page below.",
        "not-found" => "That sign-in is no longer active for this account.",
        "reason-too-long" => "Reason must be 500 characters or fewer.",
        "outcome-unknown" => {
            "The revoke outcome could not be confirmed. Review the refreshed list before trying again."
        }
        _ => "",
    }
}

fn private(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
        .headers_mut()
        .insert(header::VARY, HeaderValue::from_static("Cookie"));
    response
}
