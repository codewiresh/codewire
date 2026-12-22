//! Settings UI wiring for native OAuth sign-in inventory and per-sign-in
//! revocation (`GET /api/auth/sign-ins`, `POST /api/auth/sign-ins/revoke`,
//! #6180). Shares the exact cookie-only, exact-Origin, CSRF-checked boundary of
//! `settings::revoke_session_action`.

use axum::{
    Form,
    extract::State,
    http::{HeaderMap, HeaderValue, header},
    response::Response,
};
use serde::Deserialize;

use crate::{
    account_native_sign_ins::{self, NativeSignInMetadata},
    account_sessions,
    auth::authenticated_identity,
    error::WebError,
    response::{error_page, login_redirect, redirect},
    routes::settings::{display_time, mutation_cookie},
    state::AppState,
    view::{AccountNativeSignInRowView, NativeSignInsView},
};

const SETTINGS_PATH: &str = "/settings/";

pub(crate) fn client_label(client_id: &str, client_name: Option<&str>) -> String {
    if let Some(name) = client_name.map(str::trim).filter(|name| !name.is_empty()) {
        return name.to_owned();
    }
    match client_id {
        "codewire-cli" => "Codewire CLI".into(),
        "codewire-desktop" => "Codewire Desktop".into(),
        "codewire-ios" => "Codewire iOS".into(),
        other => other.to_owned(),
    }
}

pub(crate) fn rows_from_metadata(
    sign_ins: Vec<NativeSignInMetadata>,
) -> Vec<AccountNativeSignInRowView> {
    sign_ins
        .into_iter()
        .map(|sign_in| AccountNativeSignInRowView {
            client_label: client_label(&sign_in.client_id, sign_in.client_name.as_deref()),
            id: sign_in.id,
            created: display_time(Some(&sign_in.created_at)),
            last_used: display_time(Some(&sign_in.last_used_at)),
            expires: match sign_in.expires_at.as_deref() {
                Some(time) => display_time(Some(time)),
                None => "No expiry".into(),
            },
            active_user_tokens: sign_in.active_user_tokens,
        })
        .collect()
}

pub(super) fn build_view(
    inventory: Option<account_native_sign_ins::Inventory>,
    sign_in_cursor: Option<&str>,
    session_cursor: Option<&str>,
) -> NativeSignInsView {
    let mut first_query = url::form_urlencoded::Serializer::new(String::new());
    if let Some(cursor) = session_cursor.filter(|cursor| !cursor.is_empty()) {
        first_query.append_pair("cursor", cursor);
    }
    let first_qs = first_query.finish();
    let first_page_url = if first_qs.is_empty() {
        format!("{SETTINGS_PATH}#sign-ins")
    } else {
        format!("{SETTINGS_PATH}?{first_qs}#sign-ins")
    };

    let mut view = NativeSignInsView {
        first_page_url,
        ..Default::default()
    };
    let Some(inventory) = inventory else {
        return view;
    };
    view.available = true;
    view.sign_ins = rows_from_metadata(inventory.sign_ins);
    view.later_page = sign_in_cursor.is_some_and(|cursor| !cursor.is_empty());
    if let Some(next) = inventory.next_cursor {
        let mut query = url::form_urlencoded::Serializer::new(String::new());
        if let Some(cursor) = session_cursor.filter(|cursor| !cursor.is_empty()) {
            query.append_pair("cursor", cursor);
        }
        query.append_pair("sign_in_cursor", &next);
        view.next_page_url = format!("{SETTINGS_PATH}?{}#sign-ins", query.finish());
    }
    view
}

pub(super) fn apply_notice(view: &mut NativeSignInsView, message: &str, error: &str) {
    view.message = approved_message(message).to_owned();
    view.error = approved_error(error).to_owned();
}

// No Debug: the CSRF field is request authority.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RevokeNativeSignInForm {
    #[serde(rename = "_csrf")]
    csrf: String,
    account_id: String,
    sign_in_id: String,
}

pub(super) async fn revoke_action(
    State(state): State<AppState>,
    headers: HeaderMap,
    form: Result<Form<RevokeNativeSignInForm>, axum::extract::rejection::FormRejection>,
) -> Response {
    let Ok(Form(form)) = form else {
        return private(error_page(WebError::Forbidden));
    };
    if !account_sessions::cookie_authority_is_unique(&headers) {
        return private(login_redirect(SETTINGS_PATH, &headers));
    }
    if !account_sessions::mutation_origin_is_exact(&headers, &state.public_origin) {
        return private(error_page(WebError::CsrfRejected));
    }
    let identity = match authenticated_identity(&state, &headers).await {
        Ok(identity) => identity,
        Err(WebError::Unauthorized) => {
            return private(login_redirect(SETTINGS_PATH, &headers));
        }
        Err(error) => return private(error_page(error)),
    };
    if identity.id != form.account_id || !account_sessions::valid_id(&form.account_id) {
        return private(sign_ins_redirect("sign-in-account-changed", true, &headers));
    }
    let cookie = match mutation_cookie(&state, &headers, &form.csrf, SETTINGS_PATH).await {
        Ok(cookie) => cookie,
        Err(response) => return private(response),
    };
    let acknowledgement =
        account_native_sign_ins::revoke(&state, cookie, &form.account_id, &form.sign_in_id).await;
    private(match acknowledgement {
        Ok(_) => sign_ins_redirect("sign-in-revoked", false, &headers),
        Err(account_sessions::Failure::Unauthorized) => login_redirect(SETTINGS_PATH, &headers),
        Err(account_sessions::Failure::Forbidden) => {
            sign_ins_redirect("sign-in-controls-unavailable", true, &headers)
        }
        Err(account_sessions::Failure::NoLongerAvailable) => {
            sign_ins_redirect("sign-in-no-longer-available", true, &headers)
        }
        Err(_) => sign_ins_redirect("sign-in-outcome-unknown", true, &headers),
    })
}

pub(super) fn sign_ins_redirect(code: &str, error: bool, headers: &HeaderMap) -> Response {
    let key = if error { "error" } else { "message" };
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    query.append_pair(key, code);
    redirect(
        format!("{SETTINGS_PATH}?{}#sign-ins", query.finish()),
        headers,
    )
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

fn approved_message(code: &str) -> &'static str {
    match code {
        "sign-in-revoked" => {
            "Sign-in ended. Its access, refresh, and user tokens were revoked and its active streams will close."
        }
        _ => "",
    }
}

fn approved_error(code: &str) -> &'static str {
    match code {
        "invalid-sign-in-page" => "That sign-in page is invalid. Review the first page below.",
        "sign-in-account-changed" => {
            "Your account changed. Review the refreshed sign-ins before trying again."
        }
        "sign-in-controls-unavailable" => {
            "Sign-in controls are unavailable. Reload before trying again."
        }
        "sign-in-no-longer-available" => {
            "That sign-in is no longer available. Review the refreshed list below."
        }
        "sign-in-outcome-unknown" => {
            "The revoke outcome could not be confirmed. Review the refreshed list before trying again."
        }
        _ => "",
    }
}
