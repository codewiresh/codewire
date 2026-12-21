//! Org-gated dashboard action handlers for Assistant channel credentials
//! (Gmail, Slack, and BYO Linq/Blooio messaging) (#6875).
//!
//! Every action verifies that the selected organization has
//! `assistant_channels` enabled before calling `codewire-credential-service`,
//! returning `403 Forbidden` otherwise.

use axum::{
    Form,
    extract::{Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Redirect, Response},
};
use base64::Engine as _;
use serde::Deserialize;

use super::{
    CredentialQuery, QueryParameters, canonical_cookie, credential_mutation_error, mutation_cookie,
    page_dialog_redirect, page_error_redirect, page_redirect, valid_credential_name,
};
use crate::{
    assistant_channels_connect, credentials_connect,
    error::WebError,
    response::{error_page, login_redirect, two_factor_redirect},
    routes::dashboard::personal_settings_shell_view,
    state::AppState,
    view::SendbluePairingView,
};

const GMAIL_HANDLE_COOKIE: &str = "cw_gmail_sign_in";
const SLACK_HANDLE_COOKIE: &str = "cw_slack_sign_in";
const NOTION_HANDLE_COOKIE: &str = "cw_notion_sign_in";
const SENDBLUE_PAIRING_COOKIE: &str = "cw_sendblue_pairing";

#[derive(Deserialize)]
pub(in crate::routes) struct StartSendbluePairingForm {
    #[serde(rename = "_csrf")]
    csrf: String,
    name: String,
    phone_number: String,
}

#[derive(Deserialize)]
pub(in crate::routes) struct SendbluePairingActionForm {
    #[serde(rename = "_csrf")]
    csrf: String,
}

#[derive(Deserialize)]
pub(in crate::routes) struct AddMessagingCredentialForm {
    #[serde(rename = "_csrf")]
    csrf: String,
    provider: String,
    name: String,
    #[serde(default)]
    api_key: String,
    #[serde(default)]
    allowed_recipients: String,
}

#[derive(Deserialize)]
pub(in crate::routes) struct StartNotionSignInForm {
    #[serde(rename = "_csrf")]
    csrf: String,
}

#[derive(Deserialize)]
pub(in crate::routes) struct StartGmailSignInForm {
    #[serde(rename = "_csrf")]
    csrf: String,
    #[serde(default)]
    access_mode: String,
    #[serde(default)]
    calendar_enabled: Option<String>,
    #[serde(default)]
    drive_enabled: Option<String>,
}

#[derive(Deserialize)]
pub(in crate::routes) struct StartSlackSignInForm {
    #[serde(rename = "_csrf")]
    csrf: String,
    #[serde(default)]
    identity_mode: String,
}

#[derive(Deserialize)]
pub(in crate::routes) struct OAuthCallbackQuery {
    #[serde(default)]
    code: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    error: String,
    #[serde(default)]
    org: String,
}

fn resolve_selected_org(headers: &HeaderMap, query_org: &str) -> String {
    if !query_org.is_empty() {
        query_org.to_owned()
    } else {
        read_cookie(headers, "codewire_current_org").unwrap_or_default()
    }
}

fn assistant_channels_permitted(view: &crate::view::DashboardView, selected_slug: &str) -> bool {
    if !selected_slug.is_empty() {
        view.selected_organization_assistant_channels
    } else {
        view.organizations.iter().any(|org| org.assistant_channels)
    }
}

async fn require_assistant_channels_org(
    state: &AppState,
    headers: &HeaderMap,
    query: &QueryParameters,
) -> Result<String, Box<Response>> {
    let continuation = super::page_path(query);
    let selected_slug = resolve_selected_org(headers, &query.org);
    let view = match personal_settings_shell_view(state, headers, &selected_slug).await {
        Ok(view) => view,
        Err(WebError::Unauthorized) => {
            return Err(Box::new(login_redirect(&continuation, headers)));
        }
        Err(WebError::TwoFactorRequired) => {
            return Err(Box::new(two_factor_redirect(&continuation, headers)));
        }
        Err(error) => return Err(Box::new(error_page(error))),
    };
    if !assistant_channels_permitted(&view, &selected_slug) {
        return Err(Box::new(
            (
                StatusCode::FORBIDDEN,
                "Assistant channels are not enabled for this organization.",
            )
                .into_response(),
        ));
    }
    let org_id = if !selected_slug.is_empty() {
        view.organizations
            .iter()
            .find(|org| org.slug == selected_slug && org.assistant_channels)
            .map(|org| org.id.clone())
    } else {
        view.organizations
            .iter()
            .find(|org| org.assistant_channels)
            .map(|org| org.id.clone())
    };
    org_id.ok_or_else(|| {
        Box::new(
            (
                StatusCode::FORBIDDEN,
                "Assistant channels are not enabled for this organization.",
            )
                .into_response(),
        )
    })
}

async fn require_assistant_channels_enabled(
    state: &AppState,
    headers: &HeaderMap,
    query: &QueryParameters,
) -> Option<Response> {
    require_assistant_channels_org(state, headers, query)
        .await
        .err()
        .map(|response| *response)
}

/// Returns the single non-empty cookie value for `name`, failing closed if the
/// cookie is duplicated across one or more `Cookie` headers or if any `Cookie`
/// header is non-UTF-8.
fn read_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    let mut found: Option<String> = None;
    for value in headers.get_all(header::COOKIE) {
        let Ok(text) = value.to_str() else {
            return None;
        };
        for pair in text.split(';') {
            if let Some((k, v)) = pair.trim().split_once('=')
                && k == name
            {
                if found.is_some() || v.is_empty() {
                    return None;
                }
                found = Some(v.to_owned());
            }
        }
    }
    found
}

fn apply_oauth_security_headers(response: &mut Response) {
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, max-age=0"),
    );
}

fn handle_cookie_header(name: &str, value: &str, max_age_secs: u64, secure: bool) -> HeaderValue {
    let secure = if secure { "; Secure" } else { "" };
    HeaderValue::from_str(&format!(
        "{name}={value}; Path=/settings/credentials/_actions/; HttpOnly; SameSite=Lax; Max-Age={max_age_secs}{secure}"
    ))
    .expect("valid Set-Cookie header")
}

fn sendblue_pairing_cookie_header(value: &str, max_age_secs: u64, secure: bool) -> HeaderValue {
    let secure = if secure { "; Secure" } else { "" };
    HeaderValue::from_str(&format!(
        "{SENDBLUE_PAIRING_COOKIE}={value}; Path=/settings/credentials/; HttpOnly; SameSite=Lax; Max-Age={max_age_secs}{secure}"
    ))
    .expect("valid Sendblue pairing Set-Cookie header")
}

fn is_valid_e164(value: &str) -> bool {
    let Some(digits) = value.strip_prefix('+') else {
        return false;
    };
    let len = digits.len();
    (7..=15).contains(&len)
        && matches!(digits.as_bytes()[0], b'1'..=b'9')
        && digits.bytes().all(|b| b.is_ascii_digit())
}

fn is_valid_pairing_id(value: &str) -> bool {
    let Some(hex) = value.strip_prefix("sbp_") else {
        return false;
    };
    hex.len() == 32 && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_valid_pairing_code(value: &str) -> bool {
    let Some(suffix) = value.strip_prefix("CW-") else {
        return false;
    };
    suffix.len() == 6
        && suffix
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}

fn encode_sendblue_pairing_cookie(view: &SendbluePairingView) -> String {
    let json = serde_json::to_vec(view).unwrap_or_default();
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(json)
}

pub(super) async fn resolve_sendblue_pairing_for_page(
    state: &AppState,
    cookie: HeaderValue,
    headers: &HeaderMap,
    dashboard: &crate::view::DashboardView,
    query_org: &str,
) -> Option<SendbluePairingView> {
    let parsed = read_sendblue_pairing_cookie(headers)?;
    let selected_slug = resolve_selected_org(headers, query_org);
    let org_id = if !selected_slug.is_empty() {
        dashboard
            .organizations
            .iter()
            .find(|org| org.slug == selected_slug && org.assistant_channels)
            .map(|org| org.id.clone())
    } else {
        dashboard
            .organizations
            .iter()
            .find(|org| org.assistant_channels)
            .map(|org| org.id.clone())
    }?;
    let checked = assistant_channels_connect::check_sendblue_pairing(
        state,
        cookie,
        &org_id,
        &parsed.pairing_id,
    )
    .await
    .ok()?;
    if !matches!(checked.status.as_str(), "pending" | "verified")
        || !is_valid_e164(&checked.sendblue_number)
        || !is_valid_e164(&checked.phone_number)
    {
        return None;
    }
    Some(SendbluePairingView {
        pairing_id: parsed.pairing_id,
        code: parsed.code,
        sendblue_number: checked.sendblue_number,
        phone_number: checked.phone_number,
        credential_name: parsed.credential_name,
    })
}

pub(super) fn read_sendblue_pairing_cookie(headers: &HeaderMap) -> Option<SendbluePairingView> {
    let raw = read_cookie(headers, SENDBLUE_PAIRING_COOKIE)?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(raw.as_bytes())
        .ok()?;
    let parsed: SendbluePairingView = serde_json::from_slice(&bytes).ok()?;
    if !is_valid_pairing_id(&parsed.pairing_id)
        || !is_valid_pairing_code(&parsed.code)
        || !is_valid_e164(&parsed.sendblue_number)
        || !is_valid_e164(&parsed.phone_number)
        || !valid_credential_name(&parsed.credential_name)
    {
        return None;
    }
    Some(parsed)
}

fn normalize_phone_token(raw: &str) -> String {
    let trimmed = raw.trim();
    let stripped: String = trimmed
        .chars()
        .filter(|c| !matches!(c, ' ' | '\t' | '-' | '(' | ')' | '.'))
        .collect();
    if stripped.starts_with('+') {
        stripped
    } else if let Some(rest) = stripped.strip_prefix("00")
        && !rest.is_empty()
        && rest.bytes().all(|b| b.is_ascii_digit())
    {
        format!("+{rest}")
    } else if stripped.len() == 11
        && stripped.starts_with('1')
        && stripped.bytes().all(|b| b.is_ascii_digit())
    {
        format!("+{stripped}")
    } else {
        trimmed.to_owned()
    }
}

fn parse_messaging_recipients(raw: &str, single_phone: bool) -> Vec<String> {
    if single_phone {
        let entries: Vec<String> = raw
            .split([',', '\n', '\r'])
            .map(normalize_phone_token)
            .filter(|s| !s.is_empty())
            .collect();
        return entries;
    }
    raw.split(|c: char| c == ',' || c == '\n' || c == '\r' || c.is_whitespace())
        .map(normalize_phone_token)
        .filter(|s| !s.is_empty())
        .collect()
}

pub(in crate::routes) async fn add_messaging_credential_action(
    State(state): State<AppState>,
    CredentialQuery(query): CredentialQuery,
    headers: HeaderMap,
    Form(form): Form<AddMessagingCredentialForm>,
) -> Response {
    if let Some(response) = require_assistant_channels_enabled(&state, &headers, &query).await {
        return response;
    }
    let dialog = match form.provider.as_str() {
        "sendblue" => "connect-sendblue",
        "linq" => "add-linq-api-key",
        "blooio" => "add-blooio-api-key",
        _ => "add-credential",
    };
    let cookie = match mutation_cookie(&state, &headers, &form.csrf, &query).await {
        Ok(cookie) => cookie,
        Err(response) => return response,
    };
    let name = form.name.trim();
    let api_key_trimmed = form.api_key.trim();
    // 1-click platform-managed Sendblue requires verified text-first pairing
    // (`/settings/credentials/_actions/sendblue/{start,complete}`). Direct
    // submissions here must provide a BYO API key.
    if !matches!(form.provider.as_str(), "sendblue" | "linq" | "blooio")
        || !valid_credential_name(name)
        || api_key_trimmed.is_empty()
    {
        return page_error_redirect("credential-invalid", dialog, &query, &headers);
    }
    let recipients = parse_messaging_recipients(&form.allowed_recipients, false);
    let success_code = if form.provider == "sendblue" {
        "imessage-connected"
    } else {
        "credential-connected"
    };
    match credentials_connect::add_messaging_credential(
        &state,
        cookie,
        form.provider,
        name.to_owned(),
        api_key_trimmed.as_bytes().to_vec(),
        recipients,
    )
    .await
    {
        Ok(()) => page_redirect(success_code, false, &query, &headers),
        Err(error) => credential_mutation_error(&error, false, dialog, &query, &headers),
    }
}

pub(in crate::routes) async fn start_sendblue_pairing_action(
    State(state): State<AppState>,
    CredentialQuery(query): CredentialQuery,
    headers: HeaderMap,
    Form(form): Form<StartSendbluePairingForm>,
) -> Response {
    let org_id = match require_assistant_channels_org(&state, &headers, &query).await {
        Ok(org_id) => org_id,
        Err(response) => return *response,
    };
    let dialog = "connect-sendblue";
    let cookie = match mutation_cookie(&state, &headers, &form.csrf, &query).await {
        Ok(cookie) => cookie,
        Err(response) => return response,
    };
    let name = form.name.trim();
    let phone = normalize_phone_token(&form.phone_number);
    if !valid_credential_name(name) || !is_valid_e164(&phone) {
        return page_error_redirect("sendblue-phone-invalid", dialog, &query, &headers);
    }
    let started = match assistant_channels_connect::start_sendblue_pairing(
        &state,
        cookie.clone(),
        &org_id,
        &phone,
    )
    .await
    {
        Ok(started) => started,
        Err(error) => {
            let code = match error.code {
                connectrpc::ErrorCode::InvalidArgument => "sendblue-phone-invalid",
                connectrpc::ErrorCode::Unavailable => "sendblue-not-configured",
                _ => "credential-request-failed",
            };
            return page_error_redirect(code, dialog, &query, &headers);
        }
    };
    // Best-effort contact pre-registration so Sendblue free/shared-line plans
    // forward the user's pairing text to Codewire's receive webhook.
    let _ =
        credentials_connect::verify_sendblue_contact(&state, cookie, started.phone_number.clone())
            .await;

    let secure = state.public_origin.starts_with("https://");
    let pairing_view = SendbluePairingView {
        pairing_id: started.pairing_id,
        code: started.code,
        sendblue_number: started.sendblue_number,
        phone_number: started.phone_number,
        credential_name: name.to_owned(),
    };
    let encoded = encode_sendblue_pairing_cookie(&pairing_view);
    let mut response = page_dialog_redirect(dialog, &query, &headers);
    apply_oauth_security_headers(&mut response);
    response.headers_mut().append(
        header::SET_COOKIE,
        sendblue_pairing_cookie_header(&encoded, 900, secure),
    );
    response
}

pub(in crate::routes) async fn complete_sendblue_pairing_action(
    State(state): State<AppState>,
    CredentialQuery(query): CredentialQuery,
    headers: HeaderMap,
    Form(form): Form<SendbluePairingActionForm>,
) -> Response {
    let org_id = match require_assistant_channels_org(&state, &headers, &query).await {
        Ok(org_id) => org_id,
        Err(response) => return *response,
    };
    let dialog = "connect-sendblue";
    let cookie = match mutation_cookie(&state, &headers, &form.csrf, &query).await {
        Ok(cookie) => cookie,
        Err(response) => return response,
    };
    let secure = state.public_origin.starts_with("https://");
    let clear = sendblue_pairing_cookie_header("", 0, secure);
    let Some(pairing) = read_sendblue_pairing_cookie(&headers) else {
        let mut response =
            page_error_redirect("sendblue-pairing-expired", dialog, &query, &headers);
        apply_oauth_security_headers(&mut response);
        response.headers_mut().append(header::SET_COOKIE, clear);
        return response;
    };

    let status = match assistant_channels_connect::check_sendblue_pairing(
        &state,
        cookie.clone(),
        &org_id,
        &pairing.pairing_id,
    )
    .await
    {
        Ok(status) => status,
        Err(error) => {
            let code = match error.code {
                connectrpc::ErrorCode::NotFound => "sendblue-pairing-expired",
                _ => "credential-request-failed",
            };
            let mut response = page_error_redirect(code, dialog, &query, &headers);
            apply_oauth_security_headers(&mut response);
            if code == "sendblue-pairing-expired" {
                response.headers_mut().append(header::SET_COOKIE, clear);
            }
            return response;
        }
    };

    match status.status.as_str() {
        "pending" => {
            let mut response =
                page_error_redirect("sendblue-pairing-pending", dialog, &query, &headers);
            apply_oauth_security_headers(&mut response);
            return response;
        }
        "verified" => {}
        _ => {
            let mut response =
                page_error_redirect("sendblue-pairing-expired", dialog, &query, &headers);
            apply_oauth_security_headers(&mut response);
            response.headers_mut().append(header::SET_COOKIE, clear);
            return response;
        }
    }

    // Create the verified 1-click Sendblue credential FIRST using the
    // authoritative server-returned phone number (`status.phone_number`) so a
    // transient credential-service error or name conflict never consumes the
    // verified pairing prematurely.
    if !is_valid_e164(&status.phone_number) {
        let mut response =
            page_error_redirect("sendblue-pairing-expired", dialog, &query, &headers);
        apply_oauth_security_headers(&mut response);
        response.headers_mut().append(header::SET_COOKIE, clear);
        return response;
    }
    match credentials_connect::add_messaging_credential(
        &state,
        cookie.clone(),
        "sendblue".to_owned(),
        pairing.credential_name,
        Vec::new(),
        vec![status.phone_number],
    )
    .await
    {
        Ok(()) => {
            let _ = assistant_channels_connect::complete_sendblue_pairing(
                &state,
                cookie,
                &org_id,
                &pairing.pairing_id,
            )
            .await;
            let mut response = page_redirect("imessage-connected", false, &query, &headers);
            apply_oauth_security_headers(&mut response);
            response.headers_mut().append(header::SET_COOKIE, clear);
            response
        }
        Err(error) => {
            let mut response = credential_mutation_error(&error, false, dialog, &query, &headers);
            apply_oauth_security_headers(&mut response);
            response
        }
    }
}

pub(in crate::routes) async fn cancel_sendblue_pairing_action(
    State(state): State<AppState>,
    CredentialQuery(query): CredentialQuery,
    headers: HeaderMap,
    Form(form): Form<SendbluePairingActionForm>,
) -> Response {
    if let Some(response) = require_assistant_channels_enabled(&state, &headers, &query).await {
        return response;
    }
    if let Err(response) = mutation_cookie(&state, &headers, &form.csrf, &query).await {
        return response;
    }
    let secure = state.public_origin.starts_with("https://");
    let mut response = page_dialog_redirect("connect-sendblue", &query, &headers);
    apply_oauth_security_headers(&mut response);
    response.headers_mut().append(
        header::SET_COOKIE,
        sendblue_pairing_cookie_header("", 0, secure),
    );
    response
}

pub(in crate::routes) async fn start_gmail_sign_in_action(
    State(state): State<AppState>,
    CredentialQuery(query): CredentialQuery,
    headers: HeaderMap,
    Form(form): Form<StartGmailSignInForm>,
) -> Response {
    if let Some(response) = require_assistant_channels_enabled(&state, &headers, &query).await {
        return response;
    }
    let dialog = "connect-gmail";
    let cookie = match mutation_cookie(&state, &headers, &form.csrf, &query).await {
        Ok(cookie) => cookie,
        Err(response) => return response,
    };
    let access_mode = if form.access_mode == "read_draft_send" {
        "read_draft_send".to_owned()
    } else {
        "read_draft".to_owned()
    };
    let calendar_enabled = form.calendar_enabled.is_some();
    let drive_enabled = form.drive_enabled.is_some();
    match credentials_connect::start_gmail_sign_in(
        &state,
        cookie,
        access_mode,
        calendar_enabled,
        drive_enabled,
    )
    .await
    {
        Ok(started) => {
            let secure = state.public_origin.starts_with("https://");
            let mut response = Redirect::to(&started.authorize_url).into_response();
            let _ = started.expires_at_unix;
            apply_oauth_security_headers(&mut response);
            response.headers_mut().append(
                header::SET_COOKIE,
                handle_cookie_header(GMAIL_HANDLE_COOKIE, &started.handle, 900, secure),
            );
            response
        }
        Err(error) => credential_mutation_error(&error, false, dialog, &query, &headers),
    }
}

pub(in crate::routes) async fn gmail_callback_action(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(cb): Query<OAuthCallbackQuery>,
) -> Response {
    let query = QueryParameters {
        org: cb.org,
        ..Default::default()
    };
    if let Some(mut response) = require_assistant_channels_enabled(&state, &headers, &query).await {
        apply_oauth_security_headers(&mut response);
        return response;
    }
    let secure = state.public_origin.starts_with("https://");
    let clear = handle_cookie_header(GMAIL_HANDLE_COOKIE, "", 0, secure);
    if !cb.error.is_empty() || cb.code.is_empty() || cb.state.is_empty() {
        let mut response =
            page_error_redirect("credential-invalid", "connect-gmail", &query, &headers);
        apply_oauth_security_headers(&mut response);
        response.headers_mut().append(header::SET_COOKIE, clear);
        return response;
    }
    let Some(handle) = read_cookie(&headers, GMAIL_HANDLE_COOKIE) else {
        let mut response =
            page_error_redirect("credential-invalid", "connect-gmail", &query, &headers);
        apply_oauth_security_headers(&mut response);
        response.headers_mut().append(header::SET_COOKIE, clear);
        return response;
    };
    let Ok(cookie) = canonical_cookie(&headers) else {
        let mut response = login_redirect("/settings/credentials/", &headers);
        apply_oauth_security_headers(&mut response);
        return response;
    };
    let pasted = format!("{}#{}", cb.code, cb.state);
    let mut response = match credentials_connect::complete_gmail_sign_in(
        &state,
        cookie,
        "Gmail".to_owned(),
        handle,
        pasted.into_bytes(),
    )
    .await
    {
        Ok(()) => page_redirect("gmail-connected", false, &query, &headers),
        Err(error) => credential_mutation_error(&error, false, "connect-gmail", &query, &headers),
    };
    apply_oauth_security_headers(&mut response);
    response.headers_mut().append(header::SET_COOKIE, clear);
    response
}

pub(in crate::routes) async fn start_slack_sign_in_action(
    State(state): State<AppState>,
    CredentialQuery(query): CredentialQuery,
    headers: HeaderMap,
    Form(form): Form<StartSlackSignInForm>,
) -> Response {
    if let Some(response) = require_assistant_channels_enabled(&state, &headers, &query).await {
        return response;
    }
    let dialog = "connect-slack";
    let cookie = match mutation_cookie(&state, &headers, &form.csrf, &query).await {
        Ok(cookie) => cookie,
        Err(response) => return response,
    };
    let identity_mode = if form.identity_mode == "user" {
        "user".to_owned()
    } else {
        "bot".to_owned()
    };
    match credentials_connect::start_slack_sign_in(&state, cookie, identity_mode).await {
        Ok(started) => {
            let secure = state.public_origin.starts_with("https://");
            let mut response = Redirect::to(&started.authorize_url).into_response();
            let _ = started.expires_at_unix;
            apply_oauth_security_headers(&mut response);
            response.headers_mut().append(
                header::SET_COOKIE,
                handle_cookie_header(SLACK_HANDLE_COOKIE, &started.handle, 900, secure),
            );
            response
        }
        Err(error) => credential_mutation_error(&error, false, dialog, &query, &headers),
    }
}

pub(in crate::routes) async fn slack_callback_action(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(cb): Query<OAuthCallbackQuery>,
) -> Response {
    let query = QueryParameters {
        org: cb.org,
        ..Default::default()
    };
    if let Some(mut response) = require_assistant_channels_enabled(&state, &headers, &query).await {
        apply_oauth_security_headers(&mut response);
        return response;
    }
    let secure = state.public_origin.starts_with("https://");
    let clear = handle_cookie_header(SLACK_HANDLE_COOKIE, "", 0, secure);
    if !cb.error.is_empty() || cb.code.is_empty() || cb.state.is_empty() {
        let mut response =
            page_error_redirect("credential-invalid", "connect-slack", &query, &headers);
        apply_oauth_security_headers(&mut response);
        response.headers_mut().append(header::SET_COOKIE, clear);
        return response;
    }
    let Some(handle) = read_cookie(&headers, SLACK_HANDLE_COOKIE) else {
        let mut response =
            page_error_redirect("credential-invalid", "connect-slack", &query, &headers);
        apply_oauth_security_headers(&mut response);
        response.headers_mut().append(header::SET_COOKIE, clear);
        return response;
    };
    let Ok(cookie) = canonical_cookie(&headers) else {
        let mut response = login_redirect("/settings/credentials/", &headers);
        apply_oauth_security_headers(&mut response);
        return response;
    };
    let pasted = format!("{}#{}", cb.code, cb.state);
    let mut response = match credentials_connect::complete_slack_sign_in(
        &state,
        cookie,
        "Slack".to_owned(),
        handle,
        pasted.into_bytes(),
    )
    .await
    {
        Ok(()) => page_redirect("slack-connected", false, &query, &headers),
        Err(error) => credential_mutation_error(&error, false, "connect-slack", &query, &headers),
    };
    apply_oauth_security_headers(&mut response);
    response.headers_mut().append(header::SET_COOKIE, clear);
    response
}

pub(in crate::routes) async fn start_notion_sign_in_action(
    State(state): State<AppState>,
    CredentialQuery(query): CredentialQuery,
    headers: HeaderMap,
    Form(form): Form<StartNotionSignInForm>,
) -> Response {
    if let Some(response) = require_assistant_channels_enabled(&state, &headers, &query).await {
        return response;
    }
    let dialog = "connect-notion";
    let cookie = match mutation_cookie(&state, &headers, &form.csrf, &query).await {
        Ok(cookie) => cookie,
        Err(response) => return response,
    };
    match credentials_connect::start_notion_sign_in(&state, cookie).await {
        Ok(started) => {
            let secure = state.public_origin.starts_with("https://");
            let mut response = Redirect::to(&started.authorize_url).into_response();
            let _ = started.expires_at_unix;
            apply_oauth_security_headers(&mut response);
            response.headers_mut().append(
                header::SET_COOKIE,
                handle_cookie_header(NOTION_HANDLE_COOKIE, &started.handle, 900, secure),
            );
            response
        }
        Err(error) => credential_mutation_error(&error, false, dialog, &query, &headers),
    }
}

pub(in crate::routes) async fn notion_callback_action(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(cb): Query<OAuthCallbackQuery>,
) -> Response {
    let query = QueryParameters {
        org: cb.org,
        ..Default::default()
    };
    if let Some(mut response) = require_assistant_channels_enabled(&state, &headers, &query).await {
        apply_oauth_security_headers(&mut response);
        return response;
    }
    let secure = state.public_origin.starts_with("https://");
    let clear = handle_cookie_header(NOTION_HANDLE_COOKIE, "", 0, secure);
    if !cb.error.is_empty() || cb.code.is_empty() || cb.state.is_empty() {
        let mut response =
            page_error_redirect("credential-invalid", "connect-notion", &query, &headers);
        apply_oauth_security_headers(&mut response);
        response.headers_mut().append(header::SET_COOKIE, clear);
        return response;
    }
    let Some(handle) = read_cookie(&headers, NOTION_HANDLE_COOKIE) else {
        let mut response =
            page_error_redirect("credential-invalid", "connect-notion", &query, &headers);
        apply_oauth_security_headers(&mut response);
        response.headers_mut().append(header::SET_COOKIE, clear);
        return response;
    };
    let Ok(cookie) = canonical_cookie(&headers) else {
        let mut response = login_redirect("/settings/credentials/", &headers);
        apply_oauth_security_headers(&mut response);
        return response;
    };
    let pasted = format!(
        "https://localhost/callback?code={}&state={}",
        cb.code, cb.state
    );
    let mut response = match credentials_connect::complete_notion_sign_in(
        &state,
        cookie,
        "Notion".to_owned(),
        handle,
        pasted.into_bytes(),
    )
    .await
    {
        Ok(()) => page_redirect("notion-connected", false, &query, &headers),
        Err(error) => credential_mutation_error(&error, false, "connect-notion", &query, &headers),
    };
    apply_oauth_security_headers(&mut response);
    response.headers_mut().append(header::SET_COOKIE, clear);
    response
}

#[cfg(test)]
mod tests {
    use askama::Template as _;

    use crate::{
        credentials_connect::CredentialSettingsData,
        templates::CredentialSettingsTemplate,
        view::{CredentialChoicesView, DashboardView, OrganizationContext, OrganizationRow},
    };

    fn render_credentials_page(assistant_channels_enabled: bool) -> String {
        let row = OrganizationRow {
            id: "org-1".into(),
            name: "Acme".into(),
            slug: "acme".into(),
            role: "Owner",
            can_admin: true,
            billing_plan: "pro".into(),
            url: "/acme/".into(),
            joined: String::new(),
            only_owner: false,
            agent_chat: false,
            automations: false,
            gvisor_environments: false,
            cloud_activation_pending: false,
            assistant_channels: assistant_channels_enabled,
            artifacts: false,
            mesh_inbox: false,
            otel_export: false,
            tailscale: false,
        };
        let org = OrganizationContext::from_row(&row);
        let mut view = DashboardView::default();
        view.select_organization(&org, Vec::new(), true);
        let data = CredentialSettingsData {
            credentials: Vec::new(),
            profiles: Vec::new(),
            choices: CredentialChoicesView::default(),
        };
        let page = super::super::tests::page_view("", "", data, "?org=acme", "");
        CredentialSettingsTemplate {
            view: &view,
            page: &page,
            delivery: None,
        }
        .render()
        .expect("render settings-credentials.html")
    }

    #[test]
    fn assistant_channels_choices_and_dialogs_render_only_when_org_enabled() {
        let disabled = render_credentials_page(false);
        assert!(!disabled.contains("id=\"connect-gmail\""));
        assert!(!disabled.contains("id=\"connect-slack\""));
        assert!(!disabled.contains("id=\"connect-notion\""));
        assert!(!disabled.contains("id=\"connect-sendblue\""));
        assert!(!disabled.contains("id=\"add-linq-api-key\""));
        assert!(!disabled.contains("id=\"add-blooio-api-key\""));
        assert!(!disabled.contains("id=\"create-gmail\""));
        assert!(!disabled.contains("id=\"create-slack\""));
        assert!(!disabled.contains("id=\"create-notion\""));
        assert!(!disabled.contains("id=\"create-messaging\""));

        let enabled = render_credentials_page(true);
        assert!(enabled.contains("id=\"connect-gmail\""));
        assert!(enabled.contains("id=\"connect-slack\""));
        assert!(enabled.contains("id=\"connect-notion\""));
        assert!(enabled.contains("id=\"connect-sendblue\""));
        assert!(enabled.contains("id=\"connect-gmail-choice-name\""));
        assert!(enabled.contains("id=\"connect-slack-choice-name\""));
        assert!(enabled.contains("id=\"connect-notion-choice-name\""));
        assert!(enabled.contains("id=\"connect-sendblue-choice-name\""));
        assert!(enabled.contains("icons-v2.svg#icon-gmail"));
        assert!(enabled.contains("icons-v2.svg#icon-slack"));
        assert!(enabled.contains("icons-v2.svg#icon-notion"));
        assert!(enabled.contains("icons-v2.svg#icon-imessage"));
        assert!(!enabled.contains("id=\"add-linq-api-key\""));
        assert!(!enabled.contains("id=\"add-blooio-api-key\""));
        assert!(enabled.contains("id=\"create-gmail\""));
        assert!(enabled.contains("id=\"create-slack\""));
        assert!(enabled.contains("id=\"create-notion\""));
        assert!(enabled.contains("id=\"create-messaging\""));
    }

    #[test]
    fn read_cookie_rejects_duplicate_and_empty_cookies() {
        use axum::http::{HeaderMap, HeaderValue, header};

        let mut single = HeaderMap::new();
        single.insert(
            header::COOKIE,
            HeaderValue::from_static("other=1; cw_gmail_sign_in=valid-handle"),
        );
        assert_eq!(
            super::read_cookie(&single, super::GMAIL_HANDLE_COOKIE).as_deref(),
            Some("valid-handle")
        );

        let mut dup_same_header = HeaderMap::new();
        dup_same_header.insert(
            header::COOKIE,
            HeaderValue::from_static("cw_gmail_sign_in=first; cw_gmail_sign_in=second"),
        );
        assert_eq!(
            super::read_cookie(&dup_same_header, super::GMAIL_HANDLE_COOKIE),
            None
        );

        let mut dup_multi_header = HeaderMap::new();
        dup_multi_header.append(
            header::COOKIE,
            HeaderValue::from_static("cw_slack_sign_in=first"),
        );
        dup_multi_header.append(
            header::COOKIE,
            HeaderValue::from_static("cw_slack_sign_in=second"),
        );
        assert_eq!(
            super::read_cookie(&dup_multi_header, super::SLACK_HANDLE_COOKIE),
            None
        );

        let mut empty_then_set = HeaderMap::new();
        empty_then_set.insert(
            header::COOKIE,
            HeaderValue::from_static("cw_gmail_sign_in=; cw_gmail_sign_in=second"),
        );
        assert_eq!(
            super::read_cookie(&empty_then_set, super::GMAIL_HANDLE_COOKIE),
            None
        );
    }

    #[test]
    fn oauth_security_headers_set_no_referrer_and_no_store() {
        use axum::{
            http::header,
            response::{IntoResponse, Redirect},
        };

        let mut response =
            Redirect::to("https://accounts.google.com/o/oauth2/v2/auth").into_response();
        super::apply_oauth_security_headers(&mut response);
        assert_eq!(
            response
                .headers()
                .get(header::REFERRER_POLICY)
                .and_then(|v| v.to_str().ok()),
            Some("no-referrer")
        );
        assert_eq!(
            response
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store, max-age=0")
        );
    }

    #[tokio::test]
    async fn one_click_sendblue_form_deserializes_without_api_key() {
        use axum::{
            body::Body,
            extract::{Form, FromRequest},
            http::{Request, header},
        };

        let request = Request::builder()
            .method("POST")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(
                "_csrf=tok&provider=sendblue&name=iMessage&allowed_recipients=%2B1+%28555%29+123-4567",
            ))
            .unwrap();
        let Form(form) = Form::<super::AddMessagingCredentialForm>::from_request(request, &())
            .await
            .expect("1-click Sendblue form must deserialize without api_key");
        assert_eq!(form.provider, "sendblue");
        assert_eq!(form.name, "iMessage");
        assert!(super::valid_credential_name(&form.name));
        assert!(form.api_key.is_empty());
        assert_eq!(
            super::parse_messaging_recipients(&form.allowed_recipients, true),
            vec!["+15551234567".to_owned()]
        );
        assert_eq!(
            super::parse_messaging_recipients("001 555 123 4567", true),
            vec!["+15551234567".to_owned()]
        );
        assert_eq!(
            super::parse_messaging_recipients("1-555-123-4567", true),
            vec!["+15551234567".to_owned()]
        );
        assert_eq!(
            super::super::feedback::approved_message("imessage-connected"),
            "iMessage connected."
        );
        assert_eq!(
            super::super::feedback::approved_message("gmail-connected"),
            "Google Workspace connected."
        );
        assert_eq!(
            super::super::feedback::approved_message("slack-connected"),
            "Slack connected."
        );
        assert_eq!(
            super::super::feedback::approved_message("notion-connected"),
            "Notion connected."
        );
    }

    #[test]
    fn oauth_callback_preserves_org_from_query_or_cookie() {
        use axum::http::{HeaderMap, HeaderValue, header};

        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_static("codewire_current_org=noel"),
        );
        assert_eq!(super::resolve_selected_org(&headers, "acme"), "acme");
        assert_eq!(super::resolve_selected_org(&headers, ""), "noel");
        assert_eq!(super::resolve_selected_org(&HeaderMap::new(), ""), "");

        let enabled_view = crate::view::DashboardView {
            selected_organization_assistant_channels: true,
            ..Default::default()
        };
        assert!(super::assistant_channels_permitted(&enabled_view, "noel"));

        let disabled_selected = crate::view::DashboardView {
            selected_organization_assistant_channels: false,
            organizations: vec![crate::view::OrganizationRow {
                id: "org-1".into(),
                name: "Noel".into(),
                slug: "noel".into(),
                role: "Owner",
                can_admin: true,
                billing_plan: "pro".into(),
                url: "/noel/".into(),
                joined: String::new(),
                only_owner: false,
                agent_chat: false,
                automations: false,
                gvisor_environments: false,
                cloud_activation_pending: false,
                assistant_channels: true,
                artifacts: false,
                mesh_inbox: false,
                otel_export: false,
                tailscale: false,
            }],
            ..Default::default()
        };
        // Explicit org with flag off stays refused.
        assert!(!super::assistant_channels_permitted(
            &disabled_selected,
            "other"
        ));
        // No org selected falls back to checking the caller's organizations.
        assert!(super::assistant_channels_permitted(&disabled_selected, ""));
    }

    #[test]
    fn sendblue_pairing_cookie_validates_and_renders_step_two() {
        use axum::http::{HeaderMap, HeaderValue, header};

        let pairing = crate::view::SendbluePairingView {
            pairing_id: "sbp_0123456789abcdef0123456789abcdef".into(),
            code: "CW-AB34CD".into(),
            sendblue_number: "+15550001111".into(),
            phone_number: "+15551234567".into(),
            credential_name: "iMessage".into(),
        };
        let encoded = super::encode_sendblue_pairing_cookie(&pairing);
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_str(&format!("cw_sendblue_pairing={encoded}")).unwrap(),
        );
        assert_eq!(
            super::read_sendblue_pairing_cookie(&headers),
            Some(pairing.clone())
        );

        // Tampered non-E.164 phone or bad code is rejected cleanly.
        let mut bad_pairing = pairing.clone();
        bad_pairing.sendblue_number = "javascript:alert(1)".into();
        let bad_encoded = super::encode_sendblue_pairing_cookie(&bad_pairing);
        let mut bad_headers = HeaderMap::new();
        bad_headers.insert(
            header::COOKIE,
            HeaderValue::from_str(&format!("cw_sendblue_pairing={bad_encoded}")).unwrap(),
        );
        assert_eq!(super::read_sendblue_pairing_cookie(&bad_headers), None);

        // Step 2 dialog displays pairing code, Sendblue number, sms: link, and completion form.
        let mut view = DashboardView {
            selected_organization_assistant_channels: true,
            ..Default::default()
        };
        view.has_selected_organization = true;
        let data = CredentialSettingsData {
            credentials: Vec::new(),
            profiles: Vec::new(),
            choices: CredentialChoicesView::default(),
        };
        let mut page =
            super::super::tests::page_view("connect-sendblue", "", data, "?org=acme", "");
        page.sendblue_pairing = Some(pairing);
        let html = CredentialSettingsTemplate {
            view: &view,
            page: &page,
            delivery: None,
        }
        .render()
        .expect("render step 2 sendblue dialog");
        assert!(html.contains("CW-AB34CD"));
        assert!(html.contains("+1 (555) 000-1111"));
        assert!(html.contains("+1 (555) 123-4567"));
        assert!(
            html.contains("sms:+15550001111?&amp;body=CW-AB34CD")
                || html.contains("sms:+15550001111?&#38;body=CW-AB34CD")
        );
        assert!(html.contains("/settings/credentials/_actions/sendblue/complete"));
        assert!(html.contains("/settings/credentials/_actions/sendblue/cancel"));
        assert_eq!(
            crate::view::format_phone_for_display("+447911123456"),
            "+447911123456"
        );
    }

    #[test]
    fn sandbox_inbound_channels_shows_read_only_verified_sender_without_textarea() {
        let org = crate::view::OrganizationRow {
            id: "org-1".into(),
            name: "Acme".into(),
            slug: "acme".into(),
            role: "Owner",
            can_admin: true,
            billing_plan: "pro".into(),
            url: "/acme/".into(),
            joined: String::new(),
            only_owner: false,
            agent_chat: false,
            automations: false,
            gvisor_environments: false,
            cloud_activation_pending: false,
            assistant_channels: true,
            artifacts: false,
            mesh_inbox: false,
            otel_export: false,
            tailscale: false,
        };
        let org_ctx = crate::view::OrganizationContext::from_row(&org);
        let mut channels = crate::assistant_channels_connect::InboundChannelsView::disabled_default(
            "env-1".into(),
        );
        channels.messaging_verified_sender = "+15551234567".into();
        let html = crate::templates::SandboxInboundChannelsTemplate {
            organization: &org_ctx,
            environment_id: "env-1",
            csrf_token: "csrf",
            channels: &channels,
        }
        .render()
        .expect("render sandbox-inbound-channels.html");
        assert!(!html.contains("messaging_allowed_senders"));
        assert!(!html.contains("<textarea"));
        assert!(html.contains("+1 (555) 123-4567"));
    }
}
