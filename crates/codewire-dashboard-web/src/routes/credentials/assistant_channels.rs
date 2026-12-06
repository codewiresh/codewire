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
use serde::Deserialize;

use super::{
    CredentialQuery, QueryParameters, canonical_cookie, credential_mutation_error, mutation_cookie,
    page_error_redirect, page_redirect, valid_credential_name,
};
use crate::{
    credentials_connect,
    error::WebError,
    response::{error_page, login_redirect, two_factor_redirect},
    routes::dashboard::personal_settings_shell_view,
    state::AppState,
};

const GMAIL_HANDLE_COOKIE: &str = "cw_gmail_sign_in";
const SLACK_HANDLE_COOKIE: &str = "cw_slack_sign_in";
const NOTION_HANDLE_COOKIE: &str = "cw_notion_sign_in";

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

async fn require_assistant_channels_enabled(
    state: &AppState,
    headers: &HeaderMap,
    query: &QueryParameters,
) -> Option<Response> {
    let continuation = super::page_path(query);
    let selected_slug = resolve_selected_org(headers, &query.org);
    let view = match personal_settings_shell_view(state, headers, &selected_slug).await {
        Ok(view) => view,
        Err(WebError::Unauthorized) => return Some(login_redirect(&continuation, headers)),
        Err(WebError::TwoFactorRequired) => {
            return Some(two_factor_redirect(&continuation, headers));
        }
        Err(error) => return Some(error_page(error)),
    };
    if !assistant_channels_permitted(&view, &selected_slug) {
        return Some(
            (
                StatusCode::FORBIDDEN,
                "Assistant channels are not enabled for this organization.",
            )
                .into_response(),
        );
    }
    None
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
    let is_one_click_sendblue = form.provider == "sendblue" && api_key_trimmed.is_empty();
    if !matches!(form.provider.as_str(), "sendblue" | "linq" | "blooio")
        || !valid_credential_name(name)
        || (!is_one_click_sendblue && api_key_trimmed.is_empty())
    {
        return page_error_redirect("credential-invalid", dialog, &query, &headers);
    }
    let recipients = parse_messaging_recipients(&form.allowed_recipients, is_one_click_sendblue);
    if is_one_click_sendblue && recipients.len() != 1 {
        return page_error_redirect("credential-invalid", dialog, &query, &headers);
    }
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
        Err(error) => credential_mutation_error(error.code, false, dialog, &query, &headers),
    }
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
        Err(error) => credential_mutation_error(error.code, false, dialog, &query, &headers),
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
        Err(error) => {
            credential_mutation_error(error.code, false, "connect-gmail", &query, &headers)
        }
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
        Err(error) => credential_mutation_error(error.code, false, dialog, &query, &headers),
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
        Err(error) => {
            credential_mutation_error(error.code, false, "connect-slack", &query, &headers)
        }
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
        Err(error) => credential_mutation_error(error.code, false, dialog, &query, &headers),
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
        Err(error) => {
            credential_mutation_error(error.code, false, "connect-notion", &query, &headers)
        }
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
}
