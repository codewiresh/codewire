//! Shared inline credential dialog support for onboarding Steps 4 (`code`) and
//! 5 (`ai`). Reuses the exact credential action handlers and dialog partials
//! from Settings -> Credentials while keeping navigation inside onboarding.

use axum::{
    http::{HeaderMap, StatusCode},
    response::Response,
};
use serde::Deserialize;

use super::{CredentialFlags, chrome, mark_onboarding_completed_best_effort, resolve_org};
use crate::{
    billing_connect, credentials_connect,
    response::{error_page, redirect, render_credential_settings_page, render_page},
    routes::credentials::{
        self,
        feedback::{approved_error, approved_message},
        github_app_installation_url,
    },
    security::{
        clear_onboarding_github_return_cookie, csrf_cookie, onboarding_github_return_slug,
        page_csrf_token, with_csrf_cookie, with_response_cookie,
    },
    state::AppState,
    templates::{OnboardingAiTemplate, OnboardingCodeTemplate},
    view::{CredentialRowView, valid_organization_slug},
};

/// Fixed, validated onboarding return target for shared credential actions.
/// Parsed once at the edge so downstream handlers never branch on arbitrary URLs.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) enum OnboardingReturn {
    #[default]
    None,
    Code(String),
    Ai(String),
}

impl OnboardingReturn {
    pub(crate) fn parse(step: &str, org: &str) -> Self {
        if !valid_organization_slug(org) {
            return Self::None;
        }
        match step {
            "code" => Self::Code(org.to_owned()),
            "ai" => Self::Ai(org.to_owned()),
            _ => Self::None,
        }
    }

    pub(crate) fn base_path(&self) -> Option<String> {
        match self {
            Self::None => None,
            Self::Code(slug) => Some(format!("/{slug}/onboarding/code")),
            Self::Ai(slug) => Some(format!("/{slug}/onboarding/ai")),
        }
    }

    pub(crate) fn append_query(&self, query: &mut url::form_urlencoded::Serializer<'_, String>) {
        match self {
            Self::None => {}
            Self::Code(slug) => {
                query.append_pair("onboarding", "code");
                query.append_pair("org", slug);
            }
            Self::Ai(slug) => {
                query.append_pair("onboarding", "ai");
                query.append_pair("org", slug);
            }
        }
    }

    pub(crate) fn navigation_query(&self) -> String {
        let mut query = url::form_urlencoded::Serializer::new(String::new());
        self.append_query(&mut query);
        let encoded = query.finish();
        if encoded.is_empty() {
            String::new()
        } else {
            format!("?{encoded}")
        }
    }

    pub(crate) fn feedback_target(&self, key: &str, code: &str, dialog: &str) -> Option<String> {
        let base = self.base_path()?;
        let mut query = url::form_urlencoded::Serializer::new(String::new());
        query.append_pair(key, code);
        if !dialog.is_empty() {
            query.append_pair("dialog", dialog);
        }
        Some(format!("{base}?{}", query.finish()))
    }
}

/// View context passed as `page` into the shared `credential-dialog-*.html`
/// partials when rendered inside onboarding Steps 4 and 5. Mirrors the fields
/// and helpers read by those partials on `CredentialSettingsView`.
pub(crate) struct OnboardingCredentialDialogView {
    pub(crate) active_dialog: String,
    pub(crate) error: String,
    pub(crate) csrf_token: String,
    pub(crate) navigation_query: String,
    pub(crate) retained_name: String,
    pub(crate) github_install_url: String,
    pub(crate) github_installation_required: bool,
    pub(crate) github_connection: Option<CredentialRowView>,
    pub(crate) antigravity_sign_in_code: bool,
    pub(crate) antigravity_sign_in_url: String,
}

impl OnboardingCredentialDialogView {
    pub(crate) fn retained_name_for(&self, dialog: &str) -> &str {
        if self.active_dialog == dialog {
            &self.retained_name
        } else {
            ""
        }
    }

    pub(crate) fn creation_draft(&self) -> String {
        String::new()
    }

    pub(crate) fn has_github_connections(&self) -> bool {
        self.github_connection.is_some()
    }

    pub(crate) fn github_connection(&self) -> Option<&CredentialRowView> {
        self.github_connection.as_ref()
    }
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct StepFeedbackQuery {
    #[serde(default)]
    pub(crate) dialog: String,
    #[serde(default)]
    pub(crate) message: String,
    #[serde(default)]
    pub(crate) error: String,
}

pub(crate) struct InPlaceDialogState<'a> {
    pub(crate) dialog: &'a str,
    pub(crate) error: &'static str,
    pub(crate) retained_name: &'a str,
    pub(crate) antigravity_authorize_url: Option<&'a str>,
}

fn approved_code_dialog(requested: &str) -> String {
    if matches!(
        requested,
        "connect-github" | "add-ssh" | "generate-ssh" | "import-ssh"
    ) {
        requested.to_owned()
    } else {
        String::new()
    }
}

fn approved_ai_dialog(requested: &str) -> String {
    if matches!(
        requested,
        "add-claude-subscription-token"
            | "connect-codex"
            | "add-antigravity-sign-in"
            | "add-api-key"
            | "add-openai-api-key"
            | "add-anthropic-api-key"
            | "add-gemini-api-key"
    ) {
        requested.to_owned()
    } else {
        String::new()
    }
}

/// Renders Step 4 (`/{slug}/onboarding/code`), either on GET or in-place after
/// an inline credential dialog rejection.
pub(crate) async fn render_code_step(
    state: &AppState,
    headers: &HeaderMap,
    slug: &str,
    query: &StepFeedbackQuery,
    in_place: Option<InPlaceDialogState<'_>>,
) -> Response {
    if !valid_organization_slug(slug) {
        return error_page(crate::error::WebError::NotFound);
    }
    let continuation = format!("/{slug}/onboarding/code");
    let (identity, org, cookie) = match resolve_org(state, headers, slug, &continuation, true).await
    {
        Ok(resolved) => resolved,
        Err(response) => return response,
    };
    let (plan_done, credentials) = tokio::join!(
        billing_connect::organization_onboarding_plan_done(state, cookie.clone(), &org.id),
        credentials_connect::list_credentials(state, cookie.clone()),
    );
    let plan_done = plan_done.unwrap_or(false);
    let plan_step_done =
        plan_done || crate::security::onboarding_plan_skipped_for_org(headers, &org.slug);
    let credentials = credentials.unwrap_or_default();
    let flags = CredentialFlags::from_credentials(&credentials);
    let has_feedback_or_dialog = in_place.is_some()
        || !query.error.is_empty()
        || !query.message.is_empty()
        || !query.dialog.is_empty();
    if flags.code_done() && !has_feedback_or_dialog {
        if !flags.ai_done() {
            return redirect(format!("/{}/onboarding/ai", org.slug), headers);
        }
        if !identity.onboarding_completed() && identity.two_factor_enabled() && plan_step_done {
            mark_onboarding_completed_best_effort(state, cookie).await;
        }
        return redirect(format!("/{}/", org.slug), headers);
    }
    let csrf = page_csrf_token(headers);
    let step_done = [
        true,
        plan_done,
        identity.two_factor_enabled(),
        flags.code_done(),
        flags.ai_done(),
        identity.cli_signed_in(),
    ];
    let chrome = chrome(
        4,
        &identity,
        &org.slug,
        csrf.clone(),
        step_done,
        false,
        headers,
    );
    let (requested_dialog, message_code, error_code, retained_name, is_rejected_error) =
        match &in_place {
            Some(state) => (
                state.dialog,
                "",
                state.error,
                state.retained_name,
                !state.error.is_empty(),
            ),
            None => (
                query.dialog.as_str(),
                query.message.as_str(),
                query.error.as_str(),
                "",
                false,
            ),
        };
    let active_dialog = approved_code_dialog(requested_dialog);
    let page = OnboardingCredentialDialogView {
        active_dialog,
        error: approved_error(error_code).to_owned(),
        csrf_token: csrf.clone(),
        navigation_query: OnboardingReturn::Code(org.slug.clone()).navigation_query(),
        retained_name: retained_name.to_owned(),
        github_install_url: github_app_installation_url(&state.github_app_slug),
        github_installation_required: error_code == "github-installation-required",
        github_connection: None,
        antigravity_sign_in_code: false,
        antigravity_sign_in_url: String::new(),
    };
    let mut response = with_csrf_cookie(
        render_credential_settings_page(OnboardingCodeTemplate {
            chrome: &chrome,
            page: &page,
            github_connected: flags.github,
            ssh_connected: flags.ssh,
            message: approved_message(message_code),
        }),
        csrf_cookie(&state.public_origin, &csrf),
    );
    if onboarding_github_return_slug(headers).is_some() {
        response = with_response_cookie(
            response,
            clear_onboarding_github_return_cookie(&state.public_origin),
        );
    }
    if is_rejected_error && response.status() == StatusCode::OK {
        *response.status_mut() = StatusCode::UNPROCESSABLE_ENTITY;
    }
    response
}

/// Renders Step 5 (`/{slug}/onboarding/ai`), either on GET or in-place after an
/// inline credential dialog rejection or Antigravity start step.
pub(crate) async fn render_ai_step(
    state: &AppState,
    headers: &HeaderMap,
    slug: &str,
    query: &StepFeedbackQuery,
    in_place: Option<InPlaceDialogState<'_>>,
) -> Response {
    if !valid_organization_slug(slug) {
        return error_page(crate::error::WebError::NotFound);
    }
    let continuation = format!("/{slug}/onboarding/ai");
    let (identity, org, cookie) = match resolve_org(state, headers, slug, &continuation, true).await
    {
        Ok(resolved) => resolved,
        Err(response) => return response,
    };
    let (plan_done, credentials) = tokio::join!(
        billing_connect::organization_onboarding_plan_done(state, cookie.clone(), &org.id),
        credentials_connect::list_credentials(state, cookie.clone()),
    );
    let plan_done = plan_done.unwrap_or(false);
    let plan_step_done =
        plan_done || crate::security::onboarding_plan_skipped_for_org(headers, &org.slug);
    let credentials = credentials.unwrap_or_default();
    let flags = CredentialFlags::from_credentials(&credentials);
    let has_feedback_or_dialog = in_place.is_some()
        || !query.error.is_empty()
        || !query.message.is_empty()
        || !query.dialog.is_empty();
    if flags.ai_done()
        && identity.two_factor_enabled()
        && plan_step_done
        && flags.code_done()
        && !has_feedback_or_dialog
    {
        if !identity.onboarding_completed() {
            mark_onboarding_completed_best_effort(state, cookie).await;
        }
        return redirect(format!("/{}/", org.slug), headers);
    }
    let csrf = page_csrf_token(headers);
    let step_done = [
        true,
        plan_done,
        identity.two_factor_enabled(),
        flags.code_done(),
        flags.ai_done(),
        identity.cli_signed_in(),
    ];
    let chrome = chrome(
        5,
        &identity,
        &org.slug,
        csrf.clone(),
        step_done,
        false,
        headers,
    );
    let (requested_dialog, message_code, error_code, retained_name, agy_url, is_rejected_error) =
        match &in_place {
            Some(state) => (
                state.dialog,
                "",
                state.error,
                state.retained_name,
                state.antigravity_authorize_url,
                !state.error.is_empty(),
            ),
            None => (
                query.dialog.as_str(),
                query.message.as_str(),
                query.error.as_str(),
                "",
                None,
                false,
            ),
        };
    let active_dialog = approved_ai_dialog(requested_dialog);
    let page = OnboardingCredentialDialogView {
        active_dialog,
        error: approved_error(error_code).to_owned(),
        csrf_token: csrf.clone(),
        navigation_query: OnboardingReturn::Ai(org.slug.clone()).navigation_query(),
        retained_name: retained_name.to_owned(),
        github_install_url: String::new(),
        github_installation_required: false,
        github_connection: None,
        antigravity_sign_in_code: agy_url.is_some(),
        antigravity_sign_in_url: agy_url.unwrap_or("").to_owned(),
    };
    let mut response = with_csrf_cookie(
        render_page(OnboardingAiTemplate {
            chrome: &chrome,
            page: &page,
            claude_connected: flags.claude,
            codex_connected: flags.codex,
            antigravity_connected: flags.antigravity,
            api_key_connected: flags.api_key,
            message: approved_message(message_code),
        }),
        csrf_cookie(&state.public_origin, &csrf),
    );
    if onboarding_github_return_slug(headers).is_some() {
        response = with_response_cookie(
            response,
            clear_onboarding_github_return_cookie(&state.public_origin),
        );
    }
    if is_rejected_error && response.status() == StatusCode::OK {
        *response.status_mut() = StatusCode::UNPROCESSABLE_ENTITY;
    }
    response
}

/// Delegates an in-place credential rejection or multi-step reopen from
/// `routes::credentials::render_page` back to the onboarding step that opened
/// the dialog, preserving identical UX without leaving onboarding.
pub(crate) async fn render_in_place_for_onboarding(
    state: &AppState,
    headers: &HeaderMap,
    onboarding: &OnboardingReturn,
    query: &credentials::QueryParameters,
    in_place: Option<InPlaceDialogState<'_>>,
) -> Option<Response> {
    let feedback = StepFeedbackQuery {
        dialog: query.dialog.clone(),
        message: query.message.clone(),
        error: query.error.clone(),
    };
    match onboarding {
        OnboardingReturn::None => None,
        OnboardingReturn::Code(slug) => {
            Some(render_code_step(state, headers, slug, &feedback, in_place).await)
        }
        OnboardingReturn::Ai(slug) => {
            Some(render_ai_step(state, headers, slug, &feedback, in_place).await)
        }
    }
}
