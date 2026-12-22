use std::convert::Infallible;

use axum::{
    Form,
    body::{Body, Bytes},
    extract::{FromRequestParts, Query, RawQuery, State},
    http::{HeaderMap, HeaderValue, StatusCode, header, request::Parts},
    response::Response,
};
use codewire_access::AccessProfileName;
use connectrpc::ErrorCode;
use serde::Deserialize;
use time::{OffsetDateTime, PrimitiveDateTime};
use tokio_stream::{StreamExt as _, wrappers::ReceiverStream};
use url::Url;

use crate::{
    connect::{settings_data as git_identity_data, update_git_identity},
    credentials_connect,
    environment_drafts::DraftReturn,
    environment_source_forms::exact_id,
    error::WebError,
    response::{
        error_page, login_redirect, redirect, render_credential_settings_page_with_channels,
        two_factor_redirect,
    },
    security::{
        GitHubAppAuthorizationAttempt, canonical_cookie, clear_github_app_authorization_cookie,
        clear_github_app_install_cookie, clear_onboarding_github_return_cookie, csrf_cookie,
        github_app_authorization_continuation, github_app_authorization_cookie,
        has_github_app_install_cookie, new_csrf_token, onboarding_github_return_slug,
        page_csrf_token, with_csrf_cookie, with_response_cookie,
    },
    server_timing::ServerTiming,
    state::AppState,
    templates::CredentialSettingsTemplate,
    view::{
        CredentialApiKeySubmission, CredentialOAuthSubmission, CredentialProfileDefaultSubmission,
        CredentialProfileDeleteSubmission, CredentialProfileRenameSubmission,
        CredentialRenameSubmission, CredentialRevisionSubmission, CredentialRotateSubmission,
        CredentialSettingsView, CredentialSshGenerateSubmission, CredentialSshImportSubmission,
        CredentialSubscriptionTokenSubmission, GitHubAppAuthorizationSubmission,
        GitIdentitySubmission,
    },
};

pub(super) mod antigravity_sign_in;
pub(super) mod assistant_channels;
pub(super) mod bound;
pub(super) mod claude_sign_in;
pub(crate) mod feedback;
pub(super) mod github_install;
mod lifecycle;
mod profiles;
pub(super) mod registry;
use super::onboarding::credentials::{
    InPlaceDialogState, OnboardingReturn, render_in_place_for_onboarding,
};
use feedback::{approved_error, approved_message};
use lifecycle::{CREDENTIAL_UNCERTAIN, credential_error_code, credential_mutation_error};
pub(super) use lifecycle::{delete_credential_action, revoke_credential_action};
pub(super) use profiles::{create_profile_action, update_profile_action};

const PATH: &str = "/settings/credentials/";
pub(super) const GITHUB_APP_CALLBACK_PATH: &str = "/api/v1/github/oauth/callback";

#[derive(Debug, Default, Deserialize)]
pub(crate) struct QueryParameters {
    #[serde(skip)]
    draft: DraftReturn,
    #[serde(default)]
    org: String,
    #[serde(default, rename = "onboarding")]
    onboarding_step: String,
    #[serde(skip)]
    onboarding: OnboardingReturn,
    #[serde(default)]
    pub(crate) message: String,
    #[serde(default)]
    pub(crate) error: String,
    #[serde(default)]
    pub(crate) dialog: String,
    #[serde(default)]
    pub(crate) tab: String,
    /// What GitHub says just happened when it returns the person to the
    /// App's Setup URL (#2712). Only `install` and `update` are recognized,
    /// and each maps to a fixed, neutral message: anyone can craft this link,
    /// so nothing is checked or vouched for. The `installation_id` GitHub
    /// sends with it is ignored.
    #[serde(default)]
    setup_action: String,
}

// Navigation is parsed independently of authority-bearing query fields. An
// invalid or repeated draft handle must not reject an otherwise valid action.
pub(super) struct CredentialQuery(QueryParameters);

impl<S: Send + Sync> FromRequestParts<S> for CredentialQuery {
    type Rejection = axum::extract::rejection::QueryRejection;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let RawQuery(raw) = RawQuery::from_request_parts(parts, state)
            .await
            .expect("RawQuery is infallible");
        let Query(mut query) = Query::<QueryParameters>::from_request_parts(parts, state).await?;
        query.draft = match DraftReturn::parse(raw.as_deref()) {
            exact @ DraftReturn::Exact(_) => exact,
            _ => DraftReturn::NoRequest,
        };
        query.onboarding = OnboardingReturn::parse(&query.onboarding_step, &query.org);
        Ok(Self(query))
    }
}

// Do not derive Debug: a callback code is short-lived authorization material
// and must not enter route diagnostics or a query rejection report.
#[derive(Default, Deserialize)]
pub(super) struct GitHubAppCallbackQuery {
    #[serde(default)]
    code: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    error: String,
}

pub(super) async fn page(
    State(state): State<AppState>,
    headers: HeaderMap,
    CredentialQuery(query): CredentialQuery,
) -> Response {
    if let Some(response) = github_install::handle_setup_return(&state, &headers, &query).await {
        return response;
    }
    let response = render_page(&state, &headers, &query, None).await;
    if has_github_app_install_cookie(&headers) {
        with_response_cookie(
            response,
            clear_github_app_install_cookie(&state.public_origin),
        )
    } else {
        response
    }
}

/// A credential addition the service never published, answered in place so
/// its dialog reopens with the name the person typed. Only the name is kept;
/// keys, tokens, private keys and passphrases always render empty.
struct RejectedAddition<'a> {
    dialog: &'a str,
    error: &'static str,
    name: &'a str,
    /// A Claude sign-in's dialog reopened at its code step; with no error it
    /// is the step a started sign-in shows, not a rejection.
    sign_in: Option<claude_sign_in::CodeStep<'a>>,
    /// An Antigravity sign-in's dialog reopened at its callback/code step.
    antigravity_sign_in: Option<antigravity_sign_in::CodeStep<'a>>,
    /// A profile edit's confirmation that it may deliver a sign-in (#6339).
    delivery: Option<crate::view::ProfileDeliveryView>,
    /// Non-secret fields kept when the Add container registry dialog reopens.
    retained_registry: Option<crate::view::RetainedRegistryForm>,
    /// Non-secret fields kept when the Add host-bound token dialog reopens.
    retained_bound: Option<crate::view::RetainedBoundForm>,
}

async fn render_page(
    state: &AppState,
    headers: &HeaderMap,
    query: &QueryParameters,
    rejected: Option<RejectedAddition<'_>>,
) -> Response {
    if query.onboarding != OnboardingReturn::None {
        let in_place = rejected.as_ref().map(|r| InPlaceDialogState {
            dialog: r.dialog,
            error: r.error,
            retained_name: if valid_credential_name(r.name) {
                r.name
            } else {
                ""
            },
            antigravity_authorize_url: r.antigravity_sign_in.as_ref().map(|s| s.authorize_url),
        });
        if let Some(response) =
            render_in_place_for_onboarding(state, headers, &query.onboarding, query, in_place).await
        {
            return response;
        }
    }
    let continuation = page_path(query);
    let shell_error = |error| match error {
        WebError::Unauthorized => login_redirect(&continuation, headers),
        WebError::TwoFactorRequired => two_factor_redirect(&continuation, headers),
        WebError::Connect(error) if error.code == ErrorCode::Unauthenticated => {
            login_redirect(&continuation, headers)
        }
        error => error_page(error),
    };
    let mut timing = ServerTiming::start();
    let shell = match super::dashboard::personal_settings_shell_ready(state, headers).await {
        Ok(shell) => shell,
        Err(error) => return shell_error(error),
    };
    timing.mark("shell");
    let cookie = shell.cookie.clone();
    // The GitHub permission notice is not part of this render: a person whose
    // GitHub connection is active gets a placeholder that fills it in after
    // the page has loaded, so GitHub never holds the page up (#5206). A page
    // load another site started gets no placeholder, so a link elsewhere
    // cannot make the dashboard call GitHub or renew a token (#2712).
    let live = credentials_connect::live_check_allowed(headers, &state.public_origin);
    let (dashboard, git_identity, data) = tokio::join!(
        shell.finish(state, headers, &query.org),
        git_identity_data(state, cookie.clone()),
        credentials_connect::settings_data(state, cookie.clone()),
    );
    timing.mark("reads");
    let dashboard = match dashboard {
        Ok(view) => view,
        Err(error) => return shell_error(error),
    };
    let git_identity = match git_identity {
        Ok(identity) => identity,
        Err(error) => return shell_error(error),
    };
    let data = match data {
        Ok(data) => data,
        Err(error) => return shell_error(WebError::Connect(error)),
    };
    let csrf = page_csrf_token(headers);
    let (dialog, message, error, retained_name) = match &rejected {
        Some(rejected) => (
            rejected.dialog,
            "",
            rejected.error,
            if valid_credential_name(rejected.name) {
                rejected.name
            } else {
                ""
            },
        ),
        None => (
            query.dialog.as_str(),
            match (query.message.as_str(), query.setup_action.as_str()) {
                ("", "update") => "github-permissions-updated",
                ("", "install") => "github-app-installed",
                (message, _) => message,
            },
            query.error.as_str(),
            "",
        ),
    };
    let github_connected = data
        .credentials
        .iter()
        .any(|credential| credential.oauth_provider == "github" && !credential.revoked);
    let sign_in = rejected
        .as_ref()
        .and_then(|rejected| rejected.sign_in.as_ref());
    let agy_sign_in = rejected
        .as_ref()
        .and_then(|rejected| rejected.antigravity_sign_in.as_ref());
    let sendblue_pairing = assistant_channels::resolve_sendblue_pairing_for_page(
        state, cookie, headers, &dashboard, &query.org,
    )
    .await;
    let resolved_dialog = approved_dialog(dialog, &data);
    let active_tab = if query.tab == "profiles"
        || resolved_dialog == "create-profile"
        || resolved_dialog.starts_with("profile-")
        || rejected
            .as_ref()
            .is_some_and(|rejected| rejected.delivery.is_some())
        || matches!(
            message,
            "profile-created"
                | "profile-updated"
                | "profile-renamed"
                | "profile-deleted"
                | "profile-default"
        )
        || message.starts_with("profile-updated-")
        || matches!(
            error,
            "profile-invalid"
                | "profile-conflict"
                | "profile-rename-conflict"
                | "profile-in-use"
                | "request-failed"
        ) {
        String::from("profiles")
    } else {
        String::from("credentials")
    };
    let page = CredentialSettingsView {
        claude_sign_in_code: sign_in.is_some(),
        claude_sign_in_url: sign_in.map_or_else(String::new, |step| step.authorize_url.into()),
        antigravity_sign_in_code: agy_sign_in.is_some(),
        antigravity_sign_in_url: agy_sign_in
            .map_or_else(String::new, |step| step.authorize_url.into()),
        navigation_query: page_query(query),
        creation_return_url: if dashboard.has_selected_organization {
            if let DraftReturn::Exact(id) = &query.draft {
                format!(
                    "/{}/new/?creation_draft={id}",
                    dashboard.selected_organization_slug
                )
            } else {
                String::new()
            }
        } else {
            String::new()
        },
        git_identity,
        git_identity_feedback: message == "identity-saved"
            || matches!(error, "identity-invalid" | "identity-request-failed"),
        active_dialog: resolved_dialog,
        github_install_url: github_app_installation_url(&state.github_app_slug),
        github_installation_required: error == "github-installation-required",
        credentials: data.credentials,
        profiles: data.profiles,
        choices: data.choices,
        csrf_token: csrf.clone(),
        message: profiles::message(message),
        error: approved_error(error).into(),
        retained_name: retained_name.into(),
        retained_registry: rejected
            .as_ref()
            .and_then(|rejected| rejected.retained_registry.clone())
            .unwrap_or_default(),
        retained_bound: rejected
            .as_ref()
            .and_then(|rejected| rejected.retained_bound.clone())
            .unwrap_or_default(),
        github_notice_deferred: live && github_connected,
        active_tab,
        sendblue_pairing,
    };
    let mut response = with_csrf_cookie(
        render_credential_settings_page_with_channels(
            CredentialSettingsTemplate {
                view: &dashboard,
                page: &page,
                delivery: rejected
                    .as_ref()
                    .and_then(|rejected| rejected.delivery.as_ref()),
            },
            dashboard.selected_organization_assistant_channels,
        ),
        csrf_cookie(&state.public_origin, &csrf),
    );
    if rejected.is_some_and(|rejected| !rejected.error.is_empty())
        && response.status() == StatusCode::OK
    {
        *response.status_mut() = StatusCode::UNPROCESSABLE_ENTITY;
    }
    timing.apply(&mut response);
    response
}

/// Answer an addition the service never published by rendering the page in
/// place. Reloading resends the submission, which is safe only because
/// nothing was saved; the name is the only submitted value shown again.
async fn reject_addition(
    state: &AppState,
    headers: &HeaderMap,
    query: &QueryParameters,
    dialog: &str,
    error: &'static str,
    name: &str,
) -> Response {
    render_page(
        state,
        headers,
        query,
        Some(RejectedAddition {
            dialog,
            error,
            name,
            sign_in: None,
            antigravity_sign_in: None,
            delivery: None,
            retained_registry: None,
            retained_bound: None,
        }),
    )
    .await
}

/// Answer a rejected container registry addition in place, retaining its
/// non-secret fields (preset, name, username, hosts, token endpoint, expiry)
/// while never retaining the password or access token.
async fn reject_registry_addition(
    state: &AppState,
    headers: &HeaderMap,
    query: &QueryParameters,
    dialog: &str,
    error: &'static str,
    name: &str,
    retained_registry: crate::view::RetainedRegistryForm,
) -> Response {
    render_page(
        state,
        headers,
        query,
        Some(RejectedAddition {
            dialog,
            error,
            name,
            sign_in: None,
            antigravity_sign_in: None,
            delivery: None,
            retained_registry: Some(retained_registry),
            retained_bound: None,
        }),
    )
    .await
}

/// Answer a rejected host-bound token addition in place, retaining its
/// non-secret fields (presentation, name, hosts, headers, scheme, env var,
/// prefix, username, expiry) while never retaining the token value.
async fn reject_bound_addition(
    state: &AppState,
    headers: &HeaderMap,
    query: &QueryParameters,
    dialog: &str,
    error: &'static str,
    name: &str,
    retained_bound: crate::view::RetainedBoundForm,
) -> Response {
    render_page(
        state,
        headers,
        query,
        Some(RejectedAddition {
            dialog,
            error,
            name,
            sign_in: None,
            antigravity_sign_in: None,
            delivery: None,
            retained_registry: None,
            retained_bound: Some(retained_bound),
        }),
    )
    .await
}

/// A host-bound token addition the service answered with an error. Preserves
/// non-secret form fields on definite rejections while redirecting on
/// uncertain outcomes so a reload cannot resend a submission that may already
/// have been saved.
async fn bound_addition_error(
    state: &AppState,
    headers: &HeaderMap,
    query: &QueryParameters,
    dialog: &str,
    name: &str,
    retained_bound: crate::view::RetainedBoundForm,
    error: &connectrpc::ConnectError,
) -> Response {
    if error.code == ErrorCode::Unauthenticated {
        return login_redirect(&page_path(query), headers);
    }
    let reason = crate::error::codewire_reason(error).ok().flatten();
    let mapped = match (error.code, reason.as_deref()) {
        (_, Some("CREDENTIAL_NAME_RESERVES_PROVIDER")) => "bound-name-reserved",
        (_, Some("CREDENTIAL_BOUND_HOST_RESERVED")) => "bound-host-reserved",
        (ErrorCode::AlreadyExists, _) => "bound-name-exists",
        (ErrorCode::InvalidArgument, _) => "bound-invalid",
        _ => credential_error_code(error.code, None, false),
    };
    match mapped {
        CREDENTIAL_UNCERTAIN => page_error_redirect(CREDENTIAL_UNCERTAIN, dialog, query, headers),
        error_code => {
            reject_bound_addition(
                state,
                headers,
                query,
                dialog,
                error_code,
                name,
                retained_bound,
            )
            .await
        }
    }
}

/// A registry addition the service answered with an error. Preserves non-secret
/// form fields on definite rejections while redirecting on uncertain outcomes
/// so a reload cannot resend a submission that may already have been saved.
async fn registry_addition_error(
    state: &AppState,
    headers: &HeaderMap,
    query: &QueryParameters,
    dialog: &str,
    name: &str,
    retained_registry: crate::view::RetainedRegistryForm,
    code: ErrorCode,
) -> Response {
    if code == ErrorCode::Unauthenticated {
        return login_redirect(&page_path(query), headers);
    }
    match credential_error_code(code, None, false) {
        error @ CREDENTIAL_UNCERTAIN => page_error_redirect(error, dialog, query, headers),
        error => {
            reject_registry_addition(
                state,
                headers,
                query,
                dialog,
                error,
                name,
                retained_registry,
            )
            .await
        }
    }
}

/// An addition the service answered with an error. A definite rejection
/// keeps the dialog's name. An ended session signs in again, and an
/// uncertain outcome keeps the redirect so a reload cannot resend a
/// submission that may already have been saved.
async fn addition_error(
    state: &AppState,
    headers: &HeaderMap,
    query: &QueryParameters,
    dialog: &str,
    name: &str,
    code: ErrorCode,
) -> Response {
    if code == ErrorCode::Unauthenticated {
        return login_redirect(&page_path(query), headers);
    }
    match credential_error_code(code, None, false) {
        error @ CREDENTIAL_UNCERTAIN => page_error_redirect(error, dialog, query, headers),
        error => reject_addition(state, headers, query, dialog, error, name).await,
    }
}

pub(super) async fn update_identity_action(
    State(state): State<AppState>,
    CredentialQuery(query): CredentialQuery,
    headers: HeaderMap,
    form: Result<Form<GitIdentitySubmission>, axum::extract::rejection::FormRejection>,
) -> Response {
    let Ok(Form(form)) = form else {
        return git_identity_redirect("identity-invalid", true, &query, &headers);
    };
    let cookie = match mutation_cookie(&state, &headers, &form.csrf, &query).await {
        Ok(cookie) => cookie,
        Err(response) => return response,
    };
    if form.git_name.len() > 256 || form.git_email.len() > 320 {
        return git_identity_redirect("identity-invalid", true, &query, &headers);
    }
    match update_git_identity(
        &state,
        cookie,
        form.git_name.trim().into(),
        form.git_email.trim().into(),
    )
    .await
    {
        Ok(()) => git_identity_redirect("identity-saved", false, &query, &headers),
        Err(error) if error.code == ErrorCode::Unauthenticated => {
            login_redirect(&page_path(&query), &headers)
        }
        Err(_) => git_identity_redirect("identity-request-failed", true, &query, &headers),
    }
}

fn git_identity_redirect(
    code: &str,
    error: bool,
    context: &QueryParameters,
    headers: &HeaderMap,
) -> Response {
    let target = page_feedback_target(context, if error { "error" } else { "message" }, code, "");
    redirect(format!("{target}#git-identity"), headers)
}

/// Relabel a profile. The dialog's observed revision and name fence a stale
/// view; both names use Create profile's rules and every binding is kept.
pub(super) async fn rename_profile_action(
    State(state): State<AppState>,
    CredentialQuery(query): CredentialQuery,
    headers: HeaderMap,
    Form(form): Form<CredentialProfileRenameSubmission>,
) -> Response {
    let dialog = row_action_dialog("profile", &form.profile_id, "rename");
    let cookie = match mutation_cookie(&state, &headers, &form.csrf, &query).await {
        Ok(cookie) => cookie,
        Err(response) => return response,
    };
    let name = form.name.trim();
    if exact_id(&form.profile_id).is_err()
        || !valid_revision(form.expected_revision)
        || !valid_name(&form.expected_name)
        || !valid_name(name)
    {
        return page_error_redirect("profile-invalid", &dialog, &query, &headers);
    }
    match credentials_connect::rename_profile(
        &state,
        cookie,
        form.profile_id,
        form.expected_revision,
        form.expected_name,
        name.into(),
    )
    .await
    {
        Ok(()) => page_redirect("profile-renamed", false, &query, &headers),
        Err(error) if error.code == ErrorCode::Unauthenticated => {
            login_redirect(&page_path(&query), &headers)
        }
        Err(error) => page_error_redirect(rename_error_code(error.code), &dialog, &query, &headers),
    }
}

pub(super) async fn delete_profile_action(
    State(state): State<AppState>,
    CredentialQuery(query): CredentialQuery,
    headers: HeaderMap,
    Form(form): Form<CredentialProfileDeleteSubmission>,
) -> Response {
    let dialog = row_action_dialog("profile", &form.profile_id, "delete");
    let cookie = match mutation_cookie(&state, &headers, &form.csrf, &query).await {
        Ok(cookie) => cookie,
        Err(response) => return response,
    };
    if exact_id(&form.profile_id).is_err() || !valid_revision(form.expected_revision) {
        return page_error_redirect("profile-invalid", &dialog, &query, &headers);
    }
    match credentials_connect::delete_profile(
        &state,
        cookie,
        form.profile_id,
        form.expected_revision,
    )
    .await
    {
        Ok(()) => page_redirect("profile-deleted", false, &query, &headers),
        Err(error) => mutation_error(error.code, true, &dialog, &query, &headers),
    }
}

/// Make one of the user's profiles their default. Setting the current default
/// again is a no-op; there is no way to clear the default while profiles exist.
pub(super) async fn set_default_profile_action(
    State(state): State<AppState>,
    CredentialQuery(query): CredentialQuery,
    headers: HeaderMap,
    Form(form): Form<CredentialProfileDefaultSubmission>,
) -> Response {
    let cookie = match mutation_cookie(&state, &headers, &form.csrf, &query).await {
        Ok(cookie) => cookie,
        Err(response) => return response,
    };
    if exact_id(&form.profile_id).is_err() {
        return page_redirect("profile-invalid", true, &query, &headers);
    }
    match credentials_connect::set_default_profile(&state, cookie, form.profile_id).await {
        Ok(()) => page_redirect("profile-default", false, &query, &headers),
        Err(error) => mutation_error(error.code, false, "", &query, &headers),
    }
}

pub(super) async fn add_api_key_action(
    State(state): State<AppState>,
    CredentialQuery(query): CredentialQuery,
    headers: HeaderMap,
    Form(form): Form<CredentialApiKeySubmission>,
) -> Response {
    let dialog = match form.provider.as_str() {
        "openai" => "add-openai-api-key",
        "anthropic" => "add-anthropic-api-key",
        "google" => "add-gemini-api-key",
        "amp" => "add-amp-api-key",
        "kimi" => "add-kimi-api-key",
        "zai" => "add-zai-api-key",
        _ => "add-credential",
    };
    let cookie = match mutation_cookie(&state, &headers, &form.csrf, &query).await {
        Ok(cookie) => cookie,
        Err(response) => return response,
    };
    let name = form.name.trim();
    let value = form.value.into_bytes();
    let expiry = parse_expiration_utc(&form.expiration_utc);
    if !matches!(
        form.provider.as_str(),
        "openai" | "anthropic" | "google" | "amp" | "kimi" | "zai"
    ) || !valid_credential_name(name)
        || value.is_empty()
        || value.len() > 1024
        || expiry.is_err()
    {
        return reject_addition(&state, &headers, &query, dialog, "credential-invalid", name).await;
    }
    match credentials_connect::add_api_key(
        &state,
        cookie,
        form.provider,
        name.into(),
        value,
        expiry.expect("checked above"),
    )
    .await
    {
        Ok(()) => page_redirect("credential-added", false, &query, &headers),
        Err(error) => addition_error(&state, &headers, &query, dialog, name, error.code).await,
    }
}

/// Add a pasted Claude subscription token, or replace the exact one a row's
/// dialog observed. The owner ran `claude setup-token`; Codewire never runs
/// Claude Code's OAuth client. The token is never echoed back.
pub(super) async fn add_claude_subscription_token_action(
    State(state): State<AppState>,
    CredentialQuery(query): CredentialQuery,
    headers: HeaderMap,
    Form(form): Form<CredentialSubscriptionTokenSubmission>,
) -> Response {
    let replace = !form.credential_id.is_empty() || form.expected_revocation_generation.is_some();
    let dialog = if replace {
        row_action_dialog("credential", &form.credential_id, "replace")
    } else {
        "add-claude-subscription-token".to_owned()
    };
    let cookie = match mutation_cookie(&state, &headers, &form.csrf, &query).await {
        Ok(cookie) => cookie,
        Err(response) => return response,
    };
    let name = form.name.trim();
    let token = form.token.into_bytes();
    let replacement = match (replace, form.expected_revocation_generation) {
        (false, None) => Some(None),
        (true, Some(generation))
            if exact_id(&form.credential_id).is_ok() && valid_generation(generation, true) =>
        {
            Some(Some((form.credential_id, generation)))
        }
        _ => None,
    };
    let Some(replacement) = replacement.filter(|_| valid_credential_name(name)) else {
        return reject_addition(
            &state,
            &headers,
            &query,
            &dialog,
            "credential-invalid",
            name,
        )
        .await;
    };
    if !valid_subscription_token(&token) {
        // A static message: the submitted token is never echoed or described.
        let error = "claude-token-invalid";
        return reject_addition(&state, &headers, &query, &dialog, error, name).await;
    }
    match credentials_connect::add_claude_subscription_token(
        &state,
        cookie,
        name.into(),
        token,
        replacement,
    )
    .await
    {
        Ok(()) => page_redirect(
            if replace {
                "claude-token-replaced"
            } else {
                "claude-token-added"
            },
            false,
            &query,
            &headers,
        ),
        Err(error) => addition_error(&state, &headers, &query, &dialog, name, error.code).await,
    }
}

/// The token's shape only: printable ASCII without whitespace, within the
/// service's bounds. No provider is asked whether it is valid.
fn valid_subscription_token(token: &[u8]) -> bool {
    (16..=1024).contains(&token.len()) && token.iter().all(u8::is_ascii_graphic)
}

pub(super) async fn generate_ssh_action(
    State(state): State<AppState>,
    CredentialQuery(query): CredentialQuery,
    headers: HeaderMap,
    Form(form): Form<CredentialSshGenerateSubmission>,
) -> Response {
    let dialog = "generate-ssh";
    let cookie = match mutation_cookie(&state, &headers, &form.csrf, &query).await {
        Ok(cookie) => cookie,
        Err(response) => return response,
    };
    let name = form.name.trim();
    let expiry = parse_expiration_utc(&form.expiration_utc);
    if !valid_credential_name(name) || expiry.is_err() {
        return reject_addition(&state, &headers, &query, dialog, "credential-invalid", name).await;
    }
    match credentials_connect::generate_ssh(
        &state,
        cookie,
        name.into(),
        expiry.expect("checked above"),
    )
    .await
    {
        Ok(()) => page_redirect("credential-generated", false, &query, &headers),
        Err(error) => addition_error(&state, &headers, &query, dialog, name, error.code).await,
    }
}

pub(super) async fn import_ssh_action(
    State(state): State<AppState>,
    CredentialQuery(query): CredentialQuery,
    headers: HeaderMap,
    Form(form): Form<CredentialSshImportSubmission>,
) -> Response {
    let dialog = "import-ssh";
    let cookie = match mutation_cookie(&state, &headers, &form.csrf, &query).await {
        Ok(cookie) => cookie,
        Err(response) => return response,
    };
    let name = form.name.trim();
    let private_key = form.private_key.into_bytes();
    let passphrase = if form.passphrase.is_empty() {
        None
    } else {
        Some(form.passphrase.into_bytes())
    };
    let expiry = parse_expiration_utc(&form.expiration_utc);
    if !valid_credential_name(name)
        || private_key.is_empty()
        || private_key.len() > 64 * 1024
        || passphrase.as_ref().is_some_and(|value| {
            value.len() > 1024 || value.iter().any(|byte| matches!(byte, 0 | b'\r' | b'\n'))
        })
        || expiry.is_err()
    {
        return reject_addition(&state, &headers, &query, dialog, "credential-invalid", name).await;
    }
    match credentials_connect::import_ssh(
        &state,
        cookie,
        name.into(),
        private_key,
        passphrase,
        expiry.expect("checked above"),
    )
    .await
    {
        Ok(()) => page_redirect("credential-imported", false, &query, &headers),
        Err(error) => addition_error(&state, &headers, &query, dialog, name, error.code).await,
    }
}

pub(super) async fn rename_credential_action(
    State(state): State<AppState>,
    CredentialQuery(query): CredentialQuery,
    headers: HeaderMap,
    Form(form): Form<CredentialRenameSubmission>,
) -> Response {
    let dialog = row_action_dialog("credential", &form.credential_id, "rename");
    let cookie = match mutation_cookie(&state, &headers, &form.csrf, &query).await {
        Ok(cookie) => cookie,
        Err(response) => return response,
    };
    let name = form.name.trim();
    if exact_id(&form.credential_id).is_err()
        || !valid_generation(form.expected_revocation_generation, false)
        || !valid_credential_name(&form.expected_name)
        || !valid_credential_name(name)
    {
        return page_error_redirect("credential-invalid", &dialog, &query, &headers);
    }
    match credentials_connect::rename_credential(
        &state,
        cookie,
        form.credential_id,
        form.expected_revocation_generation,
        form.expected_name,
        name.into(),
    )
    .await
    {
        Ok(()) => page_redirect("credential-renamed", false, &query, &headers),
        Err(error) => credential_mutation_error(&error, false, &dialog, &query, &headers),
    }
}

pub(super) async fn rotate_api_key_action(
    State(state): State<AppState>,
    CredentialQuery(query): CredentialQuery,
    headers: HeaderMap,
    Form(form): Form<CredentialRotateSubmission>,
) -> Response {
    let dialog = row_action_dialog("credential", &form.credential_id, "rotate");
    let cookie = match mutation_cookie(&state, &headers, &form.csrf, &query).await {
        Ok(cookie) => cookie,
        Err(response) => return response,
    };
    let value = form.value.into_bytes();
    let expiry = parse_expiration_utc(&form.expiration_utc);
    if exact_id(&form.credential_id).is_err()
        || !valid_generation(form.expected_revocation_generation, true)
        || value.is_empty()
        || value.len() > codewire_access::MAX_BOUND_VALUE_BYTES
        || expiry.is_err()
    {
        return page_error_redirect("credential-invalid", &dialog, &query, &headers);
    }
    match credentials_connect::rotate_api_key(
        &state,
        cookie,
        form.credential_id,
        form.expected_revocation_generation,
        value,
        expiry.expect("checked above"),
    )
    .await
    {
        Ok(true) => page_redirect("bound-rotated", false, &query, &headers),
        Ok(false) => page_redirect("credential-rotated", false, &query, &headers),
        Err(error) => credential_mutation_error(&error, false, &dialog, &query, &headers),
    }
}

/// Start browser-only GitHub App authorization, not the device-code flow used
/// by `cw`. An explicit configured callback selects this dashboard even when
/// the App registration has several callbacks for local and hosted instances.
pub(super) async fn github_app_authorize_action(
    State(state): State<AppState>,
    CredentialQuery(query): CredentialQuery,
    headers: HeaderMap,
    Form(form): Form<GitHubAppAuthorizationSubmission>,
) -> Response {
    let dialog = if form.credential_id.is_empty() {
        "connect-github".to_owned()
    } else {
        row_action_dialog("credential", &form.credential_id, "reconnect")
    };
    let cookie = match mutation_cookie(&state, &headers, &form.csrf, &query).await {
        Ok(cookie) => cookie,
        Err(response) => return response,
    };
    if state.github_app_slug.is_empty() || state.github_app_client_id.is_empty() {
        return page_error_redirect("github-app-unavailable", &dialog, &query, &headers);
    }
    let reconnect = match (
        form.credential_id.is_empty(),
        form.expected_revocation_generation,
    ) {
        (true, None) => (None, None),
        (false, Some(generation))
            if exact_id(&form.credential_id).is_ok()
                && valid_generation(generation, true)
                && form.confirm_reconnect == "yes" =>
        {
            (Some(form.credential_id), Some(generation))
        }
        _ => return page_error_redirect("credential-invalid", &dialog, &query, &headers),
    };
    if let (Some(credential_id), Some(generation)) = (&reconnect.0, reconnect.1)
        && let Err(error) = credentials_connect::validate_github_app_reconnect(
            &state,
            cookie.clone(),
            credential_id,
            generation,
        )
        .await
    {
        return credential_mutation_error(&error, false, &dialog, &query, &headers);
    }
    let navigation = github_install::resolve_settings_navigation(&state, &headers, &query).await;
    let callback_state = new_csrf_token();
    let callback_cookie = match github_app_authorization_cookie(
        &state.public_origin,
        &callback_state,
        &cookie,
        reconnect.0.as_deref(),
        reconnect.1,
        navigation.as_ref(),
        GitHubAppAuthorizationAttempt::Initial,
    ) {
        Some(cookie) => cookie,
        None => return page_error_redirect("credential-invalid", &dialog, &query, &headers),
    };
    with_response_cookie(
        redirect(
            github_app_authorization_url(
                &state.github_app_client_id,
                &state.public_origin,
                &callback_state,
            ),
            &headers,
        ),
        callback_cookie,
    )
}

/// Finish a GitHub App authorization callback. The authenticated session and
/// one-use browser state fence this cross-site GET; it intentionally does not
/// require same-origin form CSRF because GitHub performs the redirect.
pub(super) async fn github_app_callback(
    State(state): State<AppState>,
    headers: HeaderMap,
    query: Result<Query<GitHubAppCallbackQuery>, axum::extract::rejection::QueryRejection>,
) -> Response {
    let context = QueryParameters::default();
    let continuation = page_path(&context);
    let clear = clear_github_app_authorization_cookie(&state.public_origin);
    let dashboard = match super::dashboard::personal_settings_shell_view(&state, &headers, "").await
    {
        Ok(view) => view,
        Err(WebError::Unauthorized) => {
            return github_app_callback_response(login_redirect(&continuation, &headers), clear);
        }
        Err(WebError::TwoFactorRequired) => {
            return github_app_callback_response(
                two_factor_redirect(&continuation, &headers),
                clear,
            );
        }
        Err(error) => return github_app_callback_response(error_page(error), clear),
    };
    let cookie = match canonical_cookie(&headers) {
        Ok(cookie) => cookie,
        Err(()) => {
            return github_app_callback_response(login_redirect(&continuation, &headers), clear);
        }
    };
    let onboarding_cookie_org = onboarding_github_return_slug(&headers);
    let fallback_error = || {
        if let Some(slug) = onboarding_cookie_org {
            with_response_cookie(
                redirect(
                    format!(
                        "/{slug}/onboarding/code?error=github-app-failed&dialog=connect-github"
                    ),
                    &headers,
                ),
                clear_onboarding_github_return_cookie(&state.public_origin),
            )
        } else {
            page_error_redirect("github-app-failed", "connect-github", &context, &headers)
        }
    };
    let Ok(Query(query)) = query else {
        return github_app_callback_response(fallback_error(), clear);
    };
    // Validate the authorization core before optional navigation. Never accept
    // an organization, slug, or return URL from callback query parameters.
    let callback = match github_app_authorization_continuation(&headers, &query.state, &cookie) {
        Some(callback) => callback,
        None => {
            return github_app_callback_response(fallback_error(), clear);
        }
    };
    let return_to_onboarding = callback
        .navigation
        .as_ref()
        .is_some_and(|nav| nav.return_to_onboarding);
    let context = callback
        .navigation
        .as_ref()
        .and_then(|nav| {
            dashboard
                .organizations
                .iter()
                .find(|org| org.id == nav.organization_id)
                .map(|org| QueryParameters {
                    org: org.slug.clone(),
                    draft: nav
                        .draft_id
                        .as_ref()
                        .map_or(DraftReturn::NoRequest, |id| DraftReturn::Exact(id.clone())),
                    ..Default::default()
                })
        })
        .unwrap_or_default();
    let onboarding_org =
        (return_to_onboarding && !context.org.is_empty()).then_some(context.org.as_str());
    let dialog = callback
        .credential_id
        .as_deref()
        .map(|id| row_action_dialog("credential", id, "reconnect"))
        .filter(|dialog| !dialog.is_empty())
        .unwrap_or_else(|| "connect-github".to_owned());
    let error_redirect = |code: &str| {
        if let Some(slug) = onboarding_org {
            redirect(
                format!("/{slug}/onboarding/code?error={code}&dialog=connect-github"),
                &headers,
            )
        } else {
            page_error_redirect(code, &dialog, &context, &headers)
        }
    };
    let response = if !query.error.is_empty() {
        error_redirect(github_callback_error(&query.error))
    } else if !valid_github_app_callback_code(&query.code) {
        error_redirect("github-app-failed")
    } else {
        match credentials_connect::complete_github_app_authorization(
            &state,
            cookie.clone(),
            query.code.into_bytes(),
            callback.credential_id.clone(),
            callback.expected_generation,
        )
        .await
        {
            Ok(pending) => {
                // What the notice would find has just changed.
                state.github_checks.forget(&dashboard.account_id);
                github_install::github_connected_response(
                    &pending,
                    &context,
                    onboarding_org,
                    &state.public_origin,
                    &headers,
                )
            }
            Err(error) if error.code == ErrorCode::AlreadyExists => {
                error_redirect("github-app-already-connected")
            }
            Err(error) => {
                if let Some(feedback) = credentials_connect::github_authorization_feedback(&error) {
                    if feedback == "github-installation-required"
                        && let Some(install_redirect) =
                            github_install::redirect_after_missing_installation(
                                &state,
                                &headers,
                                &cookie,
                                &callback,
                                onboarding_org,
                            )
                    {
                        install_redirect
                    } else {
                        error_redirect(feedback)
                    }
                } else if let Some(slug) = onboarding_org {
                    redirect(
                        format!(
                            "/{slug}/onboarding/code?error=github-app-failed&dialog=connect-github"
                        ),
                        &headers,
                    )
                } else {
                    credential_mutation_error(&error, false, &dialog, &context, &headers)
                }
            }
        }
    };
    // The callback returns without organization parameters; the organization
    // its signed navigation named becomes the remembered one.
    let response =
        super::remember_organization_choice(response, &state.public_origin, &context.org);
    github_app_callback_response(response, clear)
}

/// GitHub reports a person's choice to cancel as `access_denied`; every other
/// callback error is a setup problem. Its text is never shown.
fn github_callback_error(error: &str) -> &'static str {
    if error == "access_denied" {
        "github-app-cancelled"
    } else {
        "github-app-rejected"
    }
}

pub(super) fn github_app_installation_url(app_slug: &str) -> String {
    if app_slug.is_empty() {
        return String::new();
    }
    let mut target = Url::parse("https://github.com").expect("static GitHub origin");
    target.set_path(&format!("/apps/{app_slug}/installations/new"));
    target.into()
}

pub(super) fn github_app_authorization_url(
    client_id: &str,
    public_origin: &str,
    callback_state: &str,
) -> String {
    let mut target = Url::parse("https://github.com/login/oauth/authorize")
        .expect("static GitHub authorization URL");
    // Both values come from validated server configuration, never Host,
    // Forwarded headers, query parameters or the submitted form. The broker
    // must exchange the code using this same registered callback URL.
    target
        .query_pairs_mut()
        .append_pair("client_id", client_id)
        .append_pair(
            "redirect_uri",
            &format!("{public_origin}{GITHUB_APP_CALLBACK_PATH}"),
        )
        .append_pair("state", callback_state);
    target.into()
}

fn valid_github_app_callback_code(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 1024
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~'))
}

fn github_app_callback_response(mut response: Response, clear_cookie: String) -> Response {
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, max-age=0"),
    );
    with_response_cookie(response, clear_cookie)
}

pub(super) async fn enroll_oauth_action(
    State(state): State<AppState>,
    CredentialQuery(query): CredentialQuery,
    headers: HeaderMap,
    Form(form): Form<CredentialOAuthSubmission>,
) -> Response {
    let dialog = if form.credential_id.is_empty() {
        match form.provider.as_str() {
            "codex" => "connect-codex".to_owned(),
            _ => String::new(),
        }
    } else {
        row_action_dialog("credential", &form.credential_id, "reconnect")
    };
    let cookie = match mutation_cookie(&state, &headers, &form.csrf, &query).await {
        Ok(cookie) => cookie,
        Err(response) => return response,
    };
    let Some(provider) = web_device_oauth_provider(&form.provider) else {
        return page_error_redirect("credential-invalid", &dialog, &query, &headers);
    };
    let name = form.name.trim();
    let reconnect = match (
        form.credential_id.is_empty(),
        form.expected_revocation_generation,
    ) {
        (true, None) => (None, None),
        (false, Some(generation))
            if exact_id(&form.credential_id).is_ok()
                && valid_generation(generation, true)
                && form.confirm_reconnect == "yes" =>
        {
            (Some(form.credential_id), Some(generation))
        }
        _ => return page_error_redirect("credential-invalid", &dialog, &query, &headers),
    };
    if !valid_oauth_name(name) {
        return page_error_redirect("credential-invalid", &dialog, &query, &headers);
    }

    let (events, receiver) = tokio::sync::mpsc::channel(2);
    let request = credentials_connect::OAuthEnrollmentRequest {
        provider,
        name: name.into(),
        credential_id: reconnect.0,
        expected_generation: reconnect.1,
    };
    tokio::spawn(credentials_connect::run_oauth_enrollment(
        state, cookie, request, events,
    ));
    if wants_enrollment_events(&headers) {
        enrollment_events(receiver, &query)
    } else {
        enrollment_response(receiver, &query)
    }
}

/// The Credentials dialog asks for the enrollment as events so the whole
/// device authorization stays in the dialog; a plain form post gets the
/// streamed fallback page.
fn wants_enrollment_events(headers: &HeaderMap) -> bool {
    headers
        .get(header::ACCEPT)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value
                .split(',')
                .any(|kind| kind.trim().starts_with("text/event-stream"))
        })
}

fn enrollment_events(
    receiver: tokio::sync::mpsc::Receiver<credentials_connect::OAuthEnrollmentEvent>,
    context: &QueryParameters,
) -> Response {
    let connected = page_feedback_target(context, "message", "credential-connected", "");
    let stream = ReceiverStream::new(receiver)
        .map(move |event| Bytes::from(enrollment_event_frame(event, &connected)));
    let body = Body::from_stream(crate::sse_heartbeat::with_heartbeat(stream));
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/event-stream; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store, no-cache, must-revalidate")
        .header(header::REFERRER_POLICY, "no-referrer")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header("x-accel-buffering", "no")
        .body(body)
        .expect("static enrollment event headers")
}

fn enrollment_event_frame(
    event: credentials_connect::OAuthEnrollmentEvent,
    connected: &str,
) -> String {
    use credentials_connect::OAuthEnrollmentEvent as Event;
    let (name, data) = match event {
        Event::Challenge {
            provider,
            verification_url,
            user_code,
            expires_utc,
        } => (
            "challenge",
            serde_json::json!({
                "provider": provider,
                "verificationUrl": verification_url,
                "userCode": user_code,
                "expires": expires_utc,
            }),
        ),
        Event::Committed => ("connected", serde_json::json!({ "location": connected })),
        Event::Failed { reason, uncertain } => (
            "failed",
            serde_json::json!({
                "message": enrollment_failure_message(reason),
                "uncertain": uncertain,
            }),
        ),
    };
    format!("event: {name}\ndata: {data}\n\n")
}

fn enrollment_failure_message(reason: credentials_connect::OAuthEnrollmentFailure) -> &'static str {
    use credentials_connect::OAuthEnrollmentFailure as Failure;
    match reason {
        Failure::SignInRequired => {
            "Your session ended. Sign in again, then connect from Credentials."
        }
        Failure::Unavailable => {
            "The credential service is busy or unavailable. Try again in a moment."
        }
        Failure::AlreadyExists => {
            "A credential with this name already exists. No credential was overwritten; choose another name or reconnect the existing one."
        }
        Failure::Changed => {
            "This credential changed while connecting. Open it in Credentials and reconnect."
        }
        Failure::Unsupported => {
            "Codewire could not verify the provider's response. Try again; if it fails again, contact support."
        }
        Failure::Invalid => "That connection request was not valid. Start again from Credentials.",
        Failure::NotCompleted => "Sign-in was not completed. Start again to get a new code.",
        Failure::Expired => {
            "The code expired before it was approved. Start again to get a new code."
        }
        Failure::Cancelled => "Connection cancelled.",
        Failure::UnexpectedResponse => {
            "Codewire did not get a final answer from the provider, so the connection may or may not have been saved."
        }
    }
}

const ENROLLMENT_UNCERTAIN: &str =
    "It may already be saved. Check Credentials before connecting again.";

fn enrollment_response(
    receiver: tokio::sync::mpsc::Receiver<credentials_connect::OAuthEnrollmentEvent>,
    context: &QueryParameters,
) -> Response {
    // Without JavaScript the form lands here. The page streams each step; CSS
    // hides a step once the next one has arrived.
    let return_path = escape_html(&page_path(context));
    let prefix = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
<script src=\"/assets/codewire/theme-v1.js\"></script>\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<title>Connect credential · Codewire</title><link rel=\"icon\" href=\"/assets/codewire/brand-icon-v1.svg\" type=\"image/svg+xml\">\
<link rel=\"stylesheet\" href=\"/assets/codewire/design-v1.css\">\
<link rel=\"stylesheet\" href=\"/assets/codewire/routes/dashboard-v1.css\">\
<link rel=\"stylesheet\" href=\"/assets/codewire/routes/settings-v1.css\">\
</head><body class=\"cw-body\"><div data-dashboard-app><main class=\"cw-connect\">\
<section class=\"cw-card cw-connect-panel\" aria-labelledby=\"credential-enrollment-title\">\
<header class=\"cw-card-header\"><a class=\"cw-connect-back\" href=\"{return_path}\">Credentials</a>\
<h1 id=\"credential-enrollment-title\" class=\"cw-card-title\">Connect credential</h1></header>\
<div class=\"cw-card-content\"><p class=\"cw-device-status\" data-connect-pending>Requesting a sign-in code…</p>"
    );
    let prefix = crate::assets::versioned(&prefix).unwrap_or(prefix);
    let stream = tokio_stream::iter([Ok::<Bytes, Infallible>(Bytes::from(prefix))]).chain(
        ReceiverStream::new(receiver)
            .map(move |event| Ok(Bytes::from(render_enrollment_event(event, &return_path)))),
    );
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store, no-cache, must-revalidate")
        .header(header::PRAGMA, "no-cache")
        .header(header::REFERRER_POLICY, "no-referrer")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(header::X_FRAME_OPTIONS, "DENY")
        .header("x-accel-buffering", "no")
        .header(
            header::CONTENT_SECURITY_POLICY,
            "default-src 'self'; base-uri 'none'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; img-src 'self' data:; object-src 'none'; script-src 'self'; style-src 'self'",
        )
        .body(Body::from_stream(stream))
        .expect("static enrollment response headers")
}

fn render_enrollment_event(
    event: credentials_connect::OAuthEnrollmentEvent,
    return_path: &str,
) -> String {
    const CLOSE: &str = "</div></section></main></div></body></html>";
    match event {
        credentials_connect::OAuthEnrollmentEvent::Challenge {
            provider,
            verification_url,
            user_code,
            expires_utc,
        } => format!(
            "<div class=\"cw-device-enrollment\" data-connect-challenge><p>Enter this code in {provider} to approve the connection.</p><p class=\"cw-copy-code\"><code>{code}</code></p><a class=\"cw-button\" href=\"{url}\" target=\"_blank\" rel=\"noopener noreferrer\">Open {provider}</a><p class=\"cw-device-status\">Waiting for approval. The code expires at {expires}.</p></div>",
            provider = escape_html(provider),
            url = escape_html(&verification_url),
            code = escape_html(&user_code),
            expires = escape_html(&expires_utc),
        ),
        credentials_connect::OAuthEnrollmentEvent::Committed => format!(
            "<div class=\"cw-device-enrollment\" data-connect-result><p class=\"cw-alert cw-alert--success\" role=\"status\">Credential connected.</p><a class=\"cw-button\" href=\"{return_path}\">Back to Credentials</a></div>{CLOSE}"
        ),
        credentials_connect::OAuthEnrollmentEvent::Failed { reason, uncertain } => {
            let message = enrollment_failure_message(reason);
            let uncertain = if uncertain {
                format!("<p class=\"cw-device-status\">{ENROLLMENT_UNCERTAIN}</p>")
            } else {
                String::new()
            };
            format!(
                "<div class=\"cw-device-enrollment\" data-connect-result><p class=\"cw-alert cw-alert--error\" role=\"alert\">{message}</p>{uncertain}<a class=\"cw-button\" href=\"{return_path}\">Back to Credentials</a></div>{CLOSE}"
            )
        }
    }
}

fn valid_oauth_name(name: &str) -> bool {
    valid_credential_name(name)
}

// Device authorization is intentionally browser-only for Codex. GitHub's
// browser path is the dedicated GitHub App authorization route above; `cw`
// keeps its separate GitHub device-code RPC in credential-service.
fn web_device_oauth_provider(value: &str) -> Option<credentials_connect::OAuthProvider> {
    (value == "codex").then_some(credentials_connect::OAuthProvider::Codex)
}

fn escape_html(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '\"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            _ => escaped.push(character),
        }
    }
    escaped
}

#[expect(clippy::result_large_err, reason = "the error is the HTTP response")]
async fn mutation_cookie(
    state: &AppState,
    headers: &HeaderMap,
    csrf: &str,
    context: &QueryParameters,
) -> Result<axum::http::HeaderValue, Response> {
    super::settings::mutation_cookie_with_continuation(state, headers, csrf, &page_path(context))
        .await
}

fn valid_name(name: &str) -> bool {
    AccessProfileName::parse(name).is_ok()
}

fn valid_credential_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 256 && !name.bytes().any(|byte| byte.is_ascii_control())
}

fn parse_expiration_utc(value: &str) -> Result<Option<u64>, ()> {
    let value = value.trim();
    if value.is_empty() {
        return Ok(None);
    }
    const FMT: &[time::format_description::FormatItem<'_>] =
        time::macros::format_description!("[year]-[month]-[day]T[hour]:[minute]");
    let timestamp = PrimitiveDateTime::parse(value, FMT)
        .map_err(|_| ())?
        .assume_utc()
        .unix_timestamp();
    if timestamp <= OffsetDateTime::now_utc().unix_timestamp() {
        return Err(());
    }
    u64::try_from(timestamp).map(Some).map_err(|_| ())
}

fn valid_revision(revision: u64) -> bool {
    revision > 0 && revision < i64::MAX as u64
}

fn valid_generation(generation: u64, increments: bool) -> bool {
    generation > 0
        && if increments {
            generation < i64::MAX as u64
        } else {
            generation <= i64::MAX as u64
        }
}

fn mutation_error(
    code: ErrorCode,
    delete: bool,
    dialog: &str,
    context: &QueryParameters,
    headers: &HeaderMap,
) -> Response {
    if code == ErrorCode::Unauthenticated {
        return login_redirect(&page_path(context), headers);
    }
    page_error_redirect(mutation_error_code(code, delete), dialog, context, headers)
}

// The service reports a taken name and a stale revision with one conflict
// code, so the rename dialog names both possible causes.
fn rename_error_code(code: ErrorCode) -> &'static str {
    if code == ErrorCode::Aborted || code == ErrorCode::AlreadyExists {
        "profile-rename-conflict"
    } else {
        mutation_error_code(code, false)
    }
}

fn mutation_error_code(code: ErrorCode, delete: bool) -> &'static str {
    if code == ErrorCode::InvalidArgument {
        "profile-invalid"
    } else if code == ErrorCode::Aborted || code == ErrorCode::AlreadyExists {
        "profile-conflict"
    } else if delete && code == ErrorCode::FailedPrecondition {
        "profile-in-use"
    } else {
        "request-failed"
    }
}

fn navigation_query(context: &QueryParameters) -> String {
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    if let DraftReturn::Exact(id) = &context.draft {
        query.append_pair("creation_draft", id);
    }
    context.onboarding.append_query(&mut query);
    query.finish()
}

fn page_query(context: &QueryParameters) -> String {
    let query = navigation_query(context);
    if query.is_empty() {
        String::new()
    } else {
        format!("?{query}")
    }
}

fn page_path(context: &QueryParameters) -> String {
    context
        .onboarding
        .base_path()
        .unwrap_or_else(|| format!("{PATH}{}", page_query(context)))
}

fn page_feedback_target(context: &QueryParameters, key: &str, code: &str, dialog: &str) -> String {
    if let Some(target) = context.onboarding.feedback_target(key, code, dialog) {
        return target;
    }
    let mut query = url::form_urlencoded::Serializer::new(navigation_query(context));
    query.append_pair(key, code);
    if !dialog.is_empty() {
        query.append_pair("dialog", dialog);
    }
    format!("{PATH}?{}", query.finish())
}

fn page_redirect(
    code: &str,
    error: bool,
    context: &QueryParameters,
    headers: &HeaderMap,
) -> Response {
    redirect(
        page_feedback_target(context, if error { "error" } else { "message" }, code, ""),
        headers,
    )
}

// Dialog destinations are presentation state, not selectors or return URLs.
// Row dialogs must resolve against the freshly authenticated, owner-scoped
// catalog. A stale/deleted identity leaves its static error on the page.
fn row_dialog(kind: &str, id: &str) -> String {
    if matches!(kind, "credential" | "profile") && exact_id(id).is_ok() {
        format!("{kind}-{id}")
    } else {
        String::new()
    }
}

fn row_action_dialog(kind: &str, id: &str, action: &str) -> String {
    let row = row_dialog(kind, id);
    if row.is_empty() || !valid_row_action(kind, action) {
        String::new()
    } else {
        format!("{row}-{action}")
    }
}

fn valid_row_action(kind: &str, action: &str) -> bool {
    match kind {
        "credential" => matches!(
            action,
            "edit" | "rename" | "reconnect" | "rotate" | "replace" | "revoke" | "delete"
        ),
        "profile" => matches!(action, "rename" | "edit" | "delete"),
        _ => false,
    }
}

fn requested_row_id<'a>(requested: &'a str, kind: &str) -> Option<&'a str> {
    let row = requested.strip_prefix(kind)?.strip_prefix('-')?;
    if exact_id(row).is_ok() {
        return Some(row);
    }
    let (id, action) = row.rsplit_once('-')?;
    (exact_id(id).is_ok() && valid_row_action(kind, action)).then_some(id)
}

fn approved_dialog(requested: &str, data: &credentials_connect::CredentialSettingsData) -> String {
    let allowed = matches!(
        requested,
        "add-credential"
            | "connect-github"
            | "connect-codex"
            | "add-openai-api-key"
            | "add-anthropic-api-key"
            | "add-gemini-api-key"
            | "add-amp-api-key"
            | "add-kimi-api-key"
            | "add-zai-api-key"
            | "add-claude-subscription-token"
            | "add-registry"
            | "add-bound"
            | "add-ssh"
            | "generate-ssh"
            | "import-ssh"
            | "create-profile"
            | "connect-gmail"
            | "connect-slack"
            | "connect-notion"
            | "connect-sendblue"
    ) || requested_row_id(requested, "credential").is_some_and(|id| {
        data.credentials.iter().any(|credential| {
            credential.id == id
                && (requested == row_action_dialog("credential", id, "edit")
                    && credential.bound_token
                    || requested == row_action_dialog("credential", id, "rename")
                        && credential.oauth_provider != "github"
                    || requested == row_action_dialog("credential", id, "reconnect")
                        && credential.oauth
                    || requested == row_action_dialog("credential", id, "rotate")
                        && (credential.api_key || credential.bound_token)
                    || requested == row_action_dialog("credential", id, "replace")
                        && credential.subscription_token
                    || requested == row_action_dialog("credential", id, "revoke")
                        && !credential.revoked
                        && credential.oauth_provider != "github"
                    || requested == row_action_dialog("credential", id, "delete"))
        })
    }) || claude_sign_in::approved_dialog(requested, data)
        || antigravity_sign_in::approved_dialog(requested, data)
        || requested_row_id(requested, "profile").is_some_and(|id| {
            // Rows open their actions directly; there is no per-row manage dialog.
            // The default profile cannot be deleted while it is default.
            requested != row_dialog("profile", id)
                && data.profiles.iter().any(|profile| {
                    profile.id == id
                        && !(profile.is_default
                            && requested == row_action_dialog("profile", id, "delete"))
                })
        });
    if allowed {
        requested.to_owned()
    } else {
        String::new()
    }
}

fn page_error_redirect(
    code: &str,
    dialog: &str,
    context: &QueryParameters,
    headers: &HeaderMap,
) -> Response {
    redirect(
        page_feedback_target(context, "error", code, dialog),
        headers,
    )
}

fn page_dialog_redirect(dialog: &str, context: &QueryParameters, headers: &HeaderMap) -> Response {
    let mut query = url::form_urlencoded::Serializer::new(navigation_query(context));
    if !dialog.is_empty() {
        query.append_pair("dialog", dialog);
    }
    redirect(format!("{PATH}?{}", query.finish()), headers)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::view::{
        CredentialChoicesView, CredentialProfileEntryView, CredentialProfileRowView,
        CredentialRowView, DashboardView,
    };
    use askama::Template as _;

    fn dialog_data() -> credentials_connect::CredentialSettingsData {
        credentials_connect::CredentialSettingsData {
            credentials: vec![CredentialRowView {
                id: "00000000-0000-4000-8000-000000000001".into(),
                name: "legacy-github".into(),
                kind: "GitHub",
                account_hint: "verified-user".into(),
                status: "Active",
                status_tone: "success",
                expires: String::new(),
                generation: 7,
                ssh_public_key: String::new(),
                ssh_fingerprint: String::new(),
                public_key_id: "public-key-1".into(),
                api_key: false,
                bound_token: false,
                bound_edit: None,
                oauth: true,
                subscription_token: false,
                claude_sign_in: false,
                antigravity_sign_in: false,
                reconnect_needed: false,
                revoked: false,
                oauth_provider: "github",
                used_by_profiles: Vec::new(),
            }],
            profiles: vec![CredentialProfileRowView {
                id: "00000000-0000-4000-8000-000000000002".into(),
                name: "work".into(),
                revision: 9,
                is_default: false,
                entries: vec![CredentialProfileEntryView {
                    slot: "GitHub",
                    credential: "@verified-user".into(),
                    status: "Active",
                    status_tone: "success",
                }],
                attention: Vec::new(),
                codex: String::new(),
                openai: String::new(),
                anthropic: String::new(),
                gemini: String::new(),
                amp: String::new(),
                kimi: String::new(),
                zai: String::new(),
                antigravity: String::new(),
                gmail: String::new(),
                slack: String::new(),
                messaging: String::new(),
                notion: String::new(),
                ssh: String::new(),
                registries: Vec::new(),
                bound_tokens: Vec::new(),
            }],
            choices: CredentialChoicesView::default(),
        }
    }

    fn rendered_dialogs(active_dialog: &str, error: &str) -> String {
        rendered_dialogs_with_navigation(active_dialog, error, "?org=sample-org")
    }

    fn rendered_dialogs_with_navigation(
        active_dialog: &str,
        error: &str,
        navigation: &str,
    ) -> String {
        rendered_dialogs_with_data_and_navigation(active_dialog, error, dialog_data(), navigation)
    }

    fn rendered_dialogs_with_data(
        active_dialog: &str,
        error: &str,
        data: credentials_connect::CredentialSettingsData,
    ) -> String {
        rendered_dialogs_with_data_and_navigation(active_dialog, error, data, "?org=sample-org")
    }

    fn rendered_dialogs_with_data_and_navigation(
        active_dialog: &str,
        error: &str,
        data: credentials_connect::CredentialSettingsData,
        navigation: &str,
    ) -> String {
        rendered_page(active_dialog, error, data, navigation, "")
    }

    fn rendered_page(
        active_dialog: &str,
        error: &str,
        data: credentials_connect::CredentialSettingsData,
        navigation: &str,
        retained_name: &str,
    ) -> String {
        rendered_page_with_notice(active_dialog, error, data, navigation, retained_name, false)
    }

    fn rendered_page_with_notice(
        active_dialog: &str,
        error: &str,
        data: credentials_connect::CredentialSettingsData,
        navigation: &str,
        retained_name: &str,
        github_notice_deferred: bool,
    ) -> String {
        let mut page = page_view(active_dialog, error, data, navigation, retained_name);
        page.github_notice_deferred = github_notice_deferred;
        render_view(&page)
    }

    /// The page as the handler builds it, for a test to adjust before rendering.
    pub(super) fn page_view(
        active_dialog: &str,
        error: &str,
        data: credentials_connect::CredentialSettingsData,
        navigation: &str,
        retained_name: &str,
    ) -> CredentialSettingsView {
        CredentialSettingsView {
            claude_sign_in_code: false,
            claude_sign_in_url: String::new(),
            antigravity_sign_in_code: false,
            antigravity_sign_in_url: String::new(),
            navigation_query: navigation.into(),
            creation_return_url: String::new(),
            git_identity: crate::view::SettingsData {
                git_identity_available: true,
                ..Default::default()
            },
            git_identity_feedback: false,
            active_dialog: approved_dialog(active_dialog, &data),
            github_install_url: github_app_installation_url("codewire-synthetic"),
            github_installation_required: error == approved_error("github-installation-required"),
            credentials: data.credentials,
            profiles: data.profiles,
            choices: data.choices,
            csrf_token: "synthetic-csrf".into(),
            message: String::new(),
            error: error.into(),
            retained_name: retained_name.into(),
            retained_registry: crate::view::RetainedRegistryForm::default(),
            retained_bound: crate::view::RetainedBoundForm::default(),
            github_notice_deferred: false,
            active_tab: if active_dialog == "create-profile"
                || active_dialog.starts_with("profile-")
            {
                String::from("profiles")
            } else {
                String::from("credentials")
            },
            sendblue_pairing: None,
        }
    }

    pub(super) fn render_view(page: &CredentialSettingsView) -> String {
        render_with(page, None)
    }

    pub(super) fn render_with(
        page: &CredentialSettingsView,
        delivery: Option<&crate::view::ProfileDeliveryView>,
    ) -> String {
        let view = DashboardView {
            account_id: "synthetic-account".to_owned(),
            user_name: "Dashboard User".into(),
            csrf_token: Default::default(),
            is_admin: false,
            organizations: Vec::new(),
            has_organizations: false,
            organization_navigation_unavailable: false,
            new_organization_url: "/organizations/new/".into(),
            settings_url: PATH.into(),
            has_selected_organization: false,
            selected_organization_name: String::new(),
            selected_organization_slug: String::new(),
            selected_organization_url: String::new(),
            selected_organization_can_admin: false,
            selected_organization_automations: false,
            selected_organization_assistant_channels: false,
            selected_organization_tailscale: false,
            selected_organization_artifacts: false,
            selected_organization_mesh_inbox: false,
            selected_organization_otel_export: false,
            sandboxes: Vec::new(),
            recent_sandboxes: Vec::new(),
            sandbox_rail_available: false,
            sandbox_rail_loading: false,
            sandbox_total: 0,
            sandbox_running: 0,
            sandbox_stopped: 0,
            sandbox_attention: 0,
            provisioned_cpu_millicores: 0,
            provisioned_memory_mb: 0,
            provisioned_disk_gb: 0,
            sidebar_collapsed: false,
            support_mailto: String::new(),
            updates_enabled: false,
            updates_active: false,
            i18n: Default::default(),
        };
        CredentialSettingsTemplate {
            view: &view,
            page,
            delivery,
        }
        .render()
        .unwrap()
    }

    #[test]
    fn the_page_only_asks_for_the_notice_and_never_holds_it() {
        // #5206: the page carries a placeholder in a polite live region, and
        // never the notice itself, so GitHub cannot hold it up.
        let asked = rendered_page_with_notice("", "", dialog_data(), "?org=sample-org", "", true);
        assert!(asked.contains(
            r#"<div aria-live="polite"><div hx-get="/settings/credentials/_fragments/github-permissions" hx-trigger="load" hx-swap="outerHTML"></div></div>"#
        ), "{asked}");
        assert!(!asked.contains("GitHub is waiting"));
        let not_asked = rendered_page("", "", dialog_data(), "?org=sample-org", "");
        assert!(!not_asked.contains("github-permissions"));
        assert!(!not_asked.contains("GitHub permissions"));
    }

    #[test]
    fn a_github_connect_that_falls_short_sends_the_person_to_accept() {
        use credentials_connect::{GithubAccountKind, GithubPendingPermissions};
        // #2712: the connection is saved first (the caller only gets here
        // then); the person goes straight to the first installation they can
        // accept on. No cookie: the page checks live when they return.
        let pending = |account: &str, id: u64, kind: GithubAccountKind| {
            GithubPendingPermissions::new(account, id, kind).unwrap()
        };
        let context = QueryParameters::default();
        let headers = HeaderMap::new();
        let respond = |list: &[GithubPendingPermissions]| {
            let response = github_install::github_connected_response(
                list,
                &context,
                None,
                "https://codewire.test",
                &headers,
            );
            assert_eq!(response.status(), StatusCode::SEE_OTHER);
            assert!(response.headers().get(header::SET_COOKIE).is_none());
            response.headers()[header::LOCATION]
                .to_str()
                .unwrap()
                .to_owned()
        };
        let connected = "/settings/credentials/?message=github-app-connected";
        // Everything granted: the page.
        assert_eq!(respond(&[]), connected);
        // A user installation.
        assert_eq!(
            respond(&[pending("octo-user", 41, GithubAccountKind::User)]),
            "https://github.com/settings/installations/41"
        );
        // An organization installation.
        assert_eq!(
            respond(&[pending("octo-org", 43, GithubAccountKind::Organization)]),
            "https://github.com/organizations/octo-org/settings/installations/43"
        );
        // An enterprise has no page to send anyone to: the page names it.
        assert_eq!(
            respond(&[pending("octo-ent", 9, GithubAccountKind::Enterprise)]),
            connected
        );
        // Several: the first page there is.
        assert_eq!(
            respond(&[
                pending("octo-ent", 9, GithubAccountKind::Enterprise),
                pending("octo-org", 43, GithubAccountKind::Organization),
                pending("octo-user", 41, GithubAccountKind::User),
            ]),
            "https://github.com/organizations/octo-org/settings/installations/43"
        );
    }

    #[tokio::test]
    async fn the_github_setup_return_shows_a_fixed_neutral_message() {
        use axum::http::Request;
        // GitHub returns the person to the App's Setup URL with these
        // parameters; anyone can craft them, so each maps to fixed text.
        for (raw, setup_action) in [
            ("setup_action=update&installation_id=41", "update"),
            ("installation_id=41&setup_action=install", "install"),
            ("setup_action=request", "request"),
        ] {
            let request = Request::builder()
                .uri(format!("{PATH}?{raw}"))
                .body(())
                .unwrap();
            let (mut parts, _) = request.into_parts();
            let CredentialQuery(query) = CredentialQuery::from_request_parts(&mut parts, &())
                .await
                .unwrap();
            assert_eq!(query.setup_action, setup_action);
        }
        assert_eq!(
            approved_message("github-permissions-updated"),
            "GitHub permissions updated."
        );
        assert_eq!(
            approved_message("github-app-installed"),
            "GitHub App installed."
        );
    }

    #[test]
    fn every_credential_and_profile_form_keeps_page_owned_draft_navigation() {
        let navigation = "?org=sample-org&creation_draft=00000000-0000-4000-8000-000000000003";
        let html = rendered_dialogs_with_navigation("", "", navigation).replace("&#38;", "&amp;");
        let escaped = escape_html(navigation);
        let mut profiles_page = page_view("", "", dialog_data(), navigation, "");
        profiles_page.active_tab = String::from("profiles");
        let profiles_html = render_view(&profiles_page).replace("&#38;", "&amp;");
        let combined = format!("{html}\n{profiles_html}");
        for action in [
            "github/authorize",
            "credentials/oauth/enroll",
            "credentials/api-key/add",
            "credentials/registry/add",
            "credentials/claude-subscription-token/add",
            "credentials/ssh/generate",
            "credentials/ssh/import",
            "profiles/create",
            "profiles/rename",
            "profiles/default",
            "profiles/update",
            "profiles/delete",
            "git-identity",
        ] {
            assert!(
                combined.contains(&format!("action=\"{PATH}_actions/{action}{escaped}\"")),
                "{action}"
            );
        }
        for form in html.split("<form").skip(1) {
            let opening = form.split('>').next().unwrap();
            if opening.contains(&format!("action=\"{PATH}_actions/")) {
                assert!(
                    opening.contains(&escaped),
                    "credential action lost its draft"
                );
            }
        }
        assert!(!html.contains("/settings/?org=sample-org&amp;creation_draft="));
    }

    #[test]
    fn profiles_tab_renders_make_default_and_delete_only_on_non_default_profiles() {
        let default_id = "00000000-0000-4000-8000-000000000011";
        let other_id = "00000000-0000-4000-8000-000000000012";
        let mut data = dialog_data();
        data.profiles = vec![
            CredentialProfileRowView {
                id: default_id.into(),
                name: "default".into(),
                revision: 2,
                is_default: true,
                entries: vec![],
                attention: Vec::new(),
                codex: String::new(),
                openai: String::new(),
                anthropic: String::new(),
                gemini: String::new(),
                amp: String::new(),
                kimi: String::new(),
                zai: String::new(),
                antigravity: String::new(),
                gmail: String::new(),
                slack: String::new(),
                messaging: String::new(),
                notion: String::new(),
                ssh: String::new(),
                registries: vec![],
                bound_tokens: vec![],
            },
            CredentialProfileRowView {
                id: other_id.into(),
                name: "work".into(),
                revision: 1,
                is_default: false,
                entries: vec![],
                attention: Vec::new(),
                codex: String::new(),
                openai: String::new(),
                anthropic: String::new(),
                gemini: String::new(),
                amp: String::new(),
                kimi: String::new(),
                zai: String::new(),
                antigravity: String::new(),
                gmail: String::new(),
                slack: String::new(),
                messaging: String::new(),
                notion: String::new(),
                ssh: String::new(),
                registries: vec![],
                bound_tokens: vec![],
            },
        ];

        assert!(approved_dialog(&format!("profile-{default_id}-delete"), &data).is_empty());
        assert_eq!(
            approved_dialog(&format!("profile-{default_id}-rename"), &data),
            format!("profile-{default_id}-rename")
        );
        assert_eq!(
            approved_dialog(&format!("profile-{default_id}-edit"), &data),
            format!("profile-{default_id}-edit")
        );
        assert_eq!(
            approved_dialog(&format!("profile-{other_id}-delete"), &data),
            format!("profile-{other_id}-delete")
        );

        let navigation = "?creation_draft=00000000-0000-4000-8000-000000000003";
        let mut page = page_view("", "", data, navigation, "");
        page.active_tab = String::from("profiles");
        let html = render_view(&page);

        let rows: Vec<&str> = html
            .split("<li class=\"cw-profile-row\">")
            .skip(1)
            .collect();
        assert_eq!(rows.len(), 2);
        let default_row = rows[0];
        let other_row = rows[1];

        assert!(default_row.contains("<span class=\"cw-badge\">Default</span>"));
        assert!(!default_row.contains("Make default"));
        assert!(!default_row.contains("/settings/credentials/_actions/profiles/default"));
        assert!(!default_row.contains(&format!("profile-{default_id}-delete")));
        assert!(default_row.contains(&format!("profile-{default_id}-rename")));
        assert!(default_row.contains(&format!("profile-{default_id}-edit")));

        assert!(!other_row.contains("<span class=\"cw-badge\">Default</span>"));
        assert!(other_row.contains("Make default"));
        assert!(other_row.contains(&format!(
            "action=\"/settings/credentials/_actions/profiles/default{navigation}\""
        )));
        assert!(other_row.contains(&format!(
            "<input type=\"hidden\" name=\"profile_id\" value=\"{other_id}\">"
        )));
        assert!(other_row.contains(&format!("profile-{other_id}-delete")));
        assert_eq!(
            approved_message("profile-default"),
            "Default profile updated."
        );
        assert!(approved_error("profile-in-use").contains("default profile"));
    }

    #[test]
    fn dialogs_open_and_cancel_through_get_forms_that_keep_the_draft() {
        let draft = "00000000-0000-4000-8000-000000000003";
        let html = rendered_dialogs_with_navigation("", "", &format!("?creation_draft={draft}"));
        let draft_input =
            format!("<input type=\"hidden\" name=\"creation_draft\" value=\"{draft}\">");
        let launchers = html
            .split("<form class=\"cw-dialog-launcher\"")
            .skip(1)
            .collect::<Vec<_>>();
        assert!(launchers.len() > 20);
        for form in &launchers {
            let form = form.split("</form>").next().unwrap();
            // A launcher returns to its dialog; Cancel returns to the page.
            let action = form.split('"').nth(3).unwrap();
            if form.contains("data-dialog-open=") {
                assert!(action.starts_with(&format!("{PATH}#")), "{action}");
            } else {
                assert_eq!(action, PATH);
            }
            assert!(form.contains(&draft_input), "a dialog form lost its draft");
            assert!(form.contains("type=\"submit\""));
            assert!(form.contains("data-dialog-open=") == form.contains("name=\"dialog\""));
        }
        let mut profiles_page = page_view(
            "",
            "",
            dialog_data(),
            &format!("?creation_draft={draft}"),
            "",
        );
        profiles_page.active_tab = String::from("profiles");
        let profiles_html = render_view(&profiles_page);
        let combined = format!("{html}\n{profiles_html}");
        for dialog in ["add-credential", "create-profile", "connect-github"] {
            assert!(
                combined.contains(&format!("name=\"dialog\" value=\"{dialog}\"")),
                "{dialog}"
            );
        }
        assert!(!html.contains("type=\"button\" data-dialog-open"));
        assert!(!html.contains("type=\"button\" data-dialog-close"));
    }

    #[test]
    fn reconnect_needed_rows_offer_reconnect_on_the_row_itself() {
        let mut data = dialog_data();
        let mut codex = dialog_data().credentials.remove(0);
        codex.id = "00000000-0000-4000-8000-000000000005".into();
        codex.name = "Work Codex".into();
        codex.kind = "Codex";
        codex.account_hint = "owner@example.test".into();
        codex.oauth_provider = "codex";
        codex.status = "Reconnect needed";
        codex.status_tone = "warning";
        codex.reconnect_needed = true;
        data.credentials.push(codex);
        let html = rendered_dialogs_with_data("", "", data);
        let row = |id: &str| {
            html.split("<li class=\"cw-credential-row\">")
                .find(|row| row.contains(&format!("credential-{id}-reconnect")))
                .unwrap()
                .split("<dialog")
                .next()
                .unwrap()
                .to_owned()
        };
        let failed = row("00000000-0000-4000-8000-000000000005");
        assert!(failed.contains(
            "<span class=\"cw-status cw-status--quiet cw-credential-status\" data-tone=\"warning\">Reconnect needed</span>"
        ));
        // Under the credential's name, outside the ⋯ menu, opening the existing
        // exact Reconnect dialog.
        let identity = failed.split("<details").next().unwrap();
        assert!(identity.contains(
            "<button class=\"cw-text-action cw-credential-reconnect\" type=\"submit\" data-dialog-open=\"credential-00000000-0000-4000-8000-000000000005-reconnect\" aria-haspopup=\"dialog\" aria-controls=\"credential-00000000-0000-4000-8000-000000000005-reconnect\"><span>Reconnect</span><span class=\"cw-sr-only\"> Work Codex</span></button>"
        ));
        assert!(html.contains("id=\"credential-00000000-0000-4000-8000-000000000005-reconnect\""));
        let active = row("00000000-0000-4000-8000-000000000001");
        assert!(active.contains(">Active</span>"));
        assert!(!active.contains("cw-credential-reconnect"));
        assert_eq!(html.matches("cw-credential-reconnect").count(), 1);
    }

    fn subscription_row(id: &str, reconnect_needed: bool) -> CredentialRowView {
        CredentialRowView {
            id: id.into(),
            name: "Claude Max".into(),
            kind: "Claude (token)",
            account_hint: String::new(),
            status: if reconnect_needed {
                "Expired"
            } else {
                "Expires soon"
            },
            status_tone: "warning",
            expires: "October 20, 2027".into(),
            generation: 3,
            ssh_public_key: String::new(),
            ssh_fingerprint: String::new(),
            public_key_id: "public-key-2".into(),
            api_key: false,
            bound_token: false,
            bound_edit: None,
            oauth: false,
            subscription_token: true,
            claude_sign_in: false,
            antigravity_sign_in: false,
            reconnect_needed,
            revoked: false,
            oauth_provider: "",
            used_by_profiles: Vec::new(),
        }
    }

    fn sign_in_row(id: &str) -> CredentialRowView {
        CredentialRowView {
            name: "Personal Claude".into(),
            kind: "Claude",
            account_hint: "owner@example.test".into(),
            status: "Active",
            status_tone: "success",
            expires: String::new(),
            generation: 4,
            subscription_token: false,
            claude_sign_in: true,
            ..subscription_row(id, false)
        }
    }

    #[test]
    fn a_claude_sign_in_row_shows_its_account_and_reconnects_through_a_new_sign_in() {
        let id = "00000000-0000-4000-8000-000000000021";
        let mut data = dialog_data();
        data.credentials.push(sign_in_row(id));
        let reconnect = format!("credential-{id}-reconnect");
        assert_eq!(approved_dialog(&reconnect, &data), reconnect);
        assert!(approved_dialog(&format!("credential-{id}-replace"), &data).is_empty());
        let html = rendered_dialogs_with_data("", "", data);
        let row = html
            .split("<li class=\"cw-credential-row\">")
            .find(|row| row.contains("Personal Claude"))
            .unwrap();
        let (primary, dialogs) = row.split_once("<dialog").unwrap();
        assert!(primary.contains("<span>Claude</span><span>· owner@example.test</span>"));
        let items: Vec<_> = primary
            .split("class=\"cw-menu-item")
            .skip(1)
            .map(|item| item.split('>').nth(1).unwrap().split('<').next().unwrap())
            .collect();
        assert!(items.contains(&"Reconnect"), "{items:?}");
        let dialog = dialogs
            .split(&format!("id=\"{reconnect}\""))
            .nth(1)
            .unwrap()
            .split("</dialog>")
            .next()
            .unwrap();
        assert!(dialog.contains(&format!(
            "<h2 id=\"{reconnect}-title\">Reconnect Personal Claude</h2>"
        )));
        assert!(dialog.contains("<p>Sign in to Claude again.</p>"));
        assert!(dialog.contains(&format!(
            "action=\"{PATH}_actions/credentials/claude-sign-in/start?org=sample-org\""
        )));
        for hidden in [
            format!("name=\"credential_id\" value=\"{id}\""),
            "name=\"expected_revocation_generation\" value=\"4\"".into(),
            "name=\"name\" value=\"Personal Claude\"".into(),
        ] {
            assert!(dialog.contains(&hidden), "{hidden}");
        }
        // The code field appears only once the sign-in has started.
        assert!(!dialog.contains("name=\"code\""));
        assert!(dialog.contains(">Continue</button></footer>"));
    }

    #[test]
    fn claude_subscription_tokens_are_added_and_replaced_by_paste_only() {
        let id = "00000000-0000-4000-8000-000000000006";
        let mut data = dialog_data();
        data.credentials.push(subscription_row(id, false));
        assert_eq!(
            approved_dialog(&format!("credential-{id}-replace"), &data),
            format!("credential-{id}-replace")
        );
        for denied in ["reconnect", "rotate"] {
            assert!(approved_dialog(&format!("credential-{id}-{denied}"), &data).is_empty());
        }
        let html = rendered_dialogs_with_data("", "", data);
        let row = html
            .split("<li class=\"cw-credential-row\">")
            .find(|row| row.contains("Claude Max"))
            .unwrap();
        let (primary, dialogs) = row.split_once("<dialog").unwrap();
        assert!(primary.contains("<span>Claude (token)</span>"));
        assert!(primary.contains("<span>· Expires October 20, 2027</span>"));
        assert!(primary.contains("data-tone=\"warning\">Expires soon</span>"));
        let items: Vec<_> = primary
            .split("class=\"cw-menu-item")
            .skip(1)
            .map(|item| item.split('>').nth(1).unwrap().split('<').next().unwrap())
            .collect();
        assert_eq!(items, ["Rename", "Replace token", "Revoke", "Delete"]);
        // Expiring soon still works: no row-level action yet.
        assert!(!primary.contains("cw-credential-reconnect"));
        let replace = dialogs
            .split(&format!("id=\"credential-{id}-replace\""))
            .nth(1)
            .unwrap()
            .split("</dialog>")
            .next()
            .unwrap();
        assert!(replace.contains(&format!(
            "<h2 id=\"credential-{id}-replace-title\">Replace Claude Max</h2>"
        )));
        assert!(replace.contains(
            "<p>Run <code>claude setup-token</code>, then paste the new token here. Profiles that use it keep working, and its one-year expiry restarts.</p>"
        ));
        assert!(replace.contains(&format!(
            "action=\"{PATH}_actions/credentials/claude-subscription-token/add?org=sample-org\""
        )));
        for hidden in [
            format!("name=\"credential_id\" value=\"{id}\""),
            "name=\"expected_revocation_generation\" value=\"3\"".into(),
            "name=\"name\" value=\"Claude Max\"".into(),
        ] {
            assert!(replace.contains(&hidden), "{hidden}");
        }
        assert!(replace.contains(&format!(
            "<label class=\"cw-label\" for=\"credential-{id}-token\">Token</label><input class=\"cw-input\" id=\"credential-{id}-token\" name=\"token\" autofocus type=\"password\" data-dialog-private maxlength=\"1024\""
        )));
        assert!(replace.contains(">Replace token</button></footer>"));
        assert!(!replace.contains("expiration_utc"));

        let add = html
            .split("id=\"add-claude-subscription-token\"")
            .nth(1)
            .unwrap()
            .split("</dialog>")
            .next()
            .unwrap();
        assert!(add.contains(
            "<h2 id=\"add-claude-subscription-token-title\">Connect Claude (token)</h2>"
        ));
        assert!(add.contains("<p>Run <code>claude setup-token</code>, then paste the token here.</p><p class=\"cw-settings-muted\">Requires a Claude Pro, Max, Team or Enterprise plan. Codewire records an expiry one year from when you add the token. It stays in Codewire and is never delivered to a Sandbox.</p>"));
        assert!(add.contains("<label class=\"cw-label\" for=\"claude-subscription-token-name\">Credential name</label>"));
        assert!(add.contains("<label class=\"cw-label\" for=\"claude-subscription-token-value\">Token</label><input class=\"cw-input\" id=\"claude-subscription-token-value\" name=\"token\" type=\"password\" data-dialog-private maxlength=\"1024\" autocomplete=\"off\" autocapitalize=\"none\" spellcheck=\"false\" data-1p-ignore data-lpignore=\"true\" data-bwignore=\"true\" data-form-type=\"other\" required>"));
        assert!(add.contains(">Add token</button></footer>"));
        assert!(!add.contains("name=\"provider\""));
        assert!(!add.contains("name=\"credential_id\""));
        assert!(html.contains("<strong id=\"add-claude-subscription-token-choice-name\">Claude (token)</strong><span id=\"add-claude-subscription-token-choice-description\">Your subscription; uses claude setup-token.</span>"));

        // An expired token offers its replacement on the row itself.
        let mut data = dialog_data();
        data.credentials.push(subscription_row(id, true));
        let html = rendered_dialogs_with_data("", "", data);
        let row = html
            .split("<li class=\"cw-credential-row\">")
            .find(|row| row.contains("Claude Max"))
            .unwrap()
            .split("<dialog")
            .next()
            .unwrap();
        assert!(row.split("<details").next().unwrap().contains(&format!(
            "<button class=\"cw-text-action cw-credential-reconnect\" type=\"submit\" data-dialog-open=\"credential-{id}-replace\" aria-haspopup=\"dialog\" aria-controls=\"credential-{id}-replace\"><span>Replace token</span><span class=\"cw-sr-only\"> Claude Max</span></button>"
        )));
        assert!(!row.contains(&format!("credential-{id}-reconnect")));

        assert_eq!(
            approved_message("claude-token-added"),
            "Claude (token) added."
        );
        assert_eq!(
            approved_message("claude-token-replaced"),
            "Claude (token) replaced."
        );
        assert!(valid_subscription_token(b"sk-ant-oat01-synthetic-token"));
        for token in [
            b"short".as_slice(),
            b"sk-ant-oat01 with space",
            b"sk-ant-oat01-trailing-newline\n",
            &[b'x'; 1025],
        ] {
            assert!(!valid_subscription_token(token));
        }
    }

    #[test]
    fn github_connect_dialog_shows_the_one_connection_instead_of_a_new_authorization() {
        let mut data = dialog_data();
        let mut key = dialog_data().credentials.remove(0);
        key.id = "00000000-0000-4000-8000-000000000004".into();
        key.name = "unrelated-api-key".into();
        key.oauth_provider = "";
        key.oauth = false;
        key.api_key = true;
        data.credentials.push(key);
        let html = rendered_dialogs_with_data("connect-github", "", data);
        let dialog = html
            .split("id=\"connect-github\"")
            .nth(1)
            .unwrap()
            .split("</dialog>")
            .next()
            .unwrap();
        assert!(html.contains("Connected as @verified-user</span>"));
        assert!(html.contains(
            "<a class=\"cw-menu-item\" href=\"https://github.com/apps/codewire-synthetic/installations/new\" target=\"_blank\" rel=\"noopener noreferrer\">Configure GitHub access</a>"
        ));
        assert!(dialog.contains("<h2 id=\"connect-github-title\">GitHub connection</h2>"));
        assert!(
            dialog.contains("Your GitHub account <strong>@verified-user</strong> is connected.")
        );
        assert!(dialog.contains("Configure GitHub access"));
        assert!(dialog.contains("disconnect this one first"));
        assert!(dialog.contains("credential-00000000-0000-4000-8000-000000000001-reconnect"));
        assert!(dialog.contains("credential-00000000-0000-4000-8000-000000000001-delete"));
        assert!(!dialog.contains("Your GitHub connection"));
        assert!(!dialog.contains("unrelated-api-key"));
        // A second authorization is never offered while one connection exists.
        assert!(!dialog.contains("Continue to GitHub"));
        assert!(!dialog.contains("connect-github-form"));
    }

    #[test]
    fn github_connect_dialog_without_saved_accounts_does_not_claim_a_connection() {
        let mut data = dialog_data();
        data.credentials.clear();
        data.profiles.clear();
        let html = rendered_dialogs_with_data(
            "connect-github",
            approved_error("github-app-unavailable"),
            data,
        );
        let dialog = html
            .split("id=\"connect-github\"")
            .nth(1)
            .unwrap()
            .split("</dialog>")
            .next()
            .unwrap();
        assert!(html.contains("Connect your account and choose repositories."));
        assert!(dialog.contains("<h2 id=\"connect-github-title\">Connect GitHub</h2>"));
        assert!(!dialog.contains("Saved GitHub connections"));
        assert!(dialog.contains("No credential was changed"));
        assert!(!dialog.contains("may have completed"));
        assert!(dialog.contains("Continue to GitHub"));
    }

    #[test]
    fn github_installation_required_dialog_promotes_install_action() {
        let mut data = dialog_data();
        data.credentials.clear();
        data.profiles.clear();
        let html = rendered_dialogs_with_data(
            "connect-github",
            approved_error("github-installation-required"),
            data,
        );
        let dialog = html
            .split("id=\"connect-github\"")
            .nth(1)
            .unwrap()
            .split("</dialog>")
            .next()
            .unwrap();
        assert!(dialog.contains("Install the Codewire GitHub App"));
        assert!(dialog.contains("id=\"install-github-app-form\" method=\"post\" action=\"/settings/credentials/_actions/github/install?org=sample-org\""));
        assert!(dialog.contains("<button class=\"cw-button\" type=\"submit\" form=\"install-github-app-form\" autofocus>"));
        assert!(dialog.contains("<span>Install GitHub App</span>"));
        assert!(dialog.contains(
            "<button class=\"cw-button cw-button--outline\" type=\"submit\" form=\"connect-github-form\">Continue to GitHub</button>"
        ));
    }

    #[test]
    fn dialog_destinations_are_finite_or_present_owned_rows() {
        let data = dialog_data();
        for id in [
            "add-credential",
            "connect-github",
            "connect-codex",
            "add-openai-api-key",
            "add-anthropic-api-key",
            "add-claude-subscription-token",
            "add-ssh",
            "generate-ssh",
            "import-ssh",
            "create-profile",
            "credential-00000000-0000-4000-8000-000000000001-reconnect",
            "credential-00000000-0000-4000-8000-000000000001-delete",
            "profile-00000000-0000-4000-8000-000000000002-rename",
            "profile-00000000-0000-4000-8000-000000000002-edit",
            "profile-00000000-0000-4000-8000-000000000002-delete",
        ] {
            assert_eq!(approved_dialog(id, &data), id);
        }
        for id in [
            "",
            "#connect-github",
            "dialog[open]",
            "//attacker.example",
            "connect-github\" autofocus",
            "credential-00000000-0000-4000-8000-000000000099",
            "profile-00000000-0000-4000-8000-000000000001",
            // Rows open their actions from a menu; the old manage dialogs are gone.
            "credential-00000000-0000-4000-8000-000000000001",
            "profile-00000000-0000-4000-8000-000000000002",
            "credential-00000000-0000-4000-8000-000000000099-reconnect",
            "credential-00000000-0000-4000-8000-000000000001-edit",
            "credential-00000000-0000-4000-8000-000000000001-rename",
            "credential-00000000-0000-4000-8000-000000000001-rotate",
            // Only a Claude subscription token is replaced with a new token.
            "credential-00000000-0000-4000-8000-000000000001-replace",
            "credential-00000000-0000-4000-8000-000000000001-replace-token",
            // GitHub has no user-visible revoke step; Delete replaces it.
            "credential-00000000-0000-4000-8000-000000000001-revoke",
            "profile-00000000-0000-4000-8000-000000000002-reconnect",
            "profile-00000000-0000-4000-8000-000000000002-edit-delete",
            "profile-00000000-0000-4000-8000-000000000002-rename-edit",
            "profile-00000000-0000-4000-8000-000000000099-rename",
            "add-api-key",
        ] {
            assert!(approved_dialog(id, &data).is_empty(), "{id}");
        }
        assert!(row_dialog("unknown", &data.credentials[0].id).is_empty());
        assert!(row_dialog("credential", "<private-marker>").is_empty());
    }

    #[test]
    fn list_first_dialogs_preserve_profile_and_credential_fences() {
        let html = rendered_dialogs("", "");
        assert!(!html.contains("Credential inventory"));
        assert!(
            html.find("id=\"credentials-group-git-title\"").unwrap()
                < html.find("id=\"add-credential\"").unwrap()
        );
        let mut profiles_page = page_view("", "", dialog_data(), "?org=sample-org", "");
        profiles_page.active_tab = String::from("profiles");
        let profiles_html = render_view(&profiles_page);
        assert!(
            profiles_html.find("id=\"profiles-title\"").unwrap()
                < profiles_html.find("id=\"create-profile\"").unwrap()
        );
        // Credentials tab renders credential dialogs; Profiles tab renders profile dialogs.
        assert!(!html.contains("data-dialog-auto-open"));
        assert!(!html.contains("<dialog open"));
        assert!(html.contains("name=\"expected_revocation_generation\" value=\"7\""));
        assert!(profiles_html.contains("name=\"expected_revision\" value=\"9\""));
        let credential_row = html.split("class=\"cw-credential-row\"").nth(1).unwrap();
        let (credential_primary, credential_dialog) = credential_row.split_once("<dialog").unwrap();
        assert!(!credential_primary.contains("Generation"));
        assert!(!credential_primary.contains("Expires"));
        assert!(credential_primary.contains("Active"));
        assert!(credential_primary.contains("Proxied"));
        assert!(credential_primary.contains("aria-label=\"Actions for "));
        assert!(!credential_primary.contains("Manage "));
        // The GitHub connection dialog carries no Details or Generation copy.
        assert!(
            !credential_dialog
                .split("</dialog>")
                .next()
                .unwrap()
                .contains("Generation")
        );
        let profile_row = profiles_html
            .split("class=\"cw-profile-row\"")
            .nth(1)
            .unwrap();
        let (profile_primary, profile_dialogs) = profile_row.split_once("<dialog").unwrap();
        assert!(!profile_primary.contains("Revision"));
        assert!(profile_primary.contains(">Rename</button>"));
        assert!(profile_primary.contains(">Edit credentials</button>"));
        let profile_edit = profile_dialogs
            .split("id=\"profile-00000000-0000-4000-8000-000000000002-edit\"")
            .nth(1)
            .unwrap()
            .split("</dialog>")
            .next()
            .unwrap();
        assert!(profile_edit.contains("Revision 9"));
        assert!(!html.contains("name=\"name\" value=\"legacy-github\""));
        assert!(html.contains("name=\"confirm_reconnect\" value=\"yes\" required"));
        assert!(
            profiles_html.contains("Editing a profile")
                || profiles_html.contains("existing Sandboxes keep their bound revision")
        );
        assert!(
            profiles_html.contains("/settings/credentials/_actions/profiles/update?org=sample-org")
        );
        assert!(html.contains("name=\"private_key\" data-dialog-private"));
        assert!(html.contains("type=\"password\" data-dialog-private"));
        for form in html.split("<form").skip(1) {
            let opening = form.split('>').next().unwrap();
            if opening.contains("class=\"cw-form\"") {
                assert_eq!(
                    opening.contains("data-dirty-guard"),
                    !opening.contains("_actions/git-identity")
                        && !opening.contains("/delete")
                        && !opening.contains("/revoke"),
                    "only editable credential/profile dialogs opt into close protection"
                );
            }
            if form
                .split("</form>")
                .next()
                .unwrap()
                .contains("name=\"confirm_reconnect\"")
            {
                assert!(opening.contains("data-dirty-guard"));
            }
        }
        let github = html
            .split("aria-labelledby=\"connect-github-title\"")
            .nth(1)
            .unwrap()
            .split("</dialog>")
            .next()
            .unwrap();
        assert!(!github.contains("name=\"name\""));
        assert!(!github.contains("name=\"provider\""));
        // The fixture account already has its one GitHub connection, so the
        // connect dialog routes to Reconnect instead of a second authorization.
        assert!(github.contains("@verified-user</strong> is connected"));
        assert!(github.contains("Configure GitHub access"));
        assert!(!github.contains("Continue to GitHub"));
        assert!(!github.contains("one-time code"));
        // Reconnect keeps the verified-account authorization and install link.
        assert!(html.contains("/settings/credentials/_actions/github/authorize?org=sample-org"));
        assert!(html.contains("https://github.com/apps/codewire-synthetic/installations/new"));
        assert!(html.contains("icons-v2.svg#icon-github"));
    }

    #[test]
    fn profile_rename_is_one_name_field_fenced_by_the_observed_revision() {
        let id = "00000000-0000-4000-8000-000000000002";
        let html = rendered_dialogs(
            &format!("profile-{id}-rename"),
            approved_error("profile-rename-conflict"),
        );
        let profile_row = html.split("class=\"cw-profile-row\"").nth(1).unwrap();
        let menu = profile_row.split("</details>").next().unwrap();
        let items: Vec<_> = menu
            .split("class=\"cw-menu-item")
            .skip(1)
            .map(|item| item.split('>').nth(1).unwrap().split('<').next().unwrap())
            .collect();
        assert_eq!(
            items,
            ["Make default", "Rename", "Edit credentials", "Delete"]
        );
        assert!(menu.contains(&format!(
            "action=\"{PATH}#profile-{id}-rename\"><input type=\"hidden\" name=\"dialog\" value=\"profile-{id}-rename\">"
        )));
        assert_eq!(html.matches("data-dialog-auto-open").count(), 1);
        let dialog = html
            .split(&format!(
                "id=\"profile-{id}-rename\" aria-labelledby=\"profile-{id}-rename-title\" data-dialog-auto-open>"
            ))
            .nth(1)
            .unwrap()
            .split("</dialog>")
            .next()
            .unwrap();
        assert!(dialog.contains(&format!(
            "<h2 id=\"profile-{id}-rename-title\">Rename work</h2>"
        )));
        assert!(dialog.contains("role=\"alert\">Another profile already uses that name"));
        assert!(dialog.contains(&format!(
            "action=\"{PATH}_actions/profiles/rename?org=sample-org\""
        )));
        for hidden in [
            "name=\"_csrf\" value=\"synthetic-csrf\"".to_owned(),
            format!("name=\"profile_id\" value=\"{id}\""),
            "name=\"expected_revision\" value=\"9\"".to_owned(),
            "name=\"expected_name\" value=\"work\"".to_owned(),
        ] {
            assert!(dialog.contains(&hidden), "{hidden}");
        }
        // One Name field with Create profile's rules, prefilled and labelled.
        assert_eq!(dialog.matches("<input class=\"cw-input\"").count(), 1);
        assert_eq!(dialog.matches("<select").count(), 0);
        assert!(dialog.contains(&format!(
            "<label class=\"cw-label\" for=\"profile-{id}-name\">New name</label><input class=\"cw-input\" id=\"profile-{id}-name\" name=\"name\" autofocus pattern=\"[a-z0-9]([a-z0-9_.\\-]*[a-z0-9])?\" maxlength=\"128\" value=\"work\""
        )));
        assert!(dialog.contains(&format!(
            "<button class=\"cw-button\" type=\"submit\" form=\"profile-{id}-rename-form\">Save name</button>"
        )));
        assert!(dialog.contains(&format!(
            "<form class=\"cw-dialog-launcher\" method=\"get\" action=\"{PATH}\"><button class=\"cw-icon-button cw-dialog-close\" type=\"submit\" data-dialog-close aria-label=\"Close\""
        )));
        assert_eq!(
            rename_error_code(ErrorCode::AlreadyExists),
            "profile-rename-conflict"
        );
        assert_eq!(
            rename_error_code(ErrorCode::Aborted),
            "profile-rename-conflict"
        );
        assert_eq!(
            rename_error_code(ErrorCode::InvalidArgument),
            "profile-invalid"
        );
        assert_eq!(
            rename_error_code(ErrorCode::PermissionDenied),
            "request-failed"
        );
        assert_eq!(approved_message("profile-renamed"), "Profile renamed.");
    }

    #[test]
    fn validation_reopens_only_the_relevant_dialog_with_escaped_static_error() {
        let html = rendered_dialogs("add-openai-api-key", approved_error("credential-invalid"));
        assert_eq!(html.matches("data-dialog-auto-open").count(), 1);
        assert_eq!(html.matches("role=\"alert\"").count(), 1);
        assert!(html.contains(
            "id=\"add-openai-api-key\" aria-labelledby=\"add-openai-api-key-title\" data-dialog-auto-open"
        ));
        assert!(html.contains("The credential submission is invalid."));
        assert!(!html.contains("name=\"value\" value="));
        let html = rendered_dialogs(
            "profile-00000000-0000-4000-8000-000000000002-edit",
            "<unsafe>",
        );
        assert_eq!(html.matches("data-dialog-auto-open").count(), 1);
        assert!(!html.contains("<unsafe>"));
        assert!(html.contains("&lt;unsafe&gt;") || html.contains("&#60;unsafe&#62;"));
    }

    #[test]
    fn rejected_additions_keep_only_the_name_and_only_in_their_own_dialog() {
        let name = "Team \"plan\" <one>";
        let escaped = "value=\"Team &#34;plan&#34; &#60;one&#62;\"";
        let additions = [
            ("add-openai-api-key", "openai-api-key-name"),
            ("add-anthropic-api-key", "anthropic-api-key-name"),
            ("add-gemini-api-key", "gemini-api-key-name"),
            ("add-amp-api-key", "amp-api-key-name"),
            ("add-kimi-api-key", "kimi-api-key-name"),
            ("add-zai-api-key", "zai-api-key-name"),
            ("add-antigravity-sign-in", "add-antigravity-sign-in-name"),
            (
                "add-claude-subscription-token",
                "claude-subscription-token-name",
            ),
            ("generate-ssh", "ssh-generate-name"),
            ("import-ssh", "ssh-import-name"),
        ];
        for (dialog, input) in additions {
            let html = rendered_page(
                dialog,
                approved_error("credential-invalid"),
                dialog_data(),
                "",
                name,
            );
            assert_eq!(html.matches("data-dialog-auto-open").count(), 1);
            assert_eq!(html.matches(escaped).count(), 1, "{dialog}");
            assert!(html.contains(&format!(
                "id=\"{input}\" name=\"name\" autofocus maxlength=\"256\" placeholder=\"Up to 256 characters\" {escaped} autocomplete=\"off\" data-1p-ignore data-lpignore=\"true\" data-bwignore=\"true\" data-form-type=\"other\" required>"
            )));
            for (_, other) in additions.iter().filter(|(other, _)| *other != dialog) {
                assert!(html.contains(&format!(
                    "id=\"{other}\" name=\"name\" autofocus maxlength=\"256\" placeholder=\"Up to 256 characters\" value=\"\" autocomplete=\"off\" data-1p-ignore data-lpignore=\"true\" data-bwignore=\"true\" data-form-type=\"other\" required>"
                )));
            }
            // Keys, tokens, private keys and passphrases never carry a value.
            let secrets = html
                .split('<')
                .map(|tag| tag.split('>').next().unwrap())
                .filter(|tag| tag.contains("data-dialog-private"))
                .collect::<Vec<_>>();
            assert_eq!(secrets.len(), 11);
            for tag in secrets {
                assert!(!tag.contains(" value="), "{dialog}: {tag}");
            }
        }
        // A retained name never reaches another dialog, including a row's.
        let html = rendered_page("create-profile", "", dialog_data(), "", name);
        assert!(!html.contains(escaped));
        assert!(!html.contains("Team &#34;plan"));

        let message = approved_error("claude-token-invalid");
        assert_eq!(
            message,
            "That doesn't look like a Claude token. Run claude setup-token and paste the whole token."
        );
        let html = rendered_page(
            "add-claude-subscription-token",
            message,
            dialog_data(),
            "",
            name,
        );
        assert!(html.contains(
            "role=\"alert\">That doesn&#39;t look like a Claude token. Run claude setup-token and paste the whole token.</p>"
        ));
    }

    #[test]
    fn dialog_error_redirect_carries_only_static_error_and_context() {
        let response = page_error_redirect(
            "credential-invalid",
            "add-openai-api-key",
            &QueryParameters {
                org: "sample-org".into(),
                ..Default::default()
            },
            &HeaderMap::new(),
        );
        assert_eq!(
            response.headers()[header::LOCATION],
            "/settings/credentials/?error=credential-invalid&dialog=add-openai-api-key"
        );
        let response = credential_mutation_error(
            &connectrpc::ConnectError::new(ErrorCode::Unavailable, "synthetic"),
            false,
            "add-openai-api-key",
            &QueryParameters::default(),
            &HeaderMap::new(),
        );
        assert_eq!(
            response.headers()[header::LOCATION],
            "/settings/credentials/?error=credential-uncertain&dialog=add-openai-api-key"
        );
    }

    #[test]
    fn profile_names_match_the_shared_identifier_contract() {
        for name in [
            "a",
            "1",
            "github-repository-browser",
            "work_1.v2",
            &"a".repeat(128),
        ] {
            assert!(valid_name(name), "valid profile name: {name}");
        }
        for name in [
            "",
            "GitHub repository browser",
            "Work",
            "work profile",
            "-work",
            "work.",
            "wörk",
            &"a".repeat(129),
        ] {
            assert!(!valid_name(name), "invalid profile name: {name}");
        }
        assert!(valid_credential_name("Work API"));
    }

    #[test]
    fn github_browser_authorization_is_an_app_redirect_not_device_enrollment() {
        let submission: GitHubAppAuthorizationSubmission =
            serde_json::from_value(serde_json::json!({"_csrf": "synthetic-csrf"})).unwrap();
        assert!(submission.credential_id.is_empty());
        assert!(submission.expected_revocation_generation.is_none());
        assert!(web_device_oauth_provider("codex").is_some());
        assert!(web_device_oauth_provider("github").is_none());
        assert!(valid_oauth_name("Codex work"));
        assert!(!valid_oauth_name(""));

        let installation = github_app_installation_url("codewire");
        let url = Url::parse(&installation).unwrap();
        assert_eq!(
            url.as_str(),
            "https://github.com/apps/codewire/installations/new"
        );
        assert!(!installation.contains("device"));
        assert!(!installation.contains("redirect_uri"));
        assert!(github_app_installation_url("").is_empty());
        for origin in [
            "http://127.0.0.1:5173",
            "http://127.0.0.1:8090",
            "https://codewire-dev.sh",
        ] {
            let authorization = Url::parse(&github_app_authorization_url(
                "Iv1.syntheticclient",
                origin,
                "opaque-state",
            ))
            .unwrap();
            assert_eq!(
                authorization.origin().ascii_serialization(),
                "https://github.com"
            );
            assert_eq!(authorization.path(), "/login/oauth/authorize");
            let parameters: std::collections::BTreeMap<_, _> =
                authorization.query_pairs().collect();
            assert_eq!(parameters.len(), 3);
            assert_eq!(parameters["client_id"], "Iv1.syntheticclient");
            assert_eq!(parameters["state"], "opaque-state");
            assert_eq!(
                parameters["redirect_uri"],
                format!("{origin}/api/v1/github/oauth/callback")
            );
            assert!(!authorization.as_str().contains("device"));
        }
        assert!(valid_github_app_callback_code("a-b_c.d~9"));
        assert!(!valid_github_app_callback_code("invalid?code"));
    }

    #[test]
    fn github_callback_response_drops_authorization_code_referrers_and_cache_entries() {
        let response = github_app_callback_response(
            Response::new(Body::empty()),
            "codewire_github_app_authorization=deleted".into(),
        );
        assert_eq!(
            response.headers()[header::REFERRER_POLICY],
            HeaderValue::from_static("no-referrer")
        );
        assert_eq!(
            response.headers()[header::CACHE_CONTROL],
            HeaderValue::from_static("no-store, max-age=0")
        );
    }

    #[test]
    fn github_callback_errors_separate_a_cancellation_from_a_setup_problem() {
        assert_eq!(
            github_callback_error("access_denied"),
            "github-app-cancelled"
        );
        for error in ["redirect_uri_mismatch", "application_suspended", "<script>"] {
            assert_eq!(github_callback_error(error), "github-app-rejected");
        }
        let message = approved_error("github-app-rejected");
        assert!(message.contains("no credential was changed") && !message.contains("redirect"));
    }

    #[test]
    fn github_callback_query_rejects_duplicate_security_fields() {
        for query in [
            "code=first&code=second&state=state",
            "code=code&state=first&state=second",
            "code=code&state=state&error=first&error=second",
        ] {
            let uri = format!("{GITHUB_APP_CALLBACK_PATH}?{query}")
                .parse()
                .unwrap();
            assert!(Query::<GitHubAppCallbackQuery>::try_from_uri(&uri).is_err());
        }
        let uri = format!("{GITHUB_APP_CALLBACK_PATH}?code=code&state=state")
            .parse()
            .unwrap();
        assert!(Query::<GitHubAppCallbackQuery>::try_from_uri(&uri).is_ok());
    }

    #[test]
    fn enrollment_errors_explain_recovery_and_uncertain_publication_separately() {
        use credentials_connect::{
            OAuthEnrollmentEvent as Event, OAuthEnrollmentFailure as Failure,
        };
        let duplicate = render_enrollment_event(
            Event::Failed {
                reason: Failure::AlreadyExists,
                uncertain: false,
            },
            "/settings/credentials/",
        );
        assert!(duplicate.contains("No credential was overwritten"));
        assert!(!duplicate.contains("may already be saved"));
        let uncertain = render_enrollment_event(
            Event::Failed {
                reason: Failure::Unavailable,
                uncertain: true,
            },
            "/settings/credentials/",
        );
        assert!(uncertain.contains("busy or unavailable"));
        assert!(uncertain.contains("may already be saved"));
        let unsupported = render_enrollment_event(
            Event::Failed {
                reason: Failure::Unsupported,
                uncertain: false,
            },
            "/settings/credentials/",
        );
        assert!(unsupported.contains("could not verify the provider's response"));
    }

    #[test]
    fn enrollment_events_carry_only_the_challenge_and_outcome() {
        use credentials_connect::{
            OAuthEnrollmentEvent as Event, OAuthEnrollmentFailure as Failure,
        };
        let frame = |event| {
            enrollment_event_frame(event, "/settings/credentials/?message=credential-connected")
        };
        let challenge = frame(Event::Challenge {
            provider: "OpenAI Codex",
            verification_url: "https://auth.openai.com/codex/device".into(),
            user_code: "ABCD-1234".into(),
            expires_utc: "2026-09-29 14:01 UTC".into(),
        });
        assert!(challenge.starts_with("event: challenge\ndata: {"));
        assert!(challenge.ends_with("}\n\n"));
        let data: serde_json::Value = serde_json::from_str(
            challenge
                .lines()
                .nth(1)
                .unwrap()
                .strip_prefix("data: ")
                .unwrap(),
        )
        .unwrap();
        assert_eq!(data["userCode"], "ABCD-1234");
        assert_eq!(
            data["verificationUrl"],
            "https://auth.openai.com/codex/device"
        );
        assert_eq!(
            frame(Event::Committed),
            "event: connected\ndata: {\"location\":\"/settings/credentials/?message=credential-connected\"}\n\n"
        );
        let failed = frame(Event::Failed {
            reason: Failure::Expired,
            uncertain: true,
        });
        assert!(failed.starts_with("event: failed\n"));
        assert!(failed.contains("\"uncertain\":true"));
        assert!(failed.contains("expired before it was approved"));
        let mut headers = HeaderMap::new();
        assert!(!wants_enrollment_events(&headers));
        headers.insert(header::ACCEPT, "text/event-stream".parse().unwrap());
        assert!(wants_enrollment_events(&headers));
        assert_eq!(
            approved_message("credential-connected"),
            "Credential connected."
        );
    }

    #[test]
    fn redirects_preserve_only_static_messages() {
        assert_eq!(approved_message("profile-created"), "Profile created.");
        assert!(approved_message("attacker text").is_empty());
        assert!(approved_error("attacker text").is_empty());
        assert_eq!(
            mutation_error_code(ErrorCode::InvalidArgument, false),
            "profile-invalid"
        );
        assert!(approved_error("profile-invalid").contains("selected credentials"));
        assert_eq!(
            mutation_error_code(ErrorCode::FailedPrecondition, false),
            "request-failed"
        );
        assert_eq!(
            mutation_error_code(ErrorCode::FailedPrecondition, true),
            "profile-in-use"
        );
        assert_eq!(
            approved_error("credential-uncertain"),
            "The credential operation may have completed. Reload and inspect it before retrying."
        );
        assert_eq!(
            approved_error("github-app-already-connected"),
            "This GitHub account is already connected. Use its Reconnect action to update repository access."
        );
    }

    #[test]
    fn expiry_is_explicit_utc_and_html_fragments_escape_values() {
        assert!(parse_expiration_utc("").unwrap().is_none());
        assert!(parse_expiration_utc("not-a-date").is_err());
        assert!(parse_expiration_utc("2000-01-01T00:00").is_err());
        assert!(parse_expiration_utc("2100-01-01T00:00").unwrap().is_some());
        assert_eq!(escape_html("<&\"'>"), "&lt;&amp;&quot;&#39;&gt;");
        let fragment = render_enrollment_event(
            credentials_connect::OAuthEnrollmentEvent::Challenge {
                provider: "Provider",
                verification_url: "https://example.test/?x=<unsafe>".into(),
                user_code: "<unsafe>".into(),
                expires_utc: "2100-01-01 00:00 UTC".into(),
            },
            "/settings/credentials/",
        );
        assert!(!fragment.contains("<unsafe>"));
        assert!(fragment.contains("&lt;unsafe&gt;"));
    }

    #[tokio::test]
    async fn draft_navigation_is_independent_of_existing_query_authority() {
        use axum::http::Request;
        const DRAFT: &str = "00000000-0000-4000-8000-000000000003";
        for (raw, exact) in [
            (format!("creation_draft={DRAFT}"), true),
            (format!("%63reation_draft={DRAFT}"), true),
            (
                format!("creation_draft={DRAFT}&creation_draft={DRAFT}"),
                false,
            ),
            (
                format!("creation_draft={DRAFT}&%63reation_draft={DRAFT}"),
                false,
            ),
            ("creation_draft=https%3A%2F%2Fforeign.invalid".into(), false),
            (
                "creation_draft=00000000-0000-0000-0000-000000000000".into(),
                false,
            ),
            (
                format!("creation_draft={DRAFT}&value={}", "x".repeat(1024)),
                false,
            ),
            (String::new(), false),
        ] {
            let request = Request::builder()
                .uri(format!(
                    "{PATH}?org=synthetic&{raw}&message=profile-created&dialog=create-profile"
                ))
                .body(())
                .unwrap();
            let (mut parts, _) = request.into_parts();
            let CredentialQuery(context) = CredentialQuery::from_request_parts(&mut parts, &())
                .await
                .unwrap();
            assert_eq!(context.org, "synthetic");
            assert_eq!(context.message, "profile-created");
            assert_eq!(context.dialog, "create-profile");
            assert_eq!(matches!(context.draft, DraftReturn::Exact(_)), exact);
            let target =
                page_feedback_target(&context, "error", "credential-invalid", "add-api-key");
            assert_eq!(target.contains("creation_draft="), exact);
            assert_eq!(target.matches('?').count(), 1);
            assert!(!target.contains("foreign.invalid") && !target.contains("value="));
        }
        // Keep the ordinary query extractor's duplicate-organization
        // rejection; only draft navigation parsing changes here.
        for raw in ["org=one&org=two", "org=one&org=two&creation_draft=bad"] {
            let request = Request::builder()
                .uri(format!("{PATH}?{raw}"))
                .body(())
                .unwrap();
            let (mut original, _) = request.into_parts();
            let mut current = original.clone();
            assert!(
                Query::<QueryParameters>::from_request_parts(&mut original, &())
                    .await
                    .is_err()
            );
            assert!(
                CredentialQuery::from_request_parts(&mut current, &())
                    .await
                    .is_err()
            );
        }
    }

    #[tokio::test]
    async fn enrollment_completion_and_failure_keep_only_closed_draft_navigation() {
        const DRAFT: &str = "00000000-0000-4000-8000-000000000003";
        let context = QueryParameters {
            org: "synthetic".into(),
            draft: DraftReturn::Exact(DRAFT.into()),
            ..Default::default()
        };
        let (sender, receiver) = tokio::sync::mpsc::channel(2);
        drop(sender);
        let response = enrollment_response(receiver, &context);
        assert_eq!(response.headers()[header::REFERRER_POLICY], "no-referrer");
        for event in [
            credentials_connect::OAuthEnrollmentEvent::Committed,
            credentials_connect::OAuthEnrollmentEvent::Failed {
                reason: credentials_connect::OAuthEnrollmentFailure::Cancelled,
                uncertain: false,
            },
        ] {
            let html = render_enrollment_event(event, &escape_html(&page_path(&context)));
            assert!(html.contains(&format!(
                "href=\"/settings/credentials/?creation_draft={DRAFT}\""
            )));
            assert!(!html.contains("synthetic-session"));
        }
    }

    #[tokio::test]
    async fn dropping_enrollment_response_closes_the_owned_event_stream() {
        let (sender, receiver) = tokio::sync::mpsc::channel(2);
        let response = enrollment_response(receiver, &QueryParameters::default());
        assert_eq!(
            response.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store, no-cache, must-revalidate"
        );
        assert_eq!(response.headers().get("x-accel-buffering").unwrap(), "no");
        drop(response);
        tokio::time::timeout(std::time::Duration::from_secs(1), sender.closed())
            .await
            .expect("response-body drop closes enrollment receiver");
    }

    /// Where a Sandbox or Create link lands (#4905): its href parses back to
    /// the dialog it names, the page approves that dialog for the viewer's
    /// current credentials, and that one dialog renders open on arrival.
    async fn arrival(
        href: &str,
        data: &credentials_connect::CredentialSettingsData,
    ) -> (QueryParameters, String) {
        use axum::http::Request;
        let (path, fragment) = href.split_once('#').unwrap_or((href, ""));
        let (mut parts, _) = Request::builder().uri(path).body(()).unwrap().into_parts();
        let CredentialQuery(context) = CredentialQuery::from_request_parts(&mut parts, &())
            .await
            .unwrap();
        assert_eq!(fragment, context.dialog, "{href}");
        let approved = approved_dialog(&context.dialog, data);
        (context, approved)
    }

    fn open_dialogs(html: &str) -> Vec<&str> {
        html.split("<dialog ")
            .skip(1)
            .filter_map(|tag| tag.split('>').next())
            .filter(|tag| tag.contains("data-dialog-auto-open"))
            .filter_map(|tag| tag.split("id=\"").nth(1)?.split('"').next())
            .collect()
    }

    #[tokio::test]
    async fn create_and_attention_links_arrive_on_the_dialog_they_name() {
        use codewire_proto::codewire::v1::{
            AccessProfile, AccessProfileEntry, Credential, CredentialAuthenticationKind,
            CredentialStatus, SshPublicKey,
        };
        const DRAFT: &str = "00000000-0000-4000-8000-000000000003";
        let id = |n: u8| format!("00000000-0000-4000-8000-0000000000{n:02}");
        let credential = |n: u8, provider: &str, kind, status: CredentialStatus| Credential {
            id: id(n),
            name: format!("credential-{n}"),
            provider: provider.into(),
            authentication_kind: kind,
            status: status.into(),
            revocation_generation: 1,
            ..Default::default()
        };
        let codex = credential(
            11,
            "openai",
            CredentialAuthenticationKind::Oauth.into(),
            CredentialStatus::RefreshFailed,
        );
        let openai = credential(
            12,
            "openai",
            CredentialAuthenticationKind::ApiKey.into(),
            CredentialStatus::Revoked,
        );
        let anthropic = credential(
            13,
            "anthropic",
            CredentialAuthenticationKind::ApiKey.into(),
            CredentialStatus::Expired,
        );
        let mut ssh = credential(
            14,
            "ssh",
            CredentialAuthenticationKind::SshKey.into(),
            CredentialStatus::Revoked,
        );
        ssh.ssh_public_key = Some(SshPublicKey {
            openssh: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFixtureKey".into(),
            fingerprint: "SHA256:fixture".into(),
            ..Default::default()
        })
        .into();
        let claude_token = credential(
            15,
            "anthropic",
            CredentialAuthenticationKind::Oauth.into(),
            CredentialStatus::Expired,
        );
        let claude_sign_in = credential(
            16,
            "anthropic",
            CredentialAuthenticationKind::ClaudeSignIn.into(),
            CredentialStatus::RefreshFailed,
        );
        let mut github = credential(
            17,
            "github",
            CredentialAuthenticationKind::Oauth.into(),
            CredentialStatus::RefreshFailed,
        );
        github.account_hint = Some("synthetic-user".into());
        let profile = |n: u8, entries: &[(&str, u8)]| AccessProfile {
            id: id(n),
            name: format!("profile-{n}"),
            revision: 3,
            entries: entries
                .iter()
                .map(|(slot, credential)| AccessProfileEntry {
                    capability_slot: (*slot).into(),
                    credential_id: id(*credential),
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        };
        let credentials = vec![
            codex,
            openai,
            anthropic,
            ssh,
            claude_token,
            claude_sign_in,
            github,
        ];
        let profiles = vec![
            profile(
                21,
                &[
                    ("codex", 11),
                    ("openai", 12),
                    ("anthropic", 13),
                    ("ssh", 14),
                ],
            ),
            profile(22, &[("anthropic", 15)]),
            profile(23, &[("anthropic", 16)]),
        ];
        let data = || {
            credentials_connect::build_settings_data(credentials.clone(), profiles.clone()).unwrap()
        };
        let notices = data()
            .profiles
            .iter()
            .flat_map(|profile| profile.attention.iter())
            .map(|attention| (attention.notice, attention.dialog.clone(), attention.href()))
            .collect::<std::collections::BTreeSet<_>>();
        let list = "/settings/credentials/".to_owned();
        let row = |n: u8, action: &str| format!("credential-{}-{action}", id(n));
        let linked = |n: u8, action: &str| {
            let dialog = row(n, action);
            (dialog.clone(), format!("{list}?dialog={dialog}#{dialog}"))
        };
        let expected = [
            ("Anthropic API key needs replacing", linked(13, "rotate")),
            (
                "Claude sign-in needs Reconnect",
                (String::new(), list.clone()),
            ),
            ("Claude (token) needs replacing", linked(15, "replace")),
            ("Codex needs Reconnect", linked(11, "reconnect")),
            ("GitHub needs Reconnect", linked(17, "reconnect")),
            ("OpenAI API key needs replacing", linked(12, "rotate")),
            ("SSH key needs replacing", (String::new(), list.clone())),
        ]
        .into_iter()
        .map(|(notice, (dialog, href))| (notice, dialog, href))
        .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(notices, expected);

        let create = |dialog: &str| {
            crate::view::credential_settings_href(&format!("creation_draft={DRAFT}"), dialog)
        };
        let links = notices
            .iter()
            .map(|(_, dialog, href)| (dialog.clone(), href.clone()))
            .chain([
                ("connect-github".to_owned(), create("connect-github")),
                (row(17, "reconnect"), create(&row(17, "reconnect"))),
                (String::new(), create("")),
            ]);
        for (dialog, href) in links {
            let (context, approved) = arrival(&href, &data()).await;
            assert_eq!(approved, dialog, "{href}");
            if href.contains("creation_draft=") {
                assert!(matches!(context.draft, DraftReturn::Exact(ref draft) if draft == DRAFT));
            }
            let html = rendered_dialogs_with_data(&dialog, "", data());
            let open = open_dialogs(&html);
            if dialog.is_empty() {
                assert!(open.is_empty(), "{href}: {open:?}");
            } else {
                assert_eq!(open, [dialog.as_str()], "{href}");
            }
        }
    }
}
