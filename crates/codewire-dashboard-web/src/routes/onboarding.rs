//! First-run 5-step onboarding overlay (#6659, #6739, #6823):
//! 1. Name organization (`/onboarding/workspace`) — pre-2FA admitted
//! 2. Choose a plan (`/{slug}/onboarding/plan`) — pre-2FA admitted; `?flow=org` (or
//!    already-onboarded users) finishes directly on `/{slug}/`
//! 3. Secure account / 2FA (`/{slug}/onboarding/2fa`) — directly viewable; Step 2 skips past it when 2FA is already enabled
//! 4. Connect GitHub, Git, and SSH (`/{slug}/onboarding/code`)
//! 5. Bring your AI subscription (`/{slug}/onboarding/ai`) -> marks `onboarding_completed_at`
//!
//! Also serves `POST /onboarding/_actions/dismiss` for the upper-right X close button on every step.

use axum::{
    Form, Json,
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};

mod activation;
pub(crate) mod credentials;

pub(super) use activation::{
    ONBOARDING_WELCOME_PATH, cli_page, cli_status, skip_plan_action, waiting_page, welcome_page,
};
use codewire_proto::codewire::v1::{Credential, CredentialAuthenticationKind, CredentialStatus};
use connectrpc::ErrorCode;
use serde::{Deserialize, Serialize};

use crate::{
    auth::{IdentityUser, authenticated_identity, enforce_two_factor},
    billing_connect,
    connect::{create_organization as create_organization_rpc, organizations},
    credentials_connect,
    error::WebError,
    raw_auth::{post_json, post_json_with_origin},
    response::{
        error_page, login_redirect, redirect, render_billing_page, render_page, render_template,
        safe_auth_continuation, two_factor_redirect,
    },
    routes::{ONBOARDING_WORKSPACE_PATH, authentication::totp_qr_svg},
    security::{
        GitHubAppAuthorizationAttempt, GitHubAppNavigation, canonical_cookie, csrf_cookie,
        github_app_authorization_cookie, github_app_install_cookie, new_csrf_token,
        onboarding_github_return_cookie, page_csrf_token, request_has_same_origin,
        valid_csrf_token, with_csrf_cookie, with_response_cookie,
    },
    state::AppState,
    templates::{
        OnboardingChrome, OnboardingPlanTemplate, OnboardingTwoFactorTemplate,
        OnboardingWorkspaceTemplate,
    },
    view::{
        OrganizationFormSubmission, OrganizationFormView, OrganizationRow,
        apply_organization_error, valid_organization_slug, validate_organization_form,
    },
};

#[derive(Debug, Default, Deserialize)]
pub(super) struct PlanQuery {
    #[serde(default)]
    canceled: String,
    #[serde(default)]
    error: String,
    #[serde(default)]
    flow: String,
    #[serde(default)]
    plan: String,
    #[serde(default)]
    return_to: String,
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct PlanReturnQuery {
    #[serde(default)]
    session_id: String,
    #[serde(default)]
    flow: String,
    #[serde(default)]
    return_to: String,
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct TwoFactorQuery {
    #[serde(default)]
    return_to: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct DismissSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    #[serde(default)]
    org: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct ChoosePlanSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    plan: String,
    #[serde(default)]
    flow: String,
    #[serde(default)]
    return_to: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct PaygCardBeginSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    #[serde(default)]
    top_up: Option<String>,
    #[serde(default)]
    top_up_amount: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct PaygCardFinishSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    setup_intent: String,
    #[serde(default)]
    plan: String,
    #[serde(default)]
    return_to: String,
}

/// Validates an optional `return_to` path for plan selection against a closed
/// same-organization Create Sandbox allowlist (#7762):
/// - `/{slug}/new/`
/// - `/{slug}/new/?snapshot={valid_id}`
/// - `/{slug}/new/?creation_draft={canonical_uuid}`
pub(crate) fn safe_plan_return_to(slug: &str, raw: &str) -> Option<String> {
    if !valid_organization_slug(slug) {
        return None;
    }
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('\\')
        || trimmed.contains('#')
        || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return None;
    }
    let prefix = format!("/{slug}/new/");
    let rest = trimmed.strip_prefix(&prefix)?;
    if rest.is_empty() {
        return Some(prefix);
    }
    let query = rest.strip_prefix('?')?;
    if query.is_empty() || query.contains('&') || query.contains('?') {
        return None;
    }
    let (key, value) = query.split_once('=')?;
    match key {
        "snapshot" => {
            if !value.is_empty()
                && value.len() <= 128
                && value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                Some(format!("{prefix}?snapshot={value}"))
            } else {
                None
            }
        }
        "creation_draft" => {
            let parsed = uuid::Uuid::parse_str(value).ok()?;
            let canonical = parsed.hyphenated().to_string();
            if canonical == value && !parsed.is_nil() {
                Some(format!("{prefix}?creation_draft={canonical}"))
            } else {
                None
            }
        }
        _ => None,
    }
}

fn plan_return_error_url(
    slug: &str,
    return_to: Option<&str>,
    query_part: &str,
    org_only: bool,
) -> String {
    if let Some(target) = return_to {
        let sep = if target.contains('?') { '&' } else { '?' };
        return format!("{target}{sep}{query_part}");
    }
    plan_error_url(slug, query_part, org_only)
}

#[derive(Debug, Default, Serialize)]
struct CardSetupAnswer {
    #[serde(skip_serializing_if = "String::is_empty")]
    client_secret: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    location: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    error: String,
}

#[derive(Serialize)]
struct EmptyRequest {}

#[derive(Deserialize)]
struct TwoFactorEnableResponse {
    #[serde(rename = "totpUri")]
    totp_uri: String,
    secret: String,
}

#[derive(Deserialize)]
struct CompleteOnboardingResponse {
    #[allow(dead_code)]
    #[serde(default)]
    completed: bool,
}

fn valid_form(state: &AppState, headers: &HeaderMap, csrf: &str) -> bool {
    request_has_same_origin(headers, &state.public_origin) && valid_csrf_token(headers, csrf)
}

fn private_card_json(status: StatusCode, answer: CardSetupAnswer) -> Response {
    let mut response = (status, Json(answer)).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
        .headers_mut()
        .insert(header::VARY, HeaderValue::from_static("Cookie"));
    response
}

fn private_card_error(status: StatusCode, message: &str) -> Response {
    private_card_json(
        status,
        CardSetupAnswer {
            error: message.to_owned(),
            ..Default::default()
        },
    )
}

#[allow(clippy::result_large_err)]
async fn resolve_org_json(
    state: &AppState,
    headers: &HeaderMap,
    slug: &str,
) -> Result<(IdentityUser, OrganizationRow, axum::http::HeaderValue), Response> {
    let cookie = canonical_cookie(headers).map_err(|()| {
        private_card_error(
            StatusCode::UNAUTHORIZED,
            "Sign in again to continue card verification.",
        )
    })?;
    let identity = authenticated_identity(state, headers)
        .await
        .map_err(|error| match error {
            WebError::Unauthorized => private_card_error(
                StatusCode::UNAUTHORIZED,
                "Sign in again to continue card verification.",
            ),
            _ => private_card_error(
                StatusCode::BAD_GATEWAY,
                "Could not verify your session right now.",
            ),
        })?;
    let orgs = organizations(state, cookie.clone())
        .await
        .map_err(|error| match error {
            WebError::Unauthorized => private_card_error(
                StatusCode::UNAUTHORIZED,
                "Sign in again to continue card verification.",
            ),
            _ => private_card_error(
                StatusCode::BAD_GATEWAY,
                "Could not load your organization right now.",
            ),
        })?;
    let Some(org) = orgs.into_iter().find(|org| org.slug == slug) else {
        return Err(private_card_error(
            StatusCode::NOT_FOUND,
            "Organization not found.",
        ));
    };
    Ok((identity, org, cookie))
}

fn chrome(
    step: u8,
    identity: &IdentityUser,
    org_slug: &str,
    csrf_token: String,
    step_done: [bool; 6],
    org_only: bool,
    headers: &HeaderMap,
) -> OnboardingChrome {
    OnboardingChrome {
        step,
        email: identity.email().to_owned(),
        org_slug: org_slug.to_owned(),
        csrf_token,
        step_done,
        org_only,
        i18n: crate::i18n::I18n::new(
            identity
                .preferred_locale()
                .unwrap_or_else(|| crate::i18n::Locale::from_headers(headers)),
        ),
    }
}

#[derive(Debug, Default, Clone, Copy)]
struct CredentialFlags {
    github: bool,
    ssh: bool,
    claude: bool,
    codex: bool,
    antigravity: bool,
    api_key: bool,
}

impl CredentialFlags {
    fn from_credentials(credentials: &[Credential]) -> Self {
        let mut flags = Self::default();
        for c in credentials.iter().filter(|c| is_active_credential(c)) {
            if c.provider.eq_ignore_ascii_case("github") {
                flags.github = true;
            }
            if c.authentication_kind == CredentialAuthenticationKind::SshKey {
                flags.ssh = true;
            }
            if c.authentication_kind == CredentialAuthenticationKind::ClaudeSignIn
                || (c.authentication_kind == CredentialAuthenticationKind::Oauth
                    && (c.provider.eq_ignore_ascii_case("claude")
                        || c.provider.eq_ignore_ascii_case("anthropic")))
            {
                flags.claude = true;
            }
            if c.authentication_kind == CredentialAuthenticationKind::Oauth
                && (c.provider.eq_ignore_ascii_case("codex")
                    || c.provider.eq_ignore_ascii_case("openai"))
            {
                flags.codex = true;
            }
            if c.authentication_kind == CredentialAuthenticationKind::Oauth
                && (c.provider.eq_ignore_ascii_case("antigravity")
                    || c.provider.eq_ignore_ascii_case("google"))
            {
                flags.antigravity = true;
            }
            if c.authentication_kind == CredentialAuthenticationKind::ApiKey {
                flags.api_key = true;
            }
        }
        flags
    }

    fn code_done(self) -> bool {
        self.github || self.ssh
    }

    fn ai_done(self) -> bool {
        self.claude || self.codex || self.antigravity || self.api_key
    }
}

/// Live completion state of all 5 onboarding steps derived from authoritative
/// server state (organizations, billing plan, 2FA, GitHub/SSH credentials, AI
/// credentials).
#[derive(Debug, Clone)]
pub(super) struct OnboardingProgress {
    pub(super) org_slug: String,
    pub(super) has_org: bool,
    pub(super) plan_done: bool,
    pub(super) two_factor_done: bool,
    pub(super) code_done: bool,
    pub(super) ai_done: bool,
    pub(super) waiting_activation: bool,
}

impl OnboardingProgress {
    /// Returns the URL of the first genuinely incomplete step, or `None` when
    /// every step is already complete.
    pub(super) fn first_incomplete_path(&self) -> Option<String> {
        if !self.has_org {
            return Some(if self.waiting_activation {
                ONBOARDING_WELCOME_PATH.to_owned()
            } else {
                ONBOARDING_WORKSPACE_PATH.to_owned()
            });
        }
        if !self.plan_done {
            return Some(format!("/{}/onboarding/plan", self.org_slug));
        }
        if !self.two_factor_done {
            return Some(format!("/{}/onboarding/2fa", self.org_slug));
        }
        if !self.code_done {
            return Some(format!("/{}/onboarding/code", self.org_slug));
        }
        if !self.ai_done {
            return Some(format!("/{}/onboarding/ai", self.org_slug));
        }
        None
    }
}

pub(super) async fn resolve_onboarding_progress(
    state: &AppState,
    identity: &IdentityUser,
    headers: &HeaderMap,
    cookie: axum::http::HeaderValue,
    orgs: &[OrganizationRow],
    preferred_slug: Option<&str>,
) -> OnboardingProgress {
    let org = preferred_slug
        .filter(|slug| !slug.is_empty() && valid_organization_slug(slug))
        .and_then(|slug| orgs.iter().find(|org| org.slug == slug))
        .or_else(|| orgs.iter().find(|org| valid_organization_slug(&org.slug)));
    let Some(org) = org else {
        return OnboardingProgress {
            org_slug: String::new(),
            has_org: false,
            plan_done: false,
            two_factor_done: identity.two_factor_enabled(),
            code_done: false,
            ai_done: false,
            waiting_activation: !identity.cloud_activated(),
        };
    };
    let can_list_credentials = enforce_two_factor(identity).is_ok();
    let (billing_plan_done, credentials) = if can_list_credentials {
        let (plan, creds) = tokio::join!(
            billing_connect::organization_onboarding_plan_done(state, cookie.clone(), &org.id),
            credentials_connect::list_credentials(state, cookie),
        );
        (plan.unwrap_or(false), creds.unwrap_or_default())
    } else {
        let plan = billing_connect::organization_onboarding_plan_done(state, cookie, &org.id)
            .await
            .unwrap_or(false);
        (plan, Vec::new())
    };
    let plan_done =
        billing_plan_done || crate::security::onboarding_plan_skipped_for_org(headers, &org.slug);
    let flags = CredentialFlags::from_credentials(&credentials);
    OnboardingProgress {
        org_slug: org.slug.clone(),
        has_org: true,
        plan_done,
        two_factor_done: identity.two_factor_enabled(),
        code_done: flags.code_done(),
        ai_done: flags.ai_done(),
        waiting_activation: !identity.cloud_activated() || org.cloud_activation_pending,
    }
}

pub(super) async fn mark_onboarding_completed_best_effort(
    state: &AppState,
    cookie: axum::http::HeaderValue,
) {
    if let Err(()) = post_json_with_origin::<_, CompleteOnboardingResponse>(
        state,
        "/api/auth/complete-onboarding",
        cookie,
        &EmptyRequest {},
    )
    .await
    {
        tracing::warn!("best-effort onboarding completion update failed");
    }
}

/// Deterministic onboarding entry (`GET /onboarding` and `GET /onboarding/`):
/// routes the signed-in user directly to their first genuinely incomplete step
/// (org -> plan -> 2FA -> GitHub/Git/SSH -> AI), or marks complete and lands on
/// `/{slug}/` when all steps are already satisfied (#6823).
pub(super) async fn entry_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let Ok(cookie) = canonical_cookie(&headers) else {
        return login_redirect("/onboarding", &headers);
    };
    let identity = match authenticated_identity(&state, &headers).await {
        Ok(identity) => identity,
        Err(WebError::Unauthorized) => return login_redirect("/onboarding", &headers),
        Err(error) => return error_page(error),
    };
    let orgs = match organizations(&state, cookie.clone()).await {
        Ok(orgs) => orgs,
        Err(WebError::Unauthorized) => return login_redirect("/onboarding", &headers),
        Err(error) => return error_page(error),
    };
    let progress =
        resolve_onboarding_progress(&state, &identity, &headers, cookie.clone(), &orgs, None).await;
    if let Some(next) = progress.first_incomplete_path() {
        return redirect(next, &headers);
    }
    if !identity.onboarding_completed() {
        mark_onboarding_completed_best_effort(&state, cookie).await;
    }
    redirect(format!("/{}/", progress.org_slug), &headers)
}

fn is_org_only_flow(identity: &IdentityUser, flow: &str) -> bool {
    flow == "org" || identity.onboarding_completed()
}

fn plan_error_url(org_slug: &str, param: &str, org_only: bool) -> String {
    if org_only {
        format!("/{org_slug}/onboarding/plan?{param}&flow=org")
    } else {
        format!("/{org_slug}/onboarding/plan?{param}")
    }
}

/// Resolves an authenticated user + organization by slug. Steps 1 and 2 admit
/// pre-2FA sessions (`require_2fa = false`); steps 4 and 5 enforce 2FA.
#[allow(clippy::result_large_err)]
async fn resolve_org(
    state: &AppState,
    headers: &HeaderMap,
    slug: &str,
    continuation: &str,
    require_2fa: bool,
) -> Result<(IdentityUser, OrganizationRow, axum::http::HeaderValue), Response> {
    let cookie = canonical_cookie(headers).map_err(|()| login_redirect(continuation, headers))?;
    let identity = authenticated_identity(state, headers)
        .await
        .map_err(|error| match error {
            WebError::Unauthorized => login_redirect(continuation, headers),
            other => error_page(other),
        })?;
    if require_2fa && let Err(WebError::TwoFactorRequired) = enforce_two_factor(&identity) {
        return Err(two_factor_redirect(continuation, headers));
    }
    let orgs = organizations(state, cookie.clone())
        .await
        .map_err(|error| match error {
            WebError::Unauthorized => login_redirect(continuation, headers),
            other => error_page(other),
        })?;
    let Some(org) = orgs.into_iter().find(|org| org.slug == slug) else {
        return Err(redirect(ONBOARDING_WORKSPACE_PATH.to_owned(), headers));
    };
    Ok((identity, org, cookie))
}

/// Formats a raw Base32 TOTP secret in 4-character groups (`JBSW Y3DP EHPK 3PXP`)
/// and a masked preview (`JBSW •••• •••• 3PXP`) for Step 3 (#6659).
pub(super) fn format_totp_secret(secret: &str) -> (String, String) {
    let clean: String = secret
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_uppercase();
    let chars: Vec<char> = clean.chars().collect();
    let grouped = chars
        .chunks(4)
        .map(|chunk| chunk.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join(" ");
    let masked = if chars.len() <= 8 {
        grouped.clone()
    } else {
        let prefix: String = chars[..4].iter().collect();
        let suffix: String = chars[chars.len() - 4..].iter().collect();
        format!("{prefix} •••• •••• {suffix}")
    };
    (grouped, masked)
}

async fn next_after_plan_live(
    state: &AppState,
    identity: &IdentityUser,
    cookie: axum::http::HeaderValue,
    org_slug: &str,
    org_only: bool,
) -> String {
    if org_only {
        return format!("/{org_slug}/");
    }
    if !identity.two_factor_enabled() {
        return format!("/{org_slug}/onboarding/2fa");
    }
    let credentials = credentials_connect::list_credentials(state, cookie.clone())
        .await
        .unwrap_or_default();
    let flags = CredentialFlags::from_credentials(&credentials);
    if !flags.code_done() {
        format!("/{org_slug}/onboarding/code")
    } else if !flags.ai_done() {
        format!("/{org_slug}/onboarding/ai")
    } else {
        if !identity.onboarding_completed() {
            mark_onboarding_completed_best_effort(state, cookie).await;
        }
        format!("/{org_slug}/")
    }
}

/// Best-effort lookup of the signed-in user's organization `(slug, id)`,
/// preferring an organization named in `target` (when the caller actually
/// belongs to it) and falling back to their first organization.
pub(super) async fn preferred_org(
    state: &AppState,
    headers: &HeaderMap,
    target: &str,
) -> (String, String) {
    let Ok(cookie) = canonical_cookie(headers) else {
        return (String::new(), String::new());
    };
    let Ok(orgs) = organizations(state, cookie).await else {
        return (String::new(), String::new());
    };
    let target_slug = target
        .strip_prefix('/')
        .and_then(|rest| rest.split('/').next())
        .filter(|segment| valid_organization_slug(segment));
    if let Some(slug) = target_slug
        && let Some(org) = orgs.iter().find(|org| org.slug == slug)
    {
        return (org.slug.clone(), org.id.clone());
    }
    orgs.into_iter()
        .find(|org| valid_organization_slug(&org.slug))
        .map(|org| (org.slug, org.id))
        .unwrap_or_default()
}

/// Best-effort lookup of the signed-in user's organization slug.
pub(super) async fn preferred_org_slug(
    state: &AppState,
    headers: &HeaderMap,
    target: &str,
) -> String {
    preferred_org(state, headers, target).await.0
}

/// Step 1: Name organization (`GET /onboarding/workspace`). Admits pre-2FA sessions.
/// If the user already belongs to an organization, routes straight to the first
/// genuinely incomplete step (or `/{slug}/` when all steps are done).
pub(super) async fn workspace_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let Ok(cookie) = canonical_cookie(&headers) else {
        return login_redirect(ONBOARDING_WORKSPACE_PATH, &headers);
    };
    let identity = match authenticated_identity(&state, &headers).await {
        Ok(identity) => identity,
        Err(WebError::Unauthorized) => return login_redirect(ONBOARDING_WORKSPACE_PATH, &headers),
        Err(error) => return error_page(error),
    };
    if let Ok(orgs) = organizations(&state, cookie.clone()).await
        && orgs.iter().any(|org| valid_organization_slug(&org.slug))
    {
        let progress =
            resolve_onboarding_progress(&state, &identity, &headers, cookie.clone(), &orgs, None)
                .await;
        if let Some(next) = progress.first_incomplete_path() {
            return redirect(next, &headers);
        }
        if !identity.onboarding_completed() {
            mark_onboarding_completed_best_effort(&state, cookie).await;
        }
        return redirect(format!("/{}/", progress.org_slug), &headers);
    }
    let csrf = page_csrf_token(&headers);
    let form = OrganizationFormView::default();
    let step_done = [
        false,
        false,
        identity.two_factor_enabled(),
        false,
        false,
        identity.cli_signed_in(),
    ];
    let chrome = chrome(1, &identity, "", csrf.clone(), step_done, false, &headers);
    with_csrf_cookie(
        render_page(OnboardingWorkspaceTemplate {
            chrome: &chrome,
            form: &form,
        }),
        csrf_cookie(&state.public_origin, &csrf),
    )
}

/// Step 1 submit (`POST /onboarding/workspace/_actions/create`).
pub(super) async fn create_workspace_action(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(submission): Form<OrganizationFormSubmission>,
) -> Response {
    let identity = match authenticated_identity(&state, &headers).await {
        Ok(identity) => identity,
        Err(WebError::Unauthorized) => return login_redirect(ONBOARDING_WORKSPACE_PATH, &headers),
        Err(error) => return error_page(error),
    };
    if !valid_form(&state, &headers, &submission.csrf) {
        return error_page(WebError::CsrfRejected);
    }
    let mut form = OrganizationFormView {
        name: submission.name.trim().to_owned(),
        slug: submission.slug.trim().to_owned(),
        ..Default::default()
    };
    validate_organization_form(&mut form);
    let org_slug = preferred_org_slug(&state, &headers, "").await;
    let csrf = page_csrf_token(&headers);
    let step_done = [
        !org_slug.is_empty(),
        false,
        identity.two_factor_enabled(),
        false,
        false,
        identity.cli_signed_in(),
    ];
    let chrome = chrome(
        1,
        &identity,
        &org_slug,
        csrf.clone(),
        step_done,
        false,
        &headers,
    );
    if form.has_errors() {
        return with_csrf_cookie(
            render_template(
                StatusCode::UNPROCESSABLE_ENTITY,
                OnboardingWorkspaceTemplate {
                    chrome: &chrome,
                    form: &form,
                },
            ),
            csrf_cookie(&state.public_origin, &csrf),
        );
    }
    let Ok(cookie) = canonical_cookie(&headers) else {
        return login_redirect(ONBOARDING_WORKSPACE_PATH, &headers);
    };
    match create_organization_rpc(&state, cookie, &form).await {
        Ok(()) => redirect(format!("/{}/onboarding/plan", form.slug), &headers),
        Err(error) if error.code == ErrorCode::Unauthenticated => {
            login_redirect(ONBOARDING_WORKSPACE_PATH, &headers)
        }
        Err(error) => {
            apply_organization_error(&mut form, &error);
            with_csrf_cookie(
                render_template(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    OnboardingWorkspaceTemplate {
                        chrome: &chrome,
                        form: &form,
                    },
                ),
                csrf_cookie(&state.public_origin, &csrf),
            )
        }
    }
}

/// Dismisses onboarding from any step (`POST /onboarding/_actions/dismiss`).
/// Marks `users.onboarding_completed_at` best-effort only once 2FA is enabled
/// (so dismissing before 2FA keeps 2FA unfinished and protected routes re-open
/// the 2FA onboarding step) and lands on `/{org_slug}/` or `/`.
pub(super) async fn dismiss_action(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<DismissSubmission>,
) -> Response {
    let Ok(cookie) = canonical_cookie(&headers) else {
        return login_redirect(ONBOARDING_WORKSPACE_PATH, &headers);
    };
    let identity = match authenticated_identity(&state, &headers).await {
        Ok(identity) => identity,
        Err(WebError::Unauthorized) => return login_redirect(ONBOARDING_WORKSPACE_PATH, &headers),
        Err(error) => return error_page(error),
    };
    if !valid_form(&state, &headers, &form.csrf) {
        return error_page(WebError::CsrfRejected);
    }
    if !identity.onboarding_completed()
        && identity.two_factor_enabled()
        && let Ok(response) = post_json_with_origin::<_, CompleteOnboardingResponse>(
            &state,
            "/api/auth/complete-onboarding",
            cookie.clone(),
            &EmptyRequest {},
        )
        .await
        && response.status == StatusCode::UNAUTHORIZED
    {
        return login_redirect(ONBOARDING_WORKSPACE_PATH, &headers);
    }
    let destination = match organizations(&state, cookie).await {
        Ok(orgs) => {
            let chosen = (!form.org.is_empty())
                .then(|| {
                    orgs.iter()
                        .find(|org| org.slug == form.org && valid_organization_slug(&org.slug))
                        .map(|org| org.slug.clone())
                })
                .flatten()
                .or_else(|| {
                    orgs.into_iter()
                        .find(|org| valid_organization_slug(&org.slug))
                        .map(|org| org.slug)
                });
            match chosen {
                Some(slug) => format!("/{slug}/"),
                None => "/".to_owned(),
            }
        }
        Err(WebError::Unauthorized) => return login_redirect(ONBOARDING_WORKSPACE_PATH, &headers),
        Err(_) => "/".to_owned(),
    };
    redirect(destination, &headers)
}

/// Step 2: Choose a plan (`GET /{slug}/onboarding/plan`). Admits pre-2FA sessions.
/// If this organization already has an active plan (or billing is disabled /
/// unmetered), routes directly to the next genuinely incomplete step (or
/// `/{slug}/` for org-only flow / when all steps are done).
pub(super) async fn plan_page(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    Query(query): Query<PlanQuery>,
    headers: HeaderMap,
) -> Response {
    if !valid_organization_slug(&slug) {
        return error_page(WebError::NotFound);
    }
    let continuation = format!("/{slug}/onboarding/plan");
    let (identity, org, cookie) =
        match resolve_org(&state, &headers, &slug, &continuation, false).await {
            Ok(resolved) => resolved,
            Err(response) => return response,
        };
    let facts =
        match billing_connect::onboarding_billing_facts(&state, cookie.clone(), &org.id).await {
            Ok(facts) => facts,
            Err(WebError::Unauthorized) => return login_redirect(&continuation, &headers),
            Err(error) => return error_page(error),
        };
    let org_only = is_org_only_flow(&identity, &query.flow);
    if facts.plan_done {
        let next = next_after_plan_live(&state, &identity, cookie, &org.slug, org_only).await;
        return redirect(next, &headers);
    }
    let csrf = page_csrf_token(&headers);
    let step_done = [
        true,
        false,
        identity.two_factor_enabled(),
        false,
        false,
        identity.cli_signed_in(),
    ];
    let chrome = chrome(
        2,
        &identity,
        &org.slug,
        csrf.clone(),
        step_done,
        org_only,
        &headers,
    );
    let waiting_activation = !identity.cloud_activated()
        || org.cloud_activation_pending
        || facts.cloud_activation_pending;
    let selected_plan = crate::security::valid_onboarding_plan(&query.plan)
        .or_else(|| {
            crate::security::cookie_value(&headers, crate::security::ONBOARDING_PLAN_COOKIE)
                .and_then(crate::security::valid_onboarding_plan)
        })
        .unwrap_or("");
    let error = if !query.canceled.is_empty() {
        "Checkout was canceled. Choose a plan when you are ready."
    } else if query.error == "checkout-failed" {
        "Unable to start checkout right now. Please try again."
    } else if query.error == "payg-card-required" {
        "Add a card to continue with that plan, or skip adding a card for now."
    } else if query.error == "reconcile-failed" {
        "We could not verify your subscription yet. Refresh or choose a plan again."
    } else {
        ""
    };
    let signup_credit = if !org_only && !facts.has_payment_method {
        let amount = billing_connect::card_added_credit_nano_eur(&state).await;
        billing_connect::signup_credit_text(amount)
    } else {
        None
    };
    crate::response::with_billing_referrer_policy(with_csrf_cookie(
        render_billing_page(OnboardingPlanTemplate {
            chrome: &chrome,
            billing_enabled: facts.billing_enabled,
            has_payment_method: facts.has_payment_method,
            credit_balance: facts.credit_balance.as_deref(),
            signup_credit: signup_credit.as_deref(),
            waiting_activation,
            selected_plan,
            stripe_publishable_key: &facts.stripe_publishable_key,
            error,
        }),
        csrf_cookie(&state.public_origin, &csrf),
    ))
}

/// Step 2 action (`POST /{slug}/onboarding/plan/_actions/choose`).
pub(super) async fn choose_plan_action(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Form(form): Form<ChoosePlanSubmission>,
) -> Response {
    if !valid_organization_slug(&slug) {
        return error_page(WebError::NotFound);
    }
    let continuation = format!("/{slug}/onboarding/plan");
    let (identity, org, cookie) =
        match resolve_org(&state, &headers, &slug, &continuation, false).await {
            Ok(resolved) => resolved,
            Err(response) => return response,
        };
    if !valid_form(&state, &headers, &form.csrf) {
        return error_page(WebError::CsrfRejected);
    }
    let org_only = is_org_only_flow(&identity, &form.flow);
    let return_to = safe_plan_return_to(&org.slug, &form.return_to);
    let facts =
        match billing_connect::onboarding_billing_facts(&state, cookie.clone(), &org.id).await {
            Ok(facts) => facts,
            Err(WebError::Unauthorized) => return login_redirect(&continuation, &headers),
            Err(error) => return error_page(error),
        };
    if !facts.billing_enabled {
        let next = match return_to {
            Some(target) => target,
            None => next_after_plan_live(&state, &identity, cookie, &org.slug, org_only).await,
        };
        return redirect(next, &headers);
    }
    let plan = form.plan.trim().to_ascii_lowercase();
    let waiting_activation = !identity.cloud_activated()
        || org.cloud_activation_pending
        || facts.cloud_activation_pending;
    if waiting_activation && matches!(plan.as_str(), "payg" | "pro" | "max" | "ultra") {
        return match billing_connect::reserve_plan(&state, cookie.clone(), org.id, plan).await {
            Ok(_) => {
                let next = match return_to {
                    Some(target) => target,
                    None => {
                        next_after_plan_live(&state, &identity, cookie, &org.slug, org_only).await
                    }
                };
                crate::security::with_response_cookie(
                    redirect(next, &headers),
                    crate::security::clear_onboarding_plan_cookie(&state.public_origin),
                )
            }
            Err(error) if error.code == ErrorCode::FailedPrecondition => redirect(
                plan_return_error_url(
                    &org.slug,
                    return_to.as_deref(),
                    "error=payg-card-required",
                    org_only,
                ),
                &headers,
            ),
            Err(_) => redirect(
                plan_return_error_url(
                    &org.slug,
                    return_to.as_deref(),
                    "error=checkout-failed",
                    org_only,
                ),
                &headers,
            ),
        };
    }
    match plan.as_str() {
        "payg" => match billing_connect::activate_payg_plan(&state, cookie.clone(), org.id).await {
            Ok(()) => {
                let next = match return_to {
                    Some(target) => target,
                    None => {
                        next_after_plan_live(&state, &identity, cookie, &org.slug, org_only).await
                    }
                };
                crate::security::with_response_cookie(
                    redirect(next, &headers),
                    crate::security::clear_onboarding_plan_cookie(&state.public_origin),
                )
            }
            Err(error) if error.code == ErrorCode::FailedPrecondition => redirect(
                plan_return_error_url(
                    &org.slug,
                    return_to.as_deref(),
                    "error=payg-card-required",
                    org_only,
                ),
                &headers,
            ),
            Err(_) => redirect(
                plan_return_error_url(
                    &org.slug,
                    return_to.as_deref(),
                    "error=checkout-failed",
                    org_only,
                ),
                &headers,
            ),
        },
        "pro" | "max" | "ultra" => {
            let origin = state.public_origin.as_str().trim_end_matches('/');
            let flow_suffix = if org_only { "&flow=org" } else { "" };
            let return_suffix = match return_to.as_deref() {
                Some(target) => {
                    let mut encoded = url::form_urlencoded::Serializer::new(String::new());
                    encoded.append_pair("return_to", target);
                    format!("&{}", encoded.finish())
                }
                None => String::new(),
            };
            let success_url = format!(
                "{origin}/{}/onboarding/plan/return?session_id={{CHECKOUT_SESSION_ID}}{flow_suffix}{return_suffix}",
                org.slug
            );
            let cancel_url = match return_to.as_deref() {
                Some(target) => format!("{origin}{target}"),
                None => format!(
                    "{origin}/{}/onboarding/plan?canceled=1{flow_suffix}",
                    org.slug
                ),
            };
            match billing_connect::create_plan_checkout(
                &state,
                cookie,
                org.id,
                plan,
                success_url,
                cancel_url,
            )
            .await
            {
                Ok(url) => {
                    let safe = billing_connect::safe_stripe_url(url);
                    if safe.is_empty() {
                        redirect(
                            plan_return_error_url(
                                &org.slug,
                                return_to.as_deref(),
                                "error=checkout-failed",
                                org_only,
                            ),
                            &headers,
                        )
                    } else {
                        redirect(safe, &headers)
                    }
                }
                Err(_) => redirect(
                    plan_return_error_url(
                        &org.slug,
                        return_to.as_deref(),
                        "error=checkout-failed",
                        org_only,
                    ),
                    &headers,
                ),
            }
        }
        _ => {
            let url = match return_to {
                Some(target) => target,
                None if org_only => format!("/{}/onboarding/plan?flow=org", org.slug),
                None => format!("/{}/onboarding/plan", org.slug),
            };
            redirect(url, &headers)
        }
    }
}

/// Step 2 PAYG SetupIntent start (`POST /{slug}/onboarding/plan/_actions/payg-card-begin`).
pub(super) async fn payg_card_begin_action(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Form(form): Form<PaygCardBeginSubmission>,
) -> Response {
    if !valid_organization_slug(&slug) {
        return private_card_error(StatusCode::NOT_FOUND, "Organization not found.");
    }
    if !valid_form(&state, &headers, &form.csrf) {
        return private_card_error(
            StatusCode::FORBIDDEN,
            "Session expired. Reload the page and try again.",
        );
    }
    let (_, org, cookie) = match resolve_org_json(&state, &headers, &slug).await {
        Ok(resolved) => resolved,
        Err(response) => return response,
    };
    let top_up_cents = billing_connect::top_up_cents(&form.top_up_amount).unwrap_or(2000);
    let choice = billing_connect::CardSetupChoice {
        auto_top_up_enabled: form.top_up.as_deref() == Some("true"),
        auto_top_up_cents: top_up_cents,
        credit_cents: None,
    };
    let client_hop = codewire_server_core::client_address::forwarded_client_hop(&headers);
    match billing_connect::begin_card_setup(&state, cookie, client_hop, org.id, choice).await {
        Ok(client_secret) => private_card_json(
            StatusCode::OK,
            CardSetupAnswer {
                client_secret,
                ..Default::default()
            },
        ),
        Err(error) if error.code == ErrorCode::Unauthenticated => private_card_error(
            StatusCode::UNAUTHORIZED,
            "Sign in again to continue card verification.",
        ),
        Err(_) => private_card_error(
            StatusCode::BAD_GATEWAY,
            "Could not start card verification right now.",
        ),
    }
}

/// Step 2 PAYG SetupIntent finish (`POST /{slug}/onboarding/plan/_actions/payg-card-finish`).
pub(super) async fn payg_card_finish_action(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    Query(query): Query<PlanQuery>,
    headers: HeaderMap,
    Form(form): Form<PaygCardFinishSubmission>,
) -> Response {
    if !valid_organization_slug(&slug) {
        return private_card_error(StatusCode::NOT_FOUND, "Organization not found.");
    }
    if !valid_form(&state, &headers, &form.csrf) {
        return private_card_error(
            StatusCode::FORBIDDEN,
            "Session expired. Reload the page and try again.",
        );
    }
    let (identity, org, cookie) = match resolve_org_json(&state, &headers, &slug).await {
        Ok(resolved) => resolved,
        Err(response) => return response,
    };
    if let Err(error) = billing_connect::finish_card_setup(
        &state,
        cookie.clone(),
        org.id.clone(),
        form.setup_intent,
    )
    .await
    {
        if error.code == ErrorCode::Unauthenticated {
            return private_card_error(
                StatusCode::UNAUTHORIZED,
                "Sign in again to continue card verification.",
            );
        }
        return private_card_error(
            StatusCode::BAD_GATEWAY,
            "Could not save your card right now.",
        );
    }
    let waiting_activation = !identity.cloud_activated() || org.cloud_activation_pending;
    let chosen_plan = match form.plan.trim().to_ascii_lowercase().as_str() {
        "pro" => "pro",
        "max" => "max",
        "ultra" => "ultra",
        _ => "payg",
    };
    let org_only = is_org_only_flow(&identity, &query.flow);
    let return_to = safe_plan_return_to(&org.slug, &form.return_to)
        .or_else(|| safe_plan_return_to(&org.slug, &query.return_to));
    if waiting_activation {
        if let Err(error) =
            billing_connect::reserve_plan(&state, cookie.clone(), org.id, chosen_plan.to_owned())
                .await
        {
            if error.code == ErrorCode::Unauthenticated {
                return private_card_error(
                    StatusCode::UNAUTHORIZED,
                    "Sign in again to continue card verification.",
                );
            }
            return private_card_error(
                StatusCode::BAD_GATEWAY,
                "Card saved, but saving your plan choice failed. Please try again.",
            );
        }
    } else if matches!(chosen_plan, "pro" | "max" | "ultra") {
        // The account became activated while the waiting Pro/Max card modal was
        // open: the card is saved with $0 charged, so return to the activated
        // plan step with the chosen plan selected rather than activating PAYG.
        let flow_suffix = if org_only { "&flow=org" } else { "" };
        let location = format!(
            "/{}/onboarding/plan?plan={chosen_plan}{flow_suffix}",
            org.slug
        );
        return private_card_json(
            StatusCode::OK,
            CardSetupAnswer {
                location,
                ..Default::default()
            },
        );
    } else if let Err(error) =
        billing_connect::activate_payg_plan(&state, cookie.clone(), org.id).await
    {
        if error.code == ErrorCode::Unauthenticated {
            return private_card_error(
                StatusCode::UNAUTHORIZED,
                "Sign in again to continue card verification.",
            );
        }
        return private_card_error(
            StatusCode::BAD_GATEWAY,
            "Card saved, but activating Pay as you go failed. Please try again.",
        );
    }
    let location = match return_to {
        Some(target) => target,
        None => next_after_plan_live(&state, &identity, cookie, &org.slug, org_only).await,
    };
    crate::security::with_response_cookie(
        private_card_json(
            StatusCode::OK,
            CardSetupAnswer {
                location,
                ..Default::default()
            },
        ),
        crate::security::clear_onboarding_plan_cookie(&state.public_origin),
    )
}

/// Step 2 Stripe Checkout return (`GET /{slug}/onboarding/plan/return?session_id=...`).
pub(super) async fn plan_return(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    Query(query): Query<PlanReturnQuery>,
    headers: HeaderMap,
) -> Response {
    if !valid_organization_slug(&slug) {
        return error_page(WebError::NotFound);
    }
    let continuation = format!("/{slug}/onboarding/plan");
    let (identity, org, cookie) =
        match resolve_org(&state, &headers, &slug, &continuation, false).await {
            Ok(resolved) => resolved,
            Err(response) => return response,
        };
    let org_only = is_org_only_flow(&identity, &query.flow);
    let return_to = safe_plan_return_to(&org.slug, &query.return_to);
    if query.session_id.trim().is_empty() {
        let url = match return_to {
            Some(target) => target,
            None if org_only => format!("/{}/onboarding/plan?flow=org", org.slug),
            None => format!("/{}/onboarding/plan", org.slug),
        };
        return redirect(url, &headers);
    }
    match billing_connect::reconcile_plan_checkout(&state, cookie.clone(), org.id, query.session_id)
        .await
    {
        Ok(()) => {
            let next = match return_to {
                Some(target) => target,
                None => next_after_plan_live(&state, &identity, cookie, &org.slug, org_only).await,
            };
            redirect(next, &headers)
        }
        Err(_) => redirect(
            plan_return_error_url(
                &org.slug,
                return_to.as_deref(),
                "error=reconcile-failed",
                org_only,
            ),
            &headers,
        ),
    }
}

/// Step 3: Secure account / 2FA (`GET /{slug}/onboarding/2fa`). When 2FA is
/// already enabled on the account, routes directly to the requested `return_to`
/// or the next genuinely incomplete onboarding step (or `/{slug}/` if done).
pub(super) async fn two_factor_page(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    Query(query): Query<TwoFactorQuery>,
    headers: HeaderMap,
) -> Response {
    if !valid_organization_slug(&slug) {
        return error_page(WebError::NotFound);
    }
    let continuation = format!("/{slug}/onboarding/2fa");
    let (identity, org, cookie) =
        match resolve_org(&state, &headers, &slug, &continuation, false).await {
            Ok(resolved) => resolved,
            Err(response) => return response,
        };
    if identity.two_factor_enabled() {
        if let Some(target) = safe_auth_continuation(&query.return_to) {
            return redirect(target.to_owned(), &headers);
        }
        let next = next_after_plan_live(&state, &identity, cookie, &org.slug, false).await;
        return redirect(next, &headers);
    }
    let plan_done =
        billing_connect::organization_onboarding_plan_done(&state, cookie.clone(), &org.id)
            .await
            .unwrap_or(false);
    let return_to = safe_auth_continuation(&query.return_to)
        .map(str::to_owned)
        .unwrap_or_else(|| format!("/{}/onboarding/code", org.slug));
    let csrf = page_csrf_token(&headers);
    let step_done = [
        true,
        plan_done,
        false,
        false,
        false,
        identity.cli_signed_in(),
    ];
    let chrome = chrome(
        3,
        &identity,
        &org.slug,
        csrf.clone(),
        step_done,
        false,
        &headers,
    );
    let setup = match post_json::<_, TwoFactorEnableResponse>(
        &state,
        "/api/auth/two-factor/enable",
        Some(cookie),
        &EmptyRequest {},
    )
    .await
    {
        Ok(response) if response.status.is_success() => match response.body {
            Some(body) => body,
            None => return error_page(WebError::IdentityUnavailable),
        },
        Ok(response) if response.status == StatusCode::UNAUTHORIZED => {
            return login_redirect(&continuation, &headers);
        }
        _ => return error_page(WebError::IdentityUnavailable),
    };
    let Some(qr_svg) = totp_qr_svg(&setup.totp_uri) else {
        return error_page(WebError::IdentityUnavailable);
    };
    let (grouped_secret, masked_secret) = format_totp_secret(&setup.secret);
    with_csrf_cookie(
        render_page(OnboardingTwoFactorTemplate {
            chrome: &chrome,
            two_factor_enabled: false,
            return_to: &return_to,
            qr_svg: &qr_svg,
            secret: &setup.secret,
            grouped_secret: &grouped_secret,
            masked_secret: &masked_secret,
            error: "",
        }),
        csrf_cookie(&state.public_origin, &csrf),
    )
}

fn is_active_credential(credential: &Credential) -> bool {
    credential.status == CredentialStatus::Active
}

/// Step 4: Connect GitHub, Git, and SSH (`GET /{slug}/onboarding/code`).
pub(super) async fn code_page(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    Query(query): Query<credentials::StepFeedbackQuery>,
    headers: HeaderMap,
) -> Response {
    credentials::render_code_step(&state, &headers, &slug, &query, None).await
}

/// Starts GitHub App authorization directly from Step 4 (`POST /{slug}/onboarding/code/_actions/github/authorize`),
/// binding the browser callback cookie to return to `/{slug}/onboarding/code` (#6823).
pub(super) async fn github_authorize_action(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Form(form): Form<crate::view::CsrfSubmission>,
) -> Response {
    if !valid_organization_slug(&slug) {
        return error_page(WebError::NotFound);
    }
    let continuation = format!("/{slug}/onboarding/code");
    let (_, org, cookie) = match resolve_org(&state, &headers, &slug, &continuation, true).await {
        Ok(resolved) => resolved,
        Err(response) => return response,
    };
    if !valid_form(&state, &headers, &form.csrf) {
        return error_page(WebError::CsrfRejected);
    }
    if state.github_app_slug.is_empty() || state.github_app_client_id.is_empty() {
        return redirect(
            format!(
                "/{}/onboarding/code?error=github-app-unavailable&dialog=connect-github",
                org.slug
            ),
            &headers,
        );
    }
    let navigation = GitHubAppNavigation {
        organization_id: org.id,
        draft_id: None,
        return_to_onboarding: true,
    };
    let callback_state = new_csrf_token();
    let Some(callback_cookie) = github_app_authorization_cookie(
        &state.public_origin,
        &callback_state,
        &cookie,
        None,
        None,
        Some(&navigation),
        GitHubAppAuthorizationAttempt::Initial,
    ) else {
        return redirect(
            format!(
                "/{}/onboarding/code?error=credential-invalid&dialog=connect-github",
                org.slug
            ),
            &headers,
        );
    };
    let mut response = with_response_cookie(
        redirect(
            super::credentials::github_app_authorization_url(
                &state.github_app_client_id,
                &state.public_origin,
                &callback_state,
            ),
            &headers,
        ),
        callback_cookie,
    );
    if let Some(return_cookie) = onboarding_github_return_cookie(&state.public_origin, &org.slug) {
        response = with_response_cookie(response, return_cookie);
    }
    response
}

/// Starts GitHub App installation directly from Step 4 (`POST /{slug}/onboarding/code/_actions/github/install`),
/// setting the session-bound continuation cookie so GitHub's Setup URL return
/// automatically completes OAuth and advances straight to Step 5 (#6987).
pub(super) async fn github_install_action(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Form(form): Form<crate::view::CsrfSubmission>,
) -> Response {
    if !valid_organization_slug(&slug) {
        return error_page(WebError::NotFound);
    }
    let continuation = format!("/{slug}/onboarding/code");
    let (_, org, cookie) = match resolve_org(&state, &headers, &slug, &continuation, true).await {
        Ok(resolved) => resolved,
        Err(response) => return response,
    };
    if !valid_form(&state, &headers, &form.csrf) {
        return error_page(WebError::CsrfRejected);
    }
    if state.github_app_slug.is_empty() || state.github_app_client_id.is_empty() {
        return redirect(
            format!(
                "/{}/onboarding/code?error=github-app-unavailable&dialog=connect-github",
                org.slug
            ),
            &headers,
        );
    }
    let navigation = GitHubAppNavigation {
        organization_id: org.id,
        draft_id: None,
        return_to_onboarding: true,
    };
    let Some(install_cookie) =
        github_app_install_cookie(&state.public_origin, &cookie, None, None, Some(&navigation))
    else {
        return redirect(
            format!(
                "/{}/onboarding/code?error=credential-invalid&dialog=connect-github",
                org.slug
            ),
            &headers,
        );
    };
    let mut response = with_response_cookie(
        redirect(
            super::credentials::github_app_installation_url(&state.github_app_slug),
            &headers,
        ),
        install_cookie,
    );
    if let Some(return_cookie) = onboarding_github_return_cookie(&state.public_origin, &org.slug) {
        response = with_response_cookie(response, return_cookie);
    }
    response
}

/// Step 5: Bring your AI subscription (`GET /{slug}/onboarding/ai`).
pub(super) async fn ai_page(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    Query(query): Query<credentials::StepFeedbackQuery>,
    headers: HeaderMap,
) -> Response {
    credentials::render_ai_step(&state, &headers, &slug, &query, None).await
}

/// Finishes onboarding (`POST /{slug}/onboarding/_actions/complete`), marking
/// `users.onboarding_completed_at` and landing on `/{slug}/`.
pub(super) async fn complete_action(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Form(form): Form<crate::view::CsrfSubmission>,
) -> Response {
    if !valid_organization_slug(&slug) {
        return error_page(WebError::NotFound);
    }
    let continuation = format!("/{slug}/onboarding/ai");
    let (_, org, cookie) = match resolve_org(&state, &headers, &slug, &continuation, true).await {
        Ok(resolved) => resolved,
        Err(response) => return response,
    };
    if !valid_form(&state, &headers, &form.csrf) {
        return error_page(WebError::CsrfRejected);
    }
    match post_json_with_origin::<_, CompleteOnboardingResponse>(
        &state,
        "/api/auth/complete-onboarding",
        cookie,
        &EmptyRequest {},
    )
    .await
    {
        Ok(response) if response.status.is_success() => with_response_cookie(
            redirect(format!("/{}/", org.slug), &headers),
            crate::security::clear_onboarding_plan_skipped_cookie(&state.public_origin),
        ),
        Ok(response) if response.status == StatusCode::UNAUTHORIZED => {
            login_redirect(&continuation, &headers)
        }
        _ => error_page(WebError::IdentityUnavailable),
    }
}

#[cfg(test)]
#[path = "onboarding_tests.rs"]
mod tests;
