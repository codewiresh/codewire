use axum::{
    Form,
    extract::{Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::Response,
};
use connectrpc::ErrorCode;
use serde::Deserialize;

use crate::{
    account_native_sign_ins, account_sessions,
    account_two_factor::{self, Failure},
    auth::{IdentityUser, authenticated_identity, enforce_two_factor},
    error::WebError,
    response::{
        error_page, login_redirect, redirect, render_account_settings_page, render_template,
        two_factor_redirect,
    },
    security::{
        canonical_cookie, clear_scoped_cookie, csrf_cookie, page_csrf_token,
        request_has_same_origin, valid_csrf_token, with_csrf_cookie, with_response_cookie,
    },
    state::AppState,
    templates::{AccountDeletionTemplate, AuthStatusTemplate, SettingsTemplate},
    view::{
        AccountDeletionOrganizationView, AccountDeletionPageView, AccountSessionRowView,
        DashboardView, OrganizationRow, SettingsPageView, TwoFactorDialogView,
    },
};

const SETTINGS_PATH: &str = "/settings/";
const SECURITY_PATH: &str = "/settings/#security";
const DELETE_ACCOUNT_PATH: &str = "/settings/delete-account/";
// Dialog identifiers. Only the two proof dialogs open from a URL; the others
// carry one-time values and exist only in the POST response that made them.
const REPLACE_DIALOG: &str = "replace-authenticator";
const CONFIRM_DIALOG: &str = "replace-authenticator-confirm";
const REPLACED_DIALOG: &str = "replace-authenticator-done";
const REGENERATE_DIALOG: &str = "regenerate-recovery-codes";
const REGENERATED_DIALOG: &str = "recovery-codes-done";

#[derive(Debug, Default, Deserialize)]
pub(super) struct SettingsQuery {
    #[serde(default)]
    org: String,
    #[serde(default)]
    message: String,
    #[serde(default)]
    error: String,
    #[serde(default)]
    dialog: String,
    #[serde(default)]
    security: String,
    /// A Sign-in methods outcome, with the provider it names.
    #[serde(default)]
    sign_in_method: String,
    #[serde(default)]
    provider: String,
    cursor: Option<String>,
    sign_in_cursor: Option<String>,
}

struct AccountPage {
    dashboard: DashboardView,
    settings: SettingsPageView,
}

pub(super) async fn settings(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<SettingsQuery>,
) -> Response {
    let continuation = SETTINGS_PATH.to_owned();
    if !account_sessions::cookie_authority_is_unique(&headers) {
        return login_redirect(&continuation, &headers);
    }
    let cookie = match canonical_cookie(&headers) {
        Ok(cookie) => cookie,
        Err(()) => return login_redirect(&continuation, &headers),
    };
    let mut timing = crate::server_timing::ServerTiming::start();
    // The organization read leaves with the session check, as on organization
    // pages; its result is used only once the session and two-factor pass.
    let (identity, organizations) =
        super::dashboard::identity_and_organizations(&state, &headers, cookie.clone()).await;
    timing.mark("shell");
    let identity = match identity {
        Ok(identity) => identity,
        Err(WebError::Unauthorized) => return login_redirect(&continuation, &headers),
        Err(error) => return error_page(error),
    };
    if enforce_two_factor(&identity).is_err() {
        return two_factor_redirect(&continuation, &headers);
    }
    let mut page = match account_page(
        &state,
        &headers,
        &identity,
        cookie,
        organizations,
        &query.org,
        query.cursor.as_deref(),
        query.sign_in_cursor.as_deref(),
    )
    .await
    {
        Ok(page) => page,
        Err(response) => return response,
    };
    page.settings.message = approved_message(&query.message).to_owned();
    page.settings.error = approved_error(&query.error).to_owned();
    super::native_sign_ins::apply_notice(
        &mut page.settings.native_sign_ins,
        &query.message,
        &query.error,
    );
    page.settings.account_message = approved_account_message(&query.message).to_owned();
    page.settings.account_error = approved_account_error(&query.error).to_owned();
    page.settings.email_preferences_message =
        super::email_preferences::approved_message(&query.message).to_owned();
    page.settings.email_preferences_error =
        super::email_preferences::approved_error(&query.error).to_owned();
    page.settings.security_error = approved_security_error(&query.security).to_owned();
    page.settings.organizations_message = approved_organizations_message(&query.message).to_owned();
    page.settings.organizations_error = approved_organizations_error(&query.error).to_owned();
    page.settings.two_factor.active =
        approved_dialog(&query.dialog, page.settings.two_factor_enabled);
    super::sign_in_methods::apply_notice(
        &mut page.settings.sign_in_methods,
        &query.sign_in_method,
        &query.provider,
    );
    super::sign_in_methods::apply_dialog(&mut page.settings.sign_in_methods, &query.dialog);
    timing.mark("reads");
    let mut response = render_account(&state, &page, StatusCode::OK);
    timing.apply(&mut response);
    response
}

/// Read everything the Account page shows. Factor mutations call this before
/// they mutate: a confirmed replacement revokes the session the request
/// arrived with, so nothing can be read with it afterwards.
#[expect(clippy::result_large_err, reason = "the error is the HTTP response")]
#[expect(
    clippy::too_many_arguments,
    reason = "settings page reads take both session and native sign-in cursors"
)]
async fn account_page(
    state: &AppState,
    headers: &HeaderMap,
    identity: &IdentityUser,
    cookie: HeaderValue,
    organizations: Result<Vec<OrganizationRow>, WebError>,
    selected_org: &str,
    cursor: Option<&str>,
    sign_in_cursor: Option<&str>,
) -> Result<AccountPage, Response> {
    let account_organizations = organizations.as_ref().ok().cloned();
    let (organizations, unavailable) =
        match super::dashboard::resolve_personal_settings_organizations(organizations) {
            Ok(resolved) => resolved,
            Err(WebError::Unauthorized) => return Err(login_redirect(SETTINGS_PATH, headers)),
            Err(WebError::TwoFactorRequired) => {
                return Err(two_factor_redirect(SETTINGS_PATH, headers));
            }
            Err(error) => return Err(error_page(error)),
        };
    if cursor.is_some_and(|cursor| !account_sessions::valid_id(cursor)) {
        return Err(settings_redirect("invalid-session-page", true, headers));
    }
    if sign_in_cursor.is_some_and(|cursor| !account_sessions::valid_id(cursor)) {
        return Err(super::native_sign_ins::sign_ins_redirect(
            "invalid-sign-in-page",
            true,
            headers,
        ));
    }
    // The optional sidebar rail, sign-in methods, browser sessions and native sign-ins are independent.
    let (dashboard, sign_in_methods, inventory, native_inventory) = tokio::join!(
        super::dashboard::personal_settings_shell_view_from_organizations(
            state,
            headers,
            identity,
            cookie.clone(),
            selected_org,
            organizations,
            unavailable,
        ),
        super::sign_in_methods::view(state, cookie.clone(), &identity.id),
        account_sessions::inventory(state, cookie.clone(), &identity.id, cursor),
        account_native_sign_ins::inventory(state, cookie, &identity.id, sign_in_cursor),
    );
    let dashboard = match dashboard {
        Ok(view) => view,
        Err(WebError::Unauthorized) => return Err(login_redirect(SETTINGS_PATH, headers)),
        Err(WebError::TwoFactorRequired) => {
            return Err(two_factor_redirect(SETTINGS_PATH, headers));
        }
        Err(error) => return Err(error_page(error)),
    };
    let inventory = match inventory {
        Ok(inventory) => Some(inventory),
        Err(account_sessions::Failure::Unauthorized) => {
            return Err(login_redirect(SETTINGS_PATH, headers));
        }
        Err(_) => None,
    };
    let native_inventory = match native_inventory {
        Ok(inventory) => Some(inventory),
        Err(account_sessions::Failure::Unauthorized) => {
            return Err(login_redirect(SETTINGS_PATH, headers));
        }
        Err(_) => None,
    };
    let native_sign_ins =
        super::native_sign_ins::build_view(native_inventory, sign_in_cursor, cursor);
    let mut settings = SettingsPageView {
        account_id: identity.id.clone(),
        account_name: identity.display_name().into(),
        account_email: identity.email().into(),
        email_verified: identity.email_verified(),
        marketing_opt_in: identity.marketing_opt_in(),
        account_created: display_time(Some(identity.created_at())),
        two_factor_enabled: identity.two_factor_enabled(),
        first_sessions_url: format!("{}#sessions", SETTINGS_PATH.to_owned()),
        csrf_token: page_csrf_token(headers),
        sign_in_methods,
        native_sign_ins,
        organizations_available: account_organizations.is_some(),
        organizations: account_organizations.unwrap_or_default(),
        ..Default::default()
    };
    if let Some(inventory) = inventory {
        settings.sessions_available = true;
        settings.current_session_id = inventory.current_session.id.clone();
        settings.current_session_expiry = display_time(Some(&inventory.current_session.expires_at));
        settings.sessions = inventory
            .sessions
            .into_iter()
            .map(|session| AccountSessionRowView {
                current: session.id == inventory.current_session.id,
                id: session.id,
                created: display_time(session.created_at.as_deref()),
                expires: display_time(Some(&session.expires_at)),
            })
            .collect();
        // This browser leads its page; the rest keep the IdP's order.
        settings.sessions.sort_by_key(|session| !session.current);
        settings.current_session_listed = settings.sessions.iter().any(|session| session.current);
        settings.later_sessions_page = cursor.is_some_and(|cursor| !cursor.is_empty());
        if let Some(next) = inventory.next_cursor {
            let mut query_string = url::form_urlencoded::Serializer::new(String::new());
            query_string.append_pair("cursor", &next);
            settings.next_sessions_url =
                format!("{SETTINGS_PATH}?{}#sessions", query_string.finish());
        }
    }
    Ok(AccountPage {
        dashboard,
        settings,
    })
}

fn render_account(state: &AppState, page: &AccountPage, status: StatusCode) -> Response {
    private(with_csrf_cookie(
        render_account_settings_page(
            status,
            SettingsTemplate {
                view: &page.dashboard,
                settings: &page.settings,
            },
        ),
        csrf_cookie(&state.public_origin, &page.settings.csrf_token),
    ))
}

fn approved_dialog(dialog: &str, two_factor_enabled: bool) -> &'static str {
    match dialog {
        REPLACE_DIALOG if two_factor_enabled => REPLACE_DIALOG,
        REGENERATE_DIALOG if two_factor_enabled => REGENERATE_DIALOG,
        _ => "",
    }
}

fn approved_security_error(code: &str) -> &'static str {
    match code {
        "account-changed" => {
            "Your account changed in another tab. Review Security before trying again. Nothing changed."
        }
        _ => "",
    }
}

// No Debug: the CSRF token, password and code are request authority.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct TwoFactorProofForm {
    #[serde(rename = "_csrf")]
    csrf: String,
    account_id: String,
    password: String,
    proof: String,
}

// No Debug: the CSRF token and code are request authority.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ReplaceConfirmForm {
    #[serde(rename = "_csrf")]
    csrf: String,
    account_id: String,
    replacement_id: String,
    code: String,
}

#[derive(Clone, Copy)]
enum FactorChange {
    Replace,
    Regenerate,
}

/// The same boundary as session revocation, plus an enrolled factor. Every
/// page read happens here, before the IdP is asked to change anything.
#[expect(clippy::result_large_err, reason = "the error is the HTTP response")]
async fn factor_change_page(
    state: &AppState,
    headers: &HeaderMap,
    csrf: &str,
    account_id: &str,
) -> Result<(AccountPage, HeaderValue), Response> {
    if !account_sessions::cookie_authority_is_unique(headers) {
        return Err(private(login_redirect(SETTINGS_PATH, headers)));
    }
    if !account_sessions::mutation_origin_is_exact(headers, &state.public_origin)
        || !valid_csrf_token(headers, csrf)
    {
        return Err(private(error_page(WebError::CsrfRejected)));
    }
    let identity = match authenticated_identity(state, headers).await {
        Ok(identity) => identity,
        Err(WebError::Unauthorized) => return Err(private(login_redirect(SETTINGS_PATH, headers))),
        Err(error) => return Err(private(error_page(error))),
    };
    if enforce_two_factor(&identity).is_err() {
        return Err(private(two_factor_redirect(SETTINGS_PATH, headers)));
    }
    if identity.id != account_id || !account_sessions::valid_id(account_id) {
        return Err(private(redirect(
            "/settings/?security=account-changed#security".into(),
            headers,
        )));
    }
    if !identity.two_factor_enabled() {
        // Nothing to replace; the Security card offers setup instead.
        return Err(private(redirect(SECURITY_PATH.into(), headers)));
    }
    let cookie =
        canonical_cookie(headers).map_err(|()| private(login_redirect(SETTINGS_PATH, headers)))?;
    let organizations = crate::connect::organizations(state, cookie.clone()).await;
    let page = account_page(
        state,
        headers,
        &identity,
        cookie.clone(),
        organizations,
        "",
        None,
        None,
    )
    .await
    .map_err(private)?;
    Ok((page, cookie))
}

fn failure_status(failure: Failure) -> StatusCode {
    match failure {
        Failure::ProofRejected | Failure::CodeRejected => StatusCode::UNPROCESSABLE_ENTITY,
        Failure::Locked => StatusCode::TOO_MANY_REQUESTS,
        Failure::Forbidden => StatusCode::FORBIDDEN,
        Failure::NotEnrolled | Failure::NoLongerAvailable => StatusCode::CONFLICT,
        Failure::Ended => StatusCode::GONE,
        Failure::Unauthorized => StatusCode::UNAUTHORIZED,
        Failure::Unavailable | Failure::UnknownOutcome => StatusCode::SERVICE_UNAVAILABLE,
    }
}

/// Every message says what still works.
fn failure_copy(change: FactorChange, failure: Failure) -> &'static str {
    match (change, failure) {
        (FactorChange::Replace, Failure::ProofRejected) => {
            "The password or code didn't match. Nothing changed: your current authenticator and recovery codes still work."
        }
        (FactorChange::Regenerate, Failure::ProofRejected) => {
            "The password or code didn't match. Nothing changed: your current recovery codes still work."
        }
        (_, Failure::Locked) => {
            "Too many incorrect attempts. Wait 15 minutes, then try again. Your current authenticator and recovery codes still work."
        }
        (_, Failure::NotEnrolled) => {
            "Two-factor authentication isn't set up for this account, so there is nothing to change. Reload this page."
        }
        (_, Failure::Forbidden | Failure::Unauthorized) => {
            "This browser can't change two-factor authentication for this account. Reload this page. Nothing changed."
        }
        (_, Failure::CodeRejected) => {
            "That code doesn't match the new authenticator. Check the new Codewire entry in your app and try again. Your current authenticator still works."
        }
        (_, Failure::Ended) => {
            "This replacement ended after five incorrect codes or ten minutes. Start again. Your current authenticator still works."
        }
        (_, Failure::NoLongerAvailable) => {
            "This replacement is no longer available, for example because a newer one was started. Start again. Your current authenticator still works."
        }
        (FactorChange::Replace, Failure::Unavailable) => {
            "Authenticator replacement is unavailable right now. Nothing changed: your current authenticator and recovery codes still work."
        }
        (FactorChange::Regenerate, Failure::Unavailable) => {
            "Recovery codes can't be regenerated right now. Nothing changed: your current recovery codes still work."
        }
        (FactorChange::Replace, Failure::UnknownOutcome) => {
            "We couldn't confirm whether your authenticator was replaced. Reload this page. If you're asked to sign in, try your new authenticator first and then regenerate your recovery codes; if it isn't accepted, your current authenticator still works."
        }
        (FactorChange::Regenerate, Failure::UnknownOutcome) => {
            "We couldn't confirm whether new recovery codes were made. Your authenticator still works. Regenerate again to get a set you can save."
        }
    }
}

fn dialog_error(active: &'static str, error: &str) -> TwoFactorDialogView {
    TwoFactorDialogView {
        active,
        error: error.to_owned(),
        ..Default::default()
    }
}

pub(super) async fn replace_authenticator_start_action(
    State(state): State<AppState>,
    headers: HeaderMap,
    form: Result<Form<TwoFactorProofForm>, axum::extract::rejection::FormRejection>,
) -> Response {
    let Ok(Form(form)) = form else {
        return private(error_page(WebError::Forbidden));
    };
    let (mut page, cookie) =
        match factor_change_page(&state, &headers, &form.csrf, &form.account_id).await {
            Ok(prepared) => prepared,
            Err(response) => return response,
        };
    match account_two_factor::start(
        &state,
        cookie,
        account_two_factor::browser_user_agent(&headers),
        &form.account_id,
        &form.password,
        &form.proof,
    )
    .await
    {
        Ok(started) => {
            page.settings.two_factor = TwoFactorDialogView {
                active: CONFIRM_DIALOG,
                // The setup key below is always shown, so a QR rendering
                // failure never hides the new authenticator.
                qr_svg: super::authentication::totp_qr_svg(&started.totp_uri).unwrap_or_default(),
                setup_key: started.secret,
                replacement_id: started.replacement_id,
                expires: display_time(Some(&started.expires_at)),
                ..Default::default()
            };
            render_account(&state, &page, StatusCode::OK)
        }
        Err(Failure::Unauthorized) => private(login_redirect(SETTINGS_PATH, &headers)),
        Err(failure) => {
            page.settings.two_factor =
                dialog_error(REPLACE_DIALOG, failure_copy(FactorChange::Replace, failure));
            render_account(&state, &page, failure_status(failure))
        }
    }
}

pub(super) async fn replace_authenticator_confirm_action(
    State(state): State<AppState>,
    headers: HeaderMap,
    form: Result<Form<ReplaceConfirmForm>, axum::extract::rejection::FormRejection>,
) -> Response {
    let Ok(Form(form)) = form else {
        return private(error_page(WebError::Forbidden));
    };
    let (mut page, cookie) =
        match factor_change_page(&state, &headers, &form.csrf, &form.account_id).await {
            Ok(prepared) => prepared,
            Err(response) => return response,
        };
    match account_two_factor::confirm(
        &state,
        cookie,
        account_two_factor::browser_user_agent(&headers),
        &form.account_id,
        &form.replacement_id,
        &form.code,
    )
    .await
    {
        Ok(replaced) => {
            page.settings.two_factor = TwoFactorDialogView {
                active: REPLACED_DIALOG,
                backup_codes: replaced.backup_codes,
                ..Default::default()
            };
            // Every listed session, including this request's, is gone.
            page.settings.sessions_replaced = true;
            page.settings.sessions.clear();
            page.settings.current_session_listed = false;
            page.settings.next_sessions_url.clear();
            page.settings.later_sessions_page = false;
            let mut response = render_account(&state, &page, StatusCode::OK);
            if let Some(session_cookie) = replaced.session_cookie {
                response
                    .headers_mut()
                    .append(header::SET_COOKIE, session_cookie);
            }
            response
        }
        Err(Failure::Unauthorized) => private(login_redirect(SETTINGS_PATH, &headers)),
        Err(Failure::CodeRejected) => {
            // The setup key is never shown twice. The person can retry with the
            // authenticator they already added, or start again.
            page.settings.two_factor = TwoFactorDialogView {
                active: CONFIRM_DIALOG,
                error: failure_copy(FactorChange::Replace, Failure::CodeRejected).to_owned(),
                replacement_id: form.replacement_id,
                ..Default::default()
            };
            render_account(&state, &page, failure_status(Failure::CodeRejected))
        }
        Err(Failure::UnknownOutcome) => {
            page.settings.security_error =
                failure_copy(FactorChange::Replace, Failure::UnknownOutcome).to_owned();
            render_account(&state, &page, failure_status(Failure::UnknownOutcome))
        }
        Err(failure) => {
            page.settings.two_factor =
                dialog_error(REPLACE_DIALOG, failure_copy(FactorChange::Replace, failure));
            render_account(&state, &page, failure_status(failure))
        }
    }
}

pub(super) async fn regenerate_recovery_codes_action(
    State(state): State<AppState>,
    headers: HeaderMap,
    form: Result<Form<TwoFactorProofForm>, axum::extract::rejection::FormRejection>,
) -> Response {
    let Ok(Form(form)) = form else {
        return private(error_page(WebError::Forbidden));
    };
    let (mut page, cookie) =
        match factor_change_page(&state, &headers, &form.csrf, &form.account_id).await {
            Ok(prepared) => prepared,
            Err(response) => return response,
        };
    match account_two_factor::regenerate(
        &state,
        cookie,
        account_two_factor::browser_user_agent(&headers),
        &form.account_id,
        &form.password,
        &form.proof,
    )
    .await
    {
        Ok(backup_codes) => {
            page.settings.two_factor = TwoFactorDialogView {
                active: REGENERATED_DIALOG,
                backup_codes,
                ..Default::default()
            };
            render_account(&state, &page, StatusCode::OK)
        }
        Err(Failure::Unauthorized) => private(login_redirect(SETTINGS_PATH, &headers)),
        Err(failure) => {
            page.settings.two_factor = dialog_error(
                REGENERATE_DIALOG,
                failure_copy(FactorChange::Regenerate, failure),
            );
            render_account(&state, &page, failure_status(failure))
        }
    }
}

// No Debug: the CSRF field is request authority.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RevokeSessionForm {
    #[serde(rename = "_csrf")]
    csrf: String,
    account_id: String,
    session_id: String,
}

pub(super) async fn revoke_session_action(
    State(state): State<AppState>,
    headers: HeaderMap,
    form: Result<Form<RevokeSessionForm>, axum::extract::rejection::FormRejection>,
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
        return private(settings_redirect("account-changed", true, &headers));
    }
    let cookie = match mutation_cookie(&state, &headers, &form.csrf, SETTINGS_PATH).await {
        Ok(cookie) => cookie,
        Err(response) => return private(response),
    };
    let acknowledgement =
        account_sessions::revoke(&state, cookie, &form.account_id, &form.session_id).await;
    revocation_response(&state.public_origin, &headers, acknowledgement)
}

fn revocation_response(
    public_origin: &str,
    headers: &HeaderMap,
    acknowledgement: Result<account_sessions::Revoked, account_sessions::Failure>,
) -> Response {
    private(match acknowledgement {
        Ok(ack) if ack.current_session_revoked => with_response_cookie(
            redirect("/login".into(), headers),
            clear_scoped_cookie(
                public_origin,
                codewire_server_core::auth::SESSION_COOKIE_NAME,
                "/",
            ),
        ),
        Ok(_) => settings_redirect("session-revoked", false, headers),
        Err(account_sessions::Failure::Unauthorized) => login_redirect(SETTINGS_PATH, headers),
        Err(account_sessions::Failure::Forbidden) => {
            settings_redirect("session-controls-unavailable", true, headers)
        }
        Err(account_sessions::Failure::NoLongerAvailable) => {
            settings_redirect("session-no-longer-available", true, headers)
        }
        Err(_) => settings_redirect("session-outcome-unknown", true, headers),
    })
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

pub(super) fn display_time(value: Option<&str>) -> String {
    value
        .filter(|time| account_sessions::valid_time(time))
        .and_then(|time| chrono::DateTime::parse_from_rfc3339(time).ok())
        .map(|time| crate::time_display::calendar_datetime(time.timestamp()))
        .unwrap_or_else(|| "Unavailable".into())
}

pub(super) async fn security(
    State(state): State<AppState>,
    Query(query): Query<SettingsQuery>,
    headers: HeaderMap,
) -> Response {
    section_redirect(
        &state,
        &headers,
        "/settings/security/",
        &query.org,
        "security",
    )
    .await
}

pub(super) async fn sessions(
    State(state): State<AppState>,
    Query(query): Query<SettingsQuery>,
    headers: HeaderMap,
) -> Response {
    section_redirect(
        &state,
        &headers,
        "/settings/sessions/",
        &query.org,
        "sessions",
    )
    .await
}

async fn section_redirect(
    state: &AppState,
    headers: &HeaderMap,
    path: &str,
    selected_slug: &str,
    section: &'static str,
) -> Response {
    let continuation = path.to_owned();
    if !account_sessions::cookie_authority_is_unique(headers) {
        return private(login_redirect(&continuation, headers));
    }
    match super::dashboard::personal_settings_shell_view(state, headers, selected_slug).await {
        Ok(_) => {}
        Err(WebError::Unauthorized) => return login_redirect(&continuation, headers),
        Err(WebError::TwoFactorRequired) => return two_factor_redirect(&continuation, headers),
        Err(error) => return error_page(error),
    }
    private(redirect(format!("{SETTINGS_PATH}#{section}"), headers))
}

// ── Delete account (#3679) ────────────────────────────────────────────────

#[derive(Debug, Default, Deserialize)]
pub(super) struct DeleteAccountQuery {
    #[serde(default)]
    org: String,
    #[serde(default)]
    error: String,
}

/// The confirmation page: what deleting the account deletes and keeps, or the
/// organizations that must be transferred or deleted first.
pub(super) async fn delete_account_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<DeleteAccountQuery>,
) -> Response {
    let continuation = DELETE_ACCOUNT_PATH.to_owned();
    if !account_sessions::cookie_authority_is_unique(&headers) {
        return private(login_redirect(&continuation, &headers));
    }
    let identity = match authenticated_identity(&state, &headers).await {
        Ok(identity) => identity,
        Err(WebError::Unauthorized) => return private(login_redirect(&continuation, &headers)),
        Err(error) => return private(error_page(error)),
    };
    if enforce_two_factor(&identity).is_err() {
        return private(two_factor_redirect(&continuation, &headers));
    }
    let cookie = match canonical_cookie(&headers) {
        Ok(cookie) => cookie,
        Err(()) => return private(login_redirect(&continuation, &headers)),
    };
    let dashboard = match super::dashboard::personal_settings_shell_view_from_identity(
        &state,
        &headers,
        &identity,
        cookie.clone(),
        &query.org,
    )
    .await
    {
        Ok(view) => view,
        Err(WebError::Unauthorized) => return private(login_redirect(&continuation, &headers)),
        Err(WebError::TwoFactorRequired) => {
            return private(two_factor_redirect(&continuation, &headers));
        }
        Err(error) => return private(error_page(error)),
    };
    let plan = match crate::connect::account_deletion_plan(&state, cookie).await {
        Ok(plan) => plan,
        Err(error) if error.code == ErrorCode::Unauthenticated => {
            return private(login_redirect(&continuation, &headers));
        }
        Err(error) => return private(error_page(WebError::Connect(error))),
    };
    let page = AccountDeletionPageView {
        account_id: identity.id.clone(),
        email_pattern: exact_pattern(&plan.email),
        email: plan.email,
        csrf_token: page_csrf_token(&headers),
        personal: plan
            .personal_organizations
            .iter()
            .map(|organization| AccountDeletionOrganizationView {
                name: organization.name.clone(),
                url: format!("/{}/", organization.slug),
                detail: count(
                    organization.environment_count,
                    "environment",
                    "environments",
                ) + " deleted with it",
            })
            .collect(),
        shared: plan
            .shared_organizations
            .iter()
            .map(|organization| AccountDeletionOrganizationView {
                name: organization.name.clone(),
                url: format!("/{}/", organization.slug),
                detail: format!(
                    "You are {}; the organization stays",
                    article(&organization.role)
                ),
            })
            .collect(),
        blocking: plan
            .blocking_organizations
            .iter()
            .map(|organization| AccountDeletionOrganizationView {
                name: organization.name.clone(),
                url: format!("/{}/members/", organization.slug),
                detail: count(organization.member_count, "member", "members"),
            })
            .collect(),
        error: approved_delete_account_error(&query.error).to_owned(),
    };
    private(with_csrf_cookie(
        render_template(
            StatusCode::OK,
            AccountDeletionTemplate {
                view: &dashboard,
                page: &page,
            },
        ),
        csrf_cookie(&state.public_origin, &page.csrf_token),
    ))
}

// No Debug: the CSRF field is request authority.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DeleteAccountForm {
    #[serde(rename = "_csrf")]
    csrf: String,
    account_id: String,
    confirm_email: String,
}

/// Disable the account and start its deletion. The account's sessions end in
/// the same request, so the answer is a page that needs none.
pub(super) async fn delete_account_action(
    State(state): State<AppState>,
    headers: HeaderMap,
    form: Result<Form<DeleteAccountForm>, axum::extract::rejection::FormRejection>,
) -> Response {
    let Ok(Form(form)) = form else {
        return private(error_page(WebError::Forbidden));
    };
    if !account_sessions::cookie_authority_is_unique(&headers) {
        return private(login_redirect(DELETE_ACCOUNT_PATH, &headers));
    }
    if !account_sessions::mutation_origin_is_exact(&headers, &state.public_origin) {
        return private(error_page(WebError::CsrfRejected));
    }
    let identity = match authenticated_identity(&state, &headers).await {
        Ok(identity) => identity,
        Err(WebError::Unauthorized) => {
            return private(login_redirect(DELETE_ACCOUNT_PATH, &headers));
        }
        Err(error) => return private(error_page(error)),
    };
    if identity.id != form.account_id || !account_sessions::valid_id(&form.account_id) {
        return private(delete_account_redirect("account-changed", &headers));
    }
    let cookie = match mutation_cookie(&state, &headers, &form.csrf, DELETE_ACCOUNT_PATH).await {
        Ok(cookie) => cookie,
        Err(response) => return private(response),
    };
    let confirm_email = form.confirm_email.trim();
    if confirm_email.is_empty() || confirm_email.len() > 320 {
        return private(delete_account_redirect("email-mismatch", &headers));
    }
    match crate::connect::delete_account(&state, cookie, confirm_email.to_owned()).await {
        Ok(()) => private(with_response_cookie(
            render_template(
                StatusCode::OK,
                AuthStatusTemplate {
                    title: "Your account is being deleted",
                    description: "It is disabled and signed out everywhere. Its organizations and data are being deleted now, and a confirmation mail arrives when that is done.",
                    primary_label: "Go to Codewire",
                    primary_url: "/",
                },
            ),
            clear_scoped_cookie(
                &state.public_origin,
                codewire_server_core::auth::SESSION_COOKIE_NAME,
                "/",
            ),
        )),
        // The refreshed page lists the organizations to transfer or delete.
        Err(error) if error.code == ErrorCode::FailedPrecondition => {
            private(redirect(DELETE_ACCOUNT_PATH.into(), &headers))
        }
        Err(error) if error.code == ErrorCode::InvalidArgument => {
            private(delete_account_redirect("email-mismatch", &headers))
        }
        Err(error) if error.code == ErrorCode::Unauthenticated => {
            private(login_redirect(DELETE_ACCOUNT_PATH, &headers))
        }
        Err(_) => private(delete_account_redirect("request-failed", &headers)),
    }
}

fn delete_account_redirect(code: &str, headers: &HeaderMap) -> Response {
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    query.append_pair("error", code);
    redirect(format!("{DELETE_ACCOUNT_PATH}?{}", query.finish()), headers)
}

fn approved_delete_account_error(code: &str) -> &'static str {
    match code {
        "email-mismatch" => "The address you typed is not your account's. Nothing was deleted.",
        "account-changed" => {
            "Your account changed in another tab. Review this page again. Nothing was deleted."
        }
        "request-failed" => "The account could not be deleted. Nothing changed; try again.",
        _ => "",
    }
}

/// An HTML `pattern` that matches exactly `value`. The attribute is compiled
/// with the `v` flag, so every syntax character is escaped.
pub(super) fn exact_pattern(value: &str) -> String {
    let mut pattern = String::with_capacity(value.len() * 2);
    for character in value.chars() {
        if "\\^$.|?*+()[]{}/".contains(character) {
            pattern.push('\\');
        }
        pattern.push(character);
    }
    pattern
}

pub(super) fn count(value: i64, one: &str, many: &str) -> String {
    format!("{value} {}", if value == 1 { one } else { many })
}

fn article(role: &str) -> String {
    match role {
        "owner" | "admin" => format!("an {role}"),
        role => format!("a {role}"),
    }
}

#[expect(clippy::result_large_err, reason = "the error is the HTTP response")]
pub(super) async fn mutation_cookie(
    state: &AppState,
    headers: &HeaderMap,
    csrf: &str,
    path: &str,
) -> Result<axum::http::HeaderValue, Response> {
    mutation_cookie_with_continuation(state, headers, csrf, path).await
}

// The caller supplies a closed, route-owned continuation. It changes only
// login/2FA navigation, never organization selection or mutation authority.
#[expect(clippy::result_large_err, reason = "the error is the HTTP response")]
pub(super) async fn mutation_cookie_with_continuation(
    state: &AppState,
    headers: &HeaderMap,
    csrf: &str,
    continuation: &str,
) -> Result<axum::http::HeaderValue, Response> {
    mutation_identity(state, headers, csrf, continuation)
        .await
        .map(|(_, cookie)| cookie)
}

/// The mutation check, also returning who passed it, for actions on the
/// caller's own account such as leaving an organization.
#[expect(clippy::result_large_err, reason = "the error is the HTTP response")]
pub(super) async fn mutation_identity(
    state: &AppState,
    headers: &HeaderMap,
    csrf: &str,
    continuation: &str,
) -> Result<(IdentityUser, axum::http::HeaderValue), Response> {
    if !account_sessions::cookie_authority_is_unique(headers) {
        return Err(login_redirect(continuation, headers));
    }
    let identity = authenticated_identity(state, headers)
        .await
        .map_err(|error| match error {
            WebError::Unauthorized => login_redirect(continuation, headers),
            error => error_page(error),
        })?;
    if enforce_two_factor(&identity).is_err() {
        return Err(two_factor_redirect(continuation, headers));
    }
    if !request_has_same_origin(headers, &state.public_origin) || !valid_csrf_token(headers, csrf) {
        return Err(error_page(WebError::CsrfRejected));
    }
    // These actions mutate current-user resources. Optional navigation context
    // cannot grant authority and must not make a personal write depend on an
    // organization list or sandbox inventory being available.
    let cookie = canonical_cookie(headers).map_err(|()| login_redirect(continuation, headers))?;
    Ok((identity, cookie))
}

fn settings_redirect(code: &str, error: bool, headers: &HeaderMap) -> Response {
    let key = if error { "error" } else { "message" };
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    query.append_pair(key, code);
    redirect(
        format!("{SETTINGS_PATH}?{}#sessions", query.finish()),
        headers,
    )
}

#[derive(Debug, Deserialize)]
pub(super) struct SendVerificationForm {
    #[serde(rename = "_csrf")]
    csrf: String,
}

#[derive(Debug, Deserialize)]
struct SendVerificationReply {
    #[serde(default)]
    sent: bool,
    #[serde(default)]
    already_verified: bool,
}

/// Sends the signed-in account a new email verification link, for an
/// address that is not verified yet (a lost or expired first link).
pub(super) async fn send_verification_action(
    State(state): State<AppState>,
    headers: HeaderMap,
    form: Result<Form<SendVerificationForm>, axum::extract::rejection::FormRejection>,
) -> Response {
    let Ok(Form(form)) = form else {
        return private(error_page(WebError::Forbidden));
    };
    let cookie = match mutation_cookie(&state, &headers, &form.csrf, SETTINGS_PATH).await {
        Ok(cookie) => cookie,
        Err(response) => return private(response),
    };
    let reply = crate::raw_auth::post_json::<_, SendVerificationReply>(
        &state,
        "/api/auth/send-verification-email",
        Some(cookie),
        &serde_json::json!({}),
    )
    .await;
    private(match reply {
        Ok(reply) if reply.status == StatusCode::UNAUTHORIZED => {
            login_redirect(SETTINGS_PATH, &headers)
        }
        Ok(reply) if reply.status.is_success() => match reply.body {
            Some(body) if body.already_verified => {
                account_redirect("email-already-verified", false, &headers)
            }
            Some(body) if body.sent => account_redirect("verification-sent", false, &headers),
            _ => account_redirect("verification-unavailable", true, &headers),
        },
        _ => account_redirect("verification-unavailable", true, &headers),
    })
}

fn account_redirect(code: &str, error: bool, headers: &HeaderMap) -> Response {
    let key = if error { "error" } else { "message" };
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    query.append_pair(key, code);
    redirect(
        format!("{SETTINGS_PATH}?{}#account-details", query.finish()),
        headers,
    )
}

fn approved_account_message(code: &str) -> &'static str {
    match code {
        "verification-sent" => {
            "We emailed you a verification link. It works for 24 hours; a newer link replaces it."
        }
        "email-already-verified" => "Your email is already verified.",
        _ => "",
    }
}

fn approved_account_error(code: &str) -> &'static str {
    match code {
        "verification-unavailable" => {
            "The verification email could not be sent. Try again in a moment."
        }
        _ => "",
    }
}

fn approved_organizations_message(code: &str) -> &'static str {
    match code {
        "organization-left" => "You left the organization.",
        _ => "",
    }
}

fn approved_organizations_error(code: &str) -> &'static str {
    match code {
        "last-owner" => "Make someone else an owner first, or delete the organization.",
        "leave-failed" => "You could not leave the organization. Reload and try again.",
        _ => "",
    }
}

#[derive(Debug, Deserialize)]
pub(super) struct LeaveOrganizationForm {
    #[serde(rename = "_csrf")]
    csrf: String,
    org_id: String,
}

/// Leaves one organization: the account's own membership removal (#4519).
/// The server refuses the last owner; the page says what to do instead.
pub(super) async fn leave_organization_action(
    State(state): State<AppState>,
    headers: HeaderMap,
    form: Result<Form<LeaveOrganizationForm>, axum::extract::rejection::FormRejection>,
) -> Response {
    let Ok(Form(form)) = form else {
        return private(error_page(WebError::Forbidden));
    };
    let (identity, cookie) =
        match mutation_identity(&state, &headers, &form.csrf, SETTINGS_PATH).await {
            Ok(passed) => passed,
            Err(response) => return private(response),
        };
    let left =
        crate::organization_connect::remove_member(&state, cookie, form.org_id, identity.id).await;
    private(match leave_outcome(&left) {
        Some((code, error)) => organizations_redirect(code, error, &headers),
        None => login_redirect(SETTINGS_PATH, &headers),
    })
}

/// The page outcome of leaving: a message or error code, or `None` when the
/// session ended and the user must sign in again.
fn leave_outcome(left: &Result<(), connectrpc::ConnectError>) -> Option<(&'static str, bool)> {
    match left {
        Ok(()) => Some(("organization-left", false)),
        Err(error) if error.code == ErrorCode::Unauthenticated => None,
        Err(error) if crate::view::connect_error_reason(error).as_deref() == Some("LAST_OWNER") => {
            Some(("last-owner", true))
        }
        Err(_) => Some(("leave-failed", true)),
    }
}

fn organizations_redirect(code: &str, error: bool, headers: &HeaderMap) -> Response {
    let key = if error { "error" } else { "message" };
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    query.append_pair(key, code);
    redirect(
        format!("{SETTINGS_PATH}?{}#organizations", query.finish()),
        headers,
    )
}

fn approved_message(code: &str) -> &'static str {
    match code {
        "session-revoked" => {
            "Session signed out. Sandbox terminals and provider credentials are unchanged."
        }
        _ => "",
    }
}

fn approved_error(code: &str) -> &'static str {
    match code {
        "invalid-session-page" => "That session page is invalid. Review the first page below.",
        "account-changed" => {
            "Your account changed. Review the refreshed sessions before trying again."
        }
        "session-controls-unavailable" => {
            "Session controls are unavailable. Reload before trying again."
        }
        "session-no-longer-available" => {
            "That session is no longer available. Review the refreshed list below."
        }
        "session-outcome-unknown" => {
            "The sign-out outcome could not be confirmed. Review the refreshed list before trying again."
        }
        _ => "",
    }
}

#[cfg(test)]
mod tests {
    use askama::Template as _;

    use super::*;
    use crate::{templates::SettingsTemplate, view::DashboardView};

    fn dashboard_view() -> DashboardView {
        DashboardView {
            account_id: "synthetic-account".to_owned(),
            user_name: "Dashboard User".into(),
            csrf_token: Default::default(),
            is_admin: false,
            organizations: Vec::new(),
            has_organizations: false,
            organization_navigation_unavailable: false,
            new_organization_url: "/organizations/new/".into(),
            settings_url: SETTINGS_PATH.into(),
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
        }
    }

    fn organization(slug: &str, role: &'static str, only_owner: bool) -> OrganizationRow {
        OrganizationRow {
            id: format!("id-{slug}"),
            name: slug.to_uppercase(),
            slug: slug.to_owned(),
            role,
            can_admin: role != "Member",
            billing_plan: String::new(),
            url: format!("/{slug}/"),
            joined: "Nov 13, 2026".into(),
            only_owner,
            agent_chat: false,
            automations: false,
            gvisor_environments: false,
            tailscale: false,
            cloud_activation_pending: false,
            assistant_channels: false,
            artifacts: false,
            mesh_inbox: false,
            otel_export: false,
        }
    }

    fn render_organizations(settings: &SettingsPageView) -> String {
        SettingsTemplate {
            view: &dashboard_view(),
            settings,
        }
        .render()
        .expect("render settings")
    }

    /// The account page lists each organization with the role and when the
    /// user joined, and offers Leave behind a confirmation; the only owner
    /// is told why it cannot leave (#4519).
    #[test]
    fn organizations_are_listed_with_their_role_and_leave_is_confirmed_or_explained() {
        let settings = SettingsPageView {
            csrf_token: "csrf".into(),
            organizations_available: true,
            organizations: vec![
                organization("acme", "Member", false),
                organization("solo", "Owner", true),
            ],
            ..Default::default()
        };
        let body = render_organizations(&settings)
            .replace("&#39;", "'")
            .replace("&#x27;", "'");

        assert!(body.contains(r#"<a href="/acme/">ACME</a>"#));
        assert!(body.contains("Member · Joined Nov 13, 2026"));
        assert!(body.contains(r#"data-dialog-open="leave-organization-acme""#));
        assert!(body.contains("Leave ACME?"));
        assert!(body.contains(r#"<input type="hidden" name="org_id" value="id-acme">"#));
        assert!(body.contains(r#"action="/settings/_actions/organizations/leave""#));

        assert!(body.contains(
            "You're its only owner. Make someone else an owner first, or delete the organization."
        ));
        // The disabled Leave names its organization and is described by the
        // reason, so a screen reader hears why it cannot be used.
        assert!(body.contains(
            r#"disabled aria-describedby="leave-organization-solo-help"><span>Leave</span><span class="cw-sr-only"> SOLO</span>"#
        ));
        assert!(body.contains(r#"<p id="leave-organization-solo-help">You're its only owner."#));
        assert!(body.contains(r#"<span>Leave</span><span class="cw-sr-only"> ACME</span>"#));
        assert!(!body.contains(r#"data-dialog-open="leave-organization-solo""#));
        assert!(!body.contains(r#"value="id-solo""#));
    }

    #[test]
    fn no_organization_offers_create_and_invitations_and_an_outage_says_so() {
        let empty = SettingsPageView {
            organizations_available: true,
            ..Default::default()
        };
        let body = render_organizations(&empty)
            .replace("&#39;", "'")
            .replace("&#x27;", "'");
        assert!(body.contains("You're not in an organization yet."));
        assert!(body.contains(r#"href="/organizations/new/""#));
        assert!(body.contains(r#"href="/settings/invitations/""#));

        let unavailable = render_organizations(&SettingsPageView::default());
        assert!(unavailable.contains("Your organizations could not be loaded."));
        assert!(!unavailable.contains("You're not in an organization yet."));
    }

    #[test]
    fn leaving_reports_its_outcome_and_names_the_last_owner_rule() {
        use connectrpc::{ConnectError, ErrorCode};
        assert_eq!(leave_outcome(&Ok(())), Some(("organization-left", false)));
        assert_eq!(
            leave_outcome(&Err(ConnectError::new(
                ErrorCode::Unauthenticated,
                "signed out"
            ))),
            None
        );
        assert_eq!(
            leave_outcome(&Err(ConnectError::new(ErrorCode::Internal, "boom"))),
            Some(("leave-failed", true))
        );
        let mut last_owner = ConnectError::new(
            ErrorCode::FailedPrecondition,
            "you are the organization's only owner; make someone else an owner first, or delete the organization",
        );
        last_owner
            .details
            .push(connectrpc::ErrorDetail::from_message(
                "google.rpc.ErrorInfo",
                &codewire_proto::google::rpc::ErrorInfo {
                    domain: "codewire.sh".into(),
                    reason: "LAST_OWNER".into(),
                    ..Default::default()
                },
            ));
        assert_eq!(leave_outcome(&Err(last_owner)), Some(("last-owner", true)));
        assert_eq!(
            approved_organizations_error("last-owner"),
            "Make someone else an owner first, or delete the organization."
        );
        assert_eq!(
            approved_organizations_message("organization-left"),
            "You left the organization."
        );
        assert_eq!(approved_organizations_message("session-revoked"), "");
        assert_eq!(approved_message("organization-left"), "");
    }

    #[test]
    fn optional_outages_keep_unaffected_controls_and_hide_unknown_mutations() {
        let settings = SettingsPageView {
            csrf_token: "csrf".into(),
            account_name: "Dashboard User".into(),
            ..Default::default()
        };
        let body = SettingsTemplate {
            view: &dashboard_view(),
            settings: &settings,
        }
        .render()
        .expect("render degraded settings");

        assert!(body.contains("Session controls are unavailable"));
        assert!(body.contains("Dashboard User"));
        assert!(body.contains("/settings/_actions/sign-out"));
        assert!(!body.contains("/settings/_actions/sessions/revoke"));
        assert!(body.contains("/settings/"));
        assert!(!body.contains("upstream-sensitive-detail"));
        assert!(!body.contains("/settings/_actions/git-identity"));
    }

    #[test]
    fn retired_account_credential_products_are_absent_from_settings() {
        let settings = SettingsPageView {
            csrf_token: "csrf".into(),
            ..Default::default()
        };
        let body = SettingsTemplate {
            view: &dashboard_view(),
            settings: &settings,
        }
        .render()
        .expect("render account settings");

        for retired in [
            "Git authentication",
            "Create SSH key",
            "Regenerate key",
            "/settings/_actions/credentials/",
            "/settings/_actions/ssh/",
            "Connect GitHub",
            "/settings/_actions/github/",
            "/api/v1/github/",
        ] {
            assert!(
                !body.contains(retired),
                "retired surface remains: {retired}"
            );
        }
        assert!(!body.contains("Git identity"));
        assert!(!body.contains("/settings/_actions/git-identity"));
        for section in ["Account details", "Security", "Active sessions"] {
            assert!(body.contains(section));
        }
        assert!(!body.contains("href=\"/settings/security/"));
        assert!(!body.contains("href=\"/settings/sessions/"));
    }

    #[test]
    fn account_inventory_renders_all_rows_and_exact_native_confirmations() {
        let settings = SettingsPageView {
            account_id: "account-1".into(),
            csrf_token: "synthetic-csrf".into(),
            sessions_available: true,
            current_session_id: "session-current".into(),
            current_session_expiry: "September 17, 2026".into(),
            sessions: vec![
                AccountSessionRowView {
                    id: "session-current".into(),
                    current: true,
                    ..Default::default()
                },
                AccountSessionRowView {
                    id: "session-other".into(),
                    ..Default::default()
                },
            ],
            current_session_listed: true,
            first_sessions_url: "/settings/?org=sample#sessions".into(),
            next_sessions_url: "/settings/?org=sample&cursor=session-other#sessions".into(),
            ..Default::default()
        };
        let body = SettingsTemplate {
            view: &dashboard_view(),
            settings: &settings,
        }
        .render()
        .unwrap();
        // Other sessions are revoked through an exact native confirmation.
        assert_eq!(
            body.matches("name=\"account_id\" value=\"account-1\"")
                .count(),
            1
        );
        assert!(body.contains("name=\"session_id\" value=\"session-other\""));
        assert!(body.contains("data-dialog-open=\"revoke-session-session-other\""));
        assert!(body.contains("data-dialog id=\"revoke-session-session-other\""));
        assert_eq!(
            body.matches("data-dialog-close autofocus>Cancel").count(),
            1
        );
        // This browser's row signs it out directly, and it is the only sign-out form.
        assert!(!body.contains("revoke-session-session-current"));
        assert_eq!(body.matches("id=\"sign-out\"").count(), 1);
        assert_eq!(
            body.matches(">Sign out of this browser</button>").count(),
            1
        );
        assert!(!body.contains("First page"));
        assert!(body.contains("Next page"));
        assert!(body.contains("cursor=session-other"));
        assert!(!body.contains("<dialog open"));
        assert!(!body.contains("Session controls are unavailable"));
    }

    #[test]
    fn personal_navigation_is_consistent_on_account_credentials_and_organization_pages() {
        for nav in [
            include_str!("../../templates/settings-nav.html"),
            include_str!("../../templates/organization-settings-nav.html"),
        ] {
            assert!(nav.contains("settings-navigation.html"));
            assert!(!nav.contains("/settings/security/"));
            assert!(!nav.contains("/settings/sessions/"));
        }
        let navigation = include_str!("../../templates/settings-navigation.html");
        assert!(navigation.contains("/settings/credentials/"));
        assert!(!navigation.contains("/settings/secrets/"));
        assert!(navigation.contains("/hosts/"));
        assert!(!navigation.contains("/settings/security/"));
        assert!(!navigation.contains("/settings/sessions/"));
    }

    #[test]
    fn only_a_current_session_acknowledgement_clears_the_browser_cookie() {
        let headers = HeaderMap::new();
        for current in [false, true] {
            let response = revocation_response(
                "https://app.example.test",
                &headers,
                Ok(account_sessions::Revoked {
                    revoked: true,
                    current_session_revoked: current,
                }),
            );
            assert_eq!(response.headers().contains_key(header::SET_COOKIE), current);
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            assert_eq!(response.headers()[header::VARY], "Cookie");
            if current {
                assert_eq!(response.headers()[header::LOCATION], "/login");
                let cookie = response.headers()[header::SET_COOKIE].to_str().unwrap();
                assert!(cookie.contains("codewire.session_token="));
                assert!(cookie.contains("Max-Age=0"));
            } else {
                assert_eq!(
                    response.headers()[header::LOCATION],
                    "/settings/?message=session-revoked#sessions"
                );
            }
        }
        for failure in [
            account_sessions::Failure::UnknownOutcome,
            account_sessions::Failure::NoLongerAvailable,
            account_sessions::Failure::Forbidden,
        ] {
            let response = revocation_response("https://app.example.test", &headers, Err(failure));
            assert!(!response.headers().contains_key(header::SET_COOKIE));
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            assert!(
                !response.headers()[header::LOCATION]
                    .to_str()
                    .unwrap()
                    .contains("message=session-revoked")
            );
        }
    }

    fn enrolled_settings() -> SettingsPageView {
        SettingsPageView {
            account_id: "account-1".into(),
            csrf_token: "synthetic-csrf".into(),
            two_factor_enabled: true,
            sessions_available: true,
            current_session_id: "session-current".into(),
            sessions: vec![
                AccountSessionRowView {
                    id: "session-current".into(),
                    current: true,
                    ..Default::default()
                },
                AccountSessionRowView {
                    id: "session-other".into(),
                    ..Default::default()
                },
            ],
            current_session_listed: true,
            ..Default::default()
        }
    }

    fn render(settings: &SettingsPageView) -> String {
        SettingsTemplate {
            view: &dashboard_view(),
            settings,
        }
        .render()
        .unwrap()
    }

    #[test]
    fn an_unverified_email_offers_a_new_verification_link() {
        let mut settings = enrolled_settings();
        settings.email_verified = false;
        settings.csrf_token = "csrf".into();
        let body = render(&settings);
        assert!(body.contains(r#"<span class="cw-status cw-status--quiet" data-tone="warning">Not verified</span><form method="post" action="/settings/_actions/send-verification"><input type="hidden" name="_csrf" value="csrf"><button class="cw-text-action" type="submit">Send verification email</button></form>"#));

        settings.email_verified = true;
        let body = render(&settings);
        assert!(body.contains(
            r#"<span class="cw-status cw-status--quiet" data-tone="success">Verified</span>"#
        ));
        assert!(!body.contains("send-verification"));

        // The outcome shows in Account details, not with the sessions.
        settings.account_message = approved_account_message("verification-sent").to_owned();
        let body = render(&settings);
        let details = body.split_once("id=\"account-details\"").unwrap().1;
        let details = details.split_once("id=\"security\"").unwrap().0;
        assert!(details.contains("We emailed you a verification link."));
        assert_eq!(
            approved_account_error("verification-unavailable"),
            "The verification email could not be sent. Try again in a moment."
        );
        assert_eq!(approved_account_message("unknown"), "");
    }

    #[test]
    fn a_security_row_puts_its_status_with_the_title_and_the_text_under_it() {
        let body = render(&enrolled_settings());
        assert!(body.contains(r#"<li class="cw-security-row"><h3>Two-factor authentication <span class="cw-status cw-status--quiet" data-tone="success">Enabled</span></h3><p>Sign-in asks for a code from your authenticator app. Recovery codes each work once.</p><div class="cw-security-actions"><form class="cw-dialog-launcher""#));
        assert!(body.contains(r#"<li class="cw-security-row"><h3>Password</h3><p>Get a reset link by email.</p><div class="cw-security-actions"><a class="cw-text-action" href="/forgot-password">Reset password</a></div></li>"#));
    }

    #[test]
    fn security_offers_factor_changes_only_for_an_enrolled_account() {
        let mut settings = enrolled_settings();
        settings.two_factor_enabled = false;
        let body = render(&settings);
        assert!(body.contains("Add a code from an authenticator app to every sign-in."));
        assert!(body.contains("href=\"/setup-2fa?return_to=%2Fsettings%2F\""));
        for absent in [
            "Replace authenticator",
            "Regenerate recovery codes",
            "/settings/_actions/two-factor/",
        ] {
            assert!(!body.contains(absent), "{absent}");
        }

        let body = render(&enrolled_settings());
        assert!(body.contains(
            "Sign-in asks for a code from your authenticator app. Recovery codes each work once."
        ));
        // Native GET launchers carry only the dialog name and work without
        // scripting; scripting opens the same dialog in place.
        for dialog in ["replace-authenticator", "regenerate-recovery-codes"] {
            assert!(body.contains(&format!(
                "<form class=\"cw-dialog-launcher\" method=\"get\" action=\"/settings/#{dialog}\"><input type=\"hidden\" name=\"dialog\" value=\"{dialog}\"><button"
            )));
            assert!(body.contains(&format!("data-dialog id=\"{dialog}\"")));
        }
        assert!(!body.contains("data-dialog-auto-open"));
        // One-time dialogs exist only in the POST response that made them.
        for one_time in [
            "replace-authenticator-confirm",
            "replace-authenticator-done",
            "recovery-codes-done",
            "data-testid=\"recovery-code\"",
        ] {
            assert!(!body.contains(one_time), "{one_time}");
        }
        // Proof fields are labelled, cleared on close and never prefilled.
        for id in [
            "replace-authenticator-password",
            "replace-authenticator-proof",
            "regenerate-recovery-codes-password",
            "regenerate-recovery-codes-proof",
        ] {
            assert!(body.contains(&format!("<label class=\"cw-label\" for=\"{id}\">")));
            let input = body.split(&format!("id=\"{id}\"")).nth(1).unwrap();
            let input = &input[..input.find('>').unwrap()];
            assert!(input.contains("data-dialog-private") && input.contains("required"));
            assert!(!input.contains("value="));
        }
        assert_eq!(body.matches("autocomplete=\"current-password\"").count(), 2);
    }

    #[test]
    fn url_launchers_open_only_proof_dialogs_for_an_enrolled_account() {
        assert_eq!(
            approved_dialog("replace-authenticator", true),
            "replace-authenticator"
        );
        assert_eq!(
            approved_dialog("regenerate-recovery-codes", true),
            "regenerate-recovery-codes"
        );
        for dialog in [
            "replace-authenticator-confirm",
            "replace-authenticator-done",
            "recovery-codes-done",
            "unknown",
        ] {
            assert_eq!(approved_dialog(dialog, true), "");
        }
        assert_eq!(approved_dialog("replace-authenticator", false), "");
        let mut settings = enrolled_settings();
        settings.two_factor.active = approved_dialog("regenerate-recovery-codes", true);
        let body = render(&settings);
        assert_eq!(body.matches("data-dialog-auto-open").count(), 1);
        assert!(body.contains(
            "id=\"regenerate-recovery-codes\" aria-labelledby=\"regenerate-recovery-codes-title\" data-dialog-auto-open"
        ));
        assert_eq!(approved_security_error("unknown"), "");
        assert!(approved_security_error("account-changed").contains("Nothing changed"));
    }

    #[test]
    fn one_time_values_are_escaped_and_shown_only_in_their_dialog() {
        let mut settings = enrolled_settings();
        settings.two_factor = TwoFactorDialogView {
            active: "replace-authenticator-confirm",
            replacement_id: "0123456789abcdef0123456789abcdef".into(),
            qr_svg: "<svg data-synthetic-qr></svg>".into(),
            setup_key: "<UNSAFE-KEY>".into(),
            expires: "October 1, 2026".into(),
            ..Default::default()
        };
        let body = render(&settings);
        assert_eq!(body.matches("data-dialog-auto-open").count(), 1);
        assert!(body.contains("id=\"replace-authenticator-confirm\" aria-labelledby=\"replace-authenticator-confirm-title\" data-dialog-auto-open"));
        assert!(body.contains("<svg data-synthetic-qr></svg>"));
        assert!(!body.contains("<UNSAFE-KEY>"));
        assert!(body.contains("&lt;UNSAFE-KEY&gt;") || body.contains("&#60;UNSAFE-KEY&#62;"));
        assert!(
            body.contains("name=\"replacement_id\" value=\"0123456789abcdef0123456789abcdef\"")
        );
        assert!(body.contains("Your current authenticator keeps working until you confirm."));

        // A rejected code reopens confirmation without the key or QR code.
        settings.two_factor.qr_svg.clear();
        settings.two_factor.setup_key.clear();
        settings.two_factor.error = "That code doesn't match the new authenticator.".into();
        let body = render(&settings);
        assert!(!body.contains("data-synthetic-qr") && !body.contains("UNSAFE-KEY"));
        assert!(
            body.contains("role=\"alert\">That code doesn&#39;t match")
                || body.contains("role=\"alert\">That code doesn&#x27;t match")
        );

        settings.two_factor = TwoFactorDialogView {
            active: "replace-authenticator-done",
            backup_codes: vec!["<unsafe-code>".into(), "0123456789".into()],
            ..Default::default()
        };
        settings.sessions_replaced = true;
        settings.sessions.clear();
        settings.current_session_listed = false;
        let body = render(&settings);
        assert_eq!(body.matches("data-testid=\"recovery-code\"").count(), 2);
        assert!(!body.contains("<unsafe-code>"));
        assert!(body.contains("<a class=\"cw-button\" href=\"/settings/#security\">Done</a>"));
        assert!(body.contains("Reload sessions"));
        assert!(!body.contains("session-other"));
        assert_eq!(body.matches("id=\"sign-out\"").count(), 1);
        assert!(!body.contains("Session controls are unavailable"));
    }

    fn deletion_organization(
        name: &str,
        url: &str,
        detail: &str,
    ) -> AccountDeletionOrganizationView {
        AccountDeletionOrganizationView {
            name: name.into(),
            url: url.into(),
            detail: detail.into(),
        }
    }

    #[test]
    fn the_account_page_ends_with_the_delete_account_card() {
        let settings = SettingsPageView {
            csrf_token: "csrf".into(),
            ..Default::default()
        };
        let body = SettingsTemplate {
            view: &dashboard_view(),
            settings: &settings,
        }
        .render()
        .expect("render account settings");
        let card = body
            .find("cw-section cw-section--danger")
            .expect("danger section");
        assert!(card > body.find("id=\"sessions\"").expect("sessions card"));
        assert!(body.contains("href=\"/settings/delete-account/\""));
    }

    /// #4823: with no organization going with the account, the warning says
    /// only that the account goes; organizations it only leaves stay.
    #[test]
    fn the_delete_account_page_without_owned_organizations_says_only_the_account_goes() {
        let page = AccountDeletionPageView {
            account_id: "synthetic-account".into(),
            email: "a@example.test".into(),
            email_pattern: exact_pattern("a@example.test"),
            csrf_token: "csrf".into(),
            shared: vec![deletion_organization(
                "Team",
                "/team/",
                "You are a member; the organization stays",
            )],
            ..Default::default()
        };
        let body = AccountDeletionTemplate {
            view: &dashboard_view(),
            page: &page,
        }
        .render()
        .expect("render delete account")
        .replace("&#39;", "'")
        .replace("&#x27;", "'")
        .replace("&#34;", "&quot;");
        assert!(
            body.contains("Deleting your account permanently removes it. This can't be undone.")
        );
        assert!(!body.contains("Deleted with your account&quot; and all"));
    }

    #[test]
    fn the_delete_account_page_lists_what_goes_and_needs_the_typed_email() {
        let page = AccountDeletionPageView {
            account_id: "synthetic-account".into(),
            email: "a.b+c@example.test".into(),
            email_pattern: exact_pattern("a.b+c@example.test"),
            csrf_token: "csrf".into(),
            personal: vec![deletion_organization(
                "Solo",
                "/solo/",
                "2 environments deleted with it",
            )],
            shared: vec![deletion_organization(
                "Team",
                "/team/",
                "You are a member; the organization stays",
            )],
            ..Default::default()
        };
        let body = AccountDeletionTemplate {
            view: &dashboard_view(),
            page: &page,
        }
        .render()
        .expect("render delete account")
        .replace("&#39;", "'")
        .replace("&#x27;", "'")
        .replace("&#34;", "&quot;");
        for text in [
            "Solo",
            "2 environments deleted with it",
            "Team",
            "Deleting your account permanently removes it, the organizations under &quot;Deleted with your account&quot; and all their resources. This can't be undone.",
            "action=\"/settings/_actions/delete-account\"",
            "name=\"_csrf\" value=\"csrf\"",
            "name=\"account_id\" value=\"synthetic-account\"",
            "pattern=\"a\\.b\\+c@example\\.test\"",
        ] {
            assert!(body.contains(text), "missing {text}");
        }
        assert!(!body.contains("Transfer or delete these organizations first"));
    }

    #[test]
    fn a_sole_owner_sees_the_organizations_to_transfer_and_no_form() {
        let page = AccountDeletionPageView {
            account_id: "synthetic-account".into(),
            email: "owner@example.test".into(),
            blocking: vec![deletion_organization("Team", "/team/members/", "3 members")],
            ..Default::default()
        };
        let body = AccountDeletionTemplate {
            view: &dashboard_view(),
            page: &page,
        }
        .render()
        .expect("render refused delete account");
        assert!(body.contains("Transfer or delete these organizations first"));
        assert!(body.contains("href=\"/team/members/\""));
        assert!(!body.contains("/settings/_actions/delete-account"));
    }

    #[test]
    fn deletion_helpers_escape_the_pattern_and_round_credit_down_to_cents() {
        assert_eq!(
            exact_pattern("a.b+c(d)@x.test"),
            "a\\.b\\+c\\(d\\)@x\\.test"
        );
        assert_eq!(
            exact_pattern("plain-name_1@example.test"),
            "plain-name_1@example\\.test"
        );
        assert_eq!(count(1, "member", "members"), "1 member");
        assert_eq!(article("owner"), "an owner");
        assert_eq!(article("member"), "a member");
        assert_eq!(approved_delete_account_error("unknown"), "");
    }

    #[test]
    fn settings_sidebar_inventory_and_modal_exclusions_match_contract() {
        let mut view = dashboard_view();
        view.has_selected_organization = true;
        view.selected_organization_name = "Acme".into();
        view.selected_organization_slug = "acme".into();
        view.selected_organization_url = "/acme/".into();
        view.is_admin = true;
        let settings = SettingsPageView {
            csrf_token: "csrf".into(),
            ..Default::default()
        };
        let body = SettingsTemplate {
            view: &view,
            settings: &settings,
        }
        .render()
        .expect("render account settings with org and admin");

        let nav_start = body
            .find(r#"<nav class="cw-context-nav-links""#)
            .expect("settings navigation");
        let nav_end = body[nav_start..].find("</nav>").expect("end of nav") + nav_start;
        let nav = &body[nav_start..nav_end];

        for expected in [
            r#"<li><a class="cw-nav-link" href="/settings/" aria-current="page">Account</a></li>"#,
            r#"<li><a class="cw-nav-link" href="/settings/credentials/">Credentials</a></li>"#,
            r#"<li><a class="cw-nav-link" href="/settings/api-keys/">API keys</a></li>"#,
            r#"<li><a class="cw-nav-link" href="/settings/invitations/">Invitations</a></li>"#,
            r#"<li data-settings-modal-exclude><a class="cw-nav-link" href="/acme/">Sandboxes</a></li>"#,
            r#"<li data-settings-modal-exclude><a class="cw-nav-link" href="/acme/snapshots/">Snapshots</a></li>"#,
            r#"<li><a class="cw-nav-link" href="/acme/presets/">Presets</a></li>"#,
            r#"<li><a class="cw-nav-link" href="/acme/secrets/">Secrets</a></li>"#,
            r#"<li><a class="cw-nav-link" href="/acme/network-policies/">Network policies</a></li>"#,
            r#"<li><a class="cw-nav-link" href="/acme/hosts/">Hosts</a></li>"#,
            r#"<li><a class="cw-nav-link" href="/acme/tailscale/">Tailscale</a></li>"#,
            r#"<li><a class="cw-nav-link" href="/acme/api-keys/">API keys</a></li>"#,
            r#"<li><a class="cw-nav-link" href="/acme/members/">Members</a></li>"#,
            r#"<li><a class="cw-nav-link" href="/acme/billing/">Billing</a></li>"#,
            r#"<h3 id="settings-admin-title" class="cw-section-label">Admin</h3>"#,
            r#"<ul aria-labelledby="settings-admin-title">"#,
            r#"href="/admin/">Overview</a>"#,
            r#"href="/admin/accounts/">Accounts</a>"#,
            r#"href="/admin/organizations/">Organizations</a>"#,
            r#"href="/admin/rate-limits/">Rate limits</a>"#,
            r#"href="/admin/billing/">Billing catalog</a>"#,
            r#"href="/admin/pricing/">Pricing</a>"#,
            r#"href="/admin/audit/">Audit log</a>"#,
            r#"href="/admin/feedback/">Feedback</a>"#,
        ] {
            assert!(nav.contains(expected), "settings nav missing {expected}");
        }

        // Personal and Organization Settings links must never carry data-settings-modal-exclude.
        assert!(
            !nav.contains(
                r#"data-settings-modal-exclude><a class="cw-nav-link" href="/settings/""#
            )
        );
    }
}

#[cfg(test)]
#[path = "account_two_factor_tests.rs"]
mod account_two_factor_tests;

#[cfg(test)]
#[path = "account_deletion_tests.rs"]
mod account_deletion_tests;
