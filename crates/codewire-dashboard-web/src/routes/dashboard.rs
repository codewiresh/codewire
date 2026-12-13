use axum::{
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    response::Response,
};
use serde::Deserialize;

use crate::{
    account_home,
    auth::{IdentityUser, authenticated_identity, enforce_two_factor},
    connect::organizations,
    dependency::{DependencyResult, PageDependency, resolve_web},
    error::WebError,
    response::{error_page, login_redirect, render_page, render_template, two_factor_redirect},
    routes::{DASHBOARD_PATH, NEW_ORGANIZATION_PATH},
    security::{canonical_cookie, cookie_value},
    state::AppState,
    templates::{AccountHomeTemplate, AccountOverviewTemplate, DashboardTemplate},
    view::{DashboardView, OrganizationContext, OrganizationRow, PageCsrfToken},
};

#[derive(Debug, Default, Deserialize)]
pub(super) struct DashboardQuery {
    /// The remembered organization, added by `remember_organization`.
    #[serde(default)]
    org: String,
}

/// The account home, "Welcome to Codewire" (owner, 2026-11-10). The sidebar
/// shows the remembered organization, or else the first, and the page answers
/// before anything about an organization is read: its Get started checklist
/// and organization cards load as one fragment (`overview_fragment`). Without
/// an organization it offers to create one.
pub(super) async fn dashboard(
    State(state): State<AppState>,
    Query(query): Query<DashboardQuery>,
    headers: HeaderMap,
) -> Response {
    let cookie = match canonical_cookie(&headers) {
        Ok(cookie) => cookie,
        Err(()) => return login_redirect(DASHBOARD_PATH, &headers),
    };
    let (identity, organizations) =
        identity_and_organizations(&state, &headers, cookie.clone()).await;
    let identity = match identity {
        Ok(identity) => identity,
        Err(WebError::Unauthorized) => return login_redirect(DASHBOARD_PATH, &headers),
        Err(error) => return error_page(error),
    };
    if !identity.onboarding_completed() {
        let orgs = organizations.as_deref().unwrap_or(&[]);
        let progress = super::onboarding::resolve_onboarding_progress(
            &state,
            &identity,
            cookie.clone(),
            orgs,
            (!query.org.is_empty()).then_some(query.org.as_str()),
        )
        .await;
        if let Some(target) = progress.first_incomplete_path() {
            return crate::response::redirect(target, &headers);
        }
        super::onboarding::mark_onboarding_completed_best_effort(&state, cookie).await;
        if !progress.org_slug.is_empty() {
            return crate::response::redirect(format!("/{}/", progress.org_slug), &headers);
        }
    }
    if let Err(WebError::TwoFactorRequired) = enforce_two_factor(&identity) {
        return two_factor_redirect(DASHBOARD_PATH, &headers);
    }
    let organizations = match resolve_web(PageDependency::DashboardOrganizations, organizations) {
        Ok(DependencyResult::Available(organizations)) => organizations,
        Ok(DependencyResult::Unavailable) => {
            unreachable!("required dashboard organizations cannot degrade")
        }
        Err(WebError::Unauthorized) => return login_redirect(DASHBOARD_PATH, &headers),
        Err(error) => return error_page(error),
    };
    let mut view = build_dashboard_view(&state, &headers, identity, organizations);
    let current = view
        .organizations
        .iter()
        .find(|organization| organization.slug == query.org)
        .or_else(|| view.organizations.first())
        .map(|row| OrganizationContext::from_row(row).with_i18n(view.i18n));
    match current {
        Some(organization) => {
            view.select_organization(&organization, Vec::new(), false);
            view.sandbox_rail_loading = true;
            render_page(AccountHomeTemplate { view: &view })
        }
        None => render_page(DashboardTemplate { view: &view }),
    }
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct OverviewQuery {
    /// The organization the shell named; the checklist follows it. Only a
    /// hint: it is matched against the caller's own organizations.
    #[serde(default)]
    current: String,
}

/// The account home's checklist and organization cards. Every organization is
/// read at once, each read within a short deadline, and one that fails keeps
/// its card without its figures (`account_home::overview`).
pub(super) async fn overview_fragment(
    State(state): State<AppState>,
    Query(query): Query<OverviewQuery>,
    headers: HeaderMap,
) -> Response {
    let Ok(cookie) = canonical_cookie(&headers) else {
        return login_redirect(DASHBOARD_PATH, &headers);
    };
    let (identity, organizations) =
        identity_and_organizations(&state, &headers, cookie.clone()).await;
    let read = identity.and_then(|identity| {
        enforce_two_factor(&identity)?;
        Ok((identity, organizations?))
    });
    let (identity, organizations) = match read {
        Ok(read) => read,
        Err(WebError::Unauthorized) => return login_redirect(DASHBOARD_PATH, &headers),
        Err(WebError::TwoFactorRequired) => return two_factor_redirect(DASHBOARD_PATH, &headers),
        Err(error) => return error_page(error),
    };
    let overview = account_home::overview(
        &state,
        cookie,
        identity.cli_signed_in(),
        &organizations,
        &query.current,
    )
    .await;
    render_template(
        StatusCode::OK,
        AccountOverviewTemplate {
            overview: &overview,
            i18n: crate::i18n::I18n::new(crate::i18n::Locale::from_headers(&headers)),
        },
    )
}

pub(super) async fn dashboard_view(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<DashboardView, WebError> {
    let cookie = canonical_cookie(headers).map_err(|()| WebError::Unauthorized)?;
    let (identity, organizations) = identity_and_organizations(state, headers, cookie).await;
    let identity = identity?;
    enforce_two_factor(&identity)?;
    let organizations = match resolve_web(PageDependency::DashboardOrganizations, organizations)? {
        DependencyResult::Available(organizations) => organizations,
        DependencyResult::Unavailable => {
            unreachable!("required dashboard organizations cannot degrade")
        }
    };
    Ok(build_dashboard_view(
        state,
        headers,
        identity,
        organizations,
    ))
}

fn build_dashboard_view(
    state: &AppState,
    headers: &HeaderMap,
    identity: IdentityUser,
    mut organizations: Vec<OrganizationRow>,
) -> DashboardView {
    if !identity.cloud_activated() {
        for organization in &mut organizations {
            organization.cloud_activation_pending = true;
        }
    }
    let has_organizations = !organizations.is_empty();
    let user_name = identity.display_name().to_owned();
    let preferred_locale = identity.preferred_locale();
    super::preferences::sync_logged_out_cookie_to_profile(state, headers, preferred_locale);
    DashboardView {
        account_id: identity.id,
        user_name,
        csrf_token: PageCsrfToken::from_headers(headers),
        is_admin: identity.is_admin,
        organizations,
        has_organizations,
        organization_navigation_unavailable: false,
        new_organization_url: NEW_ORGANIZATION_PATH.to_owned(),
        settings_url: "/settings/".to_owned(),
        has_selected_organization: false,
        selected_organization_name: String::new(),
        selected_organization_slug: String::new(),
        selected_organization_url: String::new(),
        selected_organization_automations: false,
        selected_organization_assistant_channels: false,
        selected_organization_tailscale: false,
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
        sidebar_collapsed: sidebar_collapsed(headers),
        support_mailto: state.support_mailto.clone(),
        updates_enabled: state.updates.is_some(),
        updates_active: false,
        i18n: crate::i18n::I18n::new(
            preferred_locale.unwrap_or_else(|| crate::i18n::Locale::from_headers(headers)),
        ),
    }
}

/// Load only the authenticated shell fields used by nested product routes.
/// Organization pages load only the account identity and organization state
/// needed to render a sidebar or complete a mutation response.
pub(super) async fn dashboard_shell_view(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<DashboardView, WebError> {
    let cookie = canonical_cookie(headers).map_err(|()| WebError::Unauthorized)?;
    let (identity, organizations) = identity_and_organizations(state, headers, cookie).await;
    let identity = identity?;
    enforce_two_factor(&identity)?;
    Ok(shell_from_organizations(
        state,
        headers,
        &identity,
        organizations?,
        false,
    ))
}

/// The session check and the caller's organizations, requested together.
///
/// The organization read is the caller's own, authorized by the same cookie
/// at orchestration, and it changes nothing; its result is used only after
/// the session check has succeeded and two-factor is enforced. Sending both
/// at once saves one service round trip on every organization page.
pub(super) async fn identity_and_organizations(
    state: &AppState,
    headers: &HeaderMap,
    cookie: axum::http::HeaderValue,
) -> (
    Result<IdentityUser, WebError>,
    Result<Vec<OrganizationRow>, WebError>,
) {
    tokio::join!(
        authenticated_identity(state, headers),
        organizations(state, cookie)
    )
}

/// Build the shared dashboard shell after a route has completed its own
/// identity checks. Admin routes use this to ensure no privileged RPC is sent
/// until the local global-admin bit has been checked.
pub(super) async fn dashboard_shell_view_from_identity(
    state: &AppState,
    headers: &HeaderMap,
    identity: &IdentityUser,
    cookie: axum::http::HeaderValue,
) -> Result<DashboardView, WebError> {
    let organizations = organizations(state, cookie).await?;
    Ok(shell_from_organizations(
        state,
        headers,
        identity,
        organizations,
        false,
    ))
}

fn shell_from_organizations(
    state: &AppState,
    headers: &HeaderMap,
    identity: &IdentityUser,
    mut organizations: Vec<OrganizationRow>,
    organization_navigation_unavailable: bool,
) -> DashboardView {
    if !identity.cloud_activated() {
        for organization in &mut organizations {
            organization.cloud_activation_pending = true;
        }
    }
    let has_organizations = !organizations.is_empty();
    let preferred_locale = identity.preferred_locale();
    super::preferences::sync_logged_out_cookie_to_profile(state, headers, preferred_locale);
    DashboardView {
        account_id: identity.id.clone(),
        user_name: identity.display_name().to_owned(),
        csrf_token: PageCsrfToken::from_headers(headers),
        is_admin: identity.is_admin,
        organizations,
        has_organizations,
        organization_navigation_unavailable,
        new_organization_url: NEW_ORGANIZATION_PATH.to_owned(),
        settings_url: "/settings/".to_owned(),
        has_selected_organization: false,
        selected_organization_name: String::new(),
        selected_organization_slug: String::new(),
        selected_organization_url: String::new(),
        selected_organization_automations: false,
        selected_organization_assistant_channels: false,
        selected_organization_tailscale: false,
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
        sidebar_collapsed: sidebar_collapsed(headers),
        support_mailto: state.support_mailto.clone(),
        updates_enabled: state.updates.is_some(),
        updates_active: false,
        i18n: crate::i18n::I18n::new(
            preferred_locale.unwrap_or_else(|| crate::i18n::Locale::from_headers(headers)),
        ),
    }
}

/// Build the dashboard shell for `/updates` when the browser holds a valid,
/// two-factor-verified session. Signed-out visitors, expired sessions, or
/// unreachable identity fall back to `None` so `/updates` always renders its
/// public standalone page cleanly.
pub(super) async fn optional_updates_shell_view(
    state: &AppState,
    headers: &HeaderMap,
    selected_slug: &str,
) -> Option<DashboardView> {
    let cookie = canonical_cookie(headers).ok()?;
    let (identity, organizations) = identity_and_organizations(state, headers, cookie).await;
    let identity = identity.ok()?;
    enforce_two_factor(&identity).ok()?;
    let (organizations, unavailable) = match organizations {
        Ok(rows) => (rows, false),
        Err(_) => (Vec::new(), true),
    };
    let mut view = shell_from_organizations(state, headers, &identity, organizations, unavailable);
    let current = view
        .organizations
        .iter()
        .find(|organization| !selected_slug.is_empty() && organization.slug == selected_slug)
        .or_else(|| view.organizations.first())
        .map(|row| OrganizationContext::from_row(row).with_i18n(view.i18n));
    if let Some(organization) = current {
        view.select_organization(&organization, Vec::new(), false);
        view.sandbox_rail_loading = true;
    }
    view.updates_active = true;
    Some(view)
}

/// Whether this browser collapsed the desktop sidebar. The cookie holds only
/// that choice, so the page renders it at once rather than after its script.
pub(crate) fn sidebar_collapsed(headers: &HeaderMap) -> bool {
    cookie_value(headers, SIDEBAR_COOKIE_NAME) == Some("collapsed")
}

pub(crate) const SIDEBAR_COOKIE_NAME: &str = "codewire.sidebar";

/// Authenticated personal-settings context after the session check and
/// organization read finish together, before the optional sidebar rail read
/// runs alongside the page's own data calls.
pub(super) struct PersonalSettingsShell {
    pub(super) identity: IdentityUser,
    pub(super) cookie: axum::http::HeaderValue,
    pub(super) organizations: Vec<OrganizationRow>,
    pub(super) organizations_unavailable: bool,
}

impl PersonalSettingsShell {
    pub(super) async fn finish(
        self,
        state: &AppState,
        headers: &HeaderMap,
        selected_slug: &str,
    ) -> Result<DashboardView, WebError> {
        personal_settings_shell_view_from_organizations(
            state,
            headers,
            &self.identity,
            self.cookie,
            selected_slug,
            self.organizations,
            self.organizations_unavailable,
        )
        .await
    }
}

pub(super) fn resolve_personal_settings_organizations(
    organizations: Result<Vec<OrganizationRow>, WebError>,
) -> Result<(Vec<OrganizationRow>, bool), WebError> {
    let dependency = resolve_web(PageDependency::PersonalSettingsOrganizations, organizations)?;
    Ok(match dependency {
        DependencyResult::Available(rows) => (rows, false),
        DependencyResult::Unavailable => (Vec::new(), true),
    })
}

/// Personal settings have their own authority. An organization is optional
/// navigation context, never a prerequisite for current-user resources.
pub(super) async fn personal_settings_shell_ready(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<PersonalSettingsShell, WebError> {
    if !crate::account_sessions::cookie_authority_is_unique(headers) {
        return Err(WebError::Unauthorized);
    }
    let cookie = canonical_cookie(headers).map_err(|()| WebError::Unauthorized)?;
    // The organization read leaves with the session check, as on organization
    // pages; its result is used only once the session and two-factor pass.
    let (identity, organizations) =
        identity_and_organizations(state, headers, cookie.clone()).await;
    let identity = identity?;
    enforce_two_factor(&identity)?;
    let (organizations, organizations_unavailable) =
        resolve_personal_settings_organizations(organizations)?;
    Ok(PersonalSettingsShell {
        identity,
        cookie,
        organizations,
        organizations_unavailable,
    })
}

pub(super) async fn personal_settings_shell_view(
    state: &AppState,
    headers: &HeaderMap,
    selected_slug: &str,
) -> Result<DashboardView, WebError> {
    personal_settings_shell_ready(state, headers)
        .await?
        .finish(state, headers, selected_slug)
        .await
}

pub(super) async fn personal_settings_shell_view_from_identity(
    state: &AppState,
    headers: &HeaderMap,
    identity: &IdentityUser,
    cookie: axum::http::HeaderValue,
    selected_slug: &str,
) -> Result<DashboardView, WebError> {
    let organizations = organizations(state, cookie.clone()).await;
    personal_settings_shell_view_from_rows(
        state,
        headers,
        identity,
        cookie,
        selected_slug,
        organizations,
    )
    .await
}

pub(super) async fn personal_settings_shell_view_from_rows(
    state: &AppState,
    headers: &HeaderMap,
    identity: &IdentityUser,
    cookie: axum::http::HeaderValue,
    selected_slug: &str,
    organizations: Result<Vec<OrganizationRow>, WebError>,
) -> Result<DashboardView, WebError> {
    let (organizations, unavailable) = resolve_personal_settings_organizations(organizations)?;
    personal_settings_shell_view_from_organizations(
        state,
        headers,
        identity,
        cookie,
        selected_slug,
        organizations,
        unavailable,
    )
    .await
}

/// Reuse the exact memberships already validated by a personal resource route.
/// In particular, one-time creation responses must not start a second optional
/// metadata read after successfully receiving the new secret material.
pub(super) async fn personal_settings_shell_view_from_organizations(
    state: &AppState,
    headers: &HeaderMap,
    identity: &IdentityUser,
    cookie: axum::http::HeaderValue,
    selected_slug: &str,
    organizations: Vec<OrganizationRow>,
    unavailable: bool,
) -> Result<DashboardView, WebError> {
    let mut view = shell_from_organizations(state, headers, identity, organizations, unavailable);
    // Missing or inaccessible context is discarded without resolving any
    // organization that was not returned for this exact authenticated caller.
    let Some(organization) = view
        .organizations
        .iter()
        .find(|row| !selected_slug.is_empty() && row.slug == selected_slug)
        .map(|row| crate::view::OrganizationContext::from_row(row).with_i18n(view.i18n))
    else {
        return Ok(view);
    };
    let rail = resolve_web(
        PageDependency::PersonalSettingsSandboxRail,
        crate::environment_connect::environments(state, cookie, &organization.id, false)
            .await
            .map_err(WebError::Connect),
    )?;
    let (mut sandboxes, available) = match rail {
        DependencyResult::Available(rows) => (rows, true),
        DependencyResult::Unavailable => (Vec::new(), false),
    };
    for environment in &mut sandboxes {
        super::environments::apply_confidential_visibility(state, environment);
        super::environments::apply_sandbox_visibility_presentation(
            &view.account_id,
            organization.can_admin,
            environment,
        );
    }
    view.select_organization(&organization, sandboxes, available);
    Ok(view)
}

/// Apply an optional organization selection to a global authenticated page.
///
/// The selection is resolved exclusively from the caller's accessible
/// organizations. Unknown and inaccessible slugs intentionally share the same
/// not-found response.
pub(super) async fn select_shell_organization(
    state: &AppState,
    cookie: axum::http::HeaderValue,
    view: &mut DashboardView,
    selected_slug: &str,
) -> Result<(), WebError> {
    if selected_slug.is_empty() {
        return Ok(());
    }
    // The selection is only navigation: a slug the caller cannot see selects
    // nothing rather than failing the page.
    let Some(row) = view
        .organizations
        .iter()
        .find(|organization| organization.slug == selected_slug)
    else {
        return Ok(());
    };
    let organization = crate::view::OrganizationContext::from_row(row).with_i18n(view.i18n);
    let rail =
        crate::environment_connect::environments(state, cookie, &organization.id, false).await;
    let rail_available = rail.is_ok();
    let mut sandboxes = rail.unwrap_or_default();
    for environment in &mut sandboxes {
        super::environments::apply_confidential_visibility(state, environment);
        super::environments::apply_sandbox_visibility_presentation(
            &view.account_id,
            organization.can_admin,
            environment,
        );
    }
    view.select_organization(&organization, sandboxes, rail_available);
    Ok(())
}

#[cfg(test)]
#[path = "account_home_tests.rs"]
mod account_home_tests;

#[cfg(test)]
mod tests {
    use axum::http::{HeaderMap, HeaderValue, header};

    use super::sidebar_collapsed;

    #[test]
    fn only_the_sidebar_cookie_collapses_the_sidebar() {
        let mut headers = HeaderMap::new();
        assert!(!sidebar_collapsed(&headers));
        headers.insert(
            header::COOKIE,
            HeaderValue::from_static("codewire.session_token=token; codewire.sidebar=collapsed"),
        );
        assert!(sidebar_collapsed(&headers));
        headers.insert(
            header::COOKIE,
            HeaderValue::from_static("codewire.sidebar=open"),
        );
        assert!(!sidebar_collapsed(&headers));
    }
}
