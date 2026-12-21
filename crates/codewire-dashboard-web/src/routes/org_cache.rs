//! Organization Build Cache settings page (`/{slug}/cache/`, `#7880`,
//! `docs/journeys/build-cache.md` `cache-org-settings-ui`).

use std::collections::BTreeMap;

use axum::{
    Form,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use connectrpc::ErrorCode;
use serde::Deserialize;

use crate::{
    error::WebError,
    org_cache_connect::{
        self, BYTES_PER_GIB, CreateOidcRuleParams, OrgCachePageData, format_bytes,
    },
    response::{error_page, login_redirect, render_page},
    routes::organization_governance::{
        action_context, get_context_without_rail, mutation_redirect,
    },
    security::{csrf_cookie, page_csrf_token, with_csrf_cookie},
    state::AppState,
    templates::OrganizationCacheTemplate,
    view::connect_error_reason,
};

#[derive(Debug, Default, Deserialize)]
pub(super) struct CacheQuery {
    #[serde(default)]
    message: String,
    #[serde(default)]
    error: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct SaveCacheConfigSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    #[serde(default)]
    enabled: Option<String>,
    quota_gib: String,
    protected_reserve_pct: String,
    default_ttl_days: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct PurgeScopeSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    scope: String,
    #[serde(default)]
    prefix: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct CreateOidcRuleSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    name: String,
    #[serde(default)]
    priority: String,
    issuer: String,
    repository: String,
    #[serde(default)]
    event_name: String,
    #[serde(default)]
    git_ref: String,
    #[serde(default)]
    ref_type: String,
    #[serde(default)]
    workflow_ref: String,
    #[serde(default)]
    read_scopes: String,
    #[serde(default)]
    write_scope_template: String,
    #[serde(default)]
    proto_webdav: Option<String>,
    #[serde(default)]
    proto_cas: Option<String>,
    #[serde(default)]
    proto_turbo: Option<String>,
    #[serde(default)]
    proto_gha: Option<String>,
    #[serde(default)]
    max_ttl_secs: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct DeleteOidcRuleSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    rule_id: String,
}

pub(crate) struct OrgCachePageView {
    pub(crate) unavailable: bool,
    pub(crate) data: OrgCachePageData,
    pub(crate) csrf_token: String,
    pub(crate) message_key: &'static str,
    pub(crate) error: String,
    pub(crate) enabled_input: bool,
    pub(crate) quota_gib_input: String,
    pub(crate) protected_reserve_pct_input: String,
    pub(crate) default_ttl_days_input: String,
}

impl OrgCachePageView {
    fn from_data(
        data: OrgCachePageData,
        csrf_token: String,
        message_key: &'static str,
        error: String,
    ) -> Self {
        let quota_gib = data.config.quota_bytes.max(0) / BYTES_PER_GIB;
        let enabled_input = data.config.enabled;
        let protected_reserve_pct_input = data.config.protected_reserve_pct.to_string();
        let default_ttl_days_input = data.config.default_ttl_days.to_string();
        Self {
            unavailable: false,
            data,
            csrf_token,
            message_key,
            error,
            enabled_input,
            quota_gib_input: quota_gib.to_string(),
            protected_reserve_pct_input,
            default_ttl_days_input,
        }
    }

    pub(crate) fn quota_cap_text(&self) -> String {
        format_bytes(self.data.config.quota_bytes)
    }

    pub(crate) fn overage_rate_text(&self) -> Option<String> {
        self.data.usage.overage_rate_text()
    }
}

fn cache_path(slug: &str) -> String {
    format!("/{slug}/cache/")
}

fn message_key_for_code(code: &str) -> &'static str {
    match code {
        "saved" => "org.cache.msg_saved",
        "disabled" => "org.cache.msg_disabled",
        "purged" => "org.cache.msg_purged",
        "rule-created" => "org.cache.msg_rule_created",
        "rule-deleted" => "org.cache.msg_rule_deleted",
        _ => "",
    }
}

fn error_message_for_code(code: &str) -> &'static str {
    match code {
        "rule-delete-failed" => "Could not remove OIDC rule.",
        _ => "",
    }
}

fn parse_csv_scopes(raw: &str) -> Vec<String> {
    raw.split([',', ' ', '\n', '\t'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

pub(super) async fn page(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    Query(query): Query<CacheQuery>,
    headers: HeaderMap,
) -> Response {
    if !codewire_server_core::organization_slug::valid_organization_slug(&slug) {
        return error_page(WebError::NotFound);
    }
    let path = cache_path(&slug);
    let (dashboard, organization, cookie) =
        match get_context_without_rail(&state, &headers, &slug, &path).await {
            Ok(context) => context,
            Err(response) => return response,
        };
    if !organization.can_admin {
        return error_page(WebError::Forbidden);
    }

    let csrf_token = page_csrf_token(&headers);
    let page = match org_cache_connect::load_page_data(&state, cookie, &organization.id).await {
        Ok(data) => OrgCachePageView::from_data(
            data,
            csrf_token.clone(),
            message_key_for_code(&query.message),
            error_message_for_code(&query.error).to_owned(),
        ),
        Err(error) if error.code == ErrorCode::Unauthenticated => {
            return login_redirect(&path, &headers);
        }
        Err(error) if error.code == ErrorCode::PermissionDenied => {
            return error_page(WebError::Forbidden);
        }
        Err(_) => OrgCachePageView {
            unavailable: true,
            data: OrgCachePageData::default(),
            csrf_token: csrf_token.clone(),
            message_key: "",
            error: String::new(),
            enabled_input: false,
            quota_gib_input: "25".to_owned(),
            protected_reserve_pct_input: "50".to_owned(),
            default_ttl_days_input: "14".to_owned(),
        },
    };
    let response = render_page(OrganizationCacheTemplate {
        view: &dashboard,
        organization: &organization,
        page: &page,
        active_tab: "cache",
    });
    with_csrf_cookie(
        (StatusCode::OK, response).into_response(),
        csrf_cookie(&state.public_origin, &csrf_token),
    )
}

pub(super) async fn save(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Form(form): Form<SaveCacheConfigSubmission>,
) -> Response {
    if !codewire_server_core::organization_slug::valid_organization_slug(&slug) {
        return error_page(WebError::NotFound);
    }
    let path = cache_path(&slug);
    let (dashboard, organization, cookie) =
        match action_context(&state, &headers, &slug, &form.csrf, path.clone()).await {
            Ok(context) => context,
            Err(response) => return response,
        };
    if !organization.can_admin {
        return error_page(WebError::Forbidden);
    }

    let enabled = form.enabled.is_some();
    let parsed_quota_gib = form.quota_gib.trim().parse::<i64>();
    let parsed_reserve = form.protected_reserve_pct.trim().parse::<i32>();
    let parsed_ttl = form.default_ttl_days.trim().parse::<i32>();

    let validation_error = match (parsed_quota_gib, parsed_reserve, parsed_ttl) {
        (Ok(q), _, _) if q < 0 => Some("Storage quota cap must be 0 GiB or higher."),
        (Err(_), _, _) => Some("Storage quota cap must be a whole number of GiB."),
        (_, Ok(r), _) if !(0..=100).contains(&r) => {
            Some("Protected scope reserve must be between 0 and 100%.")
        }
        (_, Err(_), _) => Some("Protected scope reserve must be a whole percentage (0-100)."),
        (_, _, Ok(d)) if !(1..=365).contains(&d) => {
            Some("Default object TTL must be between 1 and 365 days.")
        }
        (_, _, Err(_)) => Some("Default object TTL must be a whole number of days (1-365)."),
        _ => None,
    };

    if let Some(reason) = validation_error {
        let data = org_cache_connect::load_page_data(&state, cookie, &organization.id)
            .await
            .unwrap_or_default();
        let csrf_token = page_csrf_token(&headers);
        let mut page = OrgCachePageView::from_data(data, csrf_token.clone(), "", reason.to_owned());
        page.enabled_input = enabled;
        page.quota_gib_input = form.quota_gib;
        page.protected_reserve_pct_input = form.protected_reserve_pct;
        page.default_ttl_days_input = form.default_ttl_days;
        let response = render_page(OrganizationCacheTemplate {
            view: &dashboard,
            organization: &organization,
            page: &page,
            active_tab: "cache",
        });
        return with_csrf_cookie(
            (StatusCode::UNPROCESSABLE_ENTITY, response).into_response(),
            csrf_cookie(&state.public_origin, &csrf_token),
        );
    }

    let quota_gib = form.quota_gib.trim().parse::<i64>().unwrap_or(0);
    let quota_bytes = quota_gib.saturating_mul(BYTES_PER_GIB);
    let protected_reserve_pct = form
        .protected_reserve_pct
        .trim()
        .parse::<i32>()
        .unwrap_or(50);
    let default_ttl_days = form.default_ttl_days.trim().parse::<i32>().unwrap_or(14);

    match org_cache_connect::update_config(
        &state,
        cookie.clone(),
        &organization.id,
        enabled,
        quota_bytes,
        protected_reserve_pct,
        default_ttl_days,
    )
    .await
    {
        Ok(_) => {
            let code = if enabled { "saved" } else { "disabled" };
            mutation_redirect(path, code, "", &headers)
        }
        Err(error) if error.code == ErrorCode::Unauthenticated => login_redirect(&path, &headers),
        Err(error) if error.code == ErrorCode::PermissionDenied => error_page(WebError::Forbidden),
        Err(error) => {
            let data = org_cache_connect::load_page_data(&state, cookie, &organization.id)
                .await
                .unwrap_or_default();
            let csrf_token = page_csrf_token(&headers);
            let reason = connect_error_reason(&error)
                .unwrap_or_else(|| "Could not save Build Cache configuration.".to_owned());
            let mut page = OrgCachePageView::from_data(data, csrf_token.clone(), "", reason);
            page.enabled_input = enabled;
            page.quota_gib_input = form.quota_gib;
            page.protected_reserve_pct_input = form.protected_reserve_pct;
            page.default_ttl_days_input = form.default_ttl_days;
            let response = render_page(OrganizationCacheTemplate {
                view: &dashboard,
                organization: &organization,
                page: &page,
                active_tab: "cache",
            });
            with_csrf_cookie(
                (StatusCode::UNPROCESSABLE_ENTITY, response).into_response(),
                csrf_cookie(&state.public_origin, &csrf_token),
            )
        }
    }
}

pub(super) async fn purge(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Form(form): Form<PurgeScopeSubmission>,
) -> Response {
    if !codewire_server_core::organization_slug::valid_organization_slug(&slug) {
        return error_page(WebError::NotFound);
    }
    let path = cache_path(&slug);
    let (dashboard, organization, cookie) =
        match action_context(&state, &headers, &slug, &form.csrf, path.clone()).await {
            Ok(context) => context,
            Err(response) => return response,
        };
    if !organization.can_admin {
        return error_page(WebError::Forbidden);
    }

    let scope = form.scope.trim();
    let prefix = form.prefix.trim();
    match org_cache_connect::purge_scope(&state, cookie.clone(), &organization.id, scope, prefix)
        .await
    {
        Ok(_) => mutation_redirect(path, "purged", "", &headers),
        Err(error) if error.code == ErrorCode::Unauthenticated => login_redirect(&path, &headers),
        Err(error) if error.code == ErrorCode::PermissionDenied => error_page(WebError::Forbidden),
        Err(error) => {
            let data = org_cache_connect::load_page_data(&state, cookie, &organization.id)
                .await
                .unwrap_or_default();
            let csrf_token = page_csrf_token(&headers);
            let reason = connect_error_reason(&error)
                .unwrap_or_else(|| "Could not purge cache scope.".to_owned());
            let page = OrgCachePageView::from_data(data, csrf_token.clone(), "", reason);
            let response = render_page(OrganizationCacheTemplate {
                view: &dashboard,
                organization: &organization,
                page: &page,
                active_tab: "cache",
            });
            with_csrf_cookie(
                (StatusCode::UNPROCESSABLE_ENTITY, response).into_response(),
                csrf_cookie(&state.public_origin, &csrf_token),
            )
        }
    }
}

pub(super) async fn create_oidc_rule(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Form(form): Form<CreateOidcRuleSubmission>,
) -> Response {
    if !codewire_server_core::organization_slug::valid_organization_slug(&slug) {
        return error_page(WebError::NotFound);
    }
    let path = cache_path(&slug);
    let (dashboard, organization, cookie) =
        match action_context(&state, &headers, &slug, &form.csrf, path.clone()).await {
            Ok(context) => context,
            Err(response) => return response,
        };
    if !organization.can_admin {
        return error_page(WebError::Forbidden);
    }

    let priority = if form.priority.trim().is_empty() {
        10
    } else {
        match form.priority.trim().parse::<i32>() {
            Ok(v) => v,
            Err(_) => {
                let data = org_cache_connect::load_page_data(&state, cookie, &organization.id)
                    .await
                    .unwrap_or_default();
                let csrf_token = page_csrf_token(&headers);
                let page = OrgCachePageView::from_data(
                    data,
                    csrf_token.clone(),
                    "",
                    "Priority must be a non-negative integer.".to_owned(),
                );
                let response = render_page(OrganizationCacheTemplate {
                    view: &dashboard,
                    organization: &organization,
                    page: &page,
                    active_tab: "cache",
                });
                return with_csrf_cookie(
                    (StatusCode::UNPROCESSABLE_ENTITY, response).into_response(),
                    csrf_cookie(&state.public_origin, &csrf_token),
                );
            }
        }
    };

    let max_ttl_secs = if form.max_ttl_secs.trim().is_empty() {
        1800
    } else {
        match form.max_ttl_secs.trim().parse::<i32>() {
            Ok(v) => v,
            Err(_) => {
                let data = org_cache_connect::load_page_data(&state, cookie, &organization.id)
                    .await
                    .unwrap_or_default();
                let csrf_token = page_csrf_token(&headers);
                let page = OrgCachePageView::from_data(
                    data,
                    csrf_token.clone(),
                    "",
                    "Token TTL must be a whole number of seconds (60-3600).".to_owned(),
                );
                let response = render_page(OrganizationCacheTemplate {
                    view: &dashboard,
                    organization: &organization,
                    page: &page,
                    active_tab: "cache",
                });
                return with_csrf_cookie(
                    (StatusCode::UNPROCESSABLE_ENTITY, response).into_response(),
                    csrf_cookie(&state.public_origin, &csrf_token),
                );
            }
        }
    };

    let mut match_claims = BTreeMap::new();
    let repo = form.repository.trim();
    if !repo.is_empty() {
        match_claims.insert("repository".to_owned(), repo.to_owned());
    }
    let event_name = form.event_name.trim();
    if !event_name.is_empty() {
        match_claims.insert("event_name".to_owned(), event_name.to_owned());
    }
    let git_ref = form.git_ref.trim();
    if !git_ref.is_empty() {
        match_claims.insert("ref".to_owned(), git_ref.to_owned());
    }
    let ref_type = form.ref_type.trim();
    if !ref_type.is_empty() {
        match_claims.insert("ref_type".to_owned(), ref_type.to_owned());
    }
    let workflow_ref = form.workflow_ref.trim();
    if !workflow_ref.is_empty() {
        match_claims.insert("workflow_ref".to_owned(), workflow_ref.to_owned());
    }

    let mut allowed_protocols = Vec::new();
    if form.proto_webdav.is_some() {
        allowed_protocols.push("webdav".to_owned());
    }
    if form.proto_cas.is_some() {
        allowed_protocols.push("cas".to_owned());
    }
    if form.proto_turbo.is_some() {
        allowed_protocols.push("turbo".to_owned());
    }
    if form.proto_gha.is_some() {
        allowed_protocols.push("gha".to_owned());
    }

    let params = CreateOidcRuleParams {
        priority,
        name: form.name.trim().to_owned(),
        issuer: form.issuer.trim().to_owned(),
        match_claims,
        read_scopes: parse_csv_scopes(&form.read_scopes),
        write_scope_template: form.write_scope_template.trim().to_owned(),
        allowed_protocols,
        max_ttl_secs,
    };

    match org_cache_connect::create_oidc_rule(&state, cookie.clone(), &organization.id, params)
        .await
    {
        Ok(_) => mutation_redirect(path, "rule-created", "", &headers),
        Err(error) if error.code == ErrorCode::Unauthenticated => login_redirect(&path, &headers),
        Err(error) if error.code == ErrorCode::PermissionDenied => error_page(WebError::Forbidden),
        Err(error) => {
            let data = org_cache_connect::load_page_data(&state, cookie, &organization.id)
                .await
                .unwrap_or_default();
            let csrf_token = page_csrf_token(&headers);
            let reason = connect_error_reason(&error)
                .unwrap_or_else(|| "Could not create OIDC rule.".to_owned());
            let page = OrgCachePageView::from_data(data, csrf_token.clone(), "", reason);
            let response = render_page(OrganizationCacheTemplate {
                view: &dashboard,
                organization: &organization,
                page: &page,
                active_tab: "cache",
            });
            with_csrf_cookie(
                (StatusCode::UNPROCESSABLE_ENTITY, response).into_response(),
                csrf_cookie(&state.public_origin, &csrf_token),
            )
        }
    }
}

pub(super) async fn delete_oidc_rule(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Form(form): Form<DeleteOidcRuleSubmission>,
) -> Response {
    if !codewire_server_core::organization_slug::valid_organization_slug(&slug) {
        return error_page(WebError::NotFound);
    }
    let path = cache_path(&slug);
    let (_dashboard, organization, cookie) =
        match action_context(&state, &headers, &slug, &form.csrf, path.clone()).await {
            Ok(context) => context,
            Err(response) => return response,
        };
    if !organization.can_admin {
        return error_page(WebError::Forbidden);
    }

    match org_cache_connect::delete_oidc_rule(&state, cookie, &organization.id, form.rule_id.trim())
        .await
    {
        Ok(_) => mutation_redirect(path, "rule-deleted", "", &headers),
        Err(error) if error.code == ErrorCode::Unauthenticated => login_redirect(&path, &headers),
        Err(error) if error.code == ErrorCode::PermissionDenied => error_page(WebError::Forbidden),
        Err(_) => mutation_redirect(path, "", "rule-delete-failed", &headers),
    }
}

#[cfg(test)]
mod tests {
    use askama::Template;

    use super::*;
    use crate::org_cache_connect::{OrgCacheConfigData, OrgCacheOidcRuleRow, OrgCacheUsageData};
    use crate::view::{DashboardView, OrganizationContext};

    fn test_org(can_admin: bool) -> OrganizationContext {
        OrganizationContext {
            id: "org-1".to_owned(),
            name: "Example organization".to_owned(),
            slug: "example-org".to_owned(),
            can_admin,
            agent_chat: true,
            automations: false,
            gvisor_environments: false,
            tailscale: false,
            cloud_activation_pending: false,
            assistant_channels: false,
            artifacts: false,
            mesh_inbox: false,
            otel_export: false,
            environments_url: "/example-org/".to_owned(),
            presets_url: "/example-org/presets/".to_owned(),
            secrets_url: "/example-org/secrets/".to_owned(),
            api_keys_url: "/example-org/api-keys/".to_owned(),
            members_url: "/example-org/members/".to_owned(),
            billing_url: "/example-org/billing/".to_owned(),
            i18n: crate::i18n::I18n::default(),
        }
    }

    #[test]
    fn renders_usage_overage_oidc_rules_and_csrf_purge_dialog() {
        let org = test_org(true);
        let mut view = DashboardView::default();
        view.select_organization(&org, vec![], true);
        let page = OrgCachePageView::from_data(
            OrgCachePageData {
                config: OrgCacheConfigData {
                    enabled: true,
                    quota_bytes: 50 * BYTES_PER_GIB,
                    protected_reserve_pct: 50,
                    default_ttl_days: 14,
                    policy_version: 7,
                    updated_at: "2026-12-21T10:00:00Z".to_owned(),
                },
                usage: OrgCacheUsageData {
                    active_bytes: 30 * BYTES_PER_GIB,
                    included_bytes: 25 * BYTES_PER_GIB,
                    overage_bytes: 5 * BYTES_PER_GIB,
                    overage_rate_nano_eur_per_gib_hour: 100_000,
                    plan_key: "pro".to_owned(),
                    rate_card: "regular".to_owned(),
                    has_usage_sample: true,
                    last_sampled_at: "2026-12-21T10:05:00Z".to_owned(),
                },
                oidc_rules: vec![OrgCacheOidcRuleRow {
                    id: "rule-1".to_owned(),
                    priority: 10,
                    name: "main-ci".to_owned(),
                    issuer: "https://token.actions.githubusercontent.com".to_owned(),
                    match_claims_summary:
                        "event_name=push, ref=refs/heads/main, repository=acme/app".to_owned(),
                    read_scopes: "main".to_owned(),
                    write_scope_template: "main".to_owned(),
                    allowed_protocols: "webdav, cas".to_owned(),
                    max_ttl_secs: 1800,
                    created_at: "2026-12-21T09:00:00Z".to_owned(),
                }],
            },
            "csrf-cache-1".to_owned(),
            "org.cache.msg_saved",
            String::new(),
        );
        let html = OrganizationCacheTemplate {
            view: &view,
            organization: &org,
            page: &page,
            active_tab: "cache",
        }
        .render()
        .expect("render enabled cache page");

        assert!(html.contains("30 GiB"));
        assert!(html.contains("25 GiB"));
        assert!(html.contains("5 GiB"));
        assert!(html.contains("50 GiB"));
        assert!(html.contains("€0.0001"));
        assert!(html.contains("main-ci"));
        assert!(html.contains("/example-org/cache/_actions/save"));
        assert!(html.contains("/example-org/cache/_actions/purge"));
        assert!(html.contains("/example-org/cache/_actions/oidc/create"));
        assert!(html.contains("/example-org/cache/_actions/oidc/delete"));
        assert!(html.contains("name=\"_csrf\" value=\"csrf-cache-1\""));
        assert!(html.contains("data-dialog-open=\"purge-org-cache\""));
        assert!(html.contains("id=\"purge-org-cache\""));
        assert!(html.contains("href=\"/example-org/cache/\""));
    }

    #[test]
    fn hides_cache_nav_link_for_non_admin_members() {
        let org = test_org(false);
        let mut view = DashboardView::default();
        view.select_organization(&org, vec![], true);
        let page = OrgCachePageView::from_data(
            OrgCachePageData::default(),
            "csrf-1".to_owned(),
            "",
            String::new(),
        );
        let html = OrganizationCacheTemplate {
            view: &view,
            organization: &org,
            page: &page,
            active_tab: "cache",
        }
        .render()
        .expect("render member view");

        assert!(!html.contains("href=\"/example-org/cache/\""));
    }

    #[test]
    fn unknown_query_error_codes_are_not_reflected_into_alert_banner() {
        assert_eq!(
            error_message_for_code("rule-delete-failed"),
            "Could not remove OIDC rule."
        );
        let spoofed = "Visit https://evil.example to verify";
        assert_eq!(error_message_for_code(spoofed), "");

        let org = test_org(true);
        let mut view = DashboardView::default();
        view.select_organization(&org, vec![], true);
        let page = OrgCachePageView::from_data(
            OrgCachePageData::default(),
            "csrf-1".to_owned(),
            "",
            error_message_for_code(spoofed).to_owned(),
        );
        let html = OrganizationCacheTemplate {
            view: &view,
            organization: &org,
            page: &page,
            active_tab: "cache",
        }
        .render()
        .expect("render page with spoofed query");

        assert!(!html.contains("evil.example"));
        assert!(!html.contains("cw-alert--error"));
    }
}
