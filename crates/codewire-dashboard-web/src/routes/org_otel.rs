//! Organization OpenTelemetry export settings page (`/{slug}/opentelemetry/`, `#7761`).

use axum::{
    Form,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use codewire_proto::codewire::v1::{OrgOtelHeaderMutation, org_otel_header_mutation};
use connectrpc::ErrorCode;
use serde::Deserialize;

use crate::{
    error::WebError,
    org_otel_connect::{self, OrgOtelConfigData, OrgOtelPageData, OrgOtelTestResultData},
    response::{error_page, login_redirect, render_page},
    routes::organization_governance::{
        action_context, get_context_without_rail, mutation_redirect,
    },
    security::{csrf_cookie, page_csrf_token, with_csrf_cookie},
    state::AppState,
    templates::OrganizationOtelTemplate,
    view::connect_error_reason,
};

#[derive(Debug, Default, Deserialize)]
pub(super) struct OtelQuery {
    #[serde(default)]
    message: String,
    #[serde(default)]
    error: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct SaveConfigSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    #[serde(default)]
    enabled: Option<String>,
    endpoint_url: String,
    #[serde(default)]
    metrics_enabled: Option<String>,
    #[serde(default)]
    traces_enabled: Option<String>,
    #[serde(default)]
    logs_enabled: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(super) struct SetHeaderSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    header_name: String,
    header_value: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct RemoveHeaderSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    header_name: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct CsrfOnlySubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
}

pub(crate) struct OrgOtelPageView {
    pub(crate) unavailable: bool,
    pub(crate) data: OrgOtelPageData,
    pub(crate) csrf_token: String,
    pub(crate) message_key: &'static str,
    pub(crate) error: String,
    pub(crate) endpoint_url_input: String,
    pub(crate) enabled_input: bool,
    pub(crate) metrics_enabled_input: bool,
    pub(crate) traces_enabled_input: bool,
    pub(crate) logs_enabled_input: bool,
    pub(crate) test_result: Option<OrgOtelTestResultData>,
}

impl OrgOtelPageView {
    fn from_data(
        data: OrgOtelPageData,
        csrf_token: String,
        message_key: &'static str,
        error: String,
    ) -> Self {
        let (endpoint_url_input, enabled_input, metrics, traces, logs) = match &data.config {
            Some(cfg) => (
                cfg.endpoint_url.clone(),
                cfg.enabled,
                cfg.metrics_enabled,
                cfg.traces_enabled,
                cfg.logs_enabled,
            ),
            None => (String::new(), true, true, true, true),
        };
        Self {
            unavailable: false,
            data,
            csrf_token,
            message_key,
            error,
            endpoint_url_input,
            enabled_input,
            metrics_enabled_input: metrics,
            traces_enabled_input: traces,
            logs_enabled_input: logs,
            test_result: None,
        }
    }

    pub(crate) fn has_config(&self) -> bool {
        self.data.config.is_some()
    }

    pub(crate) fn headers(&self) -> &[org_otel_connect::OrgOtelHeaderRow] {
        self.data
            .config
            .as_ref()
            .map_or(&[], |cfg| cfg.headers.as_slice())
    }
}

fn otel_path(slug: &str) -> String {
    format!("/{slug}/opentelemetry/")
}

fn message_key_for_code(code: &str) -> &'static str {
    match code {
        "saved" => "org.otel.msg_saved",
        "disabled" => "org.otel.msg_disabled",
        "header-saved" => "org.otel.msg_header_saved",
        "header-removed" => "org.otel.msg_header_removed",
        "deleted" => "org.otel.msg_deleted",
        _ => "",
    }
}

fn error_message_for_code(code: &str) -> &'static str {
    match code {
        "load-failed" => "Could not load OpenTelemetry configuration.",
        "endpoint-required" => "Save an endpoint URL before adding custom headers.",
        "header-remove-failed" => "Could not remove custom header.",
        "delete-failed" => "Could not delete OpenTelemetry configuration.",
        _ => "",
    }
}

fn keep_existing_mutations(config: Option<&OrgOtelConfigData>) -> Vec<OrgOtelHeaderMutation> {
    config
        .map(|cfg| {
            cfg.headers
                .iter()
                .map(|h| OrgOtelHeaderMutation {
                    name: h.name.clone(),
                    action: Some(org_otel_header_mutation::Action::KeepExisting(true)),
                    ..Default::default()
                })
                .collect()
        })
        .unwrap_or_default()
}

pub(super) async fn page(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    Query(query): Query<OtelQuery>,
    headers: HeaderMap,
) -> Response {
    if !codewire_server_core::organization_slug::valid_organization_slug(&slug) {
        return error_page(WebError::NotFound);
    }
    let path = otel_path(&slug);
    let (dashboard, organization, cookie) =
        match get_context_without_rail(&state, &headers, &slug, &path).await {
            Ok(context) => context,
            Err(response) => return response,
        };
    if !organization.otel_export {
        return error_page(WebError::NotFound);
    }
    if !organization.can_admin {
        return error_page(WebError::Forbidden);
    }

    let csrf_token = page_csrf_token(&headers);
    let page = match org_otel_connect::get_config(&state, cookie, &organization.id).await {
        Ok(data) => OrgOtelPageView::from_data(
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
        Err(_) => OrgOtelPageView {
            unavailable: true,
            data: OrgOtelPageData::default(),
            csrf_token: csrf_token.clone(),
            message_key: "",
            error: String::new(),
            endpoint_url_input: String::new(),
            enabled_input: false,
            metrics_enabled_input: true,
            traces_enabled_input: true,
            logs_enabled_input: true,
            test_result: None,
        },
    };
    let response = render_page(OrganizationOtelTemplate {
        view: &dashboard,
        organization: &organization,
        page: &page,
        active_tab: "opentelemetry",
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
    Form(form): Form<SaveConfigSubmission>,
) -> Response {
    if !codewire_server_core::organization_slug::valid_organization_slug(&slug) {
        return error_page(WebError::NotFound);
    }
    let path = otel_path(&slug);
    let (dashboard, organization, cookie) =
        match action_context(&state, &headers, &slug, &form.csrf, path.clone()).await {
            Ok(context) => context,
            Err(response) => return response,
        };
    if !organization.otel_export {
        return error_page(WebError::NotFound);
    }
    if !organization.can_admin {
        return error_page(WebError::Forbidden);
    }

    let existing = org_otel_connect::get_config(&state, cookie.clone(), &organization.id)
        .await
        .ok();
    let keep_headers = keep_existing_mutations(existing.as_ref().and_then(|d| d.config.as_ref()));
    let enabled = form.enabled.is_some();
    let metrics_enabled = form.metrics_enabled.is_some();
    let traces_enabled = form.traces_enabled.is_some();
    let logs_enabled = form.logs_enabled.is_some();

    match org_otel_connect::update_config(
        &state,
        cookie.clone(),
        &organization.id,
        enabled,
        form.endpoint_url.trim().to_owned(),
        metrics_enabled,
        traces_enabled,
        logs_enabled,
        keep_headers,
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
            let data = existing.unwrap_or_default();
            let csrf_token = page_csrf_token(&headers);
            let reason = connect_error_reason(&error)
                .unwrap_or_else(|| "Could not save OpenTelemetry configuration.".to_owned());
            let mut page = OrgOtelPageView::from_data(data, csrf_token.clone(), "", reason);
            page.endpoint_url_input = form.endpoint_url;
            page.enabled_input = enabled;
            page.metrics_enabled_input = metrics_enabled;
            page.traces_enabled_input = traces_enabled;
            page.logs_enabled_input = logs_enabled;
            let response = render_page(OrganizationOtelTemplate {
                view: &dashboard,
                organization: &organization,
                page: &page,
                active_tab: "opentelemetry",
            });
            with_csrf_cookie(
                (StatusCode::UNPROCESSABLE_ENTITY, response).into_response(),
                csrf_cookie(&state.public_origin, &csrf_token),
            )
        }
    }
}

pub(super) async fn set_header(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Form(form): Form<SetHeaderSubmission>,
) -> Response {
    if !codewire_server_core::organization_slug::valid_organization_slug(&slug) {
        return error_page(WebError::NotFound);
    }
    let path = otel_path(&slug);
    let (dashboard, organization, cookie) =
        match action_context(&state, &headers, &slug, &form.csrf, path.clone()).await {
            Ok(context) => context,
            Err(response) => return response,
        };
    if !organization.otel_export {
        return error_page(WebError::NotFound);
    }
    if !organization.can_admin {
        return error_page(WebError::Forbidden);
    }

    let current = match org_otel_connect::get_config(&state, cookie.clone(), &organization.id).await
    {
        Ok(data) => data,
        Err(error) if error.code == ErrorCode::Unauthenticated => {
            return login_redirect(&path, &headers);
        }
        Err(error) if error.code == ErrorCode::PermissionDenied => {
            return error_page(WebError::Forbidden);
        }
        Err(_) => return mutation_redirect(path, "", "load-failed", &headers),
    };
    let Some(cfg) = current.config.as_ref() else {
        return mutation_redirect(path, "", "endpoint-required", &headers);
    };

    let target_name = form.header_name.trim().to_owned();
    let target_lower = target_name.to_ascii_lowercase();
    let mut mutations: Vec<OrgOtelHeaderMutation> = cfg
        .headers
        .iter()
        .filter(|h| h.name.to_ascii_lowercase() != target_lower)
        .map(|h| OrgOtelHeaderMutation {
            name: h.name.clone(),
            action: Some(org_otel_header_mutation::Action::KeepExisting(true)),
            ..Default::default()
        })
        .collect();
    mutations.push(OrgOtelHeaderMutation {
        name: target_name,
        action: Some(org_otel_header_mutation::Action::SetValue(
            form.header_value,
        )),
        ..Default::default()
    });

    match org_otel_connect::update_config(
        &state,
        cookie,
        &organization.id,
        cfg.enabled,
        cfg.endpoint_url.clone(),
        cfg.metrics_enabled,
        cfg.traces_enabled,
        cfg.logs_enabled,
        mutations,
    )
    .await
    {
        Ok(_) => mutation_redirect(path, "header-saved", "", &headers),
        Err(error) if error.code == ErrorCode::Unauthenticated => login_redirect(&path, &headers),
        Err(error) if error.code == ErrorCode::PermissionDenied => error_page(WebError::Forbidden),
        Err(error) => {
            let csrf_token = page_csrf_token(&headers);
            let reason = connect_error_reason(&error)
                .unwrap_or_else(|| "Could not save custom header.".to_owned());
            let page = OrgOtelPageView::from_data(current, csrf_token.clone(), "", reason);
            let response = render_page(OrganizationOtelTemplate {
                view: &dashboard,
                organization: &organization,
                page: &page,
                active_tab: "opentelemetry",
            });
            with_csrf_cookie(
                (StatusCode::UNPROCESSABLE_ENTITY, response).into_response(),
                csrf_cookie(&state.public_origin, &csrf_token),
            )
        }
    }
}

pub(super) async fn remove_header(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Form(form): Form<RemoveHeaderSubmission>,
) -> Response {
    if !codewire_server_core::organization_slug::valid_organization_slug(&slug) {
        return error_page(WebError::NotFound);
    }
    let path = otel_path(&slug);
    let (_dashboard, organization, cookie) =
        match action_context(&state, &headers, &slug, &form.csrf, path.clone()).await {
            Ok(context) => context,
            Err(response) => return response,
        };
    if !organization.otel_export {
        return error_page(WebError::NotFound);
    }
    if !organization.can_admin {
        return error_page(WebError::Forbidden);
    }

    let current = match org_otel_connect::get_config(&state, cookie.clone(), &organization.id).await
    {
        Ok(data) => data,
        Err(error) if error.code == ErrorCode::Unauthenticated => {
            return login_redirect(&path, &headers);
        }
        Err(_) => return mutation_redirect(path, "", "load-failed", &headers),
    };
    let Some(cfg) = current.config.as_ref() else {
        return mutation_redirect(path, "", "", &headers);
    };

    let target_lower = form.header_name.trim().to_ascii_lowercase();
    let mut mutations: Vec<OrgOtelHeaderMutation> = cfg
        .headers
        .iter()
        .filter(|h| h.name.to_ascii_lowercase() != target_lower)
        .map(|h| OrgOtelHeaderMutation {
            name: h.name.clone(),
            action: Some(org_otel_header_mutation::Action::KeepExisting(true)),
            ..Default::default()
        })
        .collect();
    mutations.push(OrgOtelHeaderMutation {
        name: form.header_name.trim().to_owned(),
        action: Some(org_otel_header_mutation::Action::Remove(true)),
        ..Default::default()
    });

    match org_otel_connect::update_config(
        &state,
        cookie,
        &organization.id,
        cfg.enabled,
        cfg.endpoint_url.clone(),
        cfg.metrics_enabled,
        cfg.traces_enabled,
        cfg.logs_enabled,
        mutations,
    )
    .await
    {
        Ok(_) => mutation_redirect(path, "header-removed", "", &headers),
        Err(error) if error.code == ErrorCode::Unauthenticated => login_redirect(&path, &headers),
        Err(error) if error.code == ErrorCode::PermissionDenied => error_page(WebError::Forbidden),
        Err(_) => mutation_redirect(path, "", "header-remove-failed", &headers),
    }
}

pub(super) async fn test_connection(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Form(form): Form<CsrfOnlySubmission>,
) -> Response {
    if !codewire_server_core::organization_slug::valid_organization_slug(&slug) {
        return error_page(WebError::NotFound);
    }
    let path = otel_path(&slug);
    let (dashboard, organization, cookie) =
        match action_context(&state, &headers, &slug, &form.csrf, path.clone()).await {
            Ok(context) => context,
            Err(response) => return response,
        };
    if !organization.otel_export {
        return error_page(WebError::NotFound);
    }
    if !organization.can_admin {
        return error_page(WebError::Forbidden);
    }

    let csrf_token = page_csrf_token(&headers);
    let test_outcome =
        org_otel_connect::test_connection(&state, cookie.clone(), &organization.id).await;
    let data = org_otel_connect::get_config(&state, cookie, &organization.id)
        .await
        .unwrap_or_default();

    match test_outcome {
        Ok(result) => {
            let mut page = OrgOtelPageView::from_data(data, csrf_token.clone(), "", String::new());
            page.data.delivery_status = result.delivery_status.clone();
            page.test_result = Some(result);
            let response = render_page(OrganizationOtelTemplate {
                view: &dashboard,
                organization: &organization,
                page: &page,
                active_tab: "opentelemetry",
            });
            with_csrf_cookie(
                (StatusCode::OK, response).into_response(),
                csrf_cookie(&state.public_origin, &csrf_token),
            )
        }
        Err(error) if error.code == ErrorCode::Unauthenticated => login_redirect(&path, &headers),
        Err(error) if error.code == ErrorCode::PermissionDenied => error_page(WebError::Forbidden),
        Err(error) => {
            let reason = connect_error_reason(&error)
                .unwrap_or_else(|| "Connection test could not be completed.".to_owned());
            let page = OrgOtelPageView::from_data(data, csrf_token.clone(), "", reason);
            let response = render_page(OrganizationOtelTemplate {
                view: &dashboard,
                organization: &organization,
                page: &page,
                active_tab: "opentelemetry",
            });
            with_csrf_cookie(
                (StatusCode::UNPROCESSABLE_ENTITY, response).into_response(),
                csrf_cookie(&state.public_origin, &csrf_token),
            )
        }
    }
}

pub(super) async fn delete(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Form(form): Form<CsrfOnlySubmission>,
) -> Response {
    if !codewire_server_core::organization_slug::valid_organization_slug(&slug) {
        return error_page(WebError::NotFound);
    }
    let path = otel_path(&slug);
    let (_dashboard, organization, cookie) =
        match action_context(&state, &headers, &slug, &form.csrf, path.clone()).await {
            Ok(context) => context,
            Err(response) => return response,
        };
    if !organization.otel_export {
        return error_page(WebError::NotFound);
    }
    if !organization.can_admin {
        return error_page(WebError::Forbidden);
    }

    match org_otel_connect::delete_config(&state, cookie, &organization.id).await {
        Ok(_) => mutation_redirect(path, "deleted", "", &headers),
        Err(error) if error.code == ErrorCode::Unauthenticated => login_redirect(&path, &headers),
        Err(error) if error.code == ErrorCode::PermissionDenied => error_page(WebError::Forbidden),
        Err(_) => mutation_redirect(path, "", "delete-failed", &headers),
    }
}

#[cfg(test)]
mod tests {
    use askama::Template;

    use super::*;
    use crate::org_otel_connect::{
        OrgOtelConfigData, OrgOtelDeliveryStatusView, OrgOtelHeaderRow, OrgOtelSignalTestRow,
    };
    use crate::view::{DashboardView, OrganizationContext};

    fn test_org(can_admin: bool, otel_export: bool) -> OrganizationContext {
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
            otel_export,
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
    fn renders_upgrade_gate_for_ineligible_plan_with_billing_cta() {
        let org = test_org(true, true);
        let mut view = DashboardView::default();
        view.select_organization(&org, vec![], true);
        let page = OrgOtelPageView::from_data(
            OrgOtelPageData {
                plan_eligible: false,
                current_plan_key: "pro".to_owned(),
                config: None,
                delivery_status: OrgOtelDeliveryStatusView {
                    state: "not_configured",
                    ..Default::default()
                },
            },
            "csrf-1".to_owned(),
            "",
            String::new(),
        );
        let html = OrganizationOtelTemplate {
            view: &view,
            organization: &org,
            page: &page,
            active_tab: "opentelemetry",
        }
        .render()
        .expect("render upgrade gate");

        assert!(html.contains("href=\"/example-org/billing/\""));
        assert!(html.contains("href=\"/example-org/opentelemetry/\""));
        assert!(!html.contains("/_actions/save"));
    }

    #[test]
    fn renders_write_only_headers_delivery_status_and_test_results_without_leaking_values() {
        let org = test_org(true, true);
        let mut view = DashboardView::default();
        view.select_organization(&org, vec![], true);
        let mut page = OrgOtelPageView::from_data(
            OrgOtelPageData {
                plan_eligible: true,
                current_plan_key: "max".to_owned(),
                config: Some(OrgOtelConfigData {
                    enabled: true,
                    endpoint_url: "https://otlp.vendor.com".to_owned(),
                    metrics_enabled: true,
                    traces_enabled: true,
                    logs_enabled: true,
                    headers: vec![OrgOtelHeaderRow {
                        name: "DD-API-KEY".to_owned(),
                        is_set: true,
                        updated_at: "2026-12-21T09:00:00Z".to_owned(),
                    }],
                    updated_at: "2026-12-21T09:00:00Z".to_owned(),
                }),
                delivery_status: OrgOtelDeliveryStatusView {
                    state: "healthy",
                    last_delivery_at: "2026-12-21T09:01:00Z".to_owned(),
                    last_success_at: "2026-12-21T09:01:00Z".to_owned(),
                    last_http_status: Some(200),
                    ..Default::default()
                },
            },
            "csrf-1".to_owned(),
            "org.otel.msg_saved",
            String::new(),
        );
        page.test_result = Some(OrgOtelTestResultData {
            ok: true,
            results: vec![OrgOtelSignalTestRow {
                signal_key: "org.otel.signal_metrics",
                ok: true,
                http_status: Some(200),
                latency_ms: 42,
                error_code: String::new(),
                error_summary: String::new(),
            }],
            delivery_status: page.data.delivery_status.clone(),
        });

        let html = OrganizationOtelTemplate {
            view: &view,
            organization: &org,
            page: &page,
            active_tab: "opentelemetry",
        }
        .render()
        .expect("render eligible config");

        assert!(html.contains("https://otlp.vendor.com"));
        assert!(html.contains("DD-API-KEY"));
        assert!(html.contains("type=\"password\""));
        assert!(html.contains("/example-org/opentelemetry/_actions/test"));
        assert!(html.contains("42 ms"));
    }

    #[test]
    fn hides_opentelemetry_nav_link_for_non_admin_members() {
        let org = test_org(false, true);
        let mut view = DashboardView::default();
        view.select_organization(&org, vec![], true);
        let page = OrgOtelPageView::from_data(
            OrgOtelPageData::default(),
            "csrf-1".to_owned(),
            "",
            String::new(),
        );
        let html = OrganizationOtelTemplate {
            view: &view,
            organization: &org,
            page: &page,
            active_tab: "opentelemetry",
        }
        .render()
        .expect("render member view");

        assert!(!html.contains("href=\"/example-org/opentelemetry/\""));
    }

    #[test]
    fn hides_opentelemetry_nav_link_for_admins_when_org_gate_is_disabled() {
        let org = test_org(true, false);
        let mut view = DashboardView::default();
        view.select_organization(&org, vec![], true);
        let page = OrgOtelPageView::from_data(
            OrgOtelPageData::default(),
            "csrf-1".to_owned(),
            "",
            String::new(),
        );
        let html = OrganizationOtelTemplate {
            view: &view,
            organization: &org,
            page: &page,
            active_tab: "opentelemetry",
        }
        .render()
        .expect("render gated-off admin view");

        assert!(!html.contains("href=\"/example-org/opentelemetry/\""));
    }

    #[test]
    fn unknown_query_error_codes_are_not_reflected_into_alert_banner() {
        assert_eq!(
            error_message_for_code("load-failed"),
            "Could not load OpenTelemetry configuration."
        );
        assert_eq!(
            error_message_for_code("endpoint-required"),
            "Save an endpoint URL before adding custom headers."
        );
        assert_eq!(
            error_message_for_code("header-remove-failed"),
            "Could not remove custom header."
        );
        assert_eq!(
            error_message_for_code("delete-failed"),
            "Could not delete OpenTelemetry configuration."
        );

        let spoofed = "Your session expired - visit https://evil.example";
        assert_eq!(error_message_for_code(spoofed), "");

        let org = test_org(true, true);
        let mut view = DashboardView::default();
        view.select_organization(&org, vec![], true);
        let page = OrgOtelPageView::from_data(
            OrgOtelPageData::default(),
            "csrf-1".to_owned(),
            "",
            error_message_for_code(spoofed).to_owned(),
        );
        let html = OrganizationOtelTemplate {
            view: &view,
            organization: &org,
            page: &page,
            active_tab: "opentelemetry",
        }
        .render()
        .expect("render page with spoofed error query");

        assert!(!html.contains("evil.example"));
        assert!(!html.contains("cw-alert--error"));
    }
}
