//! Organization Tailscale settings page and per-Sandbox Tailscale actions (#5741).

use axum::{
    Form,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use codewire_proto::codewire::v1::{
    CreateTailscaleConnectionRequest, TailscaleAuthMode, TailscaleProvider,
    UpdateEnvironmentTailscaleAction,
};
use connectrpc::ErrorCode;
use serde::Deserialize;

use crate::{
    environment_connect,
    error::WebError,
    response::{error_page, login_redirect, render_page, render_template},
    routes::{
        organization_governance::{
            action_context, connect_page_error, get_context_without_rail, mutation_redirect,
        },
        terminal::{canonical_environment_id, terminal_path},
    },
    security::{csrf_cookie, page_csrf_token, with_csrf_cookie},
    state::AppState,
    tailscale_connect::{self, TailscaleConnectionsList},
    templates::{OrganizationTailscaleTemplate, WorkspaceTailscaleIndicatorTemplate},
    view::connect_error_reason,
};

#[derive(Debug, Default, Deserialize)]
pub(super) struct TailscaleQuery {
    #[serde(default)]
    message: String,
    #[serde(default)]
    error: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct CreateConnectionSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    name: String,
    provider: String,
    #[serde(default)]
    control_url: String,
    auth_mode: String,
    #[serde(default)]
    client_id: String,
    #[serde(default)]
    audience: String,
    #[serde(default)]
    tag: String,
    #[serde(default)]
    required_group: String,
    #[serde(default)]
    accept_routes: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(super) struct DeleteConnectionSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    connection_id: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct UpdateSandboxTailscaleSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    action: String,
    #[serde(default)]
    connection_id: String,
    #[serde(default)]
    control_url: String,
    #[serde(default)]
    accept_routes: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct CreateConnectionForm {
    pub(crate) open: bool,
    pub(crate) name: String,
    pub(crate) provider: String,
    pub(crate) control_url: String,
    pub(crate) auth_mode: String,
    pub(crate) client_id: String,
    pub(crate) audience: String,
    pub(crate) tag: String,
    pub(crate) required_group: String,
    pub(crate) accept_routes: bool,
    pub(crate) error: String,
}

impl CreateConnectionForm {
    fn defaults() -> Self {
        Self {
            open: false,
            name: String::new(),
            provider: "tailscale".to_owned(),
            control_url: String::new(),
            auth_mode: "oidc_wif".to_owned(),
            client_id: String::new(),
            audience: String::new(),
            tag: "tag:cw-vm".to_owned(),
            required_group: String::new(),
            accept_routes: true,
            error: String::new(),
        }
    }
}

pub(crate) struct TailscalePageView {
    pub(crate) unavailable: bool,
    pub(crate) list: TailscaleConnectionsList,
    pub(crate) csrf_token: String,
    pub(crate) message: &'static str,
    pub(crate) error: &'static str,
    pub(crate) create: CreateConnectionForm,
}

fn tailscale_path(slug: &str) -> String {
    format!("/{slug}/tailscale/")
}

fn status_message(code: &str) -> &'static str {
    match code {
        "connection-created" => "Tailscale connection added.",
        "connection-deleted" => "Tailscale connection removed.",
        _ => "",
    }
}

fn error_message(code: &str) -> &'static str {
    match code {
        "connection-delete-failed" => "That Tailscale connection could not be removed.",
        _ => "",
    }
}

pub(super) async fn list_page(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    Query(query): Query<TailscaleQuery>,
    headers: HeaderMap,
) -> Response {
    if !codewire_server_core::organization_slug::valid_organization_slug(&slug) {
        return error_page(WebError::NotFound);
    }
    let path = tailscale_path(&slug);
    let (dashboard, organization, cookie) =
        match get_context_without_rail(&state, &headers, &slug, &path).await {
            Ok(context) => context,
            Err(response) => return response,
        };
    if !organization.tailscale {
        return error_page(WebError::NotFound);
    }
    let (unavailable, list) = match tailscale_connect::list(&state, cookie, &organization.id).await
    {
        Ok(list) => (false, list),
        Err(error) if error.code == ErrorCode::Unauthenticated => {
            return login_redirect(&path, &headers);
        }
        Err(_) => (true, TailscaleConnectionsList::default()),
    };
    let csrf_token = page_csrf_token(&headers);
    let page = TailscalePageView {
        unavailable,
        list,
        csrf_token: csrf_token.clone(),
        message: status_message(&query.message),
        error: error_message(&query.error),
        create: CreateConnectionForm::defaults(),
    };
    let response = render_page(OrganizationTailscaleTemplate {
        view: &dashboard,
        organization: &organization,
        page: &page,
        active_tab: "tailscale",
    });
    with_csrf_cookie(
        (StatusCode::OK, response).into_response(),
        csrf_cookie(&state.public_origin, &csrf_token),
    )
}

pub(super) async fn create(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Form(form): Form<CreateConnectionSubmission>,
) -> Response {
    if !codewire_server_core::organization_slug::valid_organization_slug(&slug) {
        return error_page(WebError::NotFound);
    }
    let path = tailscale_path(&slug);
    let (dashboard, organization, cookie) =
        match action_context(&state, &headers, &slug, &form.csrf, path.clone()).await {
            Ok(context) => context,
            Err(response) => return response,
        };
    if !organization.tailscale {
        return error_page(WebError::NotFound);
    }
    let provider = if form.provider == "headscale" {
        TailscaleProvider::Headscale
    } else {
        TailscaleProvider::Tailscale
    };
    let auth_mode = if form.auth_mode == "interactive" {
        TailscaleAuthMode::Interactive
    } else {
        TailscaleAuthMode::OidcWif
    };
    let accept_routes = form.accept_routes.is_some();
    let request = CreateTailscaleConnectionRequest {
        org_id: organization.id.clone(),
        name: form.name.trim().to_owned(),
        provider: provider.into(),
        control_url: form.control_url.trim().to_owned(),
        auth_mode: auth_mode.into(),
        client_id: form.client_id.trim().to_owned(),
        audience: form.audience.trim().to_owned(),
        tag: form.tag.trim().to_owned(),
        required_group: form.required_group.trim().to_owned(),
        accept_routes,
        ..Default::default()
    };
    match tailscale_connect::create(&state, cookie.clone(), request).await {
        Ok(_) => mutation_redirect(path, "connection-created", "", &headers),
        Err(error) if error.code == ErrorCode::Unauthenticated => login_redirect(&path, &headers),
        Err(error) => {
            let list = tailscale_connect::list(&state, cookie, &organization.id)
                .await
                .unwrap_or_default();
            let csrf_token = page_csrf_token(&headers);
            let reason = connect_error_reason(&error)
                .unwrap_or_else(|| "Could not save this Tailscale connection.".to_owned());
            let page = TailscalePageView {
                unavailable: false,
                list,
                csrf_token: csrf_token.clone(),
                message: "",
                error: "",
                create: CreateConnectionForm {
                    open: true,
                    name: form.name,
                    provider: form.provider,
                    control_url: form.control_url,
                    auth_mode: form.auth_mode,
                    client_id: form.client_id,
                    audience: form.audience,
                    tag: form.tag,
                    required_group: form.required_group,
                    accept_routes,
                    error: reason,
                },
            };
            let response = render_page(OrganizationTailscaleTemplate {
                view: &dashboard,
                organization: &organization,
                page: &page,
                active_tab: "tailscale",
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
    Form(form): Form<DeleteConnectionSubmission>,
) -> Response {
    if !codewire_server_core::organization_slug::valid_organization_slug(&slug) {
        return error_page(WebError::NotFound);
    }
    let path = tailscale_path(&slug);
    let (_, organization, cookie) =
        match action_context(&state, &headers, &slug, &form.csrf, path.clone()).await {
            Ok(context) => context,
            Err(response) => return response,
        };
    if !organization.tailscale {
        return error_page(WebError::NotFound);
    }
    match tailscale_connect::delete(&state, cookie, &organization.id, &form.connection_id).await {
        Ok(()) => mutation_redirect(path, "connection-deleted", "", &headers),
        Err(error) if error.code == ErrorCode::Unauthenticated => login_redirect(&path, &headers),
        Err(_) => mutation_redirect(path, "", "connection-delete-failed", &headers),
    }
}

pub(super) async fn workspace_indicator_fragment(
    State(state): State<AppState>,
    Path((slug, environment_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    if !canonical_environment_id(&environment_id)
        || !codewire_server_core::organization_slug::valid_organization_slug(&slug)
    {
        return error_page(WebError::NotFound);
    }
    let path = terminal_path(&slug, &environment_id);
    let (_, organization, cookie) = match super::organization_governance::get_context_without_rail(
        &state, &headers, &slug, &path,
    )
    .await
    {
        Ok(context) => context,
        Err(response) => return response,
    };
    let environment =
        match environment_connect::environment(&state, cookie, &organization.id, &environment_id)
            .await
        {
            Ok(environment) => environment,
            Err(error) => return connect_page_error(error, &path, &headers),
        };
    render_template(
        StatusCode::OK,
        WorkspaceTailscaleIndicatorTemplate {
            tailscale: environment.tailscale.as_ref(),
        },
    )
}

pub(super) async fn update_sandbox(
    State(state): State<AppState>,
    Path((slug, environment_id)): Path<(String, String)>,
    headers: HeaderMap,
    Form(form): Form<UpdateSandboxTailscaleSubmission>,
) -> Response {
    if !canonical_environment_id(&environment_id)
        || !codewire_server_core::organization_slug::valid_organization_slug(&slug)
    {
        return error_page(WebError::NotFound);
    }
    let path = terminal_path(&slug, &environment_id);
    let (_, organization, cookie) =
        match action_context(&state, &headers, &slug, &form.csrf, path.clone()).await {
            Ok(context) => context,
            Err(response) => return response,
        };
    let action = match form.action.as_str() {
        "connect" => UpdateEnvironmentTailscaleAction::ConnectConnection,
        "interactive" => UpdateEnvironmentTailscaleAction::StartInteractive,
        "reauthenticate" => UpdateEnvironmentTailscaleAction::Reauthenticate,
        "disconnect" => UpdateEnvironmentTailscaleAction::Disconnect,
        _ => return mutation_redirect(path, "", "tailscale-change-failed", &headers),
    };
    if !organization.tailscale && action != UpdateEnvironmentTailscaleAction::Disconnect {
        return error_page(WebError::NotFound);
    }
    match tailscale_connect::update_sandbox(
        &state,
        cookie,
        codewire_proto::codewire::v1::UpdateEnvironmentTailscaleRequest {
            org_id: organization.id,
            environment_id,
            action: action.into(),
            connection_id: form.connection_id.trim().to_owned(),
            control_url: form.control_url.trim().to_owned(),
            accept_routes: form.accept_routes.is_some(),
            ..Default::default()
        },
    )
    .await
    {
        Ok(()) => mutation_redirect(path, "tailscale-updated", "", &headers),
        Err(error) if error.code == ErrorCode::Unauthenticated => login_redirect(&path, &headers),
        Err(_) => mutation_redirect(path, "", "tailscale-change-failed", &headers),
    }
}

#[cfg(test)]
mod tests {
    use askama::Template;

    use super::*;
    use crate::tailscale_connect::{
        EnvironmentTailscaleView, TailscaleConnectionRow, TailscaleConnectionsList,
    };
    use crate::view::{DashboardView, OrganizationContext, OrganizationRow};

    fn synthetic_org(can_admin: bool) -> OrganizationContext {
        OrganizationContext::from_row(&OrganizationRow {
            id: "00000000-0000-0000-0000-000000000001".into(),
            name: "Example organization".into(),
            slug: "example-org".into(),
            billing_plan: "none".into(),
            role: if can_admin { "Owner" } else { "Member" },
            can_admin,
            url: "/example-org/".into(),
            joined: String::new(),
            only_owner: false,
            agent_chat: false,
            automations: false,
            gvisor_environments: false,
            assistant_channels: false,
            artifacts: false,
            tailscale: true,
            cloud_activation_pending: false,
        })
    }

    #[test]
    fn organization_tailscale_template_renders_connections_headscale_border_and_org_only_nav() {
        let org = synthetic_org(true);
        let view = DashboardView {
            has_selected_organization: true,
            selected_organization_name: org.name.clone(),
            selected_organization_slug: org.slug.clone(),
            selected_organization_url: "/example-org/".into(),
            selected_organization_tailscale: true,
            selected_organization_artifacts: false,
            ..DashboardView::default()
        };
        let page = TailscalePageView {
            csrf_token: "synthetic-csrf".into(),
            message: "",
            error: "",
            unavailable: false,
            list: TailscaleConnectionsList {
                oidc_issuer_url:
                    "https://oidc.codewire.sh/org/00000000-0000-0000-0000-000000000001".into(),
                oidc_subject_pattern: "org:00000000-0000-0000-0000-000000000001:sandbox:*".into(),
                sandbox_identity_enabled: true,
                connections: vec![
                    TailscaleConnectionRow {
                        id: "11111111-1111-1111-1111-111111111111".into(),
                        name: "corp-tailnet".into(),
                        provider: "tailscale".into(),
                        auth_mode: "oidc_wif".into(),
                        control_url: String::new(),
                        client_id: "k12345CNTRL".into(),
                        audience: "https://api.tailscale.com/k12345CNTRL".into(),
                        tag: "tag:cw-vm".into(),
                        required_group: String::new(),
                        accept_routes: false,
                        environments_using: 3,
                    },
                    TailscaleConnectionRow {
                        id: "22222222-2222-2222-2222-222222222222".into(),
                        name: "staging-headscale".into(),
                        provider: "headscale".into(),
                        auth_mode: "oidc_wif".into(),
                        control_url: "https://headscale.example.com".into(),
                        client_id: "k99999CNTRL".into(),
                        audience: "https://headscale.example.com/oidc/k99999CNTRL".into(),
                        tag: "tag:cw-staging".into(),
                        required_group: "infra".into(),
                        accept_routes: true,
                        environments_using: 1,
                    },
                ],
            },
            create: CreateConnectionForm::defaults(),
        };
        let html = OrganizationTailscaleTemplate {
            view: &view,
            organization: &org,
            page: &page,
            active_tab: "tailscale",
        }
        .render()
        .expect("render organization tailscale page");

        assert!(html.contains("corp-tailnet"));
        assert!(html.contains("staging-headscale"));
        assert!(html.contains("cw-ts-tile--headscale"));
        assert!(html.contains("data-ts-copy=\"https://api.tailscale.com/k12345CNTRL\""));
        assert!(html.contains("How it works"));
        assert!(
            html.contains("href=\"/example-org/tailscale/\" aria-current=\"page\">Tailscale</a>")
        );
        // Tailscale settings are organization-scoped only (never under Personal).
        assert!(!html.contains("/settings/tailscale/"));
    }

    #[test]
    fn workspace_tailscale_indicator_renders_hover_card_with_inline_copy_and_hides_when_inactive() {
        let inactive = WorkspaceTailscaleIndicatorTemplate { tailscale: None }
            .render()
            .expect("render inactive");
        assert!(inactive.trim().is_empty());

        let connected = EnvironmentTailscaleView {
            enabled: true,
            desired_state: "connected".into(),
            connection_id: "11111111-1111-1111-1111-111111111111".into(),
            connection_name: "staging-headscale".into(),
            provider: "headscale".into(),
            auth_mode: "oidc_wif".into(),
            control_url: "https://headscale.example.com".into(),
            tag: "tag:cw-staging".into(),
            accept_routes: true,
            status: "connected".into(),
            tailnet_name: "tail.example".into(),
            tailscale_ip: "100.64.0.12".into(),
            magic_dns: "sandbox-1.tail.example".into(),
            auth_url: String::new(),
            transport: "direct".into(),
            error_code: String::new(),
            error_message: String::new(),
        };
        let html = WorkspaceTailscaleIndicatorTemplate {
            tailscale: Some(&connected),
        }
        .render()
        .expect("render connected");
        assert!(html.contains("data-workspace-tailscale"));
        assert!(html.contains("data-ts-hover-trigger"));
        assert!(html.contains("data-ts-hover-card"));
        assert!(html.contains("cw-ts-mark"));
        assert!(!html.contains("cw-ts-tile"));
        assert!(html.contains("data-ts-copy=\"100.64.0.12\""));
        assert!(html.contains("data-ts-copy=\"sandbox-1.tail.example\""));
        assert!(html.contains("data-ts-copy=\"socks5://127.0.0.1:1055\""));
        assert!(html.contains("data-ts-copy=\"http://127.0.0.1:1056\""));
        assert!(html.contains("data-open-edit-tailscale"));
    }

    #[test]
    fn settings_navigation_hides_tailscale_when_org_not_opted_in() {
        let org = synthetic_org(true);
        let view = DashboardView {
            has_selected_organization: true,
            selected_organization_name: org.name.clone(),
            selected_organization_slug: org.slug.clone(),
            selected_organization_url: "/example-org/".into(),
            selected_organization_tailscale: false,
            selected_organization_artifacts: false,
            ..DashboardView::default()
        };
        let page = TailscalePageView {
            csrf_token: "synthetic-csrf".into(),
            message: "",
            error: "",
            unavailable: false,
            list: TailscaleConnectionsList::default(),
            create: CreateConnectionForm::defaults(),
        };
        let html = OrganizationTailscaleTemplate {
            view: &view,
            organization: &org,
            page: &page,
            active_tab: "tailscale",
        }
        .render()
        .expect("render settings navigation");
        assert!(!html.contains("href=\"/example-org/tailscale/\""));
    }

    #[test]
    fn sandbox_settings_allows_only_disconnect_when_org_flag_is_off_on_connected_sandbox() {
        let mut org = synthetic_org(true);
        org.tailscale = false;
        let connected = EnvironmentTailscaleView {
            enabled: true,
            desired_state: "connected".into(),
            connection_id: "11111111-1111-1111-1111-111111111111".into(),
            connection_name: "corp-tailnet".into(),
            provider: "tailscale".into(),
            auth_mode: "oidc_wif".into(),
            control_url: String::new(),
            tag: "tag:cw-vm".into(),
            accept_routes: true,
            status: "connected".into(),
            tailnet_name: "tail.example".into(),
            tailscale_ip: "100.64.0.12".into(),
            magic_dns: "sandbox-1.tail.example".into(),
            auth_url: String::new(),
            transport: "direct".into(),
            error_code: String::new(),
            error_message: String::new(),
        };
        let html = crate::templates::SandboxSettingsTemplate {
            organization: &org,
            environment_id: "00000000-0000-4000-8000-000000000005",
            environment_resources: "2 vCPU · 4 GiB · 20 GiB",
            editor: None,
            visibility: "private",
            can_edit_visibility: true,
            has_personal_sources: false,
            network_selection: "hosted-default",
            network_policies: None,
            tailscale: Some(&connected),
            tailscale_connections: None,
            identity_groups: None,
            csrf_token: "synthetic-csrf",
        }
        .render()
        .expect("render sandbox settings for connected sandbox with org flag off");
        assert!(html.contains("data-workspace-detail-open=\"tailscale\""));
        assert!(html.contains("name=\"action\" value=\"disconnect\""));
        assert!(!html.contains("name=\"action\" value=\"reauthenticate\""));
        assert!(!html.contains("name=\"action\" value=\"interactive\""));
        assert!(!html.contains("Manage org connections"));
    }
}
