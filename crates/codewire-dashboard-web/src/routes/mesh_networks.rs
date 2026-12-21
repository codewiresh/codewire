//! The organization's Mesh Networks list and detail pages (#7478):
//! visibility into Mesh networks, their `--access` policy (`ports` | `managed`
//! | `commands`), and live peers across Cloud Sandboxes, BYOM Host VMs, Local
//! VMs, and Trusted Local Hosts.

use axum::{
    Form,
    extract::{Path, Query, State},
    http::HeaderMap,
    response::Response,
};
use connectrpc::ErrorCode;
use serde::Deserialize;

use crate::{
    mesh_connect::{self, MeshNetworkDetail, MeshNetworkSummaryRow},
    response::render_page,
    routes::organization_governance::{
        action_context, connect_page_error, get_context_without_rail, mutation_redirect,
    },
    security::{csrf_cookie, page_csrf_token, with_csrf_cookie},
    state::AppState,
    templates::{MeshNetworkDetailTemplate, MeshNetworksTemplate},
};

#[derive(Deserialize, Default)]
pub(super) struct FlashQuery {
    #[serde(default)]
    notice: String,
    #[serde(default)]
    error: String,
}

#[derive(Deserialize)]
pub(super) struct RegisterPolicySubmission {
    #[serde(rename = "_csrf", default)]
    csrf: String,
    #[serde(default)]
    network_id: String,
    #[serde(default)]
    peer_access: String,
}

#[derive(Deserialize)]
pub(super) struct UpdatePolicySubmission {
    #[serde(rename = "_csrf", default)]
    csrf: String,
    #[serde(default)]
    peer_access: String,
}

#[derive(Deserialize)]
pub(super) struct DeleteNetworkSubmission {
    #[serde(rename = "_csrf", default)]
    csrf: String,
}

#[derive(Deserialize)]
pub(super) struct UpdateRexHubSubmission {
    #[serde(rename = "_csrf", default)]
    csrf: String,
    #[serde(default)]
    enabled: Option<String>,
    #[serde(default)]
    tailscale_connection_id: String,
    #[serde(default)]
    tailnet_hostname: String,
    #[serde(default)]
    allow_tailnet_members: Option<String>,
    #[serde(default)]
    default_preset_id: String,
    #[serde(default)]
    default_credential_profile_id: String,
    #[serde(default)]
    default_visibility: String,
}

fn list_path(slug: &str) -> String {
    format!("/{slug}/networks/")
}

fn detail_path(slug: &str, network_id: &str) -> String {
    format!("/{slug}/networks/{network_id}/")
}

fn valid_network_id(network_id: &str) -> bool {
    let trimmed = network_id.trim();
    !trimmed.is_empty()
        && trimmed.len() <= 63
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !trimmed.starts_with('-')
        && !trimmed.ends_with('-')
}

fn notice_message(code: &str) -> &'static str {
    match code {
        "policy-updated" => "Mesh network access policy updated.",
        "rex-hub-updated" => "Rex Hub settings updated.",
        "network-deleted" => "Mesh network deleted.",
        _ => "",
    }
}

fn error_message(code: &str) -> &'static str {
    match code {
        "not-authorized" => "Only an organization owner or admin can update Mesh network settings.",
        "invalid-network" => {
            "Enter a valid Mesh network name (lowercase letters, digits, and hyphens)."
        }
        "invalid-access" => "Choose ports, managed, or commands access.",
        "rex-hub-disabled" => "Rex Hub is not enabled for this organization.",
        "rex-hub-update-failed" => {
            "Could not update Rex Hub settings. Check the hostname and try again."
        }
        "delete-has-peers" => {
            "Disconnect or remove all peers from this Mesh network before deleting it."
        }
        "delete-failed" => "Could not delete the Mesh network. Try again.",
        "update-failed" => "Could not update the Mesh network policy. Try again.",
        _ => "",
    }
}

pub(super) async fn list_page(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    Query(flash): Query<FlashQuery>,
    headers: HeaderMap,
) -> Response {
    let continuation = list_path(&slug);
    let (dashboard, organization, cookie) =
        match get_context_without_rail(&state, &headers, &slug, &continuation).await {
            Ok(context) => context,
            Err(response) => return response,
        };
    let (networks, load_error): (Vec<MeshNetworkSummaryRow>, String) =
        match mesh_connect::list_networks(&state, cookie, &organization.id).await {
            Ok(networks) => (networks, String::new()),
            Err(error)
                if matches!(
                    error.code,
                    ErrorCode::Unauthenticated | ErrorCode::NotFound | ErrorCode::PermissionDenied
                ) =>
            {
                return connect_page_error(error, &continuation, &headers);
            }
            Err(_) => (
                Vec::new(),
                "Mesh networks could not be loaded. Reload the page to try again.".to_owned(),
            ),
        };
    let token = page_csrf_token(&headers);
    let error = if !load_error.is_empty() {
        load_error
    } else {
        error_message(&flash.error).to_owned()
    };
    let response = render_page(MeshNetworksTemplate {
        view: &dashboard,
        organization: &organization,
        networks,
        notice: notice_message(&flash.notice).to_owned(),
        error,
        csrf_token: token.clone(),
    });
    with_csrf_cookie(response, csrf_cookie(&state.public_origin, &token))
}

pub(super) async fn detail_page(
    State(state): State<AppState>,
    Path((slug, network_id)): Path<(String, String)>,
    Query(flash): Query<FlashQuery>,
    headers: HeaderMap,
) -> Response {
    let continuation = detail_path(&slug, &network_id);
    let (dashboard, organization, cookie) =
        match get_context_without_rail(&state, &headers, &slug, &continuation).await {
            Ok(context) => context,
            Err(response) => return response,
        };
    if !valid_network_id(&network_id) {
        return mutation_redirect(list_path(&slug), "", "invalid-network", &headers);
    }
    let (detail, load_error): (MeshNetworkDetail, String) = match mesh_connect::network_detail(
        &state,
        cookie.clone(),
        &organization.id,
        &network_id,
        &slug,
    )
    .await
    {
        Ok(detail) => (detail, String::new()),
        Err(error)
            if matches!(
                error.code,
                ErrorCode::Unauthenticated | ErrorCode::NotFound | ErrorCode::PermissionDenied
            ) =>
        {
            return connect_page_error(error, &continuation, &headers);
        }
        Err(_) => (
            MeshNetworkDetail {
                network_id: network_id.clone(),
                access_value: "managed",
                access_label: "Managed agents",
                access_tone: "success",
                peers: Vec::new(),
            },
            "Peers could not be loaded. Reload the page to try again.".to_owned(),
        ),
    };
    let (rex_config, rex_tailscale_connections) = if organization.can_admin {
        match mesh_connect::get_rex_config(&state, cookie.clone(), &organization.id, &network_id)
            .await
        {
            Ok(cfg) => {
                let conns = crate::tailscale_connect::list(&state, cookie, &organization.id)
                    .await
                    .map(|list| list.connections)
                    .unwrap_or_default();
                (Some(cfg), conns)
            }
            Err(_) => (None, Vec::new()),
        }
    } else {
        (None, Vec::new())
    };
    let token = page_csrf_token(&headers);
    let error = if !load_error.is_empty() {
        load_error
    } else {
        error_message(&flash.error).to_owned()
    };
    let response = render_page(MeshNetworkDetailTemplate {
        view: &dashboard,
        organization: &organization,
        detail,
        rex_config,
        rex_tailscale_connections,
        notice: notice_message(&flash.notice).to_owned(),
        error,
        csrf_token: token.clone(),
    });
    with_csrf_cookie(response, csrf_cookie(&state.public_origin, &token))
}

pub(super) async fn register_policy(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Form(submission): Form<RegisterPolicySubmission>,
) -> Response {
    let continuation = list_path(&slug);
    let (_dashboard, organization, cookie) = match action_context(
        &state,
        &headers,
        &slug,
        &submission.csrf,
        continuation.clone(),
    )
    .await
    {
        Ok(context) => context,
        Err(response) => return response,
    };
    if !organization.can_admin {
        return mutation_redirect(continuation, "", "not-authorized", &headers);
    }
    let network_id = submission.network_id.trim();
    if !valid_network_id(network_id) {
        return mutation_redirect(continuation, "", "invalid-network", &headers);
    }
    let Some(access) = mesh_connect::parse_access_value(&submission.peer_access) else {
        return mutation_redirect(continuation, "", "invalid-access", &headers);
    };
    match mesh_connect::update_policy(&state, cookie, &organization.id, network_id, access).await {
        Ok(()) => mutation_redirect(
            detail_path(&slug, network_id),
            "policy-updated",
            "",
            &headers,
        ),
        Err(error)
            if matches!(
                error.code,
                ErrorCode::Unauthenticated | ErrorCode::PermissionDenied
            ) =>
        {
            mutation_redirect(continuation, "", "not-authorized", &headers)
        }
        Err(_) => mutation_redirect(continuation, "", "update-failed", &headers),
    }
}

pub(super) async fn update_policy(
    State(state): State<AppState>,
    Path((slug, network_id)): Path<(String, String)>,
    headers: HeaderMap,
    Form(submission): Form<UpdatePolicySubmission>,
) -> Response {
    let continuation = detail_path(&slug, &network_id);
    let (_dashboard, organization, cookie) = match action_context(
        &state,
        &headers,
        &slug,
        &submission.csrf,
        continuation.clone(),
    )
    .await
    {
        Ok(context) => context,
        Err(response) => return response,
    };
    if !organization.can_admin {
        return mutation_redirect(continuation, "", "not-authorized", &headers);
    }
    if !valid_network_id(&network_id) {
        return mutation_redirect(list_path(&slug), "", "invalid-network", &headers);
    }
    let Some(access) = mesh_connect::parse_access_value(&submission.peer_access) else {
        return mutation_redirect(continuation, "", "invalid-access", &headers);
    };
    match mesh_connect::update_policy(&state, cookie, &organization.id, &network_id, access).await {
        Ok(()) => mutation_redirect(continuation, "policy-updated", "", &headers),
        Err(error)
            if matches!(
                error.code,
                ErrorCode::Unauthenticated | ErrorCode::PermissionDenied
            ) =>
        {
            mutation_redirect(continuation, "", "not-authorized", &headers)
        }
        Err(_) => mutation_redirect(continuation, "", "update-failed", &headers),
    }
}

pub(super) async fn delete_network(
    State(state): State<AppState>,
    Path((slug, network_id)): Path<(String, String)>,
    headers: HeaderMap,
    Form(submission): Form<DeleteNetworkSubmission>,
) -> Response {
    let continuation = detail_path(&slug, &network_id);
    let (_dashboard, organization, cookie) = match action_context(
        &state,
        &headers,
        &slug,
        &submission.csrf,
        continuation.clone(),
    )
    .await
    {
        Ok(context) => context,
        Err(response) => return response,
    };
    if !organization.can_admin {
        return mutation_redirect(continuation, "", "not-authorized", &headers);
    }
    if !valid_network_id(&network_id) {
        return mutation_redirect(list_path(&slug), "", "invalid-network", &headers);
    }
    match mesh_connect::delete_network(&state, cookie, &organization.id, &network_id).await {
        Ok(()) => mutation_redirect(list_path(&slug), "network-deleted", "", &headers),
        Err(error)
            if matches!(
                error.code,
                ErrorCode::Unauthenticated | ErrorCode::PermissionDenied
            ) =>
        {
            mutation_redirect(continuation, "", "not-authorized", &headers)
        }
        Err(error) if error.code == ErrorCode::FailedPrecondition => {
            mutation_redirect(continuation, "", "delete-has-peers", &headers)
        }
        Err(_) => mutation_redirect(continuation, "", "delete-failed", &headers),
    }
}

pub(super) async fn update_rex_hub(
    State(state): State<AppState>,
    Path((slug, network_id)): Path<(String, String)>,
    headers: HeaderMap,
    Form(submission): Form<UpdateRexHubSubmission>,
) -> Response {
    let continuation = detail_path(&slug, &network_id);
    let (_dashboard, organization, cookie) = match action_context(
        &state,
        &headers,
        &slug,
        &submission.csrf,
        continuation.clone(),
    )
    .await
    {
        Ok(context) => context,
        Err(response) => return response,
    };
    if !organization.can_admin {
        return mutation_redirect(continuation, "", "not-authorized", &headers);
    }
    if !valid_network_id(&network_id) {
        return mutation_redirect(list_path(&slug), "", "invalid-network", &headers);
    }
    match mesh_connect::update_rex_config(
        &state,
        cookie,
        &organization.id,
        &network_id,
        submission.enabled.is_some(),
        submission.tailscale_connection_id,
        submission.tailnet_hostname,
        submission.allow_tailnet_members.is_some(),
        submission.default_preset_id,
        submission.default_credential_profile_id,
        submission.default_visibility,
    )
    .await
    {
        Ok(_) => mutation_redirect(continuation, "rex-hub-updated", "", &headers),
        Err(error) if error.code == ErrorCode::PermissionDenied => {
            mutation_redirect(continuation, "", "rex-hub-disabled", &headers)
        }
        Err(_) => mutation_redirect(continuation, "", "rex-hub-update-failed", &headers),
    }
}

#[cfg(test)]
mod tests {
    use askama::Template as _;

    use super::*;
    use crate::mesh_connect::{MeshPeerRow, MeshPeerSessionRow};
    use crate::view::{DashboardView, OrganizationContext, OrganizationRow};

    fn organization(can_admin: bool) -> OrganizationContext {
        OrganizationContext::from_row(&OrganizationRow {
            id: "org-test".into(),
            name: "Acme".into(),
            slug: "acme".into(),
            billing_plan: "none".into(),
            role: if can_admin { "Owner" } else { "Member" },
            can_admin,
            url: "/acme/".into(),
            joined: String::new(),
            only_owner: false,
            agent_chat: false,
            automations: false,
            gvisor_environments: false,
            tailscale: false,
            cloud_activation_pending: false,
            assistant_channels: false,
            artifacts: false,
            mesh_inbox: false,
            otel_export: false,
        })
    }

    #[test]
    fn list_template_renders_networks_and_policy_badges() {
        let html = MeshNetworksTemplate {
            view: &DashboardView::default(),
            organization: &organization(true),
            networks: vec![MeshNetworkSummaryRow {
                network_id: "team-net".into(),
                access_value: "managed",
                access_label: "Managed agents",
                access_tone: "success",
                attached_count: 2,
                online_count: 1,
            }],
            notice: String::new(),
            error: String::new(),
            csrf_token: "tok".into(),
        }
        .render()
        .expect("render mesh networks list");
        assert!(html.contains("/acme/networks/team-net/"));
        assert!(html.contains("Managed agents"));
        assert!(html.contains("1 online · 2 peers"));
    }

    #[test]
    fn detail_template_renders_peers_sessions_and_admin_policy_form() {
        let html = MeshNetworkDetailTemplate {
            view: &DashboardView::default(),
            organization: &organization(true),
            detail: MeshNetworkDetail {
                network_id: "team-net".into(),
                access_value: "commands",
                access_label: "Commands",
                access_tone: "warning",
                peers: vec![MeshPeerRow {
                    peer_id: "env-1".into(),
                    node_name: "lead".into(),
                    placement_label: "Cloud Sandbox".into(),
                    online: true,
                    state_label: "Online",
                    state_tone: "success",
                    effective_access_label: "Commands",
                    effective_access_tone: "warning",
                    sessions: vec![MeshPeerSessionRow {
                        name: "claude-lead".into(),
                        kind_label: "claude".into(),
                        state: "running".into(),
                        busy: false,
                    }],
                    sandbox_url: Some("/acme/env-1/".into()),
                }],
            },
            rex_config: None,
            rex_tailscale_connections: Vec::new(),
            notice: String::new(),
            error: String::new(),
            csrf_token: "tok".into(),
        }
        .render()
        .expect("render mesh network detail");
        assert!(html.contains("team-net"));
        assert!(html.contains("/acme/env-1/"));
        assert!(html.contains("Cloud Sandbox"));
        assert!(html.contains("claude-lead"));
        assert!(html.contains("/acme/networks/team-net/_actions/policy"));
        assert!(!html.contains("data-mesh-rex-hub"));
    }

    #[test]
    fn detail_template_renders_rex_hub_card_when_org_enabled() {
        let html = MeshNetworkDetailTemplate {
            view: &DashboardView::default(),
            organization: &organization(true),
            detail: MeshNetworkDetail {
                network_id: "team-net".into(),
                access_value: "managed",
                access_label: "Managed agents",
                access_tone: "success",
                peers: Vec::new(),
            },
            rex_config: Some(mesh_connect::MeshRexConfigView {
                enabled: true,
                tailscale_connection_id: "ts-1".into(),
                tailnet_hostname: "cw-team-net".into(),
                allow_tailnet_members: false,
                default_preset_id: String::new(),
                default_credential_profile_id: String::new(),
                default_visibility: "private".into(),
            }),
            rex_tailscale_connections: vec![crate::tailscale_connect::TailscaleConnectionRow {
                id: "ts-1".into(),
                name: "company-tailnet".into(),
                provider: "Tailscale".into(),
                control_url: String::new(),
                auth_mode: "OIDC".into(),
                client_id: String::new(),
                audience: String::new(),
                tag: "tag:cw-vm".into(),
                required_group: String::new(),
                accept_routes: false,
                environments_using: 0,
            }],
            notice: String::new(),
            error: String::new(),
            csrf_token: "tok".into(),
        }
        .render()
        .expect("render mesh network detail with rex hub");
        assert!(html.contains("data-mesh-rex-hub"));
        assert!(html.contains("/acme/networks/team-net/_actions/rex-hub"));
        assert!(html.contains("company-tailnet"));
        assert!(html.contains("cw-team-net"));
    }
}
