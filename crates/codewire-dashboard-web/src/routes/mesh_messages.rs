//! Agent Mesh Inbox & Orbit (`/{slug}/messages/`, #7478).
//!
//! Renders a flat, box-free stream of Agent Mesh reports and conversations
//! across the organization's Mesh networks (`Attention` · `Unread` · `All` ·
//! `Sent`), inline always-open replies, bottom rounded-pill compose bar, and
//! a frameless gravity-weighted Orbit topology view. Updates in real time via
//! the existing `/_events/live` SSE stream (`event: mesh_message`) with zero
//! polling.

use std::collections::{HashMap, HashSet};

use axum::{
    Form,
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderValue},
    response::{IntoResponse, Redirect, Response},
};
use connectrpc::{ConnectError, ErrorCode};
use serde::{Deserialize, Serialize};
use tokio::task::JoinSet;

use crate::{
    error::WebError,
    mesh_connect::{self, MeshInboxMessageRow, MeshNetworkSummaryRow, MeshPeerRow},
    response::{error_page, render_page},
    routes::organization_governance::{
        action_context, connect_page_error, get_context_without_rail,
    },
    security::{csrf_cookie, page_csrf_token, with_csrf_cookie},
    state::AppState,
    templates::{MeshMessagesFeedTemplate, MeshMessagesTemplate},
};

const MAX_INBOX_PER_PEER: u32 = 40;
const MAX_PEERS_QUERIED: usize = 24;

#[derive(Deserialize, Default)]
pub(crate) struct MessagesQuery {
    #[serde(default)]
    tab: String,
    #[serde(default)]
    network: String,
    #[serde(default)]
    view: String,
    #[serde(default)]
    notice: String,
    #[serde(default)]
    error: String,
}

#[derive(Deserialize)]
pub(crate) struct SendMessageSubmission {
    #[serde(rename = "_csrf", default)]
    csrf: String,
    #[serde(default)]
    target_peer: String,
    #[serde(default)]
    network_id: String,
    #[serde(default)]
    text: String,
    #[serde(default)]
    reply_to: String,
    #[serde(default)]
    tab: String,
    #[serde(default)]
    filter_network: String,
    #[serde(default)]
    view: String,
}

#[derive(Deserialize)]
pub(crate) struct AckMessageSubmission {
    #[serde(rename = "_csrf", default)]
    csrf: String,
    #[serde(default)]
    target_peer_id: String,
    #[serde(default)]
    message_id: String,
    #[serde(default)]
    ack_all: String,
    #[serde(default)]
    tab: String,
    #[serde(default)]
    filter_network: String,
    #[serde(default)]
    view: String,
}

/// One selectable peer target in the compose bar and Orbit list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MeshInboxPeerOption {
    pub(crate) peer_id: String,
    pub(crate) node_name: String,
    pub(crate) network_id: String,
    pub(crate) online: bool,
    pub(crate) placement_label: String,
    pub(crate) session_count: usize,
    pub(crate) unread_count: usize,
    pub(crate) attention_count: usize,
}

/// Aggregate view model shared by the full page and the live HTMX fragment.
#[derive(Clone, Debug)]
pub(crate) struct MeshMessagesView {
    pub(crate) active_tab: &'static str,
    pub(crate) active_network: String,
    pub(crate) show_orbit: bool,
    pub(crate) networks: Vec<MeshNetworkSummaryRow>,
    pub(crate) peers: Vec<MeshInboxPeerOption>,
    pub(crate) messages: Vec<MeshInboxMessageRow>,
    pub(crate) attention_count: usize,
    pub(crate) unread_count: usize,
    pub(crate) all_count: usize,
    pub(crate) sent_count: usize,
    pub(crate) orbit_json: String,
}

impl MeshMessagesView {
    pub(crate) fn show_network_tag(&self) -> bool {
        self.active_network.is_empty() && self.networks.len() > 1
    }

    pub(crate) fn has_unread(&self) -> bool {
        self.unread_count > 0
    }

    pub(crate) fn fragment_url(&self, slug: &str) -> String {
        let mut qs = format!("tab={}", self.active_tab);
        if !self.active_network.is_empty() {
            qs.push_str("&network=");
            qs.push_str(&self.active_network);
        }
        if self.show_orbit {
            qs.push_str("&view=orbit");
        }
        format!("/{slug}/_fragments/mesh-messages?{qs}")
    }

    pub(crate) fn tab_url(&self, slug: &str, tab: &str) -> String {
        let mut qs = format!("tab={tab}");
        if !self.active_network.is_empty() {
            qs.push_str("&network=");
            qs.push_str(&self.active_network);
        }
        if self.show_orbit {
            qs.push_str("&view=orbit");
        }
        format!("/{slug}/messages/?{qs}")
    }
}

#[derive(Serialize)]
struct OrbitPayload {
    peers: Vec<OrbitPeerNode>,
    links: Vec<OrbitLink>,
}

#[derive(Serialize)]
struct OrbitPeerNode {
    id: String,
    name: String,
    network: String,
    online: bool,
    unread: usize,
    attention: usize,
}

#[derive(Serialize)]
struct OrbitLink {
    from: String,
    to: String,
    attention: bool,
}

fn normalize_tab(raw: &str) -> &'static str {
    match raw.trim() {
        "attention" => "attention",
        "unread" => "unread",
        "sent" => "sent",
        "all" => "all",
        _ => "attention",
    }
}

fn valid_network_filter(raw: &str) -> String {
    let trimmed = raw.trim();
    if !trimmed.is_empty()
        && trimmed.len() <= 63
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !trimmed.starts_with('-')
        && !trimmed.ends_with('-')
    {
        trimmed.to_owned()
    } else {
        String::new()
    }
}

fn page_redirect_url(slug: &str, tab: &str, network: &str, view: &str) -> String {
    let mut qs = format!("tab={}", normalize_tab(tab));
    let net = valid_network_filter(network);
    if !net.is_empty() {
        qs.push_str("&network=");
        qs.push_str(&net);
    }
    if view.trim() == "orbit" {
        qs.push_str("&view=orbit");
    }
    format!("/{slug}/messages/?{qs}")
}

fn notice_message(code: &str) -> &'static str {
    match code {
        "sent" => "Message sent.",
        "acked" => "Marked as read.",
        "acked-all" => "All messages marked as read.",
        _ => "",
    }
}

fn error_message(code: &str) -> &'static str {
    match code {
        "empty-message" => "Enter a message before sending.",
        "invalid-target" => "Choose a peer to message.",
        "send-failed" => {
            "Could not deliver the message. Check that the peer is online and try again."
        }
        "ack-failed" => "Could not mark messages as read. Try again.",
        _ => "",
    }
}

fn redirect_with_flash(base_url: &str, notice: &str, error: &str) -> Response {
    let mut target = base_url.to_owned();
    let sep = if target.contains('?') { '&' } else { '?' };
    if !notice.is_empty() {
        target.push(sep);
        target.push_str("notice=");
        target.push_str(notice);
    } else if !error.is_empty() {
        target.push(sep);
        target.push_str("error=");
        target.push_str(error);
    }
    Redirect::to(&target).into_response()
}

fn build_view(
    raw_tab: &str,
    active_network: String,
    show_orbit: bool,
    networks: Vec<MeshNetworkSummaryRow>,
    raw_peers: Vec<(String, MeshPeerRow)>,
    mut all_messages: Vec<MeshInboxMessageRow>,
) -> MeshMessagesView {
    // Deduplicate by message_id (keeping the earliest seen order if a message appears twice).
    let mut seen_ids = HashSet::new();
    all_messages.retain(|m| {
        if m.message_id.is_empty() {
            true
        } else {
            seen_ids.insert(m.message_id.clone())
        }
    });
    all_messages.sort_by(|a, b| {
        b.is_attention
            .cmp(&a.is_attention)
            .then_with(|| b.created_epoch_secs.cmp(&a.created_epoch_secs))
            .then_with(|| b.seq.cmp(&a.seq))
    });

    let attention_count = all_messages.iter().filter(|m| m.is_attention).count();
    let unread_count = all_messages.iter().filter(|m| m.is_unread).count();
    let all_count = all_messages.len();
    let sent_count = all_messages.iter().filter(|m| m.is_sent_by_console).count();

    // Default to "all" when caller did not pick a tab explicitly and nothing needs attention.
    let active_tab = if raw_tab.trim().is_empty() {
        if attention_count > 0 {
            "attention"
        } else if unread_count > 0 {
            "unread"
        } else {
            "all"
        }
    } else {
        normalize_tab(raw_tab)
    };

    let mut unread_by_peer: HashMap<String, (usize, usize)> = HashMap::new();
    for m in &all_messages {
        let entry = unread_by_peer
            .entry(m.target_peer_id.clone())
            .or_insert((0, 0));
        if m.is_unread {
            entry.0 += 1;
        }
        if m.is_attention {
            entry.1 += 1;
        }
    }

    let mut peers: Vec<MeshInboxPeerOption> = raw_peers
        .into_iter()
        .map(|(network_id, peer)| {
            let (peer_unread, peer_attention) =
                unread_by_peer.get(&peer.peer_id).copied().unwrap_or((0, 0));
            MeshInboxPeerOption {
                peer_id: peer.peer_id,
                node_name: peer.node_name,
                network_id,
                online: peer.online,
                placement_label: peer.placement_label,
                session_count: peer.sessions.len(),
                unread_count: peer_unread,
                attention_count: peer_attention,
            }
        })
        .collect();
    peers.sort_by(|a, b| {
        b.online
            .cmp(&a.online)
            .then_with(|| b.attention_count.cmp(&a.attention_count))
            .then_with(|| a.node_name.cmp(&b.node_name))
    });

    let orbit_payload = OrbitPayload {
        peers: peers
            .iter()
            .map(|p| OrbitPeerNode {
                id: p.peer_id.clone(),
                name: p.node_name.clone(),
                network: p.network_id.clone(),
                online: p.online,
                unread: p.unread_count,
                attention: p.attention_count,
            })
            .collect(),
        links: all_messages
            .iter()
            .take(32)
            .map(|m| OrbitLink {
                from: m.from_peer_name.clone(),
                to: m.target_peer_name.clone(),
                attention: m.is_attention,
            })
            .collect(),
    };
    let orbit_json = serde_json::to_string(&orbit_payload).unwrap_or_else(|_| "{}".to_owned());

    let messages: Vec<MeshInboxMessageRow> = all_messages
        .into_iter()
        .filter(|m| match active_tab {
            "attention" => m.is_attention,
            "unread" => m.is_unread,
            "sent" => m.is_sent_by_console,
            _ => true,
        })
        .collect();

    MeshMessagesView {
        active_tab,
        active_network,
        show_orbit,
        networks,
        peers,
        messages,
        attention_count,
        unread_count,
        all_count,
        sent_count,
        orbit_json,
    }
}

async fn load_messages_view(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
    slug: &str,
    console_user_name: &str,
    query: &MessagesQuery,
) -> Result<MeshMessagesView, ConnectError> {
    let networks = mesh_connect::list_networks(state, cookie.clone(), org_id).await?;
    let requested_network = valid_network_filter(&query.network);
    let active_network = if !requested_network.is_empty()
        && networks.iter().any(|n| n.network_id == requested_network)
    {
        requested_network
    } else {
        String::new()
    };

    let target_networks: Vec<String> = if active_network.is_empty() {
        networks.iter().map(|n| n.network_id.clone()).collect()
    } else {
        vec![active_network.clone()]
    };

    let mut detail_set = JoinSet::new();
    for net_id in target_networks {
        let state = state.clone();
        let cookie = cookie.clone();
        let org_id = org_id.to_owned();
        let slug = slug.to_owned();
        detail_set.spawn(async move {
            mesh_connect::network_detail(&state, cookie, &org_id, &net_id, &slug).await
        });
    }

    let mut raw_peers: Vec<(String, MeshPeerRow)> = Vec::new();
    let mut seen_peers = HashSet::new();
    while let Some(joined) = detail_set.join_next().await {
        if let Ok(Ok(detail)) = joined {
            for peer in detail.peers {
                if seen_peers.insert((detail.network_id.clone(), peer.peer_id.clone())) {
                    raw_peers.push((detail.network_id.clone(), peer));
                }
            }
        }
    }

    let online_peers: Vec<(String, String, String)> = raw_peers
        .iter()
        .filter(|(_, p)| p.online && !p.peer_id.trim().is_empty())
        .take(MAX_PEERS_QUERIED)
        .map(|(net, p)| (net.clone(), p.peer_id.clone(), p.node_name.clone()))
        .collect();

    let mut inbox_set = JoinSet::new();
    for (net, peer_id, peer_name) in online_peers {
        let state = state.clone();
        let cookie = cookie.clone();
        let org_id = org_id.to_owned();
        inbox_set.spawn(async move {
            let entries = mesh_connect::read_peer_inbox(
                &state,
                cookie,
                &org_id,
                &peer_id,
                MAX_INBOX_PER_PEER,
            )
            .await
            .unwrap_or_default();
            (net, peer_id, peer_name, entries)
        });
    }

    let console_sender_names = [console_user_name.trim(), "console"];
    let mut all_messages = Vec::new();
    while let Some(joined) = inbox_set.join_next().await {
        if let Ok((net_id, peer_id, peer_name, entries)) = joined {
            for entry in &entries {
                all_messages.push(mesh_connect::inbox_row(
                    entry,
                    &net_id,
                    &peer_id,
                    &peer_name,
                    &console_sender_names,
                ));
            }
        }
    }

    Ok(build_view(
        &query.tab,
        active_network,
        query.view.trim() == "orbit",
        networks,
        raw_peers,
        all_messages,
    ))
}

pub(super) async fn page(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    Query(query): Query<MessagesQuery>,
    headers: HeaderMap,
) -> Response {
    let continuation = format!("/{slug}/messages/");
    let (dashboard, organization, cookie) =
        match get_context_without_rail(&state, &headers, &slug, &continuation).await {
            Ok(context) => context,
            Err(response) => return response,
        };
    if !organization.mesh_inbox {
        return error_page(WebError::NotFound);
    }
    let (inbox, load_error) = match load_messages_view(
        &state,
        cookie,
        &organization.id,
        &slug,
        &dashboard.user_name,
        &query,
    )
    .await
    {
        Ok(inbox) => (inbox, String::new()),
        Err(error)
            if matches!(
                error.code,
                ErrorCode::Unauthenticated | ErrorCode::NotFound | ErrorCode::PermissionDenied
            ) =>
        {
            return connect_page_error(error, &continuation, &headers);
        }
        Err(_) => (
            build_view(
                &query.tab,
                String::new(),
                query.view.trim() == "orbit",
                Vec::new(),
                Vec::new(),
                Vec::new(),
            ),
            "Messages could not be loaded. Reload the page to try again.".to_owned(),
        ),
    };
    let token = page_csrf_token(&headers);
    let error = if !load_error.is_empty() {
        load_error
    } else {
        error_message(&query.error).to_owned()
    };
    let response = render_page(MeshMessagesTemplate {
        view: &dashboard,
        organization: &organization,
        inbox,
        notice: notice_message(&query.notice).to_owned(),
        error,
        csrf_token: token.clone(),
    });
    with_csrf_cookie(response, csrf_cookie(&state.public_origin, &token))
}

pub(super) async fn fragment(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    Query(query): Query<MessagesQuery>,
    headers: HeaderMap,
) -> Response {
    let continuation = format!("/{slug}/messages/");
    let (dashboard, organization, cookie) =
        match get_context_without_rail(&state, &headers, &slug, &continuation).await {
            Ok(context) => context,
            Err(response) => return response,
        };
    if !organization.mesh_inbox {
        return error_page(WebError::NotFound);
    }
    let inbox = match load_messages_view(
        &state,
        cookie,
        &organization.id,
        &slug,
        &dashboard.user_name,
        &query,
    )
    .await
    {
        Ok(inbox) => inbox,
        Err(error)
            if matches!(
                error.code,
                ErrorCode::Unauthenticated | ErrorCode::NotFound | ErrorCode::PermissionDenied
            ) =>
        {
            return connect_page_error(error, &continuation, &headers);
        }
        Err(_) => build_view(
            &query.tab,
            String::new(),
            query.view.trim() == "orbit",
            Vec::new(),
            Vec::new(),
            Vec::new(),
        ),
    };
    let token = page_csrf_token(&headers);
    render_page(MeshMessagesFeedTemplate {
        organization: &organization,
        inbox,
        csrf_token: token,
    })
}

pub(super) async fn send_action(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Form(submission): Form<SendMessageSubmission>,
) -> Response {
    let base_url = page_redirect_url(
        &slug,
        &submission.tab,
        &submission.filter_network,
        &submission.view,
    );
    let (_dashboard, organization, cookie) =
        match action_context(&state, &headers, &slug, &submission.csrf, base_url.clone()).await {
            Ok(context) => context,
            Err(response) => return response,
        };
    if !organization.mesh_inbox {
        return error_page(WebError::NotFound);
    }
    let text = submission.text.trim();
    if text.is_empty() {
        return redirect_with_flash(&base_url, "", "empty-message");
    }
    // `target_peer` may be submitted as `"network_id|peer_name"` from the compose select
    // or as separate `network_id` + `target_peer` hidden inputs on inline reply forms.
    let (network_id, target_peer) =
        if let Some((net, peer)) = submission.target_peer.trim().split_once('|') {
            (net.trim().to_owned(), peer.trim().to_owned())
        } else {
            (
                submission.network_id.trim().to_owned(),
                submission.target_peer.trim().to_owned(),
            )
        };
    if network_id.is_empty() || target_peer.is_empty() {
        return redirect_with_flash(&base_url, "", "invalid-target");
    }
    let reply_to =
        (!submission.reply_to.trim().is_empty()).then(|| submission.reply_to.trim().to_owned());

    match mesh_connect::send_console_message(
        &state,
        cookie,
        &organization.id,
        &network_id,
        &target_peer,
        text,
        reply_to,
    )
    .await
    {
        Ok(()) => redirect_with_flash(&base_url, "sent", ""),
        Err(error) if error.code == ErrorCode::Unauthenticated => {
            connect_page_error(error, &base_url, &headers)
        }
        Err(_) => redirect_with_flash(&base_url, "", "send-failed"),
    }
}

pub(super) async fn ack_action(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Form(submission): Form<AckMessageSubmission>,
) -> Response {
    let base_url = page_redirect_url(
        &slug,
        &submission.tab,
        &submission.filter_network,
        &submission.view,
    );
    let (_dashboard, organization, cookie) =
        match action_context(&state, &headers, &slug, &submission.csrf, base_url.clone()).await {
            Ok(context) => context,
            Err(response) => return response,
        };
    if !organization.mesh_inbox {
        return error_page(WebError::NotFound);
    }

    if submission.ack_all.trim() == "1" {
        let networks =
            match mesh_connect::list_networks(&state, cookie.clone(), &organization.id).await {
                Ok(n) => n,
                Err(error) if error.code == ErrorCode::Unauthenticated => {
                    return connect_page_error(error, &base_url, &headers);
                }
                Err(_) => return redirect_with_flash(&base_url, "", "ack-failed"),
            };
        let filter_net = valid_network_filter(&submission.filter_network);
        let target_nets: Vec<String> = if filter_net.is_empty() {
            networks.into_iter().map(|n| n.network_id).collect()
        } else {
            vec![filter_net]
        };
        let mut peer_ids = HashSet::new();
        for net_id in target_nets {
            if let Ok(detail) = mesh_connect::network_detail(
                &state,
                cookie.clone(),
                &organization.id,
                &net_id,
                &slug,
            )
            .await
            {
                for peer in detail.peers {
                    if !peer.peer_id.trim().is_empty() {
                        peer_ids.insert(peer.peer_id);
                    }
                }
            }
        }
        let mut ack_set = JoinSet::new();
        for peer_id in peer_ids {
            let state = state.clone();
            let cookie = cookie.clone();
            let org_id = organization.id.clone();
            ack_set.spawn(async move {
                mesh_connect::ack_peer_inbox(&state, cookie, &org_id, &peer_id, Vec::new(), true)
                    .await
            });
        }
        while ack_set.join_next().await.is_some() {}
        return redirect_with_flash(&base_url, "acked-all", "");
    }

    let peer_id = submission.target_peer_id.trim();
    let message_id = submission.message_id.trim();
    if peer_id.is_empty() || message_id.is_empty() {
        return redirect_with_flash(&base_url, "", "ack-failed");
    }
    match mesh_connect::ack_peer_inbox(
        &state,
        cookie,
        &organization.id,
        peer_id,
        vec![message_id.to_owned()],
        false,
    )
    .await
    {
        Ok(()) => redirect_with_flash(&base_url, "acked", ""),
        Err(error) if error.code == ErrorCode::Unauthenticated => {
            connect_page_error(error, &base_url, &headers)
        }
        Err(_) => redirect_with_flash(&base_url, "", "ack-failed"),
    }
}

#[cfg(test)]
mod tests {
    use askama::Template;

    use super::*;
    use crate::view::{DashboardView, OrganizationContext, OrganizationRow};

    fn sample_view() -> (DashboardView, OrganizationContext) {
        let view = DashboardView {
            user_name: "Noel".into(),
            has_organizations: true,
            has_selected_organization: true,
            selected_organization_name: "Codewire".into(),
            selected_organization_slug: "codewire".into(),
            selected_organization_url: "/codewire/".into(),
            selected_organization_artifacts: true,
            selected_organization_mesh_inbox: true,
            selected_organization_otel_export: false,
            new_organization_url: "/organizations/new/".into(),
            settings_url: "/codewire/settings/".into(),
            ..DashboardView::default()
        };
        let org = OrganizationContext::from_row(&OrganizationRow {
            id: "org-1".into(),
            name: "Codewire".into(),
            slug: "codewire".into(),
            billing_plan: "none".into(),
            role: "Owner",
            can_admin: true,
            url: "/codewire/".into(),
            joined: String::new(),
            only_owner: false,
            agent_chat: true,
            automations: false,
            gvisor_environments: false,
            tailscale: false,
            cloud_activation_pending: false,
            assistant_channels: false,
            artifacts: true,
            mesh_inbox: true,
            otel_export: false,
        });
        (view, org)
    }

    #[test]
    fn messages_template_renders_tabs_inline_reply_compose_and_orbit() {
        let (view, org) = sample_view();
        let inbox = build_view(
            "attention",
            String::new(),
            false,
            vec![MeshNetworkSummaryRow {
                network_id: "dev-mesh".into(),
                access_value: "managed",
                access_label: "Managed agents",
                access_tone: "success",
                attached_count: 2,
                online_count: 2,
            }],
            vec![(
                "dev-mesh".into(),
                MeshPeerRow {
                    peer_id: "env-1".into(),
                    node_name: "coord-1".into(),
                    placement_label: "Cloud Sandbox".into(),
                    online: true,
                    state_label: "Online",
                    state_tone: "success",
                    effective_access_label: "Managed agents",
                    effective_access_tone: "success",
                    sessions: Vec::new(),
                    sandbox_url: Some("/codewire/env-1/".into()),
                },
            )],
            vec![MeshInboxMessageRow {
                message_id: "00000000-0000-4000-8000-000000000001".into(),
                network_id: "dev-mesh".into(),
                target_peer_id: "env-1".into(),
                target_peer_name: "coord-1".into(),
                from_peer_name: "worker-api".into(),
                from_session_id: "sess-1".into(),
                text: "Blocked waiting for migration 049 approval.".into(),
                reply_text: String::new(),
                status_value: "blocked",
                status_label: "Blocked",
                is_attention: true,
                is_unread: true,
                is_sent_by_console: false,
                created_label: "2m".into(),
                created_epoch_secs: 1_700_000_000,
                seq: 1,
            }],
        );
        let html = MeshMessagesTemplate {
            view: &view,
            organization: &org,
            inbox,
            notice: String::new(),
            error: String::new(),
            csrf_token: "csrf-test".into(),
        }
        .render()
        .expect("render mesh messages template");
        assert!(html.contains("worker-api"));
        assert!(html.contains("Blocked waiting for migration 049 approval."));
        assert!(html.contains("data-orbit-canvas"));
        assert!(html.contains("/codewire/messages/_actions/send"));
        assert!(html.contains("/codewire/messages/_actions/ack"));
        assert!(!html.contains("onclick="));
        assert!(!html.contains("onchange="));
    }

    #[test]
    fn sidebar_omits_messages_dock_and_search_when_mesh_inbox_disabled() {
        let (mut view, org) = sample_view();
        view.selected_organization_mesh_inbox = false;
        let inbox = build_view(
            "attention",
            String::new(),
            false,
            Vec::new(),
            Vec::new(),
            Vec::new(),
        );
        let html = MeshMessagesTemplate {
            view: &view,
            organization: &org,
            inbox,
            notice: String::new(),
            error: String::new(),
            csrf_token: "csrf-test".into(),
        }
        .render()
        .expect("render mesh messages template");
        assert!(!html.contains(r#"href="/codewire/messages/""#));
    }
}
