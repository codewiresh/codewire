//! Agent Mesh network visibility and policy reads/writes (#7478):
//! lists an organization's Mesh networks, inspects peers on one network,
//! and updates the network's `--access` policy (`ports` | `managed` | `commands`)
//! via `codewire.v1.MeshPeerService`.

use axum::http::HeaderValue;
use buffa::EnumValue;
use codewire_proto::codewire::v1::{
    AckSelfInboxRequest, DeleteMeshNetworkRequest, GetMeshRexConfigRequest,
    ListMeshNetworkSummariesRequest, ListMeshPeersRequest, MeshInboxEntry, MeshNetworkAccess,
    MeshNetworkServiceClient, MeshNetworkSummary, MeshPeer, MeshPeerPlacement,
    MeshPeerServiceClient, MeshPeerSession, MeshReportStatus, MeshRexConfig, MeshRexServiceClient,
    ReadSelfInboxRequest, SendMeshMessageRequest, UpdateMeshNetworkPolicyRequest,
    UpdateMeshRexConfigRequest,
};
use connectrpc::{ConnectError, client::ClientConfig};

use crate::{state::AppState, transport::BrowserTransport};

/// One Mesh network row for the organization's Mesh Networks page and the
/// Create Sandbox network selector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MeshNetworkSummaryRow {
    pub(crate) network_id: String,
    pub(crate) access_value: &'static str,
    pub(crate) access_label: &'static str,
    pub(crate) access_tone: &'static str,
    pub(crate) attached_count: u32,
    pub(crate) online_count: u32,
}

impl MeshNetworkSummaryRow {
    pub(crate) fn peer_count_label(&self) -> String {
        match (self.online_count, self.attached_count) {
            (0, 0) => "No attached peers".to_owned(),
            (online, 1) => format!("{online} online · 1 peer"),
            (online, total) => format!("{online} online · {total} peers"),
        }
    }
}

/// One running or managed session summary on a Mesh peer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MeshPeerSessionRow {
    pub(crate) name: String,
    pub(crate) kind_label: String,
    pub(crate) state: String,
    pub(crate) busy: bool,
}

/// One peer attached to a Mesh network, shaped for the network detail page.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MeshPeerRow {
    pub(crate) peer_id: String,
    pub(crate) node_name: String,
    pub(crate) placement_label: String,
    pub(crate) online: bool,
    pub(crate) state_label: &'static str,
    pub(crate) state_tone: &'static str,
    pub(crate) effective_access_label: &'static str,
    pub(crate) effective_access_tone: &'static str,
    pub(crate) sessions: Vec<MeshPeerSessionRow>,
    /// Link to the Sandbox workspace when this peer is a Cloud or Host VM environment.
    pub(crate) sandbox_url: Option<String>,
}

/// Detail view for one Mesh network (`/{slug}/networks/{network_id}/`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MeshNetworkDetail {
    pub(crate) network_id: String,
    pub(crate) access_value: &'static str,
    pub(crate) access_label: &'static str,
    pub(crate) access_tone: &'static str,
    pub(crate) peers: Vec<MeshPeerRow>,
}

/// Per-Mesh virtual Rex server settings, rendered only when the organization
/// has `rex_hub_enabled = true`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MeshRexConfigView {
    pub(crate) enabled: bool,
    pub(crate) tailscale_connection_id: String,
    pub(crate) tailnet_hostname: String,
    pub(crate) allow_tailnet_members: bool,
    pub(crate) default_preset_id: String,
    pub(crate) default_credential_profile_id: String,
    pub(crate) default_visibility: String,
}

impl From<MeshRexConfig> for MeshRexConfigView {
    fn from(c: MeshRexConfig) -> Self {
        Self {
            enabled: c.enabled,
            tailscale_connection_id: c.tailscale_connection_id,
            tailnet_hostname: c.tailnet_hostname,
            allow_tailnet_members: c.allow_tailnet_members,
            default_preset_id: c.default_preset_id,
            default_credential_profile_id: c.default_credential_profile_id,
            default_visibility: if c.default_visibility.is_empty() {
                "private".to_owned()
            } else {
                c.default_visibility
            },
        }
    }
}

pub(crate) async fn get_rex_config(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
    network_id: &str,
) -> Result<MeshRexConfigView, ConnectError> {
    let client = MeshRexServiceClient::new(transport(state, cookie), client_config(state));
    let response = client
        .get_mesh_rex_config(GetMeshRexConfigRequest {
            org_id: org_id.to_owned(),
            network_id: network_id.to_owned(),
            ..Default::default()
        })
        .await?;
    let cfg = response
        .into_owned()
        .config
        .into_option()
        .unwrap_or_default();
    Ok(MeshRexConfigView::from(cfg))
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn update_rex_config(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
    network_id: &str,
    enabled: bool,
    tailscale_connection_id: String,
    tailnet_hostname: String,
    allow_tailnet_members: bool,
    default_preset_id: String,
    default_credential_profile_id: String,
    default_visibility: String,
) -> Result<MeshRexConfigView, ConnectError> {
    let client = MeshRexServiceClient::new(transport(state, cookie), client_config(state));
    let response = client
        .update_mesh_rex_config(UpdateMeshRexConfigRequest {
            org_id: org_id.to_owned(),
            network_id: network_id.to_owned(),
            enabled,
            tailscale_connection_id,
            tailnet_hostname,
            allow_tailnet_members,
            default_preset_id,
            default_credential_profile_id,
            default_visibility,
            ..Default::default()
        })
        .await?;
    let cfg = response
        .into_owned()
        .config
        .into_option()
        .unwrap_or_default();
    Ok(MeshRexConfigView::from(cfg))
}

fn transport(state: &AppState, cookie: HeaderValue) -> BrowserTransport {
    BrowserTransport {
        http: state.http.clone(),
        cookie: Some(cookie),
        origin: None,
    }
}

fn client_config(state: &AppState) -> ClientConfig {
    ClientConfig::new(state.api_origin.clone())
        .with_default_timeout(std::time::Duration::from_secs(10))
}

pub(crate) fn access_display(
    access: EnumValue<MeshNetworkAccess>,
) -> (&'static str, &'static str, &'static str) {
    match access.as_known() {
        Some(MeshNetworkAccess::Ports) => ("ports", "Ports only", ""),
        Some(MeshNetworkAccess::Commands) => ("commands", "Commands", "warning"),
        _ => ("managed", "Managed agents", "success"),
    }
}

pub(crate) fn parse_access_value(value: &str) -> Option<MeshNetworkAccess> {
    match value.trim() {
        "ports" => Some(MeshNetworkAccess::Ports),
        "managed" => Some(MeshNetworkAccess::Managed),
        "commands" => Some(MeshNetworkAccess::Commands),
        _ => None,
    }
}

pub(crate) fn summary_row(summary: &MeshNetworkSummary) -> MeshNetworkSummaryRow {
    let (access_value, access_label, access_tone) = access_display(summary.peer_access);
    MeshNetworkSummaryRow {
        network_id: summary.network_id.clone(),
        access_value,
        access_label,
        access_tone,
        attached_count: summary.attached_count,
        online_count: summary.online_count,
    }
}

pub(crate) fn peer_row(peer: &MeshPeer, slug: &str) -> MeshPeerRow {
    let placement = peer.placement.as_known();
    let placement_label = match placement {
        Some(MeshPeerPlacement::Cloud) => "Cloud Sandbox".to_owned(),
        Some(MeshPeerPlacement::HostVm) => {
            if peer.host_name.trim().is_empty() {
                "Host VM".to_owned()
            } else {
                format!("Host VM · {}", peer.host_name.trim())
            }
        }
        Some(MeshPeerPlacement::LocalVm) => "Local VM".to_owned(),
        Some(MeshPeerPlacement::Host) => "Local Host".to_owned(),
        _ => "Peer".to_owned(),
    };
    let (state_label, state_tone) = if peer.online {
        ("Online", "success")
    } else {
        ("Offline", "")
    };
    let (_, effective_access_label, effective_access_tone) = access_display(peer.effective_access);
    let sandbox_url = match placement {
        Some(MeshPeerPlacement::Cloud | MeshPeerPlacement::HostVm)
            if !peer.peer_id.trim().is_empty() =>
        {
            Some(format!("/{slug}/{}/", peer.peer_id.trim()))
        }
        _ => None,
    };
    let sessions = peer.sessions.iter().map(session_row).collect();
    MeshPeerRow {
        peer_id: peer.peer_id.clone(),
        node_name: peer.node_name.clone(),
        placement_label,
        online: peer.online,
        state_label,
        state_tone,
        effective_access_label,
        effective_access_tone,
        sessions,
        sandbox_url,
    }
}

fn session_row(session: &MeshPeerSession) -> MeshPeerSessionRow {
    let name = if session.name.trim().is_empty() {
        session.session_id.clone()
    } else {
        session.name.clone()
    };
    let kind_label = if session.managed {
        if session.agent_kind.trim().is_empty() {
            "managed".to_owned()
        } else {
            session.agent_kind.trim().to_owned()
        }
    } else {
        "terminal".to_owned()
    };
    MeshPeerSessionRow {
        name,
        kind_label,
        state: session.state.clone(),
        busy: session.busy,
    }
}

/// Lists all Mesh networks known to the organization's control plane.
pub(crate) async fn list_networks(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
) -> Result<Vec<MeshNetworkSummaryRow>, ConnectError> {
    let response = MeshPeerServiceClient::new(transport(state, cookie), client_config(state))
        .list_mesh_network_summaries(ListMeshNetworkSummariesRequest {
            org_id: org_id.to_owned(),
            ..Default::default()
        })
        .await?
        .into_owned();
    Ok(response.networks.iter().map(summary_row).collect())
}

/// Reads one Mesh network's access policy and visible peers.
pub(crate) async fn network_detail(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
    network_id: &str,
    slug: &str,
) -> Result<MeshNetworkDetail, ConnectError> {
    let response = MeshPeerServiceClient::new(transport(state, cookie), client_config(state))
        .list_mesh_peers(ListMeshPeersRequest {
            org_id: org_id.to_owned(),
            network_id: network_id.to_owned(),
            ..Default::default()
        })
        .await?
        .into_owned();
    let (access_value, access_label, access_tone) = access_display(response.network_access);
    let mut peers: Vec<MeshPeerRow> = response
        .peers
        .iter()
        .map(|peer| peer_row(peer, slug))
        .collect();
    peers.sort_by(|a, b| (!a.online, &a.node_name).cmp(&(!b.online, &b.node_name)));
    Ok(MeshNetworkDetail {
        network_id: if response.network_id.is_empty() {
            network_id.to_owned()
        } else {
            response.network_id
        },
        access_value,
        access_label,
        access_tone,
        peers,
    })
}

/// Updates the access policy (`ports` | `managed` | `commands`) for one Mesh network.
pub(crate) async fn update_policy(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
    network_id: &str,
    peer_access: MeshNetworkAccess,
) -> Result<(), ConnectError> {
    MeshPeerServiceClient::new(transport(state, cookie), client_config(state))
        .update_mesh_network_policy(UpdateMeshNetworkPolicyRequest {
            org_id: org_id.to_owned(),
            network_id: network_id.to_owned(),
            peer_access: peer_access.into(),
            ..Default::default()
        })
        .await?;
    Ok(())
}

pub(crate) async fn delete_network(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
    network_id: &str,
) -> Result<(), ConnectError> {
    MeshNetworkServiceClient::new(transport(state, cookie), client_config(state))
        .delete_mesh_network(DeleteMeshNetworkRequest {
            org_id: org_id.to_owned(),
            network_id: network_id.to_owned(),
            ..Default::default()
        })
        .await?;
    Ok(())
}

/// One inbox message rendered in the Agent Mesh Inbox stream (`/{slug}/messages/`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MeshInboxMessageRow {
    pub(crate) message_id: String,
    pub(crate) network_id: String,
    pub(crate) target_peer_id: String,
    pub(crate) target_peer_name: String,
    pub(crate) from_peer_name: String,
    pub(crate) from_session_id: String,
    pub(crate) text: String,
    pub(crate) reply_text: String,
    pub(crate) status_value: &'static str,
    pub(crate) status_label: &'static str,
    pub(crate) is_attention: bool,
    pub(crate) is_unread: bool,
    pub(crate) is_sent_by_console: bool,
    pub(crate) created_label: String,
    pub(crate) created_epoch_secs: i64,
    pub(crate) seq: u64,
}

fn report_status_display(status: EnumValue<MeshReportStatus>) -> (&'static str, &'static str) {
    match status.as_known() {
        Some(MeshReportStatus::Blocked) => ("blocked", "Blocked"),
        Some(MeshReportStatus::Failed) => ("failed", "Failed"),
        Some(MeshReportStatus::Waiting) => ("waiting", "Waiting"),
        Some(MeshReportStatus::Done) => ("done", "Done"),
        Some(MeshReportStatus::Progress) => ("progress", "Progress"),
        _ => ("", ""),
    }
}

fn format_relative_time(secs: i64) -> String {
    if secs <= 0 {
        return String::new();
    }
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let delta = now.saturating_sub(secs);
    if delta < 60 {
        "now".to_owned()
    } else if delta < 3600 {
        format!("{}m", delta / 60)
    } else if delta < 86_400 {
        format!("{}h", delta / 3600)
    } else {
        format!("{}d", delta / 86_400)
    }
}

pub(crate) fn inbox_row(
    entry: &MeshInboxEntry,
    network_id: &str,
    target_peer_id: &str,
    target_peer_name: &str,
    console_sender_names: &[&str],
) -> MeshInboxMessageRow {
    let (status_value, status_label) = report_status_display(entry.status);
    let is_unread = !entry.acked;
    let is_attention = is_unread && matches!(status_value, "blocked" | "failed");
    let created_epoch_secs = entry
        .created_at
        .as_option()
        .map(|ts| ts.seconds)
        .unwrap_or(0);
    let from_name = if entry.from_peer_name.trim().is_empty() {
        "peer".to_owned()
    } else {
        entry.from_peer_name.trim().to_owned()
    };
    let is_sent_by_console = console_sender_names
        .iter()
        .any(|candidate| !candidate.is_empty() && candidate.eq_ignore_ascii_case(&from_name));
    MeshInboxMessageRow {
        message_id: entry.message_id.clone(),
        network_id: network_id.to_owned(),
        target_peer_id: target_peer_id.to_owned(),
        target_peer_name: target_peer_name.to_owned(),
        from_peer_name: from_name,
        from_session_id: entry.from_session_id.clone(),
        text: entry.text.clone(),
        reply_text: entry.reply_text.clone(),
        status_value,
        status_label,
        is_attention,
        is_unread,
        is_sent_by_console,
        created_label: format_relative_time(created_epoch_secs),
        created_epoch_secs,
        seq: entry.seq,
    }
}

/// Reads recent inbox entries for one authorized peer in the organization.
pub(crate) async fn read_peer_inbox(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
    target_peer_id: &str,
    limit: u32,
) -> Result<Vec<MeshInboxEntry>, ConnectError> {
    let response = MeshPeerServiceClient::new(transport(state, cookie), client_config(state))
        .read_self_inbox(ReadSelfInboxRequest {
            org_id: org_id.to_owned(),
            target_peer_id: target_peer_id.to_owned(),
            all_sessions: true,
            limit,
            ..Default::default()
        })
        .await?
        .into_owned();
    Ok(response.entries)
}

/// Acknowledges one or all inbox entries on an authorized peer.
pub(crate) async fn ack_peer_inbox(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
    target_peer_id: &str,
    message_ids: Vec<String>,
    ack_all: bool,
) -> Result<(), ConnectError> {
    MeshPeerServiceClient::new(transport(state, cookie), client_config(state))
        .ack_self_inbox(AckSelfInboxRequest {
            org_id: org_id.to_owned(),
            target_peer_id: target_peer_id.to_owned(),
            all_sessions: true,
            message_ids,
            ack_all,
            ..Default::default()
        })
        .await?;
    Ok(())
}

/// Sends a console message or reply directly to a peer on a Mesh network.
pub(crate) async fn send_console_message(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
    network_id: &str,
    target_peer: &str,
    text: &str,
    reply_to: Option<String>,
) -> Result<(), ConnectError> {
    MeshPeerServiceClient::new(transport(state, cookie), client_config(state))
        .send_mesh_message(SendMeshMessageRequest {
            org_id: org_id.to_owned(),
            network_id: network_id.to_owned(),
            target_peer: target_peer.to_owned(),
            text: text.to_owned(),
            request_id: uuid::Uuid::new_v4().hyphenated().to_string(),
            reply_to,
            ..Default::default()
        })
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summary_row_maps_access_levels_and_counts() {
        let managed = summary_row(&MeshNetworkSummary {
            network_id: "team-net".into(),
            peer_access: MeshNetworkAccess::Managed.into(),
            attached_count: 3,
            online_count: 2,
            ..Default::default()
        });
        assert_eq!(managed.access_value, "managed");
        assert_eq!(managed.access_label, "Managed agents");
        assert_eq!(managed.access_tone, "success");
        assert_eq!(managed.peer_count_label(), "2 online · 3 peers");

        let commands = summary_row(&MeshNetworkSummary {
            network_id: "ops-net".into(),
            peer_access: MeshNetworkAccess::Commands.into(),
            attached_count: 1,
            online_count: 1,
            ..Default::default()
        });
        assert_eq!(commands.access_value, "commands");
        assert_eq!(commands.access_tone, "warning");
        assert_eq!(commands.peer_count_label(), "1 online · 1 peer");

        let ports = summary_row(&MeshNetworkSummary {
            network_id: "ports-net".into(),
            peer_access: MeshNetworkAccess::Ports.into(),
            attached_count: 0,
            online_count: 0,
            ..Default::default()
        });
        assert_eq!(ports.access_value, "ports");
        assert_eq!(ports.peer_count_label(), "No attached peers");
    }

    #[test]
    fn peer_row_formats_placements_links_and_sessions() {
        let cloud = peer_row(
            &MeshPeer {
                peer_id: "env-123".into(),
                node_name: "lead".into(),
                placement: MeshPeerPlacement::Cloud.into(),
                online: true,
                effective_access: MeshNetworkAccess::Commands.into(),
                sessions: vec![MeshPeerSession {
                    session_id: "sess-1".into(),
                    name: "claude-lead".into(),
                    managed: true,
                    agent_kind: "claude".into(),
                    state: "running".into(),
                    busy: false,
                    ..Default::default()
                }],
                ..Default::default()
            },
            "acme",
        );
        assert_eq!(cloud.placement_label, "Cloud Sandbox");
        assert_eq!(cloud.state_label, "Online");
        assert_eq!(cloud.sandbox_url.as_deref(), Some("/acme/env-123/"));
        assert_eq!(cloud.sessions.len(), 1);
        assert_eq!(cloud.sessions[0].kind_label, "claude");

        let host_vm = peer_row(
            &MeshPeer {
                peer_id: "env-456".into(),
                node_name: "gpu-worker".into(),
                placement: MeshPeerPlacement::HostVm.into(),
                host_name: "build-box".into(),
                online: false,
                effective_access: MeshNetworkAccess::Ports.into(),
                ..Default::default()
            },
            "acme",
        );
        assert_eq!(host_vm.placement_label, "Host VM · build-box");
        assert_eq!(host_vm.state_label, "Offline");
        assert_eq!(host_vm.sandbox_url.as_deref(), Some("/acme/env-456/"));

        let local_host = peer_row(
            &MeshPeer {
                peer_id: "local-1".into(),
                node_name: "laptop".into(),
                placement: MeshPeerPlacement::Host.into(),
                online: true,
                effective_access: MeshNetworkAccess::Managed.into(),
                ..Default::default()
            },
            "acme",
        );
        assert_eq!(local_host.placement_label, "Local Host");
        assert!(local_host.sandbox_url.is_none());
    }
}
