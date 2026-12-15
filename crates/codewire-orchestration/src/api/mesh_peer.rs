//! Agent-to-agent Mesh peer discovery, managed messaging, and policy-gated peer
//! commands (`codewire.v1.MeshPeerService`, #7478).
//!
//! Security invariants enforced on every RPC:
//! - Global kill switch `CODEWIRE_AGENT_MESH_ENABLED` (`state.agent_mesh_enabled`)
//!   gates all peer RPCs for `SandboxPrincipal` callers.
//! - Live database authorization on every call: active Mesh attachment on the
//!   same `(org_id, network_id)`, running target, personal-credential boundary
//!   (`same creator` or explicit `owner`/`operator` grant on `environment_access`),
//!   and `effective_access = min(network_policy, target.network_access)`.
//! - Metadata-only persistence: `mesh_agent_messages` stores routing IDs and
//!   `body_sha256` only — NEVER prompt text or reply text.
//! - Single-message read isolation: `GetMeshMessage` enforces `from_peer_id ==
//!   caller` and reads at most that single `message_id` from the target daemon.
//! - Zero sensitive internal identifiers (`pod_uid`, `claim_uid`, `pvc_uid`,
//!   `projection_selection_sha256`) ever appear in responses.

mod commands;
#[cfg(test)]
mod database_tests;
mod events;
mod host_managed;
mod inbox;
pub mod local_peers;
mod mailbox;
mod messages;
mod peers;
mod policy;
mod settlement;
#[cfg(test)]
mod tests;

use buffa::EnumValue;
use codewire_proto::codewire::v1 as proto;
use codewire_server_core::auth::AuthUser;
use codewire_server_core::connect::sandbox_permission_denied;
use codewire_server_core::sandbox_api_token::SandboxPrincipal;
use codewire_server_core::{AppError, AppResult};
use sha2::{Digest as _, Sha256};

use super::ApiState;
use crate::workspace_binding::MeshReplyTarget;

pub use commands::{exec_mesh_peer_command, launch_mesh_peer_session};
pub use events::{ack_self_inbox, wait_mesh_events};
pub use inbox::read_self_inbox;
pub use local_peers::{
    LocalMeshPeerHub, complete_local_mesh_peer_task, heartbeat_local_mesh_peer,
    poll_local_mesh_peer_task,
};
pub use messages::{get_mesh_message, send_mesh_message};
pub use peers::{list_mesh_peers, list_self_sessions};
pub use policy::{
    get_mesh_network_policy, list_mesh_network_summaries, update_mesh_network_policy,
};
pub use settlement::OrchestrationMeshReplyNotifier;

pub const MAX_MESH_MESSAGE_BYTES: usize = 64 * 1024;
pub const MAX_MESH_HOP_COUNT: i32 = 16;
pub const MAX_SENDS_PER_MINUTE: i64 = 30;
pub const MAX_IN_FLIGHT_PER_PAIR: i64 = 16;
pub const MAX_WAIT_UP_TO_SECONDS: u32 = 10;
pub const DEFAULT_EXEC_TIMEOUT_SECONDS: u32 = 30;
pub const MAX_EXEC_TIMEOUT_SECONDS: u32 = 120;
pub const MAX_EXEC_OUTPUT_BYTES: usize = 1024 * 1024;
pub const DEFAULT_INBOX_LIMIT: u32 = 20;
pub const MAX_INBOX_LIMIT: u32 = 100;

/// Closed state of a Mesh message in PostgreSQL and in the target daemon's
/// managed conversation journal (`MessageRecord.state`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ManagedRecordState {
    Accepted,
    Running,
    Completed,
    Error,
    Interrupted,
    Unknown,
}

impl ManagedRecordState {
    pub(super) fn parse(raw: &str) -> Option<Self> {
        match raw {
            "requested" | "pipe_written" | "accepted" => Some(Self::Accepted),
            "running" | "paused" => Some(Self::Running),
            "completed" => Some(Self::Completed),
            "error" | "undelivered" => Some(Self::Error),
            "interrupted" => Some(Self::Interrupted),
            "unknown" => Some(Self::Unknown),
            _ => None,
        }
    }

    pub(super) const fn as_db_str(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Error => "error",
            Self::Interrupted => "interrupted",
            Self::Unknown => "unknown",
        }
    }

    pub(super) const fn to_proto(self) -> proto::MeshMessageState {
        match self {
            Self::Accepted => proto::MeshMessageState::Accepted,
            Self::Running => proto::MeshMessageState::Running,
            Self::Completed => proto::MeshMessageState::Completed,
            Self::Error => proto::MeshMessageState::Error,
            Self::Interrupted => proto::MeshMessageState::Interrupted,
            Self::Unknown => proto::MeshMessageState::Unknown,
        }
    }

    pub(super) const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Completed | Self::Error | Self::Interrupted | Self::Unknown
        )
    }
}

/// Verified sender identity parsed from a server-attested `[Mesh message …]`
/// or `[Mesh reply to …]` framing header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct AttestedMeshOrigin {
    pub(super) from_peer_name: String,
    pub(super) from_session_id: String,
}

/// Extracts `(from_peer_name, from_session_id)` from the server-attested first
/// line produced by [`format_mesh_framed_text`] or
/// [`format_mesh_reply_notification`].
pub(super) fn parse_attested_mesh_header(text: &str) -> Option<AttestedMeshOrigin> {
    let first_line = text.lines().next()?;
    let inner = first_line.strip_prefix('[')?.strip_suffix(']')?;
    let origin = if let Some(rest) = inner.strip_prefix("Mesh message ") {
        let (_msg_id, origin) = rest.split_once(" from ")?;
        origin
    } else {
        let rest = inner.strip_prefix("Mesh reply to ")?;
        let (_msg_id, origin_and_state) = rest.split_once(" from ")?;
        match origin_and_state.rsplit_once(" (") {
            Some((orig, state_part)) if state_part.ends_with(')') => orig,
            _ => origin_and_state,
        }
    };
    let (peer, session) = match origin.split_once('/') {
        Some((peer, session)) => (peer.trim(), session.trim()),
        None => (origin.trim(), ""),
    };
    if peer.is_empty() {
        return None;
    }
    Some(AttestedMeshOrigin {
        from_peer_name: peer.to_owned(),
        from_session_id: session.to_owned(),
    })
}

/// Numeric rank of a `MeshNetworkAccess` level for `min(network, target)`
/// narrowing checks.
pub fn access_rank(access: &str) -> u8 {
    match access {
        "ports" => 1,
        "managed" => 2,
        "commands" => 3,
        _ => 0,
    }
}

/// Computes `min(network_policy, target_access)` (never widens above network
/// policy).
pub fn effective_access(network_policy: &str, target_access: Option<&str>) -> &'static str {
    let net_rank = access_rank(network_policy);
    let eff_rank = match target_access {
        Some(target) => net_rank.min(access_rank(target)),
        None => net_rank,
    };
    match eff_rank {
        3 => "commands",
        2 => "managed",
        _ => "ports",
    }
}

pub fn parse_access_proto(value: EnumValue<proto::MeshNetworkAccess>) -> AppResult<&'static str> {
    match value.as_known() {
        Some(proto::MeshNetworkAccess::Ports) => Ok("ports"),
        Some(proto::MeshNetworkAccess::Managed) => Ok("managed"),
        Some(proto::MeshNetworkAccess::Commands) => Ok("commands"),
        _ => Err(AppError::BadRequest(
            "peer_access must be ports, managed, or commands".into(),
        )),
    }
}

pub fn to_access_proto(access: &str) -> proto::MeshNetworkAccess {
    match access {
        "ports" => proto::MeshNetworkAccess::Ports,
        "managed" => proto::MeshNetworkAccess::Managed,
        "commands" => proto::MeshNetworkAccess::Commands,
        _ => proto::MeshNetworkAccess::Unspecified,
    }
}

pub(super) fn to_message_state_proto(state: &str) -> proto::MeshMessageState {
    ManagedRecordState::parse(state).map_or(
        proto::MeshMessageState::Unspecified,
        ManagedRecordState::to_proto,
    )
}

pub(super) fn is_terminal_state(state: &str) -> bool {
    ManagedRecordState::parse(state).is_some_and(ManagedRecordState::is_terminal)
}

pub(super) fn is_running_environment_state(state: &str) -> bool {
    matches!(state, "running")
}

/// Server-attested framing prepended to every Mesh message before delivery so
/// the receiving agent always knows the verified origin peer and session.
pub fn format_mesh_framed_text(
    message_id: &str,
    from_peer_name: &str,
    from_session_id: &str,
    text: &str,
) -> String {
    if from_session_id.is_empty() {
        format!("[Mesh message {message_id} from {from_peer_name}]\n{text}")
    } else {
        format!("[Mesh message {message_id} from {from_peer_name}/{from_session_id}]\n{text}")
    }
}

/// Deterministic notification framed for the sender's inbox when a Mesh reply
/// settles.
pub fn format_mesh_reply_notification(
    target: &MeshReplyTarget,
    terminal_state: &str,
    reply_text: &str,
    error_reason: &str,
) -> String {
    let header = format!(
        "[Mesh reply to {} from {}/{} ({})]",
        target.message_id, target.to_peer_name, target.to_session_id, terminal_state
    );
    if !reply_text.is_empty() {
        format!("{header}\n{reply_text}")
    } else if !error_reason.is_empty() {
        format!("{header}\nError: {error_reason}")
    } else {
        header
    }
}

pub fn sha256_hex(input: &str) -> String {
    let digest = Sha256::digest(input.as_bytes());
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        // Writing hex into a String cannot fail.
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

pub(super) fn sandbox_as_creator_user(sandbox: &SandboxPrincipal) -> AuthUser {
    AuthUser {
        user_id: sandbox.creator_user_id.clone(),
        org_id: Some(sandbox.org_id.clone()),
        is_admin: false,
        via_api_key: true,
    }
}

pub(super) fn require_agent_mesh_enabled(state: &ApiState) -> AppResult<()> {
    if !state.agent_mesh_enabled {
        return Err(sandbox_permission_denied(
            "agent-to-agent Mesh messaging is disabled on this deployment",
        ));
    }
    Ok(())
}

pub(super) fn timestamp_from_dt(dt: chrono::DateTime<chrono::Utc>) -> buffa_types::Timestamp {
    buffa_types::Timestamp {
        seconds: dt.timestamp(),
        nanos: i32::try_from(dt.timestamp_subsec_nanos()).unwrap_or(0),
        ..Default::default()
    }
}

pub(super) fn managed_driver_id(session_id: &str) -> String {
    session_id
        .strip_prefix("session-")
        .unwrap_or(session_id)
        .to_owned()
}

fn is_environment_session_running(session: &proto::EnvironmentSession) -> bool {
    matches!(
        session.state.as_known(),
        Some(proto::EnvironmentSessionState::Running | proto::EnvironmentSessionState::Starting)
    )
}

pub(super) fn session_display_label<'a>(name: &'a str, session_id: &'a str) -> &'a str {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        session_id
    } else {
        trimmed
    }
}

pub(super) fn select_managed_session<'a>(
    sessions: &'a [proto::EnvironmentSession],
    target_session: &str,
) -> AppResult<&'a proto::EnvironmentSession> {
    let trimmed = target_session.trim();
    if !trimmed.is_empty() {
        // Prefer a running session when a restarted conversation shares a name
        // with an older stopped one.
        if let Some(running) = sessions
            .iter()
            .filter(|s| is_environment_session_running(s))
            .find(|s| s.session_id == trimmed || s.name == trimmed)
        {
            return Ok(running);
        }
        return sessions
            .iter()
            .find(|s| s.session_id == trimmed || s.name == trimmed)
            .ok_or_else(|| {
                AppError::NotFound(
                    format!("managed session '{trimmed}' not found on target peer").into(),
                )
            });
    }
    let mut running = Vec::new();
    let mut stopped = Vec::new();
    for session in sessions {
        if is_environment_session_running(session) {
            running.push(session);
        } else {
            stopped.push(session);
        }
    }
    match running.as_slice() {
        [] if stopped.is_empty() => Err(AppError::Precondition(
            "no running managed conversation on target peer".into(),
        )),
        [] => {
            let names = stopped
                .iter()
                .map(|s| session_display_label(&s.name, &s.session_id))
                .collect::<Vec<_>>()
                .join(", ");
            Err(AppError::Precondition(
                format!("no running managed conversation on target peer (stopped: {names})").into(),
            ))
        }
        [only] => Ok(*only),
        many => {
            let names = many
                .iter()
                .map(|s| session_display_label(&s.name, &s.session_id))
                .collect::<Vec<_>>()
                .join(", ");
            Err(AppError::BadRequest(
                format!(
                    "multiple running managed conversations on target peer ({names}); specify target_session"
                )
                .into(),
            ))
        }
    }
}

#[derive(sqlx::FromRow)]
pub(super) struct ActiveAttachmentRow {
    pub(super) network_id: String,
    pub(super) node_name: String,
    pub(super) network_policy: String,
}

pub(super) async fn require_active_sandbox_mesh_attachment(
    pool: &sqlx::PgPool,
    sandbox: &SandboxPrincipal,
    requested_org_id: &str,
    requested_network_id: Option<&str>,
) -> AppResult<ActiveAttachmentRow> {
    if !requested_org_id.is_empty() && requested_org_id != sandbox.org_id {
        return Err(sandbox_permission_denied(
            "a sandbox token cannot access another organization's Mesh network",
        ));
    }
    let row: Option<ActiveAttachmentRow> = sqlx::query_as(
        r#"SELECT ma.network_id,
                  ma.node_name,
                  COALESCE(mp.peer_access, 'managed') AS network_policy
             FROM environment_mesh_attachments ma
             LEFT JOIN mesh_network_policies mp
               ON mp.org_id = ma.org_id
              AND mp.network_id = ma.network_id
            WHERE ma.environment_id = $1
              AND ma.org_id = $2
              AND ma.status <> 'failed'
              AND ma.status <> 'revoked'"#,
    )
    .bind(&sandbox.environment_id)
    .bind(&sandbox.org_id)
    .fetch_optional(pool)
    .await?;
    let Some(attachment) = row else {
        return Err(sandbox_permission_denied(
            "this sandbox is not attached to an active Mesh network",
        ));
    };
    if let Some(req_net) = requested_network_id
        && !req_net.is_empty()
        && req_net != attachment.network_id
    {
        return Err(sandbox_permission_denied(
            "a sandbox token can only access its own Mesh network",
        ));
    }
    Ok(attachment)
}

#[derive(sqlx::FromRow)]
pub(super) struct PeerTargetRow {
    pub(super) environment_id: String,
    pub(super) node_name: String,
    pub(super) state: String,
    pub(super) target_network_access: Option<String>,
    pub(super) host_id: Option<String>,
    pub(super) host_name: Option<String>,
    pub(super) host_online: bool,
}

impl PeerTargetRow {
    pub(super) fn is_online(&self) -> bool {
        is_running_environment_state(&self.state) && self.host_online
    }

    pub(super) fn require_online(&self) -> AppResult<()> {
        if !is_running_environment_state(&self.state) {
            return Err(AppError::Precondition(
                format!(
                    "target peer '{}' is not running (state: {})",
                    self.node_name, self.state
                )
                .into(),
            ));
        }
        if !self.host_online {
            return Err(AppError::Precondition(
                format!(
                    "target peer '{}' host is offline or revoked",
                    self.node_name
                )
                .into(),
            ));
        }
        Ok(())
    }
}

pub(super) async fn resolve_authorized_peer(
    pool: &sqlx::PgPool,
    org_id: &str,
    network_id: &str,
    caller_user_id: &str,
    target_peer: &str,
) -> AppResult<PeerTargetRow> {
    let target_peer = target_peer.trim();
    if target_peer.is_empty() {
        return Err(AppError::BadRequest("target_peer is required".into()));
    }
    let row: Option<PeerTargetRow> = sqlx::query_as(
        r#"SELECT e.id AS environment_id,
                  ma.node_name,
                  e.state,
                  ma.network_access AS target_network_access,
                  e.host_id,
                  h.name AS host_name,
                  CASE
                    WHEN e.host_id IS NULL THEN true
                    ELSE (
                        h.id IS NOT NULL
                        AND h.revoked_at IS NULL
                        AND h.last_seen_at > now() - make_interval(secs => $5)
                    )
                  END AS host_online
             FROM environment_mesh_attachments ma
             JOIN environments e ON e.id = ma.environment_id
             LEFT JOIN hosts h ON h.id = e.host_id
            WHERE ma.org_id = $1
              AND ma.network_id = $2
              AND ma.status <> 'failed'
              AND ma.status <> 'revoked'
              AND e.destroyed_at IS NULL
              AND e.deletion_requested_at IS NULL
              AND (ma.node_name = $3 OR e.id = $3)
              AND (
                  e.created_by = $4
                  OR EXISTS (
                      SELECT 1 FROM environment_access ea
                       WHERE ea.environment_id = e.id
                         AND ea.user_id = $4
                         AND ea.permission IN ('owner', 'operator')
                  )
              )
            LIMIT 1"#,
    )
    .bind(org_id)
    .bind(network_id)
    .bind(target_peer)
    .bind(caller_user_id)
    .bind(crate::api::hosts::OFFLINE_AFTER_SECS)
    .fetch_optional(pool)
    .await?;
    row.ok_or_else(|| {
        AppError::NotFound(
            format!(
                "peer '{target_peer}' not found or not authorized on Mesh network '{network_id}'"
            )
            .into(),
        )
    })
}
