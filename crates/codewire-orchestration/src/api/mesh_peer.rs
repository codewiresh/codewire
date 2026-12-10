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

use std::time::{Duration, Instant};

use axum::http::StatusCode;
use buffa::EnumValue;
use codewire_daemon_bridge::client::{DaemonRunInput, DaemonRunOutput, DaemonRunStart};
use codewire_daemon_proto::daemon::v1 as daemon_v1;
use codewire_proto::codewire::v1 as proto;
use codewire_server_core::auth::AuthUser;
use codewire_server_core::connect::{AuthenticatedCaller, sandbox_permission_denied};
use codewire_server_core::sandbox_api_token::{SandboxCapability, SandboxPrincipal};
use codewire_server_core::{AppError, AppResult};
use sha2::{Digest as _, Sha256};
use sqlx::postgres::PgListener;
use uuid::Uuid;

use super::ApiState;
use super::environment_daemon::{
    connect_environment_daemon_bridge_client, launch_environment_daemon_session_core,
    list_environment_daemon_sessions_core, resolve_environment_daemon_target,
    send_environment_daemon_session_input_core,
};
use super::environments::{coded, require_environment_access, require_org_member};
use super::platform_agents;
use crate::workspace_binding::{MeshReplyNotifier, MeshReplyTarget};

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

fn to_message_state_proto(state: &str) -> proto::MeshMessageState {
    match state {
        "accepted" => proto::MeshMessageState::Accepted,
        "running" => proto::MeshMessageState::Running,
        "completed" => proto::MeshMessageState::Completed,
        "error" => proto::MeshMessageState::Error,
        "interrupted" => proto::MeshMessageState::Interrupted,
        "unknown" => proto::MeshMessageState::Unknown,
        _ => proto::MeshMessageState::Unspecified,
    }
}

fn is_terminal_state(state: &str) -> bool {
    matches!(state, "completed" | "error" | "interrupted" | "unknown")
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
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn sandbox_as_creator_user(sandbox: &SandboxPrincipal) -> AuthUser {
    AuthUser {
        user_id: sandbox.creator_user_id.clone(),
        org_id: Some(sandbox.org_id.clone()),
        is_admin: false,
        via_api_key: true,
    }
}

fn require_agent_mesh_enabled(state: &ApiState) -> AppResult<()> {
    if !state.agent_mesh_enabled {
        return Err(sandbox_permission_denied(
            "agent-to-agent Mesh messaging is disabled on this deployment",
        ));
    }
    Ok(())
}

fn timestamp_from_dt(dt: chrono::DateTime<chrono::Utc>) -> buffa_types::Timestamp {
    buffa_types::Timestamp {
        seconds: dt.timestamp(),
        nanos: dt.timestamp_subsec_nanos() as i32,
        ..Default::default()
    }
}

fn managed_driver_id(session_id: &str) -> String {
    session_id
        .strip_prefix("session-")
        .unwrap_or(session_id)
        .to_owned()
}

#[derive(sqlx::FromRow)]
struct ActiveAttachmentRow {
    network_id: String,
    node_name: String,
    network_policy: String,
}

async fn require_active_sandbox_mesh_attachment(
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
struct PeerTargetRow {
    environment_id: String,
    node_name: String,
    state: String,
    target_network_access: Option<String>,
    host_id: Option<String>,
    host_name: Option<String>,
}

async fn resolve_authorized_peer(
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
                  h.name AS host_name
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

pub async fn get_mesh_network_policy(
    state: &ApiState,
    user: &AuthUser,
    request: &proto::GetMeshNetworkPolicyRequest,
) -> AppResult<proto::GetMeshNetworkPolicyResponse> {
    if request.org_id.trim().is_empty()
        || !crate::environment_mesh::valid_network_id(&request.network_id)
    {
        return Err(AppError::BadRequest(
            "org_id and valid network_id are required".into(),
        ));
    }
    require_org_member(&state.pool, user, &request.org_id).await?;
    let access: Option<String> = sqlx::query_scalar(
        "SELECT peer_access FROM mesh_network_policies WHERE org_id = $1 AND network_id = $2",
    )
    .bind(&request.org_id)
    .bind(&request.network_id)
    .fetch_optional(&state.pool)
    .await?;
    Ok(proto::GetMeshNetworkPolicyResponse {
        org_id: request.org_id.clone(),
        network_id: request.network_id.clone(),
        peer_access: to_access_proto(access.as_deref().unwrap_or("managed")).into(),
        ..Default::default()
    })
}

pub async fn update_mesh_network_policy(
    state: &ApiState,
    user: &AuthUser,
    request: &proto::UpdateMeshNetworkPolicyRequest,
) -> AppResult<proto::UpdateMeshNetworkPolicyResponse> {
    if request.org_id.trim().is_empty()
        || !crate::environment_mesh::valid_network_id(&request.network_id)
    {
        return Err(AppError::BadRequest(
            "org_id and valid network_id are required".into(),
        ));
    }
    let role = codewire_server_core::org::user_org_role(&state.pool, user, &request.org_id)
        .await?
        .ok_or_else(|| {
            coded(
                StatusCode::NOT_FOUND,
                "org_not_found",
                "organization not found",
            )
        })?;
    if !super::identity::is_org_admin(&state.pool, user, &request.org_id, &role).await? {
        return Err(coded(
            StatusCode::FORBIDDEN,
            "access_denied",
            "only an organization owner or admin can update Mesh network policy",
        ));
    }
    let peer_access = parse_access_proto(request.peer_access)?;
    sqlx::query(
        r#"INSERT INTO mesh_network_policies (org_id, network_id, peer_access, updated_by_user_id, updated_at)
           VALUES ($1, $2, $3, $4, NOW())
           ON CONFLICT (org_id, network_id) DO UPDATE
              SET peer_access = EXCLUDED.peer_access,
                  updated_by_user_id = EXCLUDED.updated_by_user_id,
                  updated_at = NOW()"#,
    )
    .bind(&request.org_id)
    .bind(&request.network_id)
    .bind(peer_access)
    .bind(&user.user_id)
    .execute(&state.pool)
    .await?;
    Ok(proto::UpdateMeshNetworkPolicyResponse {
        org_id: request.org_id.clone(),
        network_id: request.network_id.clone(),
        peer_access: to_access_proto(peer_access).into(),
        ..Default::default()
    })
}

#[derive(sqlx::FromRow)]
struct MeshNetworkSummaryRow {
    network_id: String,
    peer_access: String,
    attached_count: i64,
    online_count: i64,
}

pub async fn list_mesh_network_summaries(
    state: &ApiState,
    user: &AuthUser,
    request: &proto::ListMeshNetworkSummariesRequest,
) -> AppResult<proto::ListMeshNetworkSummariesResponse> {
    if request.org_id.trim().is_empty() {
        return Err(AppError::BadRequest("org_id is required".into()));
    }
    require_org_member(&state.pool, user, &request.org_id).await?;
    let rows: Vec<MeshNetworkSummaryRow> = sqlx::query_as(
        r#"WITH active_attachments AS (
               SELECT ma.network_id,
                      COUNT(*)::bigint AS attached_count,
                      COUNT(*) FILTER (WHERE e.state = 'running')::bigint AS online_count
                 FROM environment_mesh_attachments ma
                 JOIN environments e ON e.id = ma.environment_id
                WHERE ma.org_id = $1
                  AND ma.status <> 'failed'
                  AND ma.status <> 'revoked'
                  AND e.destroyed_at IS NULL
                  AND e.deletion_requested_at IS NULL
                GROUP BY ma.network_id
           ),
           org_policies AS (
               SELECT network_id, peer_access
                 FROM mesh_network_policies
                WHERE org_id = $1
           )
           SELECT COALESCE(p.network_id, a.network_id) AS network_id,
                  COALESCE(p.peer_access, 'managed') AS peer_access,
                  COALESCE(a.attached_count, 0)::bigint AS attached_count,
                  COALESCE(a.online_count, 0)::bigint AS online_count
             FROM org_policies p
             FULL OUTER JOIN active_attachments a
               ON a.network_id = p.network_id
            ORDER BY network_id ASC"#,
    )
    .bind(&request.org_id)
    .fetch_all(&state.pool)
    .await?;

    let networks = rows
        .into_iter()
        .map(|row| proto::MeshNetworkSummary {
            network_id: row.network_id,
            peer_access: to_access_proto(&row.peer_access).into(),
            attached_count: u32::try_from(row.attached_count.max(0)).unwrap_or(u32::MAX),
            online_count: u32::try_from(row.online_count.max(0)).unwrap_or(u32::MAX),
            ..Default::default()
        })
        .collect();

    Ok(proto::ListMeshNetworkSummariesResponse {
        org_id: request.org_id.clone(),
        networks,
        ..Default::default()
    })
}

pub async fn list_mesh_peers(
    state: &ApiState,
    caller: AuthenticatedCaller<'_>,
    request: &proto::ListMeshPeersRequest,
) -> AppResult<proto::ListMeshPeersResponse> {
    let (org_id, network_id, network_policy, caller_user, self_env_id) = match caller {
        AuthenticatedCaller::Sandbox(sandbox) => {
            require_agent_mesh_enabled(state)?;
            let attachment = require_active_sandbox_mesh_attachment(
                &state.pool,
                sandbox,
                &request.org_id,
                Some(&request.network_id),
            )
            .await?;
            if effective_access(&attachment.network_policy, None) == "ports" {
                return Err(sandbox_permission_denied(
                    "this Mesh network is restricted to ports-only access",
                ));
            }
            (
                sandbox.org_id.clone(),
                attachment.network_id,
                attachment.network_policy,
                sandbox_as_creator_user(sandbox),
                Some(sandbox.environment_id.clone()),
            )
        }
        AuthenticatedCaller::User(user) => {
            if request.org_id.trim().is_empty()
                || !crate::environment_mesh::valid_network_id(&request.network_id)
            {
                return Err(AppError::BadRequest(
                    "org_id and valid network_id are required".into(),
                ));
            }
            require_org_member(&state.pool, user, &request.org_id).await?;
            let policy: Option<String> = sqlx::query_scalar(
                "SELECT peer_access FROM mesh_network_policies WHERE org_id = $1 AND network_id = $2",
            )
            .bind(&request.org_id)
            .bind(&request.network_id)
            .fetch_optional(&state.pool)
            .await?;
            (
                request.org_id.clone(),
                request.network_id.clone(),
                policy.unwrap_or_else(|| "managed".to_owned()),
                user.clone(),
                None,
            )
        }
    };

    let rows: Vec<PeerTargetRow> = sqlx::query_as(
        r#"SELECT e.id AS environment_id,
                  ma.node_name,
                  e.state,
                  ma.network_access AS target_network_access,
                  e.host_id,
                  h.name AS host_name
             FROM environment_mesh_attachments ma
             JOIN environments e ON e.id = ma.environment_id
             LEFT JOIN hosts h ON h.id = e.host_id
            WHERE ma.org_id = $1
              AND ma.network_id = $2
              AND ma.status <> 'failed'
              AND ma.status <> 'revoked'
              AND e.destroyed_at IS NULL
              AND e.deletion_requested_at IS NULL
              AND (
                  e.created_by = $3
                  OR EXISTS (
                      SELECT 1 FROM environment_access ea
                       WHERE ea.environment_id = e.id
                         AND ea.user_id = $3
                         AND ea.permission IN ('owner', 'operator')
                  )
              )
            ORDER BY ma.node_name ASC"#,
    )
    .bind(&org_id)
    .bind(&network_id)
    .bind(&caller_user.user_id)
    .fetch_all(&state.pool)
    .await?;

    let mut peers = Vec::with_capacity(rows.len());
    for row in rows {
        let online = row.state == "running";
        let eff = effective_access(&network_policy, row.target_network_access.as_deref());
        let sessions = if online {
            list_peer_sessions_best_effort(state, &caller_user, &org_id, &row.environment_id).await
        } else {
            Vec::new()
        };
        let placement = if row.host_id.is_some() {
            proto::MeshPeerPlacement::HostVm
        } else {
            proto::MeshPeerPlacement::Cloud
        };
        let is_self = self_env_id.as_deref() == Some(row.environment_id.as_str());
        peers.push(proto::MeshPeer {
            peer_id: row.environment_id,
            node_name: row.node_name,
            placement: placement.into(),
            host_name: row.host_name.unwrap_or_default(),
            online,
            is_self,
            effective_access: to_access_proto(eff).into(),
            sessions,
            ..Default::default()
        });
    }

    Ok(proto::ListMeshPeersResponse {
        network_id,
        network_access: to_access_proto(&network_policy).into(),
        peers,
        next_page_token: String::new(),
        ..Default::default()
    })
}

fn daemon_session_to_peer_session(record: &daemon_v1::SessionRecord) -> proto::MeshPeerSession {
    let public = codewire_daemon_bridge::session::public_session(record.clone());
    let state = match public.state.as_known() {
        Some(proto::EnvironmentSessionState::Running) => "running",
        Some(proto::EnvironmentSessionState::Starting) => "starting",
        Some(proto::EnvironmentSessionState::Exited) => "exited",
        Some(proto::EnvironmentSessionState::Stopped) => "stopped",
        Some(proto::EnvironmentSessionState::Failed) => "failed",
        _ => "unknown",
    };
    proto::MeshPeerSession {
        session_id: record.session_id.clone(),
        name: record.name.clone(),
        managed: false,
        agent_kind: String::new(),
        state: state.to_owned(),
        busy: false,
        ..Default::default()
    }
}

fn is_daemon_session_running(record: &daemon_v1::SessionRecord) -> bool {
    let public = codewire_daemon_bridge::session::public_session(record.clone());
    matches!(
        public.state.as_known(),
        Some(proto::EnvironmentSessionState::Running | proto::EnvironmentSessionState::Starting)
    )
}

async fn list_peer_sessions_best_effort(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    environment_id: &str,
) -> Vec<proto::MeshPeerSession> {
    let Ok(records) = tokio::time::timeout(
        Duration::from_secs(3),
        list_environment_daemon_sessions_core(state, user, org_id, environment_id),
    )
    .await
    else {
        return Vec::new();
    };
    let Ok(records) = records else {
        return Vec::new();
    };
    records
        .iter()
        .filter(|r| is_daemon_session_running(r))
        .map(daemon_session_to_peer_session)
        .collect()
}

#[derive(sqlx::FromRow)]
struct MeshMessageRow {
    message_id: String,
    request_id: String,
    org_id: String,
    from_peer_id: Option<String>,
    from_peer_name: String,
    from_session_id: String,
    to_peer_id: String,
    to_peer_name: String,
    to_session_id: String,
    to_session_name: String,
    delivery: String,
    state: String,
    fingerprint_sha256: String,
    hop_count: i32,
    created_at: chrono::DateTime<chrono::Utc>,
    settled_at: Option<chrono::DateTime<chrono::Utc>>,
}

fn row_to_proto_message(
    row: &MeshMessageRow,
    reply_text: String,
    error_reason: String,
) -> proto::MeshPeerMessage {
    proto::MeshPeerMessage {
        message_id: row.message_id.clone(),
        request_id: row.request_id.clone(),
        from_peer_id: row.from_peer_id.clone().unwrap_or_default(),
        from_peer_name: row.from_peer_name.clone(),
        from_session_id: row.from_session_id.clone(),
        to_peer_id: row.to_peer_id.clone(),
        to_peer_name: row.to_peer_name.clone(),
        to_session_id: row.to_session_id.clone(),
        to_session_name: row.to_session_name.clone(),
        delivery: row.delivery.clone(),
        state: to_message_state_proto(&row.state).into(),
        reply_text,
        error_reason,
        hop_count: u32::try_from(row.hop_count).unwrap_or(0),
        created_at: Some(timestamp_from_dt(row.created_at)).into(),
        settled_at: row.settled_at.map(timestamp_from_dt).into(),
        ..Default::default()
    }
}

pub async fn send_mesh_message(
    state: &ApiState,
    caller: AuthenticatedCaller<'_>,
    request: &proto::SendMeshMessageRequest,
) -> AppResult<proto::SendMeshMessageResponse> {
    let sandbox = match caller {
        AuthenticatedCaller::Sandbox(s) => s,
        AuthenticatedCaller::User(_) => {
            return Err(AppError::BadRequest(
                "SendMeshMessage is for Mesh peer-to-peer messaging; use EnvironmentAgentService for user messages".into(),
            ));
        }
    };
    require_agent_mesh_enabled(state)?;

    if request.text.is_empty() {
        return Err(AppError::BadRequest("message text is required".into()));
    }
    if request.text.len() > MAX_MESH_MESSAGE_BYTES {
        return Err(AppError::BadRequest(
            format!("message text exceeds maximum size of {MAX_MESH_MESSAGE_BYTES} bytes").into(),
        ));
    }
    let request_id_str = Uuid::parse_str(request.request_id.trim())
        .map_err(|_| AppError::BadRequest("request_id must be a canonical UUID".into()))?
        .hyphenated()
        .to_string();
    let reply_to_str = match request.reply_to.as_deref().map(str::trim) {
        Some(raw) if !raw.is_empty() => Some(
            Uuid::parse_str(raw)
                .map_err(|_| AppError::BadRequest("reply_to must be a canonical UUID".into()))?
                .hyphenated()
                .to_string(),
        ),
        _ => None,
    };

    let attachment =
        require_active_sandbox_mesh_attachment(&state.pool, sandbox, &request.org_id, None).await?;

    let target = resolve_authorized_peer(
        &state.pool,
        &sandbox.org_id,
        &attachment.network_id,
        &sandbox.creator_user_id,
        &request.target_peer,
    )
    .await?;

    if target.state != "running" {
        return Err(AppError::Precondition(
            format!(
                "target peer '{}' is not running (state: {})",
                target.node_name, target.state
            )
            .into(),
        ));
    }

    let eff = effective_access(
        &attachment.network_policy,
        target.target_network_access.as_deref(),
    );
    if request.allow_terminal {
        if !sandbox.capabilities.allows(SandboxCapability::MeshCommand) || eff != "commands" {
            return Err(sandbox_permission_denied(
                "sending to a terminal session requires commands access on the Mesh network and target peer",
            ));
        }
    } else if access_rank(eff) < access_rank("managed") {
        return Err(sandbox_permission_denied(
            "target peer is restricted to ports-only access",
        ));
    }

    let fingerprint_sha256 = sha256_hex(&request.text);

    // Idempotency check on (org_id, from_peer_id, request_id).
    let existing: Option<MeshMessageRow> = sqlx::query_as(
        r#"SELECT m.message_id,
                  m.request_id,
                  m.org_id,
                  m.from_peer_id,
                  COALESCE(NULLIF(m.from_peer_name, ''), ma_from.node_name, ef.name, m.from_peer_id, '') AS from_peer_name,
                  m.from_session_id,
                  m.to_peer_id,
                  COALESCE(NULLIF(m.to_peer_name, ''), ma_to.node_name, et.name, m.to_peer_id) AS to_peer_name,
                  m.to_session_id,
                  m.to_session_name,
                  m.delivery,
                  m.state,
                  m.fingerprint_sha256,
                  m.hop_count,
                  m.created_at,
                  m.settled_at
             FROM mesh_agent_messages m
             LEFT JOIN environments ef ON ef.id = m.from_peer_id
             JOIN environments et ON et.id = m.to_peer_id
             LEFT JOIN environment_mesh_attachments ma_from ON ma_from.environment_id = m.from_peer_id
             LEFT JOIN environment_mesh_attachments ma_to ON ma_to.environment_id = m.to_peer_id
            WHERE m.org_id = $1
              AND m.from_peer_id = $2
              AND m.request_id = $3"#,
    )
    .bind(&sandbox.org_id)
    .bind(&sandbox.environment_id)
    .bind(&request_id_str)
    .fetch_optional(&state.pool)
    .await?;

    if let Some(row) = existing {
        if row.fingerprint_sha256 == fingerprint_sha256 && row.to_peer_id == target.environment_id {
            return Ok(proto::SendMeshMessageResponse {
                message: Some(row_to_proto_message(&row, String::new(), String::new())).into(),
                ..Default::default()
            });
        }
        return Err(AppError::Conflict(
            "request_id was already used for a different message".into(),
        ));
    }

    // Rate limit: <= 30 sends per minute per sandbox.
    let recent_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM mesh_agent_messages \
         WHERE from_peer_id = $1 AND created_at > NOW() - INTERVAL '60 seconds'",
    )
    .bind(&sandbox.environment_id)
    .fetch_one(&state.pool)
    .await?;
    if recent_count >= MAX_SENDS_PER_MINUTE {
        return Err(AppError::Coded {
            status: StatusCode::TOO_MANY_REQUESTS,
            code: "rate_limited",
            detail: "Mesh message rate limit exceeded (30/min per sandbox)".into(),
        });
    }

    // In-flight bound: <= 16 accepted/running messages per (from_peer, to_peer).
    let in_flight: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM mesh_agent_messages \
         WHERE from_peer_id = $1 AND to_peer_id = $2 AND state IN ('accepted', 'running')",
    )
    .bind(&sandbox.environment_id)
    .bind(&target.environment_id)
    .fetch_one(&state.pool)
    .await?;
    if in_flight >= MAX_IN_FLIGHT_PER_PAIR {
        return Err(AppError::Coded {
            status: StatusCode::TOO_MANY_REQUESTS,
            code: "in_flight_limit_exceeded",
            detail: "too many in-flight Mesh messages to this peer (max 16)".into(),
        });
    }

    // Hop-count check on reply_to chain.
    let hop_count = if let Some(parent_id) = reply_to_str.as_deref() {
        let parent_hop: Option<i32> = sqlx::query_scalar(
            "SELECT hop_count FROM mesh_agent_messages \
             WHERE message_id = $1 AND org_id = $2 AND network_id = $3",
        )
        .bind(parent_id)
        .bind(&sandbox.org_id)
        .bind(&attachment.network_id)
        .fetch_optional(&state.pool)
        .await?;
        let Some(parent_hop) = parent_hop else {
            return Err(AppError::NotFound("reply_to message not found".into()));
        };
        let next = parent_hop.saturating_add(1);
        if next > MAX_MESH_HOP_COUNT {
            return Err(AppError::Precondition(
                format!("Mesh message hop limit ({MAX_MESH_HOP_COUNT}) exceeded").into(),
            ));
        }
        next
    } else {
        0
    };

    let caller_user = sandbox_as_creator_user(sandbox);
    let message_id_str = Uuid::new_v4().hyphenated().to_string();
    let from_session_id = request
        .notify_sender_session
        .as_deref()
        .map(str::trim)
        .unwrap_or("");
    let framed_text = format_mesh_framed_text(
        &message_id_str,
        &attachment.node_name,
        from_session_id,
        &request.text,
    );

    let (to_session_id, to_session_name, delivery, initial_state) = if request.allow_terminal {
        let sessions = list_environment_daemon_sessions_core(
            state,
            &caller_user,
            &sandbox.org_id,
            &target.environment_id,
        )
        .await?;
        let running: Vec<_> = sessions
            .into_iter()
            .filter(is_daemon_session_running)
            .collect();
        let chosen = select_terminal_session(&running, request.target_session.trim())?;
        let sid = chosen.session_id.clone();
        let sname = chosen.name.clone();

        // Insert metadata row first (metadata-only, zero body text).
        insert_mesh_message_row(
            &state.pool,
            InsertMeshMessage {
                message_id: &message_id_str,
                request_id: &request_id_str,
                org_id: &sandbox.org_id,
                network_id: &attachment.network_id,
                from_peer_id: &sandbox.environment_id,
                from_peer_name: &attachment.node_name,
                from_user_id: &sandbox.creator_user_id,
                from_session_id,
                to_peer_id: &target.environment_id,
                to_peer_name: &target.node_name,
                to_session_id: &sid,
                to_session_name: &sname,
                to_driver_id: "",
                notify_sender_session: from_session_id,
                delivery: "terminal",
                state: "accepted",
                fingerprint_sha256: &fingerprint_sha256,
                reply_to_message_id: reply_to_str.as_deref(),
                hop_count,
            },
        )
        .await?;

        let mut data = framed_text.into_bytes();
        data.push(b'\n');
        send_environment_daemon_session_input_core(
            state,
            &caller_user,
            &sandbox.org_id,
            &target.environment_id,
            daemon_v1::SendSessionInputRequest {
                session_id: sid.clone(),
                data,
            },
        )
        .await?;

        sqlx::query(
            "UPDATE mesh_agent_messages SET state = 'completed', settled_at = NOW() WHERE message_id = $1",
        )
        .bind(&message_id_str)
        .execute(&state.pool)
        .await?;

        (sid, sname, "terminal", "completed")
    } else {
        // Managed conversation delivery via platform_agents::mutate.
        let info = platform_agents::info(
            state,
            &caller_user,
            &proto::GetEnvironmentAgentInfoRequest {
                org_id: sandbox.org_id.clone(),
                environment_id: target.environment_id.clone(),
                ..Default::default()
            },
        )
        .await?;
        let scope = info.scope.into_option().ok_or_else(|| {
            AppError::Precondition("target peer has no active agent runtime".into())
        })?;
        let listed = platform_agents::list(
            state,
            &caller_user,
            &proto::ListEnvironmentAgentsRequest {
                org_id: sandbox.org_id.clone(),
                environment_id: target.environment_id.clone(),
                expected_scope: Some(scope.clone()).into(),
                ..Default::default()
            },
        )
        .await?;
        let chosen = select_managed_session(&listed.sessions, request.target_session.trim())?;
        let sid = chosen.session_id.clone();
        let sname = chosen.name.clone();
        let driver_id = managed_driver_id(&sid);
        let launch_generation = chosen.launch_generation;

        insert_mesh_message_row(
            &state.pool,
            InsertMeshMessage {
                message_id: &message_id_str,
                request_id: &request_id_str,
                org_id: &sandbox.org_id,
                network_id: &attachment.network_id,
                from_peer_id: &sandbox.environment_id,
                from_peer_name: &attachment.node_name,
                from_user_id: &sandbox.creator_user_id,
                from_session_id,
                to_peer_id: &target.environment_id,
                to_peer_name: &target.node_name,
                to_session_id: &sid,
                to_session_name: &sname,
                to_driver_id: &driver_id,
                notify_sender_session: from_session_id,
                delivery: "managed",
                state: "accepted",
                fingerprint_sha256: &fingerprint_sha256,
                reply_to_message_id: reply_to_str.as_deref(),
                hop_count,
            },
        )
        .await?;

        let control_req = proto::MutateEnvironmentAgentRequest {
            org_id: sandbox.org_id.clone(),
            environment_id: target.environment_id.clone(),
            request_id: message_id_str.clone(),
            expected_scope: Some(scope).into(),
            operation: Some(proto::mutate_environment_agent_request::Operation::Control(
                Box::new(proto::EnvironmentAgentControl {
                    action: proto::EnvironmentAgentAction::Message.into(),
                    session_id: sid.clone(),
                    driver_id,
                    expected_launch_generation: launch_generation,
                    text: framed_text,
                    ..Default::default()
                }),
            )),
            ..Default::default()
        };
        if let Err(err) = platform_agents::mutate(state.clone(), caller_user, control_req).await {
            let _ = sqlx::query(
                "UPDATE mesh_agent_messages SET state = 'error', settled_at = NOW() WHERE message_id = $1",
            )
            .bind(&message_id_str)
            .execute(&state.pool)
            .await;
            return Err(err);
        }

        (sid, sname, "managed", "accepted")
    };

    let now = chrono::Utc::now();
    Ok(proto::SendMeshMessageResponse {
        message: Some(proto::MeshPeerMessage {
            message_id: message_id_str,
            request_id: request_id_str,
            from_peer_id: sandbox.environment_id.clone(),
            from_peer_name: attachment.node_name,
            from_session_id: from_session_id.to_owned(),
            to_peer_id: target.environment_id,
            to_peer_name: target.node_name,
            to_session_id,
            to_session_name,
            delivery: delivery.to_owned(),
            state: to_message_state_proto(initial_state).into(),
            reply_text: String::new(),
            error_reason: String::new(),
            hop_count: u32::try_from(hop_count).unwrap_or(0),
            created_at: Some(timestamp_from_dt(now)).into(),
            settled_at: if is_terminal_state(initial_state) {
                Some(timestamp_from_dt(now)).into()
            } else {
                None.into()
            },
            ..Default::default()
        })
        .into(),
        ..Default::default()
    })
}

struct InsertMeshMessage<'a> {
    message_id: &'a str,
    request_id: &'a str,
    org_id: &'a str,
    network_id: &'a str,
    from_peer_id: &'a str,
    from_peer_name: &'a str,
    from_user_id: &'a str,
    from_session_id: &'a str,
    to_peer_id: &'a str,
    to_peer_name: &'a str,
    to_session_id: &'a str,
    to_session_name: &'a str,
    to_driver_id: &'a str,
    notify_sender_session: &'a str,
    delivery: &'a str,
    state: &'a str,
    fingerprint_sha256: &'a str,
    reply_to_message_id: Option<&'a str>,
    hop_count: i32,
}

async fn insert_mesh_message_row(pool: &sqlx::PgPool, row: InsertMeshMessage<'_>) -> AppResult<()> {
    sqlx::query(
        r#"INSERT INTO mesh_agent_messages
               (message_id, request_id, org_id, network_id,
                from_peer_id, from_peer_name, from_user_id, from_session_id,
                to_peer_id, to_peer_name, to_session_id, to_session_name, to_driver_id,
                notify_sender_session, delivery, state, fingerprint_sha256,
                reply_to_message_id, hop_count)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19)"#,
    )
    .bind(row.message_id)
    .bind(row.request_id)
    .bind(row.org_id)
    .bind(row.network_id)
    .bind(row.from_peer_id)
    .bind(row.from_peer_name)
    .bind(row.from_user_id)
    .bind(row.from_session_id)
    .bind(row.to_peer_id)
    .bind(row.to_peer_name)
    .bind(row.to_session_id)
    .bind(row.to_session_name)
    .bind(row.to_driver_id)
    .bind(row.notify_sender_session)
    .bind(row.delivery)
    .bind(row.state)
    .bind(row.fingerprint_sha256)
    .bind(row.reply_to_message_id)
    .bind(row.hop_count)
    .execute(pool)
    .await?;
    Ok(())
}

fn select_terminal_session<'a>(
    sessions: &'a [daemon_v1::SessionRecord],
    target_session: &str,
) -> AppResult<&'a daemon_v1::SessionRecord> {
    if !target_session.is_empty() {
        return sessions
            .iter()
            .find(|s| s.session_id == target_session || s.name == target_session)
            .ok_or_else(|| {
                AppError::NotFound(
                    format!("running session '{target_session}' not found on target peer").into(),
                )
            });
    }
    match sessions {
        [] => Err(AppError::Precondition(
            "no running session on target peer".into(),
        )),
        [only] => Ok(only),
        _ => Err(AppError::BadRequest(
            "multiple running sessions on target peer; specify target_session".into(),
        )),
    }
}

fn select_managed_session<'a>(
    sessions: &'a [proto::EnvironmentSession],
    target_session: &str,
) -> AppResult<&'a proto::EnvironmentSession> {
    if !target_session.is_empty() {
        return sessions
            .iter()
            .find(|s| s.session_id == target_session || s.name == target_session)
            .ok_or_else(|| {
                AppError::NotFound(
                    format!("managed session '{target_session}' not found on target peer").into(),
                )
            });
    }
    match sessions {
        [] => Err(AppError::Precondition(
            "no running managed conversation on target peer".into(),
        )),
        [only] => Ok(only),
        _ => Err(AppError::BadRequest(
            "multiple managed conversations on target peer; specify target_session".into(),
        )),
    }
}

async fn fetch_mesh_message_row(
    pool: &sqlx::PgPool,
    message_id: &str,
) -> AppResult<Option<MeshMessageRow>> {
    let row = sqlx::query_as(
        r#"SELECT m.message_id,
                  m.request_id,
                  m.org_id,
                  m.from_peer_id,
                  COALESCE(NULLIF(m.from_peer_name, ''), ma_from.node_name, ef.name, m.from_peer_id, '') AS from_peer_name,
                  m.from_session_id,
                  m.to_peer_id,
                  COALESCE(NULLIF(m.to_peer_name, ''), ma_to.node_name, et.name, m.to_peer_id) AS to_peer_name,
                  m.to_session_id,
                  m.to_session_name,
                  m.delivery,
                  m.state,
                  m.fingerprint_sha256,
                  m.hop_count,
                  m.created_at,
                  m.settled_at
             FROM mesh_agent_messages m
             LEFT JOIN environments ef ON ef.id = m.from_peer_id
             JOIN environments et ON et.id = m.to_peer_id
             LEFT JOIN environment_mesh_attachments ma_from ON ma_from.environment_id = m.from_peer_id
             LEFT JOIN environment_mesh_attachments ma_to ON ma_to.environment_id = m.to_peer_id
            WHERE m.message_id = $1"#,
    )
    .bind(message_id)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

pub async fn get_mesh_message(
    state: &ApiState,
    caller: AuthenticatedCaller<'_>,
    request: &proto::GetMeshMessageRequest,
) -> AppResult<proto::GetMeshMessageResponse> {
    let message_id_str = Uuid::parse_str(request.message_id.trim())
        .map_err(|_| AppError::BadRequest("message_id must be a canonical UUID".into()))?
        .hyphenated()
        .to_string();
    let mut row = fetch_mesh_message_row(&state.pool, &message_id_str)
        .await?
        .ok_or_else(|| AppError::NotFound("Mesh message not found".into()))?;

    let caller_user = match caller {
        AuthenticatedCaller::Sandbox(sandbox) => {
            require_agent_mesh_enabled(state)?;
            if !request.org_id.is_empty() && request.org_id != sandbox.org_id {
                return Err(sandbox_permission_denied(
                    "a sandbox token cannot read messages from another organization",
                ));
            }
            if row.org_id != sandbox.org_id
                || row.from_peer_id.as_deref() != Some(sandbox.environment_id.as_str())
            {
                return Err(sandbox_permission_denied(
                    "a sandbox token can only read messages it sent",
                ));
            }
            sandbox_as_creator_user(sandbox)
        }
        AuthenticatedCaller::User(user) => {
            if !request.org_id.is_empty() && request.org_id != row.org_id {
                return Err(AppError::NotFound("Mesh message not found".into()));
            }
            let Some(from_peer_id) = row.from_peer_id.as_deref() else {
                return Err(AppError::NotFound("Mesh message not found".into()));
            };
            require_environment_access(
                &state.pool,
                user,
                from_peer_id,
                &row.org_id,
                "viewer",
                "access denied",
            )
            .await?;
            user.clone()
        }
    };

    let wait_secs = request.wait_up_to_seconds.min(MAX_WAIT_UP_TO_SECONDS);
    if !is_terminal_state(&row.state) && wait_secs > 0 {
        let deadline = Instant::now() + Duration::from_secs(u64::from(wait_secs));
        if let Ok(mut listener) = PgListener::connect_with(&state.pool).await
            && listener.listen("mesh_agent_messages").await.is_ok()
        {
            while Instant::now() < deadline {
                if let Some(updated) = fetch_mesh_message_row(&state.pool, &message_id_str).await? {
                    row = updated;
                    if is_terminal_state(&row.state) {
                        break;
                    }
                }
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    break;
                }
                let step = remaining.min(Duration::from_secs(2));
                match tokio::time::timeout(step, listener.recv()).await {
                    Ok(Ok(notification)) if notification.payload() == message_id_str => {
                        if let Some(updated) =
                            fetch_mesh_message_row(&state.pool, &message_id_str).await?
                        {
                            row = updated;
                            if is_terminal_state(&row.state) {
                                break;
                            }
                        }
                    }
                    Ok(Ok(_)) => continue,
                    _ => continue,
                }
            }
        }
    }

    let (reply_text, error_reason) = if row.delivery == "managed" {
        read_single_managed_message_reply(state, &caller_user, &row).await
    } else {
        (String::new(), String::new())
    };

    Ok(proto::GetMeshMessageResponse {
        message: Some(row_to_proto_message(&row, reply_text, error_reason)).into(),
        ..Default::default()
    })
}

/// Reads ONLY the single `message_id` record from the target daemon's private
/// message journal (single-message read isolation).
async fn read_single_managed_message_reply(
    state: &ApiState,
    user: &AuthUser,
    row: &MeshMessageRow,
) -> (String, String) {
    let Ok(info) = platform_agents::info(
        state,
        user,
        &proto::GetEnvironmentAgentInfoRequest {
            org_id: row.org_id.clone(),
            environment_id: row.to_peer_id.clone(),
            ..Default::default()
        },
    )
    .await
    else {
        return (String::new(), String::new());
    };
    let Some(scope) = info.scope.into_option() else {
        return (String::new(), String::new());
    };
    let Ok(listed) = platform_agents::list(
        state,
        user,
        &proto::ListEnvironmentAgentsRequest {
            org_id: row.org_id.clone(),
            environment_id: row.to_peer_id.clone(),
            expected_scope: Some(scope.clone()).into(),
            ..Default::default()
        },
    )
    .await
    else {
        return (String::new(), String::new());
    };
    let Some(session) = listed
        .sessions
        .iter()
        .find(|s| s.session_id == row.to_session_id)
    else {
        return (String::new(), String::new());
    };
    let Ok(read_resp) = platform_agents::read(
        state,
        user,
        &proto::ReadEnvironmentAgentRequest {
            org_id: row.org_id.clone(),
            environment_id: row.to_peer_id.clone(),
            expected_scope: Some(scope).into(),
            session_id: session.session_id.clone(),
            driver_id: managed_driver_id(&session.session_id),
            expected_launch_generation: session.launch_generation,
            kind: proto::EnvironmentAgentRecordKind::Message.into(),
            message_id: row.message_id.clone(),
            ..Default::default()
        },
    )
    .await
    else {
        return (String::new(), String::new());
    };
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(&read_resp.record_json) else {
        return (String::new(), String::new());
    };
    let reply = val
        .get("reply_text")
        .or_else(|| val.get("reply"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_owned();
    let error = val
        .get("error_reason")
        .or_else(|| val.get("error"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_owned();
    (reply, error)
}

pub async fn list_self_sessions(
    state: &ApiState,
    caller: AuthenticatedCaller<'_>,
    request: &proto::ListSelfSessionsRequest,
) -> AppResult<proto::ListSelfSessionsResponse> {
    let (user, org_id, environment_id) = match caller {
        AuthenticatedCaller::Sandbox(sandbox) => {
            if !sandbox.targets_self(&request.org_id, "") {
                return Err(sandbox_permission_denied(
                    "a sandbox token can only list its own sessions",
                ));
            }
            (
                sandbox_as_creator_user(sandbox),
                sandbox.org_id.clone(),
                sandbox.environment_id.clone(),
            )
        }
        AuthenticatedCaller::User(_) => {
            return Err(AppError::BadRequest(
                "ListSelfSessions is for in-sandbox callers; use EnvironmentSessionService".into(),
            ));
        }
    };
    let records =
        list_environment_daemon_sessions_core(state, &user, &org_id, &environment_id).await?;
    Ok(proto::ListSelfSessionsResponse {
        sessions: records.iter().map(daemon_session_to_peer_session).collect(),
        next_page_token: String::new(),
        ..Default::default()
    })
}

pub async fn read_self_inbox(
    state: &ApiState,
    caller: AuthenticatedCaller<'_>,
    request: &proto::ReadSelfInboxRequest,
) -> AppResult<proto::ReadSelfInboxResponse> {
    let (user, org_id, environment_id) = match caller {
        AuthenticatedCaller::Sandbox(sandbox) => {
            if !sandbox.targets_self(&request.org_id, "") {
                return Err(sandbox_permission_denied(
                    "a sandbox token can only read its own inbox",
                ));
            }
            (
                sandbox_as_creator_user(sandbox),
                sandbox.org_id.clone(),
                sandbox.environment_id.clone(),
            )
        }
        AuthenticatedCaller::User(_) => {
            return Err(AppError::BadRequest(
                "ReadSelfInbox is for in-sandbox callers; use EnvironmentAgentService".into(),
            ));
        }
    };
    let info = platform_agents::info(
        state,
        &user,
        &proto::GetEnvironmentAgentInfoRequest {
            org_id: org_id.clone(),
            environment_id: environment_id.clone(),
            ..Default::default()
        },
    )
    .await?;
    let scope = info.scope.into_option().ok_or_else(|| {
        AppError::Precondition("sandbox has no active managed agent runtime".into())
    })?;
    let listed = platform_agents::list(
        state,
        &user,
        &proto::ListEnvironmentAgentsRequest {
            org_id: org_id.clone(),
            environment_id: environment_id.clone(),
            expected_scope: Some(scope.clone()).into(),
            ..Default::default()
        },
    )
    .await?;
    let chosen = select_managed_session(&listed.sessions, request.session_id.trim())?;
    let limit = if request.limit == 0 {
        DEFAULT_INBOX_LIMIT
    } else {
        request.limit.min(MAX_INBOX_LIMIT)
    };

    let read_resp = platform_agents::read(
        state,
        &user,
        &proto::ReadEnvironmentAgentRequest {
            org_id,
            environment_id,
            expected_scope: Some(scope).into(),
            session_id: chosen.session_id.clone(),
            driver_id: managed_driver_id(&chosen.session_id),
            expected_launch_generation: chosen.launch_generation,
            kind: proto::EnvironmentAgentRecordKind::Current.into(),
            limit,
            ..Default::default()
        },
    )
    .await?;

    let entries = parse_inbox_entries(&read_resp.record_json, limit as usize);
    Ok(proto::ReadSelfInboxResponse {
        session_id: chosen.session_id.clone(),
        session_name: chosen.name.clone(),
        entries,
        ..Default::default()
    })
}

fn parse_inbox_entries(record_json: &[u8], limit: usize) -> Vec<proto::MeshInboxEntry> {
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(record_json) else {
        return Vec::new();
    };
    let Some(items) = val
        .as_array()
        .or_else(|| val.get("messages").and_then(|v| v.as_array()))
        .or_else(|| val.get("entries").and_then(|v| v.as_array()))
    else {
        return Vec::new();
    };
    let start = items.len().saturating_sub(limit);
    items[start..]
        .iter()
        .map(|item| {
            let state_str = item.get("state").and_then(|v| v.as_str()).unwrap_or("");
            proto::MeshInboxEntry {
                message_id: item
                    .get("message_id")
                    .or_else(|| item.get("id"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_owned(),
                action: item
                    .get("action")
                    .and_then(|v| v.as_str())
                    .unwrap_or("message")
                    .to_owned(),
                state: to_message_state_proto(state_str).into(),
                from_peer_name: item
                    .get("from_peer_name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_owned(),
                from_session_id: item
                    .get("from_session_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_owned(),
                text: item
                    .get("text")
                    .or_else(|| item.get("prompt"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_owned(),
                reply_text: item
                    .get("reply_text")
                    .or_else(|| item.get("reply"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_owned(),
                error_reason: item
                    .get("error_reason")
                    .or_else(|| item.get("error"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_owned(),
                ..Default::default()
            }
        })
        .collect()
}

pub async fn exec_mesh_peer_command(
    state: &ApiState,
    caller: AuthenticatedCaller<'_>,
    request: &proto::ExecMeshPeerCommandRequest,
) -> AppResult<proto::ExecMeshPeerCommandResponse> {
    let sandbox = match caller {
        AuthenticatedCaller::Sandbox(s) => s,
        AuthenticatedCaller::User(_) => {
            return Err(AppError::BadRequest(
                "ExecMeshPeerCommand is for Mesh peer callers; use ExecService".into(),
            ));
        }
    };
    require_agent_mesh_enabled(state)?;
    if !sandbox.capabilities.allows(SandboxCapability::MeshCommand) {
        return Err(sandbox_permission_denied(
            "this sandbox lacks the mesh-command capability",
        ));
    }
    if request.command.is_empty() {
        return Err(AppError::BadRequest("command must not be empty".into()));
    }

    let attachment =
        require_active_sandbox_mesh_attachment(&state.pool, sandbox, &request.org_id, None).await?;
    let target = resolve_authorized_peer(
        &state.pool,
        &sandbox.org_id,
        &attachment.network_id,
        &sandbox.creator_user_id,
        &request.target_peer,
    )
    .await?;
    if target.state != "running" {
        return Err(AppError::Precondition(
            format!("target peer '{}' is not running", target.node_name).into(),
        ));
    }
    let eff = effective_access(
        &attachment.network_policy,
        target.target_network_access.as_deref(),
    );
    if eff != "commands" {
        return Err(sandbox_permission_denied(
            "running commands on this peer requires commands access on the Mesh network and target peer",
        ));
    }

    let caller_user = sandbox_as_creator_user(sandbox);
    let daemon_target = resolve_environment_daemon_target(
        state,
        &caller_user,
        &sandbox.org_id,
        &target.environment_id,
    )
    .await?;
    let daemon = connect_environment_daemon_bridge_client(state, &daemon_target).await?;

    let timeout_secs = if request.timeout_seconds == 0 {
        DEFAULT_EXEC_TIMEOUT_SECONDS
    } else {
        request.timeout_seconds.min(MAX_EXEC_TIMEOUT_SECONDS)
    };
    let start = DaemonRunStart {
        command: request.command.clone(),
        working_dir: request.working_dir.clone(),
        env: Vec::new(),
        allocate_tty: false,
        term: String::new(),
        columns: 0,
        rows: 0,
    };
    let mut session = daemon
        .start_run(start)
        .await
        .map_err(|err| AppError::Upstream(format!("peer command failed to start: {err}").into()))?;
    session
        .send_input(DaemonRunInput::CloseStdin)
        .await
        .map_err(|err| {
            AppError::Upstream(format!("peer command stdin close failed: {err}").into())
        })?;

    let output = tokio::time::timeout(Duration::from_secs(u64::from(timeout_secs)), async move {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut truncated = false;
        loop {
            match session.next_output().await {
                Ok(Some(DaemonRunOutput::Stdout(chunk))) => {
                    append_bounded(&mut stdout, &stderr, &chunk, &mut truncated);
                }
                Ok(Some(DaemonRunOutput::Stderr(chunk))) => {
                    append_bounded(&mut stderr, &stdout, &chunk, &mut truncated);
                }
                Ok(Some(DaemonRunOutput::Exit(exit_code))) => {
                    return Ok(proto::ExecMeshPeerCommandResponse {
                        exit_code,
                        stdout,
                        stderr,
                        truncated,
                        ..Default::default()
                    });
                }
                Ok(None) => {
                    return Err(AppError::Upstream(
                        "peer command ended without an exit status".into(),
                    ));
                }
                Err(err) => {
                    return Err(AppError::Upstream(
                        format!("peer command failed: {err}").into(),
                    ));
                }
            }
        }
    })
    .await
    .map_err(|_| AppError::Coded {
        status: StatusCode::GATEWAY_TIMEOUT,
        code: "exec_timeout",
        detail: "peer command timed out".into(),
    })??;

    Ok(output)
}

fn append_bounded(target: &mut Vec<u8>, other: &[u8], chunk: &[u8], truncated: &mut bool) {
    let used = target.len().saturating_add(other.len());
    let remaining = MAX_EXEC_OUTPUT_BYTES.saturating_sub(used);
    if chunk.len() <= remaining {
        target.extend_from_slice(chunk);
    } else {
        target.extend_from_slice(&chunk[..remaining]);
        *truncated = true;
    }
}

pub async fn launch_mesh_peer_session(
    state: &ApiState,
    caller: AuthenticatedCaller<'_>,
    request: &proto::LaunchMeshPeerSessionRequest,
) -> AppResult<proto::LaunchMeshPeerSessionResponse> {
    let sandbox = match caller {
        AuthenticatedCaller::Sandbox(s) => s,
        AuthenticatedCaller::User(_) => {
            return Err(AppError::BadRequest(
                "LaunchMeshPeerSession is for Mesh peer callers; use EnvironmentSessionService"
                    .into(),
            ));
        }
    };
    require_agent_mesh_enabled(state)?;
    if !sandbox.capabilities.allows(SandboxCapability::MeshCommand) {
        return Err(sandbox_permission_denied(
            "this sandbox lacks the mesh-command capability",
        ));
    }

    let attachment =
        require_active_sandbox_mesh_attachment(&state.pool, sandbox, &request.org_id, None).await?;
    let target = resolve_authorized_peer(
        &state.pool,
        &sandbox.org_id,
        &attachment.network_id,
        &sandbox.creator_user_id,
        &request.target_peer,
    )
    .await?;
    if target.state != "running" {
        return Err(AppError::Precondition(
            format!("target peer '{}' is not running", target.node_name).into(),
        ));
    }
    let eff = effective_access(
        &attachment.network_policy,
        target.target_network_access.as_deref(),
    );
    if eff != "commands" {
        return Err(sandbox_permission_denied(
            "launching sessions on this peer requires commands access on the Mesh network and target peer",
        ));
    }

    let caller_user = sandbox_as_creator_user(sandbox);
    let record = launch_environment_daemon_session_core(
        state,
        &caller_user,
        &sandbox.org_id,
        &target.environment_id,
        daemon_v1::LaunchSessionRequest {
            command: request.command.clone(),
            working_dir: request.working_dir.clone(),
            env: Default::default(),
            pty: request.pty,
            term: String::new(),
            width: 0,
            height: 0,
            name: request.name.clone(),
            parent_session_id: None,
            end_after_detached_seconds: 0,
        },
    )
    .await?;

    Ok(proto::LaunchMeshPeerSessionResponse {
        session: Some(daemon_session_to_peer_session(&record)).into(),
        ..Default::default()
    })
}

/// Delivers settled Mesh replies back into the originating peer's
/// `notify_sender_session` inbox when `DeliverMeshReply` is called on `:8087`.
pub struct OrchestrationMeshReplyNotifier {
    state: ApiState,
}

impl OrchestrationMeshReplyNotifier {
    pub fn new(state: ApiState) -> Self {
        Self { state }
    }
}

#[async_trait::async_trait]
impl MeshReplyNotifier for OrchestrationMeshReplyNotifier {
    async fn notify_sender(
        &self,
        target: &MeshReplyTarget,
        terminal_state: &str,
        reply_text: &str,
        error_reason: &str,
    ) {
        let Some(notify_session) = target.notify_sender_session.as_deref() else {
            return;
        };
        let user = AuthUser {
            user_id: target.from_peer_creator_user_id.clone(),
            org_id: Some(target.org_id.clone()),
            is_admin: false,
            via_api_key: true,
        };
        let Ok(info) = platform_agents::info(
            &self.state,
            &user,
            &proto::GetEnvironmentAgentInfoRequest {
                org_id: target.org_id.clone(),
                environment_id: target.from_peer_id.clone(),
                ..Default::default()
            },
        )
        .await
        else {
            return;
        };
        let Some(scope) = info.scope.into_option() else {
            return;
        };
        let Ok(listed) = platform_agents::list(
            &self.state,
            &user,
            &proto::ListEnvironmentAgentsRequest {
                org_id: target.org_id.clone(),
                environment_id: target.from_peer_id.clone(),
                expected_scope: Some(scope.clone()).into(),
                ..Default::default()
            },
        )
        .await
        else {
            return;
        };
        let Some(session) = listed
            .sessions
            .iter()
            .find(|s| s.session_id == notify_session || s.name == notify_session)
        else {
            return;
        };
        let framed =
            format_mesh_reply_notification(target, terminal_state, reply_text, error_reason);
        let req = proto::MutateEnvironmentAgentRequest {
            org_id: target.org_id.clone(),
            environment_id: target.from_peer_id.clone(),
            request_id: Uuid::new_v4().hyphenated().to_string(),
            expected_scope: Some(scope).into(),
            operation: Some(proto::mutate_environment_agent_request::Operation::Control(
                Box::new(proto::EnvironmentAgentControl {
                    action: proto::EnvironmentAgentAction::Message.into(),
                    session_id: session.session_id.clone(),
                    driver_id: managed_driver_id(&session.session_id),
                    expected_launch_generation: session.launch_generation,
                    text: framed,
                    ..Default::default()
                }),
            )),
            ..Default::default()
        };
        if let Err(err) = platform_agents::mutate(self.state.clone(), user, req).await {
            tracing::warn!(
                message_id = %target.message_id,
                from_peer_id = %target.from_peer_id,
                error = %err,
                "failed to deliver Mesh reply notification to sender inbox"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn effective_access_narrows_never_widens() {
        assert_eq!(effective_access("ports", None), "ports");
        assert_eq!(effective_access("ports", Some("commands")), "ports");
        assert_eq!(effective_access("managed", None), "managed");
        assert_eq!(effective_access("managed", Some("commands")), "managed");
        assert_eq!(effective_access("managed", Some("ports")), "ports");
        assert_eq!(effective_access("commands", None), "commands");
        assert_eq!(effective_access("commands", Some("managed")), "managed");
        assert_eq!(effective_access("commands", Some("ports")), "ports");
    }

    #[test]
    fn server_attested_framing_includes_origin() {
        assert_eq!(
            format_mesh_framed_text("msg-1", "frontend", "sess-a", "hello"),
            "[Mesh message msg-1 from frontend/sess-a]\nhello"
        );
        assert_eq!(
            format_mesh_framed_text("msg-2", "frontend", "", "hello"),
            "[Mesh message msg-2 from frontend]\nhello"
        );
    }

    #[test]
    fn append_bounded_respects_output_cap() {
        let mut stdout = Vec::new();
        let stderr = vec![b'e'; MAX_EXEC_OUTPUT_BYTES - 4];
        let mut truncated = false;
        append_bounded(&mut stdout, &stderr, b"123456", &mut truncated);
        assert_eq!(stdout, b"1234");
        assert!(truncated);
    }
}

#[cfg(test)]
mod database_tests {
    use super::*;

    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL"]
    async fn mesh_peer_sql_policy_idempotency_and_settlement_against_postgres() {
        use codewire_server_core::migrate::ensure_schema;
        use codewire_server_core::sandbox_api_token::SandboxCapabilities;
        use sqlx::postgres::PgPoolOptions;

        use crate::workspace_binding::{BindingStore as _, PgBindingStore};

        let db_url = std::env::var("TEST_DATABASE_URL")
            .expect("TEST_DATABASE_URL must be set for mesh_peer database test");
        ensure_schema(&db_url)
            .await
            .expect("apply migrations through 0108");
        let pool = PgPoolOptions::new()
            .max_connections(5)
            .connect(&db_url)
            .await
            .expect("connect test postgres");

        let suffix = Uuid::new_v4().simple().to_string();
        let org_id = format!("org-{suffix}");
        let owner_id = format!("usr-owner-{suffix}");
        let member_id = format!("usr-member-{suffix}");
        let env_from = format!("env-from-{suffix}");
        let env_to = format!("env-to-{suffix}");
        let env_other = format!("env-other-{suffix}");
        let network_id = format!("net-{suffix}");

        for (uid, email) in [
            (&owner_id, format!("owner-{suffix}@example.test")),
            (&member_id, format!("member-{suffix}@example.test")),
        ] {
            sqlx::query("INSERT INTO users (id, email, name, enabled) VALUES ($1, $2, $3, true)")
                .bind(uid)
                .bind(&email)
                .bind("Test User")
                .execute(&pool)
                .await
                .unwrap();
        }
        sqlx::query(
            "INSERT INTO organizations (id, name, slug, created_by) VALUES ($1, $2, $3, $4)",
        )
        .bind(&org_id)
        .bind("Mesh Test Org")
        .bind(format!("mesh-{suffix}"))
        .bind(&owner_id)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO org_members (id, org_id, user_id, role) \
             VALUES ($1, $2, $3, 'owner'), ($4, $2, $5, 'member')",
        )
        .bind(format!("mem-owner-{suffix}"))
        .bind(&org_id)
        .bind(&owner_id)
        .bind(format!("mem-member-{suffix}"))
        .bind(&member_id)
        .execute(&pool)
        .await
        .unwrap();

        for (eid, name) in [
            (&env_from, "frontend"),
            (&env_to, "backend"),
            (&env_other, "outsider"),
        ] {
            sqlx::query(
                r#"INSERT INTO environments
                       (id, org_id, created_by, type, name, state, desired_state,
                        cpu_millicores, memory_mb, disk_gb, isolation_tier, project_spec)
                   VALUES ($1, $2, $3, 'sandbox', $4, 'running', 'started', 1000, 1024, 10, 'standard', '{}'::jsonb)"#,
            )
            .bind(eid)
            .bind(&org_id)
            .bind(&owner_id)
            .bind(name)
            .execute(&pool)
            .await
            .unwrap();
        }
        for (eid, node, status, pod_uid) in [
            (
                &env_from,
                "frontend",
                "attached",
                "11111111-1111-4111-8111-111111111111",
            ),
            (
                &env_to,
                "backend",
                "attached",
                "22222222-2222-4222-8222-222222222222",
            ),
            (
                &env_other,
                "outsider",
                "revoked",
                "33333333-3333-4333-8333-333333333333",
            ),
        ] {
            sqlx::query(
                r#"INSERT INTO environment_mesh_attachments
                       (environment_id, org_id, network_id, node_name, attached_by_user_id, status, status_pod_uid, status_changed_at)
                   VALUES ($1, $2, $3, $4, $5, $6, $7, NOW())"#,
            )
            .bind(eid)
            .bind(&org_id)
            .bind(&network_id)
            .bind(node)
            .bind(&owner_id)
            .bind(status)
            .bind(pod_uid)
            .execute(&pool)
            .await
            .unwrap();
        }

        let mut state = crate::api::test_state::offline(pool.clone()).await;
        state.agent_mesh_enabled = true;

        // 1. Non-admin org member must be refused (403) on update_mesh_network_policy.
        let member_user = AuthUser {
            user_id: member_id.clone(),
            org_id: Some(org_id.clone()),
            is_admin: false,
            via_api_key: false,
        };
        let err = update_mesh_network_policy(
            &state,
            &member_user,
            &proto::UpdateMeshNetworkPolicyRequest {
                org_id: org_id.clone(),
                network_id: network_id.clone(),
                peer_access: proto::MeshNetworkAccess::Commands.into(),
                ..Default::default()
            },
        )
        .await
        .expect_err("non-admin member must be refused on UpdateMeshNetworkPolicy");
        assert!(
            matches!(
                err,
                AppError::Coded {
                    status: StatusCode::FORBIDDEN,
                    ..
                }
            ),
            "expected 403 Forbidden, got {err:?}"
        );

        // Org owner can update policy to commands, and get_mesh_network_policy reflects it.
        let owner_user = AuthUser {
            user_id: owner_id.clone(),
            org_id: Some(org_id.clone()),
            is_admin: false,
            via_api_key: false,
        };
        let updated = update_mesh_network_policy(
            &state,
            &owner_user,
            &proto::UpdateMeshNetworkPolicyRequest {
                org_id: org_id.clone(),
                network_id: network_id.clone(),
                peer_access: proto::MeshNetworkAccess::Commands.into(),
                ..Default::default()
            },
        )
        .await
        .expect("owner updates mesh network policy");
        assert_eq!(
            updated.peer_access.as_known(),
            Some(proto::MeshNetworkAccess::Commands)
        );
        let summaries = list_mesh_network_summaries(
            &state,
            &member_user,
            &proto::ListMeshNetworkSummariesRequest {
                org_id: org_id.clone(),
                ..Default::default()
            },
        )
        .await
        .expect("org member lists mesh network summaries");
        assert_eq!(summaries.networks.len(), 1);
        assert_eq!(summaries.networks[0].network_id, network_id);
        assert_eq!(
            summaries.networks[0].peer_access.as_known(),
            Some(proto::MeshNetworkAccess::Commands)
        );
        assert_eq!(summaries.networks[0].attached_count, 2);
        assert_eq!(summaries.networks[0].online_count, 2);

        // 2. PgBindingStore::lookup_sandbox_api_subject filters out revoked attachments.
        let binding_store = PgBindingStore::connect_lazy(&db_url).expect("binding store");
        let active_subject = binding_store
            .lookup_sandbox_api_subject(&env_from)
            .await
            .expect("lookup active subject")
            .expect("active subject exists");
        assert_eq!(active_subject.mesh_peer_access.as_deref(), Some("commands"));

        let revoked_subject = binding_store
            .lookup_sandbox_api_subject(&env_other)
            .await
            .expect("lookup revoked subject")
            .expect("revoked subject exists");
        assert_eq!(
            revoked_subject.mesh_peer_access, None,
            "revoked Mesh attachment must not grant Mesh capabilities"
        );

        // 3. Insert message metadata row (empty notify_sender_session), verify idempotency
        //    lookup, single-message read isolation, and settle_mesh_message pod fence.
        let msg_id = Uuid::new_v4().hyphenated().to_string();
        let req_id = Uuid::new_v4().hyphenated().to_string();
        let fp = sha256_hex("hello backend");
        insert_mesh_message_row(
            &pool,
            InsertMeshMessage {
                message_id: &msg_id,
                request_id: &req_id,
                org_id: &org_id,
                network_id: &network_id,
                from_peer_id: &env_from,
                from_peer_name: "frontend",
                from_user_id: &owner_id,
                from_session_id: "",
                to_peer_id: &env_to,
                to_peer_name: "backend",
                to_session_id: "session-1",
                to_session_name: "main",
                to_driver_id: "driver-1",
                notify_sender_session: "",
                delivery: "managed",
                state: "accepted",
                fingerprint_sha256: &fp,
                reply_to_message_id: None,
                hop_count: 0,
            },
        )
        .await
        .expect("insert mesh message metadata row");

        let sender_principal = SandboxPrincipal {
            environment_id: env_from.clone(),
            pod_uid: "pod-from".into(),
            environment_name: Some("frontend".into()),
            org_id: org_id.clone(),
            creator_user_id: owner_id.clone(),
            generation: 1,
            capabilities: SandboxCapabilities::for_mesh_network_policy(true, Some("commands")),
        };
        let other_principal = SandboxPrincipal {
            environment_id: env_to.clone(),
            pod_uid: "pod-to".into(),
            environment_name: Some("backend".into()),
            org_id: org_id.clone(),
            creator_user_id: owner_id.clone(),
            generation: 1,
            capabilities: SandboxCapabilities::for_mesh_network_policy(true, Some("commands")),
        };

        // Idempotent replay with same request_id + body returns existing row.
        let replay = send_mesh_message(
            &state,
            AuthenticatedCaller::Sandbox(&sender_principal),
            &proto::SendMeshMessageRequest {
                org_id: org_id.clone(),
                target_peer: "backend".into(),
                text: "hello backend".into(),
                request_id: req_id.clone(),
                ..Default::default()
            },
        )
        .await
        .expect("idempotent replay returns existing message");
        assert_eq!(replay.message.message_id, msg_id);

        // Mismatched body for same request_id returns Conflict.
        let conflict = send_mesh_message(
            &state,
            AuthenticatedCaller::Sandbox(&sender_principal),
            &proto::SendMeshMessageRequest {
                org_id: org_id.clone(),
                target_peer: "backend".into(),
                text: "different body".into(),
                request_id: req_id.clone(),
                ..Default::default()
            },
        )
        .await
        .expect_err("mismatched request_id body must conflict");
        assert!(matches!(conflict, AppError::Conflict(_)));

        // Single-message read isolation: sender succeeds, another peer is refused (403).
        let read_ok = get_mesh_message(
            &state,
            AuthenticatedCaller::Sandbox(&sender_principal),
            &proto::GetMeshMessageRequest {
                org_id: org_id.clone(),
                message_id: msg_id.clone(),
                wait_up_to_seconds: 0,
                ..Default::default()
            },
        )
        .await
        .expect("sender reads own message");
        assert_eq!(read_ok.message.message_id, msg_id);

        let read_denied = get_mesh_message(
            &state,
            AuthenticatedCaller::Sandbox(&other_principal),
            &proto::GetMeshMessageRequest {
                org_id: org_id.clone(),
                message_id: msg_id.clone(),
                wait_up_to_seconds: 0,
                ..Default::default()
            },
        )
        .await
        .expect_err("non-sender peer must be refused on GetMeshMessage");
        assert!(matches!(
            read_denied,
            AppError::Coded {
                status: StatusCode::FORBIDDEN,
                ..
            }
        ));

        // settle_mesh_message pod-binding fence: wrong to_peer_id returns None.
        let fenced = binding_store
            .settle_mesh_message(&msg_id, &env_from, "completed")
            .await
            .expect("settle query succeeds");
        assert!(fenced.is_none(), "wrong pod must be fenced out");

        // Right to_peer_id settles once and decodes empty notify_sender_session as None.
        let settled = binding_store
            .settle_mesh_message(&msg_id, &env_to, "completed")
            .await
            .expect("settle query succeeds")
            .expect("target pod settles message");
        assert!(!settled.already_delivered);
        assert_eq!(settled.notify_sender_session, None);

        // Second settlement is idempotent (already_delivered = true).
        let settled_again = binding_store
            .settle_mesh_message(&msg_id, &env_to, "completed")
            .await
            .expect("second settle succeeds")
            .expect("row still found");
        assert!(settled_again.already_delivered);

        // Cleanup test org (cascades environments, attachments, policies, messages).
        sqlx::query("DELETE FROM environments WHERE org_id = $1")
            .bind(&org_id)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(&org_id)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM users WHERE id = ANY($1)")
            .bind(vec![owner_id, member_id])
            .execute(&pool)
            .await
            .unwrap();
    }
}
