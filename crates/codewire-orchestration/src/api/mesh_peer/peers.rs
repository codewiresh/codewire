//! Mesh peer discovery and self-session listing (`MeshPeerService`, #7478).

use std::time::Duration;

use codewire_daemon_proto::daemon::v1 as daemon_v1;
use codewire_proto::codewire::v1 as proto;
use codewire_server_core::auth::AuthUser;
use codewire_server_core::connect::{AuthenticatedCaller, sandbox_permission_denied};
use codewire_server_core::{AppError, AppResult};

use super::local_peers::resolve_peer_caller;
use super::{PeerTargetRow, effective_access, sandbox_as_creator_user, to_access_proto};
use crate::api::ApiState;
use crate::api::environment_daemon::list_environment_daemon_sessions_core;
use crate::api::environments::require_org_member;

/// True when a daemon session record belongs to Codewire's managed conversation
/// driver (`__platform-agent-driver` in Sandboxes or `_agent-driver` on
/// local/host runtimes).
pub(super) fn is_managed_driver_command(command: &[String]) -> bool {
    command
        .iter()
        .any(|arg| arg == "_agent-driver" || arg == "__platform-agent-driver")
}

pub async fn list_mesh_peers(
    state: &ApiState,
    caller: AuthenticatedCaller<'_>,
    request: &proto::ListMeshPeersRequest,
) -> AppResult<proto::ListMeshPeersResponse> {
    let (org_id, network_id, network_policy, caller_user, self_env_id) = match caller {
        AuthenticatedCaller::Sandbox(_) => {
            let resolved = resolve_peer_caller(
                state,
                caller,
                &request.org_id,
                Some(&request.network_id),
                &request.from_local_peer_id,
                "org_id and valid network_id are required",
            )
            .await?;
            if effective_access(&resolved.network_policy, None) == "ports" {
                return Err(sandbox_permission_denied(
                    "this Mesh network is restricted to ports-only access",
                ));
            }
            (
                resolved.org_id,
                resolved.network_id,
                resolved.network_policy,
                resolved.caller_user,
                Some(resolved.peer_id),
            )
        }
        AuthenticatedCaller::User(_) if !request.from_local_peer_id.trim().is_empty() => {
            let resolved = resolve_peer_caller(
                state,
                caller,
                &request.org_id,
                Some(&request.network_id),
                &request.from_local_peer_id,
                "org_id and valid network_id are required",
            )
            .await?;
            if effective_access(&resolved.network_policy, None) == "ports" {
                return Err(sandbox_permission_denied(
                    "this Mesh network is restricted to ports-only access",
                ));
            }
            (
                resolved.org_id,
                resolved.network_id,
                resolved.network_policy,
                resolved.caller_user,
                Some(resolved.peer_id),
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
                  h.name AS host_name,
                  CASE
                    WHEN e.host_id IS NULL THEN true
                    ELSE (
                        h.id IS NOT NULL
                        AND h.revoked_at IS NULL
                        AND h.last_seen_at > now() - make_interval(secs => $4)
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
    .bind(crate::api::hosts::OFFLINE_AFTER_SECS)
    .fetch_all(&state.pool)
    .await?;

    let mut peers = Vec::with_capacity(rows.len());
    for row in rows {
        let online = row.is_online();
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

    for local in state
        .local_mesh_peers
        .list_for_network(&org_id, &network_id, &caller_user.user_id)
    {
        let eff = effective_access(&network_policy, local.network_access.as_deref());
        let is_self = self_env_id.as_deref() == Some(local.peer_id.as_str());
        peers.push(proto::MeshPeer {
            peer_id: local.peer_id,
            node_name: local.node_name,
            placement: local.placement.into(),
            host_name: String::new(),
            online: local.online,
            is_self,
            effective_access: to_access_proto(eff).into(),
            sessions: local.sessions,
            ..Default::default()
        });
    }
    peers.sort_by(|a, b| a.node_name.cmp(&b.node_name));

    Ok(proto::ListMeshPeersResponse {
        network_id,
        network_access: to_access_proto(&network_policy).into(),
        peers,
        next_page_token: String::new(),
        ..Default::default()
    })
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

pub(super) fn daemon_session_to_peer_session(
    record: &daemon_v1::SessionRecord,
) -> proto::MeshPeerSession {
    let managed = is_managed_driver_command(&record.command);
    let public = codewire_daemon_bridge::session::public_session(record.clone());
    let state = match public.state.as_known() {
        Some(proto::EnvironmentSessionState::Running) => "running",
        Some(proto::EnvironmentSessionState::Starting) => "starting",
        Some(proto::EnvironmentSessionState::Exited) => "exited",
        Some(proto::EnvironmentSessionState::Stopped) => "stopped",
        Some(proto::EnvironmentSessionState::Failed) => "failed",
        _ => "unknown",
    };
    let (agent_kind, busy) = match public.program_status.as_option() {
        Some(status) => (
            if managed {
                status.app.clone()
            } else {
                String::new()
            },
            matches!(
                status.state.as_known(),
                Some(proto::EnvironmentSessionProgramStatusState::Working)
            ),
        ),
        None => (String::new(), false),
    };
    proto::MeshPeerSession {
        session_id: record.session_id.clone(),
        name: record.name.clone(),
        managed,
        agent_kind,
        state: state.to_owned(),
        busy,
        ..Default::default()
    }
}

pub(super) fn is_daemon_session_running(record: &daemon_v1::SessionRecord) -> bool {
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
