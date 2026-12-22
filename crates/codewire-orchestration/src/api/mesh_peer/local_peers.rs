//! Control-plane registration, task polling, and peer operation dispatch for
//! Mesh-attached Local VMs and Trusted Local Hosts (`MeshPeerService`, #7478).

pub mod hub;

use std::sync::Arc;
use std::time::{Duration, Instant};

use codewire_proto::codewire::v1 as proto;
use codewire_server_core::auth::AuthUser;
use codewire_server_core::connect::{AuthenticatedCaller, sandbox_permission_denied};
use codewire_server_core::sandbox_api_token::{SandboxCapabilities, SandboxCapability};
use codewire_server_core::{AppError, AppResult};
use tokio::sync::Notify;
use uuid::Uuid;

pub use hub::{LOCAL_PEER_OFFLINE_AFTER, LocalMeshPeerHub, LocalPeerSnapshot};

use self::hub::LocalTargetMessage;
use super::mailbox::{
    notify_mesh_event, notify_mesh_live, report_status_to_proto, target_offline_error,
};
use super::settlement::{OrchestrationMeshReplyNotifier, ParsedManagedMessageRecord};
use super::{
    DEFAULT_EXEC_TIMEOUT_SECONDS, MAX_EXEC_TIMEOUT_SECONDS, MAX_WAIT_UP_TO_SECONDS,
    ManagedRecordState, access_rank, effective_access, format_mesh_framed_text, is_terminal_state,
    require_active_sandbox_mesh_attachment, require_agent_mesh_enabled, sandbox_as_creator_user,
    to_access_proto,
};
use crate::api::ApiState;
use crate::api::environments::require_org_member;
use crate::workspace_binding::{MeshReplyNotifier as _, MeshReplyTarget};

const MANAGED_WATCH_FAST_POLL: Duration = Duration::from_millis(500);
const MANAGED_WATCH_STEADY_POLL: Duration = Duration::from_secs(2);
const MANAGED_WATCH_FAST_TICKS: u32 = 20;
const MANAGED_WATCH_MAX_DURATION: Duration = Duration::from_secs(30 * 60);
const LOCAL_MESSAGE_TASK_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone, Debug)]
pub(super) struct ResolvedPeerCaller {
    pub(super) peer_id: String,
    pub(super) is_local: bool,
    pub(super) org_id: String,
    pub(super) network_id: String,
    pub(super) node_name: String,
    pub(super) network_policy: String,
    pub(super) caller_user: AuthUser,
    pub(super) capabilities: SandboxCapabilities,
}

fn valid_node_name(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 63
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn optional_access_from_proto(
    value: buffa::EnumValue<proto::MeshNetworkAccess>,
) -> AppResult<Option<String>> {
    match value.as_known() {
        Some(proto::MeshNetworkAccess::Unspecified) => Ok(None),
        Some(proto::MeshNetworkAccess::Ports) => Ok(Some("ports".to_owned())),
        Some(proto::MeshNetworkAccess::Managed) => Ok(Some("managed".to_owned())),
        Some(proto::MeshNetworkAccess::Commands) => Ok(Some("commands".to_owned())),
        None => Err(AppError::BadRequest("invalid network_access".into())),
    }
}

pub(super) async fn load_network_policy(
    pool: &sqlx::PgPool,
    org_id: &str,
    network_id: &str,
) -> AppResult<String> {
    let access: Option<String> = sqlx::query_scalar(
        "SELECT peer_access FROM mesh_network_policies WHERE org_id = $1 AND network_id = $2",
    )
    .bind(org_id)
    .bind(network_id)
    .fetch_optional(pool)
    .await?;
    Ok(access.unwrap_or_else(|| "managed".to_owned()))
}

pub async fn heartbeat_local_mesh_peer(
    state: &ApiState,
    user: &AuthUser,
    request: &proto::HeartbeatLocalMeshPeerRequest,
) -> AppResult<proto::HeartbeatLocalMeshPeerResponse> {
    let org_id = request.org_id.trim();
    if org_id.is_empty() || !crate::environment_mesh::valid_network_id(&request.network_id) {
        return Err(AppError::BadRequest(
            "org_id and valid network_id are required".into(),
        ));
    }
    let peer_id = Uuid::parse_str(request.peer_id.trim())
        .map_err(|_| AppError::BadRequest("peer_id must be a canonical UUID".into()))?
        .hyphenated()
        .to_string();
    let session_id = Uuid::parse_str(request.session_id.trim())
        .map_err(|_| AppError::BadRequest("session_id must be a canonical UUID".into()))?
        .hyphenated()
        .to_string();
    let node_name = request.node_name.trim();
    if !valid_node_name(node_name) {
        return Err(AppError::BadRequest("invalid node_name".into()));
    }
    let placement = match request.placement.as_known() {
        Some(p @ (proto::MeshPeerPlacement::LocalVm | proto::MeshPeerPlacement::Host)) => p,
        _ => {
            return Err(AppError::BadRequest(
                "placement must be LOCAL_VM or HOST".into(),
            ));
        }
    };
    if request.generation == 0 {
        return Err(AppError::BadRequest("generation must be >= 1".into()));
    }
    let network_access = optional_access_from_proto(request.network_access)?;
    if placement == proto::MeshPeerPlacement::Host
        && network_access.is_none()
        && !request.disconnect
    {
        return Err(AppError::BadRequest(
            "trusted host peers must declare an explicit network_access".into(),
        ));
    }

    require_org_member(&state.pool, user, org_id).await?;

    if !request.disconnect {
        let taken_by_env: bool = sqlx::query_scalar(
            r#"SELECT EXISTS(
                   SELECT 1
                     FROM environment_mesh_attachments ma
                     JOIN environments e ON e.id = ma.environment_id
                    WHERE ma.org_id = $1
                      AND ma.network_id = $2
                      AND ma.node_name = $3
                      AND ma.status <> 'failed'
                      AND ma.status <> 'revoked'
                      AND e.destroyed_at IS NULL
                      AND e.deletion_requested_at IS NULL
               )"#,
        )
        .bind(org_id)
        .bind(&request.network_id)
        .bind(node_name)
        .fetch_one(&state.pool)
        .await?;
        if taken_by_env {
            return Err(AppError::Conflict(
                format!(
                    "node name '{}' is already used by an environment in Mesh network '{}'",
                    node_name, request.network_id
                )
                .into(),
            ));
        }
    }

    let network_policy = load_network_policy(&state.pool, org_id, &request.network_id).await?;
    let eff = effective_access(&network_policy, network_access.as_deref());
    let caps = SandboxCapabilities::for_mesh_network_policy(state.agent_mesh_enabled, Some(eff));

    state.local_mesh_peers.upsert_heartbeat(
        LocalPeerSnapshot {
            peer_id,
            org_id: org_id.to_owned(),
            network_id: request.network_id.clone(),
            node_name: node_name.to_owned(),
            placement,
            owner_user_id: user.user_id.clone(),
            network_access,
            session_id,
            generation: request.generation,
            sessions: request.sessions.clone(),
            online: !request.disconnect,
        },
        request.disconnect,
    )?;

    Ok(proto::HeartbeatLocalMeshPeerResponse {
        network_access: to_access_proto(&network_policy).into(),
        effective_access: to_access_proto(eff).into(),
        capabilities: caps.names().into_iter().map(str::to_owned).collect(),
        ..Default::default()
    })
}

pub async fn poll_local_mesh_peer_task(
    state: &ApiState,
    user: &AuthUser,
    request: &proto::PollLocalMeshPeerTaskRequest,
) -> AppResult<proto::PollLocalMeshPeerTaskResponse> {
    let org_id = request.org_id.trim();
    if org_id.is_empty() {
        return Err(AppError::BadRequest("org_id is required".into()));
    }
    let peer_id = Uuid::parse_str(request.peer_id.trim())
        .map_err(|_| AppError::BadRequest("peer_id must be a canonical UUID".into()))?
        .hyphenated()
        .to_string();
    let session_id = Uuid::parse_str(request.session_id.trim())
        .map_err(|_| AppError::BadRequest("session_id must be a canonical UUID".into()))?
        .hyphenated()
        .to_string();
    require_org_member(&state.pool, user, org_id).await?;

    let wait_secs = request.wait_up_to_seconds.min(MAX_WAIT_UP_TO_SECONDS);
    let task = state
        .local_mesh_peers
        .poll_task(
            org_id,
            &user.user_id,
            &peer_id,
            &session_id,
            Duration::from_secs(u64::from(wait_secs)),
        )
        .await?;
    Ok(proto::PollLocalMeshPeerTaskResponse {
        task: task.into(),
        ..Default::default()
    })
}

pub async fn complete_local_mesh_peer_task(
    state: &ApiState,
    user: &AuthUser,
    request: &proto::CompleteLocalMeshPeerTaskRequest,
) -> AppResult<proto::CompleteLocalMeshPeerTaskResponse> {
    let org_id = request.org_id.trim();
    if org_id.is_empty() || request.task_id.trim().is_empty() {
        return Err(AppError::BadRequest(
            "org_id and task_id are required".into(),
        ));
    }
    let peer_id = Uuid::parse_str(request.peer_id.trim())
        .map_err(|_| AppError::BadRequest("peer_id must be a canonical UUID".into()))?
        .hyphenated()
        .to_string();
    let session_id = Uuid::parse_str(request.session_id.trim())
        .map_err(|_| AppError::BadRequest("session_id must be a canonical UUID".into()))?
        .hyphenated()
        .to_string();
    require_org_member(&state.pool, user, org_id).await?;

    state.local_mesh_peers.complete_task(
        org_id,
        &user.user_id,
        &peer_id,
        &session_id,
        request.clone(),
    )?;
    Ok(proto::CompleteLocalMeshPeerTaskResponse::default())
}

pub(super) async fn resolve_peer_caller(
    state: &ApiState,
    caller: AuthenticatedCaller<'_>,
    requested_org_id: &str,
    requested_network_id: Option<&str>,
    from_local_peer_id: &str,
    non_peer_user_error: &'static str,
) -> AppResult<ResolvedPeerCaller> {
    let local_id = from_local_peer_id.trim();
    match caller {
        AuthenticatedCaller::Sandbox(sandbox) => {
            if !local_id.is_empty() && local_id != sandbox.environment_id {
                return Err(sandbox_permission_denied(
                    "a sandbox token cannot impersonate another Mesh peer",
                ));
            }
            require_agent_mesh_enabled(state)?;
            let attachment = require_active_sandbox_mesh_attachment(
                &state.pool,
                sandbox,
                requested_org_id,
                requested_network_id,
            )
            .await?;
            Ok(ResolvedPeerCaller {
                peer_id: sandbox.environment_id.clone(),
                is_local: false,
                org_id: sandbox.org_id.clone(),
                network_id: attachment.network_id,
                node_name: attachment.node_name,
                network_policy: attachment.network_policy,
                caller_user: sandbox_as_creator_user(sandbox),
                capabilities: sandbox.capabilities,
            })
        }
        AuthenticatedCaller::User(user) => {
            if local_id.is_empty() {
                return Err(AppError::BadRequest(non_peer_user_error.into()));
            }
            require_agent_mesh_enabled(state)?;
            let peer_uuid = Uuid::parse_str(local_id)
                .map_err(|_| {
                    AppError::BadRequest("from_local_peer_id must be a canonical UUID".into())
                })?
                .hyphenated()
                .to_string();
            let snap = state.local_mesh_peers.verify_caller(
                &user.user_id,
                requested_org_id.trim(),
                &peer_uuid,
            )?;
            require_org_member(&state.pool, user, &snap.org_id).await?;
            if let Some(req_net) = requested_network_id
                && !req_net.trim().is_empty()
                && req_net.trim() != snap.network_id
            {
                return Err(sandbox_permission_denied(
                    "a Mesh peer can only access its own attached Mesh network",
                ));
            }
            let network_policy =
                load_network_policy(&state.pool, &snap.org_id, &snap.network_id).await?;
            let eff = effective_access(&network_policy, snap.network_access.as_deref());
            let capabilities =
                SandboxCapabilities::for_mesh_network_policy(state.agent_mesh_enabled, Some(eff));
            Ok(ResolvedPeerCaller {
                peer_id: snap.peer_id,
                is_local: true,
                org_id: snap.org_id,
                network_id: snap.network_id,
                node_name: snap.node_name,
                network_policy,
                caller_user: user.clone(),
                capabilities,
            })
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn dispatch_to_local_peer(
    state: &ApiState,
    caller: &ResolvedPeerCaller,
    target: &LocalPeerSnapshot,
    request: &proto::SendMeshMessageRequest,
    request_id_str: &str,
    fingerprint_sha256: &str,
    report_status: &str,
    hop_count: i32,
) -> AppResult<proto::SendMeshMessageResponse> {
    if !target.online {
        if request.report {
            return Err(target_offline_error(format!(
                "target peer '{}' is offline",
                target.node_name
            )));
        }
        return Err(AppError::Precondition(
            format!("target peer '{}' is offline", target.node_name).into(),
        ));
    }
    let eff = effective_access(&caller.network_policy, target.network_access.as_deref());
    if request.allow_terminal {
        if !caller.capabilities.allows(SandboxCapability::MeshCommand) || eff != "commands" {
            return Err(sandbox_permission_denied(
                "sending to a terminal session requires commands access on the Mesh network and target peer",
            ));
        }
    } else if access_rank(eff) < access_rank("managed") {
        return Err(sandbox_permission_denied(
            "target peer is restricted to ports-only access",
        ));
    }

    let message_id_str = Uuid::new_v4().hyphenated().to_string();
    let from_session_id = request
        .notify_sender_session
        .as_deref()
        .map(str::trim)
        .unwrap_or("");
    let framed_text = format_mesh_framed_text(
        &message_id_str,
        &caller.node_name,
        from_session_id,
        &request.text,
    );

    let seq = state.local_mesh_peers.alloc_seq();
    let (to_session_id, to_session_name, to_driver_id, delivery, initial_state) = if request.report
    {
        let out = state
            .local_mesh_peers
            .dispatch_task(
                &target.peer_id,
                proto::local_mesh_peer_task::Kind::DeliverMailbox(Box::new(
                    proto::LocalMeshDeliverMailboxTask {
                        message_id: message_id_str.clone(),
                        seq,
                        from_peer_name: caller.node_name.clone(),
                        from_session_id: from_session_id.to_owned(),
                        status: report_status_to_proto(report_status).into(),
                        text: request.text.clone(),
                        metadata: request.metadata.clone(),
                        ..Default::default()
                    },
                )),
                LOCAL_MESSAGE_TASK_TIMEOUT,
            )
            .await
            .map_err(|err| match err {
                AppError::Precondition(msg) | AppError::Upstream(msg) => target_offline_error(msg),
                other => other,
            })?;
        let Some(proto::complete_local_mesh_peer_task_request::Output::DeliverMailbox(res)) = out
        else {
            return Err(AppError::Upstream(
                "local peer returned invalid mailbox delivery result".into(),
            ));
        };
        if !res.delivered {
            return Err(AppError::Upstream(
                "local peer refused passive mailbox delivery".into(),
            ));
        }
        (
            String::new(),
            String::new(),
            String::new(),
            "mailbox",
            "completed",
        )
    } else if request.allow_terminal {
        let out = state
            .local_mesh_peers
            .dispatch_task(
                &target.peer_id,
                proto::local_mesh_peer_task::Kind::SendTerminal(Box::new(
                    proto::LocalMeshSendTerminalTask {
                        target_session: request.target_session.trim().to_owned(),
                        framed_text,
                        ..Default::default()
                    },
                )),
                LOCAL_MESSAGE_TASK_TIMEOUT,
            )
            .await?;
        let Some(proto::complete_local_mesh_peer_task_request::Output::SendTerminal(res)) = out
        else {
            return Err(AppError::Upstream(
                "local peer returned invalid terminal delivery result".into(),
            ));
        };
        (
            res.session_id,
            res.session_name,
            String::new(),
            "terminal",
            "completed",
        )
    } else {
        let out = state
            .local_mesh_peers
            .dispatch_task(
                &target.peer_id,
                proto::local_mesh_peer_task::Kind::DeliverManaged(Box::new(
                    proto::LocalMeshDeliverManagedTask {
                        message_id: message_id_str.clone(),
                        target_session: request.target_session.trim().to_owned(),
                        framed_text,
                        ..Default::default()
                    },
                )),
                LOCAL_MESSAGE_TASK_TIMEOUT,
            )
            .await?;
        let Some(proto::complete_local_mesh_peer_task_request::Output::DeliverManaged(res)) = out
        else {
            return Err(AppError::Upstream(
                "local peer returned invalid managed delivery result".into(),
            ));
        };
        (
            res.session_id,
            res.session_name,
            res.driver_id,
            "managed",
            "accepted",
        )
    };

    let now = time::OffsetDateTime::now_utc();
    let settled_at = is_terminal_state(initial_state).then_some(now);
    let record = LocalTargetMessage {
        message_id: message_id_str.clone(),
        request_id: request_id_str.to_owned(),
        org_id: caller.org_id.clone(),
        network_id: caller.network_id.clone(),
        from_peer_id: caller.peer_id.clone(),
        from_peer_name: caller.node_name.clone(),
        from_user_id: caller.caller_user.user_id.clone(),
        from_session_id: from_session_id.to_owned(),
        from_is_local: caller.is_local,
        to_peer_id: target.peer_id.clone(),
        to_peer_name: target.node_name.clone(),
        to_session_id,
        to_session_name,
        to_driver_id,
        notify_sender_session: from_session_id.to_owned(),
        delivery: delivery.to_owned(),
        state: initial_state.to_owned(),
        report_status: report_status.to_owned(),
        seq,
        fingerprint_sha256: fingerprint_sha256.to_owned(),
        hop_count,
        reply_delivered: is_terminal_state(initial_state),
        created_at: now,
        settled_at,
        wake: Arc::new(Notify::new()),
    };
    let mut proto_msg = record.to_proto(String::new(), String::new());
    if request.report {
        proto_msg.metadata = request.metadata.clone();
    }
    state.local_mesh_peers.insert_local_message(record);

    if delivery == "managed" {
        spawn_local_target_settlement_watcher(state.clone(), message_id_str);
    } else if delivery == "mailbox" {
        state.local_mesh_peers.notify_inbox(&target.peer_id);
        notify_mesh_event(&state.pool, &target.peer_id).await;
    }
    notify_mesh_live(&state.pool, &caller.org_id).await;

    Ok(proto::SendMeshMessageResponse {
        message: Some(proto_msg).into(),
        ..Default::default()
    })
}

async fn read_local_managed_record(
    state: &ApiState,
    msg: &LocalTargetMessage,
) -> Option<ParsedManagedMessageRecord> {
    let out = state
        .local_mesh_peers
        .dispatch_task(
            &msg.to_peer_id,
            proto::local_mesh_peer_task::Kind::ReadManagedRecord(Box::new(
                proto::LocalMeshReadManagedRecordTask {
                    message_id: msg.message_id.clone(),
                    session_id: msg.to_session_id.clone(),
                    driver_id: msg.to_driver_id.clone(),
                    ..Default::default()
                },
            )),
            Duration::from_secs(10),
        )
        .await
        .ok()?;
    let Some(proto::complete_local_mesh_peer_task_request::Output::ReadManagedRecord(res)) = out
    else {
        return None;
    };
    if !res.found {
        return None;
    }
    let parsed_state = match res.state.as_known() {
        Some(proto::MeshMessageState::Accepted) => Some(ManagedRecordState::Accepted),
        Some(proto::MeshMessageState::Running) => Some(ManagedRecordState::Running),
        Some(proto::MeshMessageState::Completed) => Some(ManagedRecordState::Completed),
        Some(proto::MeshMessageState::Error) => Some(ManagedRecordState::Error),
        Some(proto::MeshMessageState::Interrupted) => Some(ManagedRecordState::Interrupted),
        Some(proto::MeshMessageState::Unknown) => Some(ManagedRecordState::Unknown),
        _ => None,
    };
    Some(ParsedManagedMessageRecord {
        state: parsed_state,
        reply_text: res.reply_text,
        error_reason: res.error_reason,
    })
}

async fn reconcile_local_target_message(
    state: &ApiState,
    msg: &mut LocalTargetMessage,
) -> (String, String) {
    let Some(parsed) = read_local_managed_record(state, msg).await else {
        return (String::new(), String::new());
    };
    if !is_terminal_state(&msg.state) {
        match parsed.state {
            Some(ManagedRecordState::Running) if msg.state == "accepted" => {
                state
                    .local_mesh_peers
                    .mark_local_message_running(&msg.message_id);
                msg.state = "running".to_owned();
            }
            Some(terminal) if terminal.is_terminal() => {
                settle_and_notify_local_target(
                    state,
                    &msg.message_id,
                    terminal,
                    &parsed.reply_text,
                    &parsed.error_reason,
                )
                .await;
                if let Some(updated) = state.local_mesh_peers.get_local_message(&msg.message_id) {
                    *msg = updated;
                }
            }
            _ => {}
        }
    }
    (parsed.reply_text, parsed.error_reason)
}

async fn settle_and_notify_local_target(
    state: &ApiState,
    message_id: &str,
    terminal: ManagedRecordState,
    reply_text: &str,
    error_reason: &str,
) {
    let Some((target, from_is_local)) = state
        .local_mesh_peers
        .settle_local_message(message_id, terminal)
    else {
        return;
    };
    if target.already_delivered || target.notify_sender_session.is_none() {
        return;
    }
    if from_is_local {
        notify_local_sender(
            state,
            &target.from_peer_id,
            &target,
            terminal.as_db_str(),
            reply_text,
            error_reason,
        )
        .await;
    } else {
        let notifier = OrchestrationMeshReplyNotifier::new(state.clone());
        let _ = tokio::time::timeout(
            Duration::from_secs(10),
            notifier.notify_sender(&target, terminal.as_db_str(), reply_text, error_reason),
        )
        .await;
    }
}

pub(super) async fn notify_local_sender(
    state: &ApiState,
    from_local_peer_id: &str,
    target: &MeshReplyTarget,
    terminal_state: &str,
    reply_text: &str,
    error_reason: &str,
) {
    let Some(session_id) = target.notify_sender_session.as_deref() else {
        return;
    };
    let framed =
        super::format_mesh_reply_notification(target, terminal_state, reply_text, error_reason);
    let _ = state
        .local_mesh_peers
        .dispatch_task(
            from_local_peer_id,
            proto::local_mesh_peer_task::Kind::DeliverReply(Box::new(
                proto::LocalMeshDeliverReplyTask {
                    session_id: session_id.to_owned(),
                    framed_notification: framed,
                    ..Default::default()
                },
            )),
            Duration::from_secs(10),
        )
        .await;
}

pub(super) async fn read_local_peer_mailbox(
    state: &ApiState,
    peer_id: &str,
    limit: u32,
    status_filter: proto::MeshReportStatus,
    from_peer_filter: &str,
) -> AppResult<Vec<proto::MeshInboxEntry>> {
    let out = state
        .local_mesh_peers
        .dispatch_task(
            peer_id,
            proto::local_mesh_peer_task::Kind::ReadMailbox(Box::new(
                proto::LocalMeshReadMailboxTask {
                    limit,
                    status_filter: status_filter.into(),
                    from_peer_filter: from_peer_filter.to_owned(),
                    ..Default::default()
                },
            )),
            Duration::from_secs(10),
        )
        .await?;
    let Some(proto::complete_local_mesh_peer_task_request::Output::ReadMailbox(res)) = out else {
        return Err(AppError::Upstream(
            "local peer returned invalid mailbox read result".into(),
        ));
    };
    Ok(res.entries)
}

fn spawn_local_target_settlement_watcher(state: ApiState, message_id: String) {
    drop(tokio::spawn(async move {
        let deadline = Instant::now() + MANAGED_WATCH_MAX_DURATION;
        let mut ticks: u32 = 0;
        while Instant::now() < deadline {
            let delay = if ticks < MANAGED_WATCH_FAST_TICKS {
                MANAGED_WATCH_FAST_POLL
            } else {
                MANAGED_WATCH_STEADY_POLL
            };
            ticks = ticks.saturating_add(1);
            tokio::time::sleep(delay).await;

            let Some(mut msg) = state.local_mesh_peers.get_local_message(&message_id) else {
                break;
            };
            if is_terminal_state(&msg.state) {
                break;
            }
            let _ = reconcile_local_target_message(&state, &mut msg).await;
            if is_terminal_state(&msg.state) {
                break;
            }
            if !state.local_mesh_peers.is_peer_online(&msg.to_peer_id) {
                settle_and_notify_local_target(
                    &state,
                    &message_id,
                    ManagedRecordState::Unknown,
                    "",
                    "target local peer disconnected before managed turn settled",
                )
                .await;
                break;
            }
        }
    }));
}

pub(super) async fn get_local_target_message(
    state: &ApiState,
    caller: AuthenticatedCaller<'_>,
    request: &proto::GetMeshMessageRequest,
    mut msg: LocalTargetMessage,
) -> AppResult<proto::GetMeshMessageResponse> {
    match caller {
        AuthenticatedCaller::Sandbox(sandbox) => {
            require_agent_mesh_enabled(state)?;
            if !request.org_id.is_empty() && request.org_id != sandbox.org_id {
                return Err(sandbox_permission_denied(
                    "a sandbox token cannot read messages from another organization",
                ));
            }
            if msg.org_id != sandbox.org_id || msg.from_peer_id != sandbox.environment_id {
                return Err(sandbox_permission_denied(
                    "a sandbox token can only read messages it sent",
                ));
            }
        }
        AuthenticatedCaller::User(user) => {
            if !request.org_id.is_empty() && request.org_id != msg.org_id {
                return Err(AppError::NotFound("Mesh message not found".into()));
            }
            let local_id = request.from_local_peer_id.trim();
            if !local_id.is_empty() {
                require_agent_mesh_enabled(state)?;
                let snap =
                    state
                        .local_mesh_peers
                        .verify_caller(&user.user_id, &msg.org_id, local_id)?;
                if msg.from_peer_id != snap.peer_id {
                    return Err(sandbox_permission_denied(
                        "a Mesh peer can only read messages it sent",
                    ));
                }
            } else if msg.from_user_id != user.user_id {
                return Err(AppError::NotFound("Mesh message not found".into()));
            }
            require_org_member(&state.pool, user, &msg.org_id).await?;
        }
    }

    let mut latest = if msg.delivery == "managed" {
        reconcile_local_target_message(state, &mut msg).await
    } else {
        (String::new(), String::new())
    };

    let wait_secs = request.wait_up_to_seconds.min(MAX_WAIT_UP_TO_SECONDS);
    if !is_terminal_state(&msg.state) && wait_secs > 0 {
        let deadline = Instant::now() + Duration::from_secs(u64::from(wait_secs));
        while Instant::now() < deadline {
            if let Some(updated) = state.local_mesh_peers.get_local_message(&msg.message_id) {
                msg = updated;
            }
            if !is_terminal_state(&msg.state) && msg.delivery == "managed" {
                latest = reconcile_local_target_message(state, &mut msg).await;
            }
            if is_terminal_state(&msg.state) {
                break;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            let step = remaining.min(Duration::from_secs(1));
            let _ = tokio::time::timeout(step, msg.wake.notified()).await;
        }
        if msg.delivery == "managed"
            && latest.0.is_empty()
            && latest.1.is_empty()
            && is_terminal_state(&msg.state)
        {
            latest = reconcile_local_target_message(state, &mut msg).await;
        }
    }

    Ok(proto::GetMeshMessageResponse {
        message: Some(msg.to_proto(latest.0, latest.1)).into(),
        ..Default::default()
    })
}

pub(super) async fn exec_on_local_peer(
    state: &ApiState,
    caller: &ResolvedPeerCaller,
    target: &LocalPeerSnapshot,
    request: &proto::ExecMeshPeerCommandRequest,
) -> AppResult<proto::ExecMeshPeerCommandResponse> {
    if !target.online {
        return Err(AppError::Precondition(
            format!("target peer '{}' is offline", target.node_name).into(),
        ));
    }
    let eff = effective_access(&caller.network_policy, target.network_access.as_deref());
    if eff != "commands" {
        return Err(sandbox_permission_denied(
            "running commands on this peer requires commands access on the Mesh network and target peer",
        ));
    }
    let timeout_secs = if request.timeout_seconds == 0 {
        DEFAULT_EXEC_TIMEOUT_SECONDS
    } else {
        request.timeout_seconds.min(MAX_EXEC_TIMEOUT_SECONDS)
    };
    let out = state
        .local_mesh_peers
        .dispatch_task(
            &target.peer_id,
            proto::local_mesh_peer_task::Kind::ExecCommand(Box::new(
                proto::LocalMeshExecCommandTask {
                    command: request.command.clone(),
                    working_dir: request.working_dir.clone(),
                    timeout_seconds: timeout_secs,
                    ..Default::default()
                },
            )),
            Duration::from_secs(u64::from(timeout_secs).saturating_add(10)),
        )
        .await?;
    let Some(proto::complete_local_mesh_peer_task_request::Output::ExecCommand(res)) = out else {
        return Err(AppError::Upstream(
            "local peer returned invalid exec command response".into(),
        ));
    };
    Ok(*res)
}

pub(super) async fn launch_on_local_peer(
    state: &ApiState,
    caller: &ResolvedPeerCaller,
    target: &LocalPeerSnapshot,
    request: &proto::LaunchMeshPeerSessionRequest,
) -> AppResult<proto::LaunchMeshPeerSessionResponse> {
    if !target.online {
        return Err(AppError::Precondition(
            format!("target peer '{}' is offline", target.node_name).into(),
        ));
    }
    let eff = effective_access(&caller.network_policy, target.network_access.as_deref());
    if eff != "commands" {
        return Err(sandbox_permission_denied(
            "launching sessions on this peer requires commands access on the Mesh network and target peer",
        ));
    }
    let out = state
        .local_mesh_peers
        .dispatch_task(
            &target.peer_id,
            proto::local_mesh_peer_task::Kind::LaunchSession(Box::new(
                proto::LocalMeshLaunchSessionTask {
                    name: request.name.clone(),
                    command: request.command.clone(),
                    working_dir: request.working_dir.clone(),
                    pty: request.pty,
                    ..Default::default()
                },
            )),
            LOCAL_MESSAGE_TASK_TIMEOUT,
        )
        .await?;
    let Some(proto::complete_local_mesh_peer_task_request::Output::LaunchSession(res)) = out else {
        return Err(AppError::Upstream(
            "local peer returned invalid launch session response".into(),
        ));
    };
    Ok(*res)
}
