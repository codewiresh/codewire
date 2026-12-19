//! Durable Mesh peer messaging and single-message status reads
//! (`MeshPeerService`, #7478).

use std::time::{Duration, Instant};

use axum::http::StatusCode;
use codewire_daemon_proto::daemon::v1 as daemon_v1;
use codewire_proto::codewire::v1 as proto;
use codewire_server_core::auth::AuthUser;
use codewire_server_core::connect::{AuthenticatedCaller, sandbox_permission_denied};
use codewire_server_core::sandbox_api_token::{SandboxCapabilities, SandboxCapability};
use codewire_server_core::{AppError, AppResult};
use sqlx::postgres::PgListener;
use uuid::Uuid;

use super::host_managed::{
    list_running_host_managed_sessions, queue_and_deliver_host_managed_message,
    select_host_managed_session,
};
use super::local_peers::{
    ResolvedPeerCaller, dispatch_to_local_peer, get_local_target_message, load_network_policy,
    resolve_peer_caller,
};
use super::mailbox::{
    append_cloud_mailbox, fingerprint_send_request, notify_mesh_event, notify_mesh_live,
    report_status_to_proto, target_offline_error, validate_report_and_metadata,
};
use super::peers::{is_daemon_session_running, is_managed_driver_command};
use super::settlement::{reconcile_managed_mesh_message, spawn_managed_settlement_watcher};
use super::{
    MAX_IN_FLIGHT_PER_PAIR, MAX_MESH_HOP_COUNT, MAX_MESH_MESSAGE_BYTES, MAX_WAIT_UP_TO_SECONDS,
    PeerTargetRow, access_rank, effective_access, format_mesh_framed_text, is_terminal_state,
    managed_driver_id, require_agent_mesh_enabled, resolve_authorized_peer,
    sandbox_as_creator_user, select_managed_session, timestamp_from_dt, to_message_state_proto,
};
use crate::api::environment_daemon::{
    list_environment_daemon_sessions_core, send_environment_daemon_session_input_core,
};
use crate::api::environments::{require_environment_access, require_org_member};
use crate::api::{ApiState, platform_agents};

#[derive(sqlx::FromRow)]
pub(super) struct MeshMessageRow {
    pub(super) message_id: String,
    pub(super) request_id: String,
    pub(super) org_id: String,
    pub(super) from_peer_id: Option<String>,
    pub(super) from_peer_name: String,
    pub(super) from_user_id: String,
    pub(super) from_session_id: String,
    pub(super) to_peer_id: String,
    pub(super) to_peer_name: String,
    pub(super) to_session_id: String,
    pub(super) to_session_name: String,
    pub(super) to_driver_id: String,
    pub(super) to_peer_is_host: bool,
    pub(super) delivery: String,
    pub(super) state: String,
    pub(super) report_status: String,
    pub(super) seq: i64,
    pub(super) fingerprint_sha256: String,
    pub(super) hop_count: i32,
    pub(super) notify_sender_session: String,
    pub(super) created_at: chrono::DateTime<chrono::Utc>,
    pub(super) settled_at: Option<chrono::DateTime<chrono::Utc>>,
    pub(super) reply_delivered_at: Option<chrono::DateTime<chrono::Utc>>,
}

fn row_to_proto_message(
    row: &MeshMessageRow,
    local_sender_override: Option<String>,
    reply_text: String,
    error_reason: String,
) -> proto::MeshPeerMessage {
    proto::MeshPeerMessage {
        message_id: row.message_id.clone(),
        request_id: row.request_id.clone(),
        from_peer_id: row
            .from_peer_id
            .clone()
            .or(local_sender_override)
            .unwrap_or_default(),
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
        status: report_status_to_proto(&row.report_status).into(),
        seq: u64::try_from(row.seq).unwrap_or(0),
        ..Default::default()
    }
}

fn validate_send_ids(
    request: &proto::SendMeshMessageRequest,
) -> AppResult<(String, Option<String>)> {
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
    Ok((request_id_str, reply_to_str))
}

async fn lookup_idempotent_message(
    pool: &sqlx::PgPool,
    org_id: &str,
    from_peer_id: &str,
    request_id_str: &str,
) -> AppResult<Option<MeshMessageRow>> {
    let row = sqlx::query_as(
        r#"SELECT m.message_id,
                  m.request_id,
                  m.org_id,
                  m.from_peer_id,
                  COALESCE(NULLIF(m.from_peer_name, ''), ma_from.node_name, ef.name, m.from_peer_id, '') AS from_peer_name,
                  m.from_user_id,
                  m.from_session_id,
                  m.to_peer_id,
                  COALESCE(NULLIF(m.to_peer_name, ''), ma_to.node_name, et.name, m.to_peer_id) AS to_peer_name,
                  m.to_session_id,
                  m.to_session_name,
                  m.to_driver_id,
                  (et.runtime_backend = 'host') AS to_peer_is_host,
                  m.delivery,
                  m.state,
                  m.report_status,
                  m.seq,
                  m.fingerprint_sha256,
                  m.hop_count,
                  m.notify_sender_session,
                  m.created_at,
                  m.settled_at,
                  m.reply_delivered_at
             FROM mesh_agent_messages m
             LEFT JOIN environments ef ON ef.id = m.from_peer_id
             JOIN environments et ON et.id = m.to_peer_id
             LEFT JOIN environment_mesh_attachments ma_from ON ma_from.environment_id = m.from_peer_id
             LEFT JOIN environment_mesh_attachments ma_to ON ma_to.environment_id = m.to_peer_id
            WHERE m.org_id = $1
              AND m.from_peer_id = $2
              AND m.request_id = $3"#,
    )
    .bind(org_id)
    .bind(from_peer_id)
    .bind(request_id_str)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

async fn enforce_send_bounds(
    state: &ApiState,
    caller: &ResolvedPeerCaller,
    target_peer_id: &str,
    target_is_local: bool,
    reply_to_str: Option<&str>,
) -> AppResult<i32> {
    let sql_recent: i64 = if caller.is_local {
        0
    } else {
        sqlx::query_scalar(
            "SELECT count(*) FROM mesh_agent_messages \
             WHERE from_peer_id = $1 AND created_at > NOW() - INTERVAL '60 seconds'",
        )
        .bind(&caller.peer_id)
        .fetch_one(&state.pool)
        .await?
    };

    let sql_in_flight: i64 = if caller.is_local || target_is_local {
        0
    } else {
        sqlx::query_scalar(
            "SELECT count(*) FROM mesh_agent_messages \
             WHERE from_peer_id = $1 AND to_peer_id = $2 AND state IN ('accepted', 'running')",
        )
        .bind(&caller.peer_id)
        .bind(target_peer_id)
        .fetch_one(&state.pool)
        .await?
    };
    let local_in_flight = state
        .local_mesh_peers
        .local_in_flight_count(&caller.peer_id, target_peer_id);
    if sql_in_flight.saturating_add(local_in_flight) >= MAX_IN_FLIGHT_PER_PAIR {
        return Err(AppError::Coded {
            status: StatusCode::TOO_MANY_REQUESTS,
            code: "in_flight_limit_exceeded",
            detail: "too many in-flight Mesh messages to this peer (max 16)".into(),
        });
    }

    let hop_count = if let Some(parent_id) = reply_to_str {
        let sql_hop: Option<i32> = sqlx::query_scalar(
            "SELECT hop_count FROM mesh_agent_messages \
             WHERE message_id = $1 AND org_id = $2 AND network_id = $3",
        )
        .bind(parent_id)
        .bind(&caller.org_id)
        .bind(&caller.network_id)
        .fetch_optional(&state.pool)
        .await?;
        let parent_hop = sql_hop
            .or_else(|| {
                state.local_mesh_peers.lookup_local_hop(
                    &caller.org_id,
                    &caller.network_id,
                    parent_id,
                )
            })
            .ok_or_else(|| AppError::NotFound("reply_to message not found".into()))?;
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

    state
        .local_mesh_peers
        .record_send_and_check_rate(&caller.peer_id, sql_recent)?;
    Ok(hop_count)
}

struct DispatchContext<'a> {
    caller: &'a ResolvedPeerCaller,
    target: &'a PeerTargetRow,
    request_id_str: &'a str,
    message_id_str: &'a str,
    from_session_id: &'a str,
    target_session: &'a str,
    framed_text: String,
    fingerprint_sha256: &'a str,
    report_status: &'a str,
    reply_to_str: Option<&'a str>,
    hop_count: i32,
}

async fn dispatch_terminal_message(
    state: &ApiState,
    caller_user: &AuthUser,
    ctx: DispatchContext<'_>,
) -> AppResult<(String, String, &'static str, &'static str)> {
    let sessions = list_environment_daemon_sessions_core(
        state,
        caller_user,
        &ctx.caller.org_id,
        &ctx.target.environment_id,
    )
    .await?;
    let running: Vec<_> = sessions
        .into_iter()
        .filter(is_daemon_session_running)
        .collect();
    let chosen = select_terminal_session(&running, ctx.target_session)?;
    let sid = chosen.session_id.clone();
    let sname = chosen.name.clone();
    let sql_from_peer_id = (!ctx.caller.is_local).then_some(ctx.caller.peer_id.as_str());

    insert_mesh_message_row(
        &state.pool,
        InsertMeshMessage {
            message_id: ctx.message_id_str,
            request_id: ctx.request_id_str,
            org_id: &ctx.caller.org_id,
            network_id: &ctx.caller.network_id,
            from_peer_id: sql_from_peer_id,
            from_peer_name: &ctx.caller.node_name,
            from_user_id: &ctx.caller.caller_user.user_id,
            from_session_id: ctx.from_session_id,
            to_peer_id: &ctx.target.environment_id,
            to_peer_name: &ctx.target.node_name,
            to_session_id: &sid,
            to_session_name: &sname,
            to_driver_id: "",
            notify_sender_session: ctx.from_session_id,
            delivery: "terminal",
            state: "completed",
            report_status: ctx.report_status,
            fingerprint_sha256: ctx.fingerprint_sha256,
            reply_to_message_id: ctx.reply_to_str,
            hop_count: ctx.hop_count,
        },
    )
    .await?;
    if ctx.caller.is_local {
        state.local_mesh_peers.record_local_sender_sql_message(
            &ctx.caller.org_id,
            &ctx.caller.peer_id,
            ctx.request_id_str,
            ctx.message_id_str,
        );
    }

    let mut data = ctx.framed_text.into_bytes();
    data.push(b'\n');
    send_environment_daemon_session_input_core(
        state,
        caller_user,
        &ctx.caller.org_id,
        &ctx.target.environment_id,
        daemon_v1::SendSessionInputRequest {
            session_id: sid.clone(),
            data,
        },
    )
    .await?;

    sqlx::query(
        "UPDATE mesh_agent_messages SET state = 'completed', settled_at = NOW() WHERE message_id = $1",
    )
    .bind(ctx.message_id_str)
    .execute(&state.pool)
    .await?;

    Ok((sid, sname, "terminal", "completed"))
}

async fn dispatch_host_managed_message(
    state: &ApiState,
    caller_user: AuthUser,
    ctx: DispatchContext<'_>,
) -> AppResult<(String, String, &'static str, &'static str)> {
    let running = list_running_host_managed_sessions(
        state,
        &caller_user,
        &ctx.caller.org_id,
        &ctx.target.environment_id,
    )
    .await?;
    let chosen = select_host_managed_session(&running, ctx.target_session)?.clone();
    let sid = chosen.session_id.clone();
    let sname = chosen.session_name.clone();
    let sql_from_peer_id = (!ctx.caller.is_local).then_some(ctx.caller.peer_id.as_str());

    insert_mesh_message_row(
        &state.pool,
        InsertMeshMessage {
            message_id: ctx.message_id_str,
            request_id: ctx.request_id_str,
            org_id: &ctx.caller.org_id,
            network_id: &ctx.caller.network_id,
            from_peer_id: sql_from_peer_id,
            from_peer_name: &ctx.caller.node_name,
            from_user_id: &ctx.caller.caller_user.user_id,
            from_session_id: ctx.from_session_id,
            to_peer_id: &ctx.target.environment_id,
            to_peer_name: &ctx.target.node_name,
            to_session_id: &sid,
            to_session_name: &sname,
            to_driver_id: &chosen.driver_id,
            notify_sender_session: ctx.from_session_id,
            delivery: "managed",
            state: "accepted",
            report_status: ctx.report_status,
            fingerprint_sha256: ctx.fingerprint_sha256,
            reply_to_message_id: ctx.reply_to_str,
            hop_count: ctx.hop_count,
        },
    )
    .await?;
    if ctx.caller.is_local {
        state.local_mesh_peers.record_local_sender_sql_message(
            &ctx.caller.org_id,
            &ctx.caller.peer_id,
            ctx.request_id_str,
            ctx.message_id_str,
        );
    }

    if let Err(err) = queue_and_deliver_host_managed_message(
        state,
        &caller_user,
        &ctx.caller.org_id,
        &ctx.target.environment_id,
        &chosen,
        ctx.message_id_str,
        &ctx.framed_text,
    )
    .await
    {
        // Best-effort status update when target daemon mutation fails after metadata insert.
        let _ = sqlx::query(
            "UPDATE mesh_agent_messages SET state = 'error', settled_at = NOW() WHERE message_id = $1",
        )
        .bind(ctx.message_id_str)
        .execute(&state.pool)
        .await;
        return Err(err);
    }

    spawn_managed_settlement_watcher(
        state.clone(),
        caller_user,
        ctx.message_id_str.to_owned(),
        ctx.target.environment_id.clone(),
    );

    Ok((sid, sname, "managed", "accepted"))
}

async fn dispatch_managed_message(
    state: &ApiState,
    caller_user: AuthUser,
    ctx: DispatchContext<'_>,
) -> AppResult<(String, String, &'static str, &'static str)> {
    if ctx.target.host_id.is_some() {
        return dispatch_host_managed_message(state, caller_user, ctx).await;
    }
    let info = platform_agents::info(
        state,
        &caller_user,
        &proto::GetEnvironmentAgentInfoRequest {
            org_id: ctx.caller.org_id.clone(),
            environment_id: ctx.target.environment_id.clone(),
            ..Default::default()
        },
    )
    .await?;
    let scope = info
        .scope
        .into_option()
        .ok_or_else(|| AppError::Precondition("target peer has no active agent runtime".into()))?;
    let listed = platform_agents::list(
        state,
        &caller_user,
        &proto::ListEnvironmentAgentsRequest {
            org_id: ctx.caller.org_id.clone(),
            environment_id: ctx.target.environment_id.clone(),
            expected_scope: Some(scope.clone()).into(),
            ..Default::default()
        },
    )
    .await?;
    let chosen = select_managed_session(&listed.sessions, ctx.target_session)?;
    let sid = chosen.session_id.clone();
    let sname = chosen.name.clone();
    let driver_id = managed_driver_id(&sid);
    let launch_generation = chosen.launch_generation;
    let sql_from_peer_id = (!ctx.caller.is_local).then_some(ctx.caller.peer_id.as_str());

    insert_mesh_message_row(
        &state.pool,
        InsertMeshMessage {
            message_id: ctx.message_id_str,
            request_id: ctx.request_id_str,
            org_id: &ctx.caller.org_id,
            network_id: &ctx.caller.network_id,
            from_peer_id: sql_from_peer_id,
            from_peer_name: &ctx.caller.node_name,
            from_user_id: &ctx.caller.caller_user.user_id,
            from_session_id: ctx.from_session_id,
            to_peer_id: &ctx.target.environment_id,
            to_peer_name: &ctx.target.node_name,
            to_session_id: &sid,
            to_session_name: &sname,
            to_driver_id: &driver_id,
            notify_sender_session: ctx.from_session_id,
            delivery: "managed",
            state: "accepted",
            report_status: ctx.report_status,
            fingerprint_sha256: ctx.fingerprint_sha256,
            reply_to_message_id: ctx.reply_to_str,
            hop_count: ctx.hop_count,
        },
    )
    .await?;
    if ctx.caller.is_local {
        state.local_mesh_peers.record_local_sender_sql_message(
            &ctx.caller.org_id,
            &ctx.caller.peer_id,
            ctx.request_id_str,
            ctx.message_id_str,
        );
    }

    let control_req = proto::MutateEnvironmentAgentRequest {
        org_id: ctx.caller.org_id.clone(),
        environment_id: ctx.target.environment_id.clone(),
        request_id: ctx.message_id_str.to_owned(),
        expected_scope: Some(scope).into(),
        operation: Some(proto::mutate_environment_agent_request::Operation::Control(
            Box::new(proto::EnvironmentAgentControl {
                action: proto::EnvironmentAgentAction::Message.into(),
                session_id: sid.clone(),
                driver_id,
                expected_launch_generation: launch_generation,
                text: ctx.framed_text,
                ..Default::default()
            }),
        )),
        ..Default::default()
    };
    if let Err(err) = platform_agents::mutate(state.clone(), caller_user.clone(), control_req).await
    {
        // Best-effort status update when target daemon mutation fails after metadata insert.
        let _ = sqlx::query(
            "UPDATE mesh_agent_messages SET state = 'error', settled_at = NOW() WHERE message_id = $1",
        )
        .bind(ctx.message_id_str)
        .execute(&state.pool)
        .await;
        return Err(err);
    }

    spawn_managed_settlement_watcher(
        state.clone(),
        caller_user,
        ctx.message_id_str.to_owned(),
        ctx.target.environment_id.clone(),
    );

    Ok((sid, sname, "managed", "accepted"))
}

pub async fn send_mesh_message(
    state: &ApiState,
    caller: AuthenticatedCaller<'_>,
    request: &proto::SendMeshMessageRequest,
) -> AppResult<proto::SendMeshMessageResponse> {
    let resolved = match caller {
        AuthenticatedCaller::User(user)
            if request.from_local_peer_id.trim().is_empty()
                && !request.network_id.trim().is_empty() =>
        {
            require_agent_mesh_enabled(state)?;
            let org_id = request.org_id.trim();
            let network_id = request.network_id.trim();
            if org_id.is_empty() || !crate::environment_mesh::valid_network_id(network_id) {
                return Err(AppError::BadRequest(
                    "org_id and valid network_id are required".into(),
                ));
            }
            require_org_member(&state.pool, user, org_id).await?;
            let network_policy = load_network_policy(&state.pool, org_id, network_id).await?;
            let capabilities = SandboxCapabilities::for_mesh_network_policy(
                state.agent_mesh_enabled,
                Some(network_policy.as_str()),
            );
            let node_name: String = sqlx::query_scalar(
                "SELECT COALESCE(NULLIF(BTRIM(name), ''), NULLIF(split_part(email, '@', 1), ''), 'console') \
                 FROM users WHERE id = $1",
            )
            .bind(&user.user_id)
            .fetch_optional(&state.pool)
            .await?
            .unwrap_or_else(|| "console".to_owned());
            ResolvedPeerCaller {
                peer_id: format!("user:{}", user.user_id),
                is_local: true,
                org_id: org_id.to_owned(),
                network_id: network_id.to_owned(),
                node_name,
                network_policy,
                caller_user: user.clone(),
                capabilities,
            }
        }
        _ => {
            resolve_peer_caller(
                state,
                caller,
                &request.org_id,
                None,
                &request.from_local_peer_id,
                "SendMeshMessage is for Mesh peer-to-peer messaging; use EnvironmentAgentService for user messages",
            )
            .await?
        }
    };
    if !resolved.capabilities.allows(SandboxCapability::MeshMessage) {
        return Err(sandbox_permission_denied(
            "this sandbox lacks the mesh-message capability",
        ));
    }
    let (request_id_str, reply_to_str) = validate_send_ids(request)?;
    let report_status = validate_report_and_metadata(request)?;
    let fingerprint_sha256 = fingerprint_send_request(request, report_status);

    if let Some(local_target) = state.local_mesh_peers.resolve_target(
        &resolved.org_id,
        &resolved.network_id,
        &resolved.caller_user.user_id,
        request.target_peer.trim(),
    ) {
        if let Some(existing) = state.local_mesh_peers.lookup_local_idempotent(
            &resolved.org_id,
            &resolved.peer_id,
            &request_id_str,
        ) {
            if existing.fingerprint_sha256 == fingerprint_sha256
                && existing.to_peer_id == local_target.peer_id
            {
                return Ok(proto::SendMeshMessageResponse {
                    message: Some(existing.to_proto(String::new(), String::new())).into(),
                    ..Default::default()
                });
            }
            return Err(AppError::Conflict(
                "request_id was already used for a different message".into(),
            ));
        }
        let hop_count = enforce_send_bounds(
            state,
            &resolved,
            &local_target.peer_id,
            true,
            reply_to_str.as_deref(),
        )
        .await?;
        return dispatch_to_local_peer(
            state,
            &resolved,
            &local_target,
            request,
            &request_id_str,
            &fingerprint_sha256,
            report_status,
            hop_count,
        )
        .await;
    }

    let target = resolve_authorized_peer(
        &state.pool,
        &resolved.org_id,
        &resolved.network_id,
        &resolved.caller_user.user_id,
        &request.target_peer,
    )
    .await?;
    if request.report {
        if target.state != "running" {
            return Err(target_offline_error(format!(
                "target peer '{}' is offline (state: {})",
                target.node_name, target.state
            )));
        }
    } else {
        target.require_online()?;
    }

    let eff = effective_access(
        &resolved.network_policy,
        target.target_network_access.as_deref(),
    );
    if request.allow_terminal {
        if !resolved.capabilities.allows(SandboxCapability::MeshCommand) || eff != "commands" {
            return Err(sandbox_permission_denied(
                "sending to a terminal session requires commands access on the Mesh network and target peer",
            ));
        }
    } else if access_rank(eff) < access_rank("managed") {
        return Err(sandbox_permission_denied(
            "target peer is restricted to ports-only access",
        ));
    }

    let idempotent_row = if resolved.is_local {
        match state.local_mesh_peers.lookup_local_sender_sql_idempotent(
            &resolved.org_id,
            &resolved.peer_id,
            &request_id_str,
        ) {
            Some(msg_id) => fetch_mesh_message_row(&state.pool, &msg_id).await?,
            None => None,
        }
    } else {
        lookup_idempotent_message(
            &state.pool,
            &resolved.org_id,
            &resolved.peer_id,
            &request_id_str,
        )
        .await?
    };
    if let Some(row) = idempotent_row {
        if row.fingerprint_sha256 == fingerprint_sha256 && row.to_peer_id == target.environment_id {
            let override_sender = resolved.is_local.then(|| resolved.peer_id.clone());
            return Ok(proto::SendMeshMessageResponse {
                message: Some(row_to_proto_message(
                    &row,
                    override_sender,
                    String::new(),
                    String::new(),
                ))
                .into(),
                ..Default::default()
            });
        }
        return Err(AppError::Conflict(
            "request_id was already used for a different message".into(),
        ));
    }

    let hop_count = enforce_send_bounds(
        state,
        &resolved,
        &target.environment_id,
        false,
        reply_to_str.as_deref(),
    )
    .await?;

    let caller_user = resolved.caller_user.clone();
    let message_id_str = Uuid::new_v4().hyphenated().to_string();
    let from_session_id = request
        .notify_sender_session
        .as_deref()
        .map(str::trim)
        .unwrap_or("");
    let framed_text = format_mesh_framed_text(
        &message_id_str,
        &resolved.node_name,
        from_session_id,
        &request.text,
    );
    let dispatch_ctx = DispatchContext {
        caller: &resolved,
        target: &target,
        request_id_str: &request_id_str,
        message_id_str: &message_id_str,
        from_session_id,
        target_session: request.target_session.trim(),
        framed_text,
        fingerprint_sha256: &fingerprint_sha256,
        report_status,
        reply_to_str: reply_to_str.as_deref(),
        hop_count,
    };

    let (to_session_id, to_session_name, delivery, initial_state, seq) = if request.report {
        let seq = dispatch_mailbox_message(
            state,
            &caller_user,
            dispatch_ctx,
            &request.text,
            &request.metadata,
        )
        .await?;
        (String::new(), String::new(), "mailbox", "completed", seq)
    } else if request.allow_terminal {
        let (sid, sname, del, st) =
            dispatch_terminal_message(state, &caller_user, dispatch_ctx).await?;
        (sid, sname, del, st, 0)
    } else {
        let (sid, sname, del, st) =
            dispatch_managed_message(state, caller_user, dispatch_ctx).await?;
        (sid, sname, del, st, 0)
    };

    let now = chrono::Utc::now();
    notify_mesh_live(&state.pool, &resolved.org_id).await;
    Ok(proto::SendMeshMessageResponse {
        message: Some(proto::MeshPeerMessage {
            message_id: message_id_str,
            request_id: request_id_str,
            from_peer_id: resolved.peer_id,
            from_peer_name: resolved.node_name,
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
            status: report_status_to_proto(report_status).into(),
            metadata: if request.report {
                request.metadata.clone()
            } else {
                Default::default()
            },
            seq,
            ..Default::default()
        })
        .into(),
        ..Default::default()
    })
}

async fn dispatch_mailbox_message<S: std::hash::BuildHasher>(
    state: &ApiState,
    caller_user: &AuthUser,
    ctx: DispatchContext<'_>,
    raw_text: &str,
    metadata: &std::collections::HashMap<String, String, S>,
) -> AppResult<u64> {
    let sql_from_peer_id = (!ctx.caller.is_local).then_some(ctx.caller.peer_id.as_str());
    let seq = insert_mesh_message_row(
        &state.pool,
        InsertMeshMessage {
            message_id: ctx.message_id_str,
            request_id: ctx.request_id_str,
            org_id: &ctx.caller.org_id,
            network_id: &ctx.caller.network_id,
            from_peer_id: sql_from_peer_id,
            from_peer_name: &ctx.caller.node_name,
            from_user_id: &ctx.caller.caller_user.user_id,
            from_session_id: ctx.from_session_id,
            to_peer_id: &ctx.target.environment_id,
            to_peer_name: &ctx.target.node_name,
            to_session_id: "",
            to_session_name: "",
            to_driver_id: "",
            notify_sender_session: "",
            delivery: "mailbox",
            state: "completed",
            report_status: ctx.report_status,
            fingerprint_sha256: ctx.fingerprint_sha256,
            reply_to_message_id: ctx.reply_to_str,
            hop_count: ctx.hop_count,
        },
    )
    .await?;

    let entry = daemon_v1::DaemonMeshMailboxEntry {
        message_id: ctx.message_id_str.to_owned(),
        seq,
        from_peer_name: ctx.caller.node_name.clone(),
        from_session_id: ctx.from_session_id.to_owned(),
        status: ctx.report_status.to_owned(),
        text: raw_text.to_owned(),
        metadata: metadata
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
        created_at: None,
    };

    if let Err(err) = append_cloud_mailbox(
        state,
        caller_user,
        &ctx.caller.org_id,
        &ctx.target.environment_id,
        entry,
    )
    .await
    {
        // Roll back the metadata row so the caller can safely retry with the
        // exact same request_id once the target coordinator comes back online.
        let _ = sqlx::query("DELETE FROM mesh_agent_messages WHERE message_id = $1")
            .bind(ctx.message_id_str)
            .execute(&state.pool)
            .await;
        return Err(err);
    }

    let _ = sqlx::query("UPDATE mesh_agent_messages SET settled_at = NOW() WHERE message_id = $1")
        .bind(ctx.message_id_str)
        .execute(&state.pool)
        .await;
    if ctx.caller.is_local {
        state.local_mesh_peers.record_local_sender_sql_message(
            &ctx.caller.org_id,
            &ctx.caller.peer_id,
            ctx.request_id_str,
            ctx.message_id_str,
        );
    }
    notify_mesh_event(&state.pool, &ctx.target.environment_id).await;
    Ok(seq)
}

pub(super) struct InsertMeshMessage<'a> {
    pub(super) message_id: &'a str,
    pub(super) request_id: &'a str,
    pub(super) org_id: &'a str,
    pub(super) network_id: &'a str,
    pub(super) from_peer_id: Option<&'a str>,
    pub(super) from_peer_name: &'a str,
    pub(super) from_user_id: &'a str,
    pub(super) from_session_id: &'a str,
    pub(super) to_peer_id: &'a str,
    pub(super) to_peer_name: &'a str,
    pub(super) to_session_id: &'a str,
    pub(super) to_session_name: &'a str,
    pub(super) to_driver_id: &'a str,
    pub(super) notify_sender_session: &'a str,
    pub(super) delivery: &'a str,
    pub(super) state: &'a str,
    pub(super) report_status: &'a str,
    pub(super) fingerprint_sha256: &'a str,
    pub(super) reply_to_message_id: Option<&'a str>,
    pub(super) hop_count: i32,
}

pub(super) async fn insert_mesh_message_row(
    pool: &sqlx::PgPool,
    row: InsertMeshMessage<'_>,
) -> AppResult<u64> {
    let seq: i64 = sqlx::query_scalar(
        r#"INSERT INTO mesh_agent_messages
               (message_id, request_id, org_id, network_id,
                from_peer_id, from_peer_name, from_user_id, from_session_id,
                to_peer_id, to_peer_name, to_session_id, to_session_name, to_driver_id,
                notify_sender_session, delivery, state, report_status, fingerprint_sha256,
                reply_to_message_id, hop_count)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20)
           RETURNING seq"#,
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
    .bind(row.report_status)
    .bind(row.fingerprint_sha256)
    .bind(row.reply_to_message_id)
    .bind(row.hop_count)
    .fetch_one(pool)
    .await?;
    Ok(u64::try_from(seq).unwrap_or(0))
}

pub(super) fn select_terminal_session<'a>(
    sessions: &'a [daemon_v1::SessionRecord],
    target_session: &str,
) -> AppResult<&'a daemon_v1::SessionRecord> {
    if !target_session.is_empty() {
        let chosen = sessions
            .iter()
            .find(|s| s.session_id == target_session || s.name == target_session)
            .ok_or_else(|| {
                AppError::NotFound(
                    format!("running session '{target_session}' not found on target peer").into(),
                )
            })?;
        if is_managed_driver_command(&chosen.command) {
            return Err(AppError::BadRequest(
                format!(
                    "session '{target_session}' is a managed agent conversation; omit --terminal to message it"
                )
                .into(),
            ));
        }
        return Ok(chosen);
    }
    let terminal_only: Vec<&daemon_v1::SessionRecord> = sessions
        .iter()
        .filter(|s| !is_managed_driver_command(&s.command))
        .collect();
    match terminal_only.as_slice() {
        [] => Err(AppError::Precondition(
            "no running terminal session on target peer".into(),
        )),
        [only] => Ok(*only),
        _ => Err(AppError::BadRequest(
            "multiple running terminal sessions on target peer; specify target_session".into(),
        )),
    }
}

pub(super) async fn fetch_mesh_message_row(
    pool: &sqlx::PgPool,
    message_id: &str,
) -> AppResult<Option<MeshMessageRow>> {
    let row = sqlx::query_as(
        r#"SELECT m.message_id,
                  m.request_id,
                  m.org_id,
                  m.from_peer_id,
                  COALESCE(NULLIF(m.from_peer_name, ''), ma_from.node_name, ef.name, m.from_peer_id, '') AS from_peer_name,
                  m.from_user_id,
                  m.from_session_id,
                  m.to_peer_id,
                  COALESCE(NULLIF(m.to_peer_name, ''), ma_to.node_name, et.name, m.to_peer_id) AS to_peer_name,
                  m.to_session_id,
                  m.to_session_name,
                  m.to_driver_id,
                  (et.runtime_backend = 'host') AS to_peer_is_host,
                  m.delivery,
                  m.state,
                  m.report_status,
                  m.seq,
                  m.fingerprint_sha256,
                  m.hop_count,
                  m.notify_sender_session,
                  m.created_at,
                  m.settled_at,
                  m.reply_delivered_at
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
    if let Some(local_msg) = state.local_mesh_peers.get_local_message(&message_id_str) {
        return get_local_target_message(state, caller, request, local_msg).await;
    }

    let mut row = fetch_mesh_message_row(&state.pool, &message_id_str)
        .await?
        .ok_or_else(|| AppError::NotFound("Mesh message not found".into()))?;
    let local_sender = state
        .local_mesh_peers
        .local_sender_for_message(&message_id_str);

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
            let local_caller_id = request.from_local_peer_id.trim();
            if !local_caller_id.is_empty() {
                require_agent_mesh_enabled(state)?;
                let snap = state.local_mesh_peers.verify_caller(
                    &user.user_id,
                    &row.org_id,
                    local_caller_id,
                )?;
                if local_sender.as_deref() != Some(snap.peer_id.as_str()) {
                    return Err(sandbox_permission_denied(
                        "a Mesh peer can only read messages it sent",
                    ));
                }
            } else if let Some(from_peer_id) = row.from_peer_id.as_deref() {
                require_environment_access(
                    &state.pool,
                    user,
                    from_peer_id,
                    &row.org_id,
                    "viewer",
                    "access denied",
                )
                .await?;
            } else if row.from_user_id != user.user_id {
                return Err(AppError::NotFound("Mesh message not found".into()));
            }
            user.clone()
        }
    };

    let mut latest_reply = if row.delivery == "managed" {
        reconcile_managed_mesh_message(state, &caller_user, &mut row).await
    } else {
        (String::new(), String::new())
    };

    let wait_secs = request.wait_up_to_seconds.min(MAX_WAIT_UP_TO_SECONDS);
    if !is_terminal_state(&row.state) && wait_secs > 0 {
        let deadline = Instant::now() + Duration::from_secs(u64::from(wait_secs));
        let mut listener = if let Ok(mut l) = PgListener::connect_with(&state.pool).await {
            if l.listen("mesh_agent_messages").await.is_ok() {
                Some(l)
            } else {
                None
            }
        } else {
            None
        };
        while Instant::now() < deadline {
            if let Some(updated) = fetch_mesh_message_row(&state.pool, &message_id_str).await? {
                row = updated;
            }
            if !is_terminal_state(&row.state) && row.delivery == "managed" {
                latest_reply = reconcile_managed_mesh_message(state, &caller_user, &mut row).await;
            }
            if is_terminal_state(&row.state) {
                break;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            let step = remaining.min(Duration::from_secs(1));
            if let Some(l) = listener.as_mut() {
                if let Ok(Ok(notification)) = tokio::time::timeout(step, l.recv()).await
                    && notification.payload() == message_id_str
                    && let Some(updated) =
                        fetch_mesh_message_row(&state.pool, &message_id_str).await?
                {
                    row = updated;
                    if is_terminal_state(&row.state) {
                        break;
                    }
                }
            } else {
                tokio::time::sleep(step).await;
            }
        }
        if row.delivery == "managed"
            && latest_reply.0.is_empty()
            && latest_reply.1.is_empty()
            && is_terminal_state(&row.state)
        {
            latest_reply = reconcile_managed_mesh_message(state, &caller_user, &mut row).await;
        }
    }

    Ok(proto::GetMeshMessageResponse {
        message: Some(row_to_proto_message(
            &row,
            local_sender,
            latest_reply.0,
            latest_reply.1,
        ))
        .into(),
        ..Default::default()
    })
}
