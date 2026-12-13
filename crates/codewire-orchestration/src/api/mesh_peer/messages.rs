//! Durable Mesh peer messaging and single-message status reads
//! (`MeshPeerService`, #7478).

use std::time::{Duration, Instant};

use axum::http::StatusCode;
use codewire_daemon_proto::daemon::v1 as daemon_v1;
use codewire_proto::codewire::v1 as proto;
use codewire_server_core::auth::AuthUser;
use codewire_server_core::connect::{AuthenticatedCaller, sandbox_permission_denied};
use codewire_server_core::sandbox_api_token::{SandboxCapability, SandboxPrincipal};
use codewire_server_core::{AppError, AppResult};
use sqlx::postgres::PgListener;
use uuid::Uuid;

use super::host_managed::{
    list_running_host_managed_sessions, queue_and_deliver_host_managed_message,
    select_host_managed_session,
};
use super::peers::{is_daemon_session_running, is_managed_driver_command};
use super::settlement::{reconcile_managed_mesh_message, spawn_managed_settlement_watcher};
use super::{
    ActiveAttachmentRow, MAX_IN_FLIGHT_PER_PAIR, MAX_MESH_HOP_COUNT, MAX_MESH_MESSAGE_BYTES,
    MAX_SENDS_PER_MINUTE, MAX_WAIT_UP_TO_SECONDS, PeerTargetRow, access_rank, effective_access,
    format_mesh_framed_text, is_terminal_state, managed_driver_id,
    require_active_sandbox_mesh_attachment, require_agent_mesh_enabled, resolve_authorized_peer,
    sandbox_as_creator_user, select_managed_session, sha256_hex, timestamp_from_dt,
    to_message_state_proto,
};
use crate::api::environment_daemon::{
    list_environment_daemon_sessions_core, send_environment_daemon_session_input_core,
};
use crate::api::environments::require_environment_access;
use crate::api::{ApiState, platform_agents};

#[derive(sqlx::FromRow)]
pub(super) struct MeshMessageRow {
    pub(super) message_id: String,
    pub(super) request_id: String,
    pub(super) org_id: String,
    pub(super) from_peer_id: Option<String>,
    pub(super) from_peer_name: String,
    pub(super) from_session_id: String,
    pub(super) to_peer_id: String,
    pub(super) to_peer_name: String,
    pub(super) to_session_id: String,
    pub(super) to_session_name: String,
    pub(super) to_driver_id: String,
    pub(super) to_peer_is_host: bool,
    pub(super) delivery: String,
    pub(super) state: String,
    pub(super) fingerprint_sha256: String,
    pub(super) hop_count: i32,
    pub(super) created_at: chrono::DateTime<chrono::Utc>,
    pub(super) settled_at: Option<chrono::DateTime<chrono::Utc>>,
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
    sandbox: &SandboxPrincipal,
    request_id_str: &str,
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
                  m.to_driver_id,
                  (et.runtime_backend = 'host') AS to_peer_is_host,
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
    .bind(request_id_str)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

async fn enforce_send_bounds(
    pool: &sqlx::PgPool,
    sandbox: &SandboxPrincipal,
    network_id: &str,
    target_env_id: &str,
    reply_to_str: Option<&str>,
) -> AppResult<i32> {
    let recent_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM mesh_agent_messages \
         WHERE from_peer_id = $1 AND created_at > NOW() - INTERVAL '60 seconds'",
    )
    .bind(&sandbox.environment_id)
    .fetch_one(pool)
    .await?;
    if recent_count >= MAX_SENDS_PER_MINUTE {
        return Err(AppError::Coded {
            status: StatusCode::TOO_MANY_REQUESTS,
            code: "rate_limited",
            detail: "Mesh message rate limit exceeded (30/min per sandbox)".into(),
        });
    }

    let in_flight: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM mesh_agent_messages \
         WHERE from_peer_id = $1 AND to_peer_id = $2 AND state IN ('accepted', 'running')",
    )
    .bind(&sandbox.environment_id)
    .bind(target_env_id)
    .fetch_one(pool)
    .await?;
    if in_flight >= MAX_IN_FLIGHT_PER_PAIR {
        return Err(AppError::Coded {
            status: StatusCode::TOO_MANY_REQUESTS,
            code: "in_flight_limit_exceeded",
            detail: "too many in-flight Mesh messages to this peer (max 16)".into(),
        });
    }

    let Some(parent_id) = reply_to_str else {
        return Ok(0);
    };
    let parent_hop: Option<i32> = sqlx::query_scalar(
        "SELECT hop_count FROM mesh_agent_messages \
         WHERE message_id = $1 AND org_id = $2 AND network_id = $3",
    )
    .bind(parent_id)
    .bind(&sandbox.org_id)
    .bind(network_id)
    .fetch_optional(pool)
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
    Ok(next)
}

struct DispatchContext<'a> {
    sandbox: &'a SandboxPrincipal,
    attachment: &'a ActiveAttachmentRow,
    target: &'a PeerTargetRow,
    request_id_str: &'a str,
    message_id_str: &'a str,
    from_session_id: &'a str,
    target_session: &'a str,
    framed_text: String,
    fingerprint_sha256: &'a str,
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
        &ctx.sandbox.org_id,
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

    insert_mesh_message_row(
        &state.pool,
        InsertMeshMessage {
            message_id: ctx.message_id_str,
            request_id: ctx.request_id_str,
            org_id: &ctx.sandbox.org_id,
            network_id: &ctx.attachment.network_id,
            from_peer_id: &ctx.sandbox.environment_id,
            from_peer_name: &ctx.attachment.node_name,
            from_user_id: &ctx.sandbox.creator_user_id,
            from_session_id: ctx.from_session_id,
            to_peer_id: &ctx.target.environment_id,
            to_peer_name: &ctx.target.node_name,
            to_session_id: &sid,
            to_session_name: &sname,
            to_driver_id: "",
            notify_sender_session: ctx.from_session_id,
            delivery: "terminal",
            state: "accepted",
            fingerprint_sha256: ctx.fingerprint_sha256,
            reply_to_message_id: ctx.reply_to_str,
            hop_count: ctx.hop_count,
        },
    )
    .await?;

    let mut data = ctx.framed_text.into_bytes();
    data.push(b'\n');
    send_environment_daemon_session_input_core(
        state,
        caller_user,
        &ctx.sandbox.org_id,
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
        &ctx.sandbox.org_id,
        &ctx.target.environment_id,
    )
    .await?;
    let chosen = select_host_managed_session(&running, ctx.target_session)?.clone();
    let sid = chosen.session_id.clone();
    let sname = chosen.session_name.clone();

    insert_mesh_message_row(
        &state.pool,
        InsertMeshMessage {
            message_id: ctx.message_id_str,
            request_id: ctx.request_id_str,
            org_id: &ctx.sandbox.org_id,
            network_id: &ctx.attachment.network_id,
            from_peer_id: &ctx.sandbox.environment_id,
            from_peer_name: &ctx.attachment.node_name,
            from_user_id: &ctx.sandbox.creator_user_id,
            from_session_id: ctx.from_session_id,
            to_peer_id: &ctx.target.environment_id,
            to_peer_name: &ctx.target.node_name,
            to_session_id: &sid,
            to_session_name: &sname,
            to_driver_id: &chosen.driver_id,
            notify_sender_session: ctx.from_session_id,
            delivery: "managed",
            state: "accepted",
            fingerprint_sha256: ctx.fingerprint_sha256,
            reply_to_message_id: ctx.reply_to_str,
            hop_count: ctx.hop_count,
        },
    )
    .await?;

    if let Err(err) = queue_and_deliver_host_managed_message(
        state,
        &caller_user,
        &ctx.sandbox.org_id,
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
            org_id: ctx.sandbox.org_id.clone(),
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
            org_id: ctx.sandbox.org_id.clone(),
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

    insert_mesh_message_row(
        &state.pool,
        InsertMeshMessage {
            message_id: ctx.message_id_str,
            request_id: ctx.request_id_str,
            org_id: &ctx.sandbox.org_id,
            network_id: &ctx.attachment.network_id,
            from_peer_id: &ctx.sandbox.environment_id,
            from_peer_name: &ctx.attachment.node_name,
            from_user_id: &ctx.sandbox.creator_user_id,
            from_session_id: ctx.from_session_id,
            to_peer_id: &ctx.target.environment_id,
            to_peer_name: &ctx.target.node_name,
            to_session_id: &sid,
            to_session_name: &sname,
            to_driver_id: &driver_id,
            notify_sender_session: ctx.from_session_id,
            delivery: "managed",
            state: "accepted",
            fingerprint_sha256: ctx.fingerprint_sha256,
            reply_to_message_id: ctx.reply_to_str,
            hop_count: ctx.hop_count,
        },
    )
    .await?;

    let control_req = proto::MutateEnvironmentAgentRequest {
        org_id: ctx.sandbox.org_id.clone(),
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
    let sandbox = match caller {
        AuthenticatedCaller::Sandbox(s) => s,
        AuthenticatedCaller::User(_) => {
            return Err(AppError::BadRequest(
                "SendMeshMessage is for Mesh peer-to-peer messaging; use EnvironmentAgentService for user messages".into(),
            ));
        }
    };
    require_agent_mesh_enabled(state)?;
    let (request_id_str, reply_to_str) = validate_send_ids(request)?;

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
    target.require_online()?;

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
    if let Some(row) = lookup_idempotent_message(&state.pool, sandbox, &request_id_str).await? {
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

    let hop_count = enforce_send_bounds(
        &state.pool,
        sandbox,
        &attachment.network_id,
        &target.environment_id,
        reply_to_str.as_deref(),
    )
    .await?;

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
    let dispatch_ctx = DispatchContext {
        sandbox,
        attachment: &attachment,
        target: &target,
        request_id_str: &request_id_str,
        message_id_str: &message_id_str,
        from_session_id,
        target_session: request.target_session.trim(),
        framed_text,
        fingerprint_sha256: &fingerprint_sha256,
        reply_to_str: reply_to_str.as_deref(),
        hop_count,
    };

    let (to_session_id, to_session_name, delivery, initial_state) = if request.allow_terminal {
        dispatch_terminal_message(state, &caller_user, dispatch_ctx).await?
    } else {
        dispatch_managed_message(state, caller_user, dispatch_ctx).await?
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

pub(super) struct InsertMeshMessage<'a> {
    pub(super) message_id: &'a str,
    pub(super) request_id: &'a str,
    pub(super) org_id: &'a str,
    pub(super) network_id: &'a str,
    pub(super) from_peer_id: &'a str,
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
    pub(super) fingerprint_sha256: &'a str,
    pub(super) reply_to_message_id: Option<&'a str>,
    pub(super) hop_count: i32,
}

pub(super) async fn insert_mesh_message_row(
    pool: &sqlx::PgPool,
    row: InsertMeshMessage<'_>,
) -> AppResult<()> {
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
                  m.from_session_id,
                  m.to_peer_id,
                  COALESCE(NULLIF(m.to_peer_name, ''), ma_to.node_name, et.name, m.to_peer_id) AS to_peer_name,
                  m.to_session_id,
                  m.to_session_name,
                  m.to_driver_id,
                  (et.runtime_backend = 'host') AS to_peer_is_host,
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
        message: Some(row_to_proto_message(&row, latest_reply.0, latest_reply.1)).into(),
        ..Default::default()
    })
}
