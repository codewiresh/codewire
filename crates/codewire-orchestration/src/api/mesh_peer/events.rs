//! Level-triggered fan-in (`WaitMeshEvents`) and explicit self-inbox cursor
//! acknowledgement (`AckSelfInbox`) for `codewire.v1.MeshPeerService` (#7785 Phase 2).

use std::collections::HashSet;
use std::time::{Duration, Instant};

use codewire_proto::codewire::v1 as proto;
use codewire_server_core::connect::{AuthenticatedCaller, sandbox_permission_denied};
use codewire_server_core::sandbox_api_token::SandboxCapability;
use codewire_server_core::{AppError, AppResult};
use sqlx::postgres::PgListener;
use uuid::Uuid;

use super::inbox::read_self_inbox;
use super::mailbox::{
    MAX_ACK_IDS_PER_REQUEST, MAX_STORED_ACK_IDS, MAX_WAIT_MESSAGE_IDS,
    MESH_AGENT_MESSAGES_NOTIFY_CHANNEL, load_inbox_cursor, normalize_cursor_scope,
    notify_mesh_live, report_status_from_proto,
};
use super::messages::get_mesh_message;
use super::{MAX_WAIT_UP_TO_SECONDS, is_terminal_state, require_agent_mesh_enabled};
use crate::api::ApiState;
use crate::api::environments::require_environment_access;

struct ResolvedSelfScope {
    org_id: String,
    environment_id: String,
}

async fn resolve_self_scope(
    state: &ApiState,
    caller: AuthenticatedCaller<'_>,
    req_org_id: &str,
    from_local_peer_id: &str,
    target_peer_id: &str,
) -> AppResult<ResolvedSelfScope> {
    match caller {
        AuthenticatedCaller::Sandbox(sandbox) => {
            if !sandbox.targets_self(req_org_id, "") {
                return Err(sandbox_permission_denied(
                    "a sandbox token can only access its own inbox",
                ));
            }
            Ok(ResolvedSelfScope {
                org_id: sandbox.org_id.clone(),
                environment_id: sandbox.environment_id.clone(),
            })
        }
        AuthenticatedCaller::User(user) => {
            let local_peer = from_local_peer_id.trim();
            let target_peer = target_peer_id.trim();
            if local_peer.is_empty() && target_peer.is_empty() {
                return Err(AppError::BadRequest(
                    "self-inbox operations require an in-sandbox caller or from_local_peer_id"
                        .into(),
                ));
            }
            require_agent_mesh_enabled(state)?;
            let org_id = req_org_id.trim();
            if org_id.is_empty() {
                return Err(AppError::BadRequest("org_id is required".into()));
            }
            if !local_peer.is_empty() {
                let snap =
                    state
                        .local_mesh_peers
                        .verify_caller(&user.user_id, org_id, local_peer)?;
                Ok(ResolvedSelfScope {
                    org_id: snap.org_id,
                    environment_id: snap.peer_id,
                })
            } else if let Ok(snap) =
                state
                    .local_mesh_peers
                    .verify_caller(&user.user_id, org_id, target_peer)
            {
                Ok(ResolvedSelfScope {
                    org_id: snap.org_id,
                    environment_id: snap.peer_id,
                })
            } else {
                require_environment_access(
                    &state.pool,
                    user,
                    target_peer,
                    org_id,
                    "operator",
                    "access denied",
                )
                .await?;
                Ok(ResolvedSelfScope {
                    org_id: org_id.to_owned(),
                    environment_id: target_peer.to_owned(),
                })
            }
        }
    }
}

pub async fn ack_self_inbox(
    state: &ApiState,
    caller: AuthenticatedCaller<'_>,
    request: &proto::AckSelfInboxRequest,
) -> AppResult<proto::AckSelfInboxResponse> {
    let resolved = resolve_self_scope(
        state,
        caller,
        &request.org_id,
        &request.from_local_peer_id,
        &request.target_peer_id,
    )
    .await?;
    if !request.ack_all && request.message_ids.is_empty() {
        return Err(AppError::BadRequest(
            "specify message_ids or ack_all=true".into(),
        ));
    }
    if request.message_ids.len() > MAX_ACK_IDS_PER_REQUEST {
        return Err(AppError::BadRequest(
            format!("cannot acknowledge more than {MAX_ACK_IDS_PER_REQUEST} message IDs per call")
                .into(),
        ));
    }
    let mut normalized_ids: Vec<String> = Vec::with_capacity(request.message_ids.len());
    for raw in &request.message_ids {
        let parsed = Uuid::parse_str(raw.trim())
            .map_err(|_| {
                AppError::BadRequest("message_ids entries must be canonical UUIDs".into())
            })?
            .hyphenated()
            .to_string();
        normalized_ids.push(parsed);
    }

    let scope = normalize_cursor_scope(request.all_sessions, &request.session_id);
    let existing = load_inbox_cursor(
        &state.pool,
        &resolved.org_id,
        &resolved.environment_id,
        &scope,
    )
    .await?;

    let mut next_seq = existing.acked_through_seq;
    let mut next_ids: HashSet<String> = existing.acked_message_ids;
    let mut acked_count: u32 = 0;

    if request.ack_all {
        let max_sql_seq: i64 = sqlx::query_scalar(
            "SELECT COALESCE(MAX(seq), 0) FROM mesh_agent_messages \
             WHERE org_id = $1 AND to_peer_id = $2",
        )
        .bind(&resolved.org_id)
        .bind(&resolved.environment_id)
        .fetch_one(&state.pool)
        .await?;
        let max_local_seq = state
            .local_mesh_peers
            .max_seq_for_target(&resolved.environment_id);
        let current_max = u64::try_from(max_sql_seq).unwrap_or(0).max(max_local_seq);
        let desired_seq = if request.through_seq > 0 {
            request.through_seq
        } else {
            current_max
        };
        if desired_seq > next_seq {
            let delta = desired_seq.saturating_sub(next_seq);
            acked_count = u32::try_from(delta).unwrap_or(u32::MAX);
            next_seq = desired_seq;
        }
        // Any explicit IDs supplied alongside ack_all (e.g., managed session records
        // without a mesh seq) are retained alongside the advanced cursor.
        for id in normalized_ids {
            if next_ids.insert(id) {
                acked_count = acked_count.saturating_add(1);
            }
        }
    } else {
        for id in normalized_ids {
            if next_ids.insert(id) {
                acked_count = acked_count.saturating_add(1);
            }
        }
    }

    let mut stored_ids: Vec<String> = next_ids.into_iter().collect();
    stored_ids.sort_unstable();
    if stored_ids.len() > MAX_STORED_ACK_IDS {
        let excess = stored_ids.len() - MAX_STORED_ACK_IDS;
        stored_ids.drain(..excess);
    }

    let next_seq_i64 = i64::try_from(next_seq).unwrap_or(i64::MAX);
    sqlx::query(
        r#"INSERT INTO mesh_inbox_cursors
               (org_id, environment_id, scope, acked_through_seq, acked_message_ids, updated_at)
           VALUES ($1, $2, $3, $4, $5, NOW())
           ON CONFLICT (org_id, environment_id, scope) DO UPDATE
               SET acked_through_seq = GREATEST(mesh_inbox_cursors.acked_through_seq, EXCLUDED.acked_through_seq),
                   acked_message_ids = EXCLUDED.acked_message_ids,
                   updated_at = NOW()"#,
    )
    .bind(&resolved.org_id)
    .bind(&resolved.environment_id)
    .bind(&scope)
    .bind(next_seq_i64)
    .bind(&stored_ids)
    .execute(&state.pool)
    .await?;

    notify_mesh_live(&state.pool, &resolved.org_id).await;

    Ok(proto::AckSelfInboxResponse {
        acked_through_seq: next_seq,
        acked_count,
        ..Default::default()
    })
}

pub async fn wait_mesh_events(
    state: &ApiState,
    caller: AuthenticatedCaller<'_>,
    request: &proto::WaitMeshEventsRequest,
) -> AppResult<proto::WaitMeshEventsResponse> {
    if request.message_ids.is_empty() && !request.watch_inbox {
        return Err(AppError::BadRequest(
            "WaitMeshEvents requires at least one message_id or watch_inbox=true".into(),
        ));
    }
    if request.message_ids.len() > MAX_WAIT_MESSAGE_IDS {
        return Err(AppError::BadRequest(
            format!("WaitMeshEvents supports at most {MAX_WAIT_MESSAGE_IDS} message_ids").into(),
        ));
    }
    if !request.message_ids.is_empty()
        && let AuthenticatedCaller::Sandbox(sandbox) = caller
        && !sandbox.capabilities.allows(SandboxCapability::MeshMessage)
    {
        return Err(sandbox_permission_denied(
            "waiting on sent Mesh messages requires the mesh-message capability",
        ));
    }
    // Validate status_filter early.
    let _ = report_status_from_proto(request.status_filter)?;

    let mut unique_ids = Vec::with_capacity(request.message_ids.len());
    let mut seen_ids = HashSet::new();
    for raw in &request.message_ids {
        let canonical = Uuid::parse_str(raw.trim())
            .map_err(|_| {
                AppError::BadRequest("message_ids entries must be canonical UUIDs".into())
            })?
            .hyphenated()
            .to_string();
        if seen_ids.insert(canonical.clone()) {
            unique_ids.push(canonical);
        }
    }

    let watch_target_peer = if request.watch_inbox {
        Some(
            resolve_self_scope(
                state,
                caller,
                &request.org_id,
                &request.from_local_peer_id,
                "",
            )
            .await?,
        )
    } else {
        None
    };

    let (settled, inbox_entries) = probe_events_once(state, caller, request, &unique_ids).await?;
    if !settled.is_empty() || !inbox_entries.is_empty() {
        return Ok(proto::WaitMeshEventsResponse {
            settled_messages: settled,
            inbox_entries,
            timed_out: false,
            ..Default::default()
        });
    }

    let wait_secs = request.wait_up_to_seconds.min(MAX_WAIT_UP_TO_SECONDS);
    if wait_secs == 0 {
        return Ok(proto::WaitMeshEventsResponse {
            settled_messages: Vec::new(),
            inbox_entries: Vec::new(),
            timed_out: true,
            ..Default::default()
        });
    }

    let deadline = Instant::now() + Duration::from_secs(u64::from(wait_secs));
    let mut listener = if let Ok(mut l) = PgListener::connect_with(&state.pool).await {
        if l.listen(MESH_AGENT_MESSAGES_NOTIFY_CHANNEL).await.is_ok() {
            Some(l)
        } else {
            None
        }
    } else {
        None
    };
    let local_inbox_wake = watch_target_peer
        .as_ref()
        .map(|s| state.local_mesh_peers.inbox_wake_for(&s.environment_id));

    while Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let step = remaining.min(Duration::from_millis(400));
        if let Some(ref mut l) = listener {
            if let Some(ref wake) = local_inbox_wake {
                tokio::select! {
                    _ = tokio::time::sleep(step) => {}
                    _ = l.recv() => {}
                    _ = wake.notified() => {}
                }
            } else {
                let _ = tokio::time::timeout(step, l.recv()).await;
            }
        } else if let Some(ref wake) = local_inbox_wake {
            let _ = tokio::time::timeout(step, wake.notified()).await;
        } else {
            tokio::time::sleep(step).await;
        }

        let (settled, inbox_entries) =
            probe_events_once(state, caller, request, &unique_ids).await?;
        if !settled.is_empty() || !inbox_entries.is_empty() {
            return Ok(proto::WaitMeshEventsResponse {
                settled_messages: settled,
                inbox_entries,
                timed_out: false,
                ..Default::default()
            });
        }
    }

    Ok(proto::WaitMeshEventsResponse {
        settled_messages: Vec::new(),
        inbox_entries: Vec::new(),
        timed_out: true,
        ..Default::default()
    })
}

async fn probe_events_once(
    state: &ApiState,
    caller: AuthenticatedCaller<'_>,
    request: &proto::WaitMeshEventsRequest,
    message_ids: &[String],
) -> AppResult<(Vec<proto::MeshPeerMessage>, Vec<proto::MeshInboxEntry>)> {
    let mut settled = Vec::new();
    for msg_id in message_ids {
        // Non-blocking GetMeshMessage validates single-sender isolation and
        // reconciles in-flight managed replies.
        let resp = get_mesh_message(
            state,
            caller,
            &proto::GetMeshMessageRequest {
                org_id: request.org_id.clone(),
                message_id: msg_id.clone(),
                wait_up_to_seconds: 0,
                from_local_peer_id: request.from_local_peer_id.clone(),
                ..Default::default()
            },
        )
        .await?;
        if let Some(msg) = resp.message.into_option() {
            let state_str = match msg.state.as_known() {
                Some(proto::MeshMessageState::Completed) => "completed",
                Some(proto::MeshMessageState::Error) => "error",
                Some(proto::MeshMessageState::Interrupted) => "interrupted",
                Some(proto::MeshMessageState::Unknown) => "unknown",
                _ => "running",
            };
            if is_terminal_state(state_str) {
                settled.push(msg);
            }
        }
    }

    let inbox_entries = if request.watch_inbox {
        let resp = read_self_inbox(
            state,
            caller,
            &proto::ReadSelfInboxRequest {
                org_id: request.org_id.clone(),
                session_id: request.session_id.clone(),
                limit: 50,
                unread_only: true,
                all_sessions: request.all_sessions,
                status_filter: request.status_filter,
                from_peer_filter: request.from_peer_filter.clone(),
                from_local_peer_id: request.from_local_peer_id.clone(),
                ..Default::default()
            },
        )
        .await?;
        resp.entries
    } else {
        Vec::new()
    };

    Ok((settled, inbox_entries))
}
