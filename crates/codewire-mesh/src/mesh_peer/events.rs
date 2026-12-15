//! Standalone Local Mesh (`cw mesh up`) passive mailbox validation, explicit
//! cursor acknowledgement (`AckSelfInbox`), and level-triggered fan-in
//! (`WaitMeshEvents`) (#7785 Phase 2).

use std::collections::{BTreeMap, HashSet};
use std::time::{Duration, Instant};

use axum::http::StatusCode;
use codewire_proto::codewire::v1::{self as proto, *};
use codewire_server_core::connect::rpc_app_error;
use codewire_server_core::sandbox_api_token::SandboxCapability;
use codewire_server_core::{AppError, AppResult};
use connectrpc::{RequestContext, ServiceResult};
use sha2::{Digest, Sha256};

use super::{
    MAX_WAIT_UP_TO_SECONDS, canonical_uuid, credential, get_mesh_message_inner, is_terminal_state,
    resolve_caller_for_network,
};
use crate::server::AppState;

const MAX_META_KEYS: usize = 16;
const MAX_META_KEY_BYTES: usize = 64;
const MAX_META_VALUE_BYTES: usize = 512;
const MAX_META_TOTAL_BYTES: usize = 4 * 1024;
const MAX_WAIT_MESSAGE_IDS: usize = 32;
const MAX_ACK_IDS: usize = 256;
const SCOPE_ALL: &str = "__all__";

pub(super) fn target_offline_error(detail: impl Into<String>) -> AppError {
    AppError::Coded {
        status: StatusCode::SERVICE_UNAVAILABLE,
        code: "target_offline",
        detail: detail.into().into(),
    }
}

pub(super) fn report_status_from_proto(value: Option<MeshReportStatus>) -> AppResult<&'static str> {
    match value {
        Some(MeshReportStatus::Unspecified) => Ok("unspecified"),
        Some(MeshReportStatus::Done) => Ok("done"),
        Some(MeshReportStatus::Blocked) => Ok("blocked"),
        Some(MeshReportStatus::Waiting) => Ok("waiting"),
        Some(MeshReportStatus::Progress) => Ok("progress"),
        Some(MeshReportStatus::Failed) => Ok("failed"),
        None => Err(AppError::BadRequest("invalid report status".into())),
    }
}

pub(super) fn report_status_to_proto(raw: &str) -> MeshReportStatus {
    match raw {
        "done" => MeshReportStatus::Done,
        "blocked" => MeshReportStatus::Blocked,
        "waiting" => MeshReportStatus::Waiting,
        "progress" => MeshReportStatus::Progress,
        "failed" => MeshReportStatus::Failed,
        _ => MeshReportStatus::Unspecified,
    }
}

pub(super) fn validate_report_and_metadata(
    req: &SendMeshMessageRequest,
) -> AppResult<&'static str> {
    if req.report && req.allow_terminal {
        return Err(AppError::BadRequest(
            "report=true cannot be combined with allow_terminal=true".into(),
        ));
    }
    let status = report_status_from_proto(req.status.as_known())?;
    if req.report && status == "unspecified" {
        return Err(AppError::BadRequest(
            "report=true requires status (done, blocked, waiting, progress, or failed)".into(),
        ));
    }
    if req.metadata.len() > MAX_META_KEYS {
        return Err(AppError::BadRequest(
            format!("metadata exceeds maximum of {MAX_META_KEYS} keys").into(),
        ));
    }
    let mut total = 0usize;
    for (k, v) in &req.metadata {
        if k.is_empty()
            || k.len() > MAX_META_KEY_BYTES
            || !k
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b'-'))
        {
            return Err(AppError::BadRequest(
                "metadata key must be 1..=64 bytes matching [a-z0-9_.-]".into(),
            ));
        }
        if v.len() > MAX_META_VALUE_BYTES {
            return Err(AppError::BadRequest(
                format!("metadata value for '{k}' exceeds {MAX_META_VALUE_BYTES} bytes").into(),
            ));
        }
        total = total.saturating_add(k.len() + v.len());
        if total > MAX_META_TOTAL_BYTES {
            return Err(AppError::BadRequest(
                format!("metadata exceeds total limit of {MAX_META_TOTAL_BYTES} bytes").into(),
            ));
        }
    }
    Ok(status)
}

pub(super) fn fingerprint_send(
    target_peer_id: &str,
    req: &SendMeshMessageRequest,
    status: &str,
) -> String {
    let mut digest = Sha256::new();
    digest.update(target_peer_id.as_bytes());
    digest.update(b"\0");
    digest.update(req.target_session.trim().as_bytes());
    digest.update(b"\0");
    if req.report || status != "unspecified" || !req.metadata.is_empty() {
        digest.update(if req.report { b"1\0" } else { b"0\0" });
        digest.update(status.as_bytes());
        digest.update(b"\0");
        let sorted: BTreeMap<&str, &str> = req
            .metadata
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        for (k, v) in sorted {
            digest.update(k.as_bytes());
            digest.update(b"=");
            digest.update(v.as_bytes());
            digest.update(b"\0");
        }
    }
    digest.update(req.text.as_bytes());
    format!("{:x}", digest.finalize())
}

fn normalize_scope(all_sessions: bool, session_id: &str) -> String {
    if all_sessions || session_id.trim().is_empty() {
        SCOPE_ALL.to_owned()
    } else {
        session_id.trim().to_owned()
    }
}

pub(super) async fn read_self_inbox_inner(
    state: &AppState,
    ctx: &RequestContext,
    req: &ReadSelfInboxRequest,
) -> AppResult<ReadSelfInboxResponse> {
    let cred = credential(ctx)?;
    let auth_ctx = state.product.authorize_org(&req.org_id, cred).await?;
    let peer_id = req.from_local_peer_id.trim();
    if peer_id.is_empty() {
        return Ok(ReadSelfInboxResponse::default());
    }
    let peer_id = canonical_uuid(peer_id, "from_local_peer_id")?;
    let status_filter = report_status_from_proto(req.status_filter.as_known())?;
    let from_filter = req.from_peer_filter.trim();
    let scope = normalize_scope(req.all_sessions, &req.session_id);
    let cursor = state
        .mesh_peers
        .load_cursor(&auth_ctx.org_id, &peer_id, &scope);

    let limit = if req.limit == 0 {
        50
    } else {
        req.limit.min(200)
    };
    let out = state
        .mesh_peers
        .dispatch_task(
            &auth_ctx.org_id,
            &peer_id,
            proto::local_mesh_peer_task::Kind::ReadMailbox(Box::new(LocalMeshReadMailboxTask {
                limit,
                status_filter: report_status_to_proto(status_filter).into(),
                from_peer_filter: from_filter.to_owned(),
                ..Default::default()
            })),
            Duration::from_secs(10),
        )
        .await?;
    let entries = match out {
        Some(proto::complete_local_mesh_peer_task_request::Output::ReadMailbox(res)) => res.entries,
        _ => Vec::new(),
    };
    let filtered: Vec<MeshInboxEntry> = entries
        .into_iter()
        .filter_map(|mut entry| {
            entry.acked = cursor.is_acked(entry.seq, &entry.message_id);
            if req.unread_only && entry.acked {
                return None;
            }
            if status_filter != "unspecified"
                && entry.status.as_known() != Some(report_status_to_proto(status_filter))
            {
                return None;
            }
            if !from_filter.is_empty() && entry.from_peer_name != from_filter {
                return None;
            }
            Some(entry)
        })
        .collect();
    Ok(ReadSelfInboxResponse {
        session_id: String::new(),
        session_name: "mailbox".to_owned(),
        entries: filtered,
        acked_through_seq: cursor.acked_through_seq,
        ..Default::default()
    })
}

pub(super) async fn ack_self_inbox(
    state: AppState,
    ctx: RequestContext,
    req: AckSelfInboxRequest,
) -> ServiceResult<AckSelfInboxResponse> {
    let res = (async {
        let cred = credential(&ctx)?;
        let auth_ctx = state.product.authorize_org(&req.org_id, cred).await?;
        let peer_id = canonical_uuid(&req.from_local_peer_id, "from_local_peer_id")?;
        if !req.ack_all && req.message_ids.is_empty() {
            return Err(AppError::BadRequest(
                "specify message_ids or ack_all=true".into(),
            ));
        }
        if req.message_ids.len() > MAX_ACK_IDS {
            return Err(AppError::BadRequest(
                format!("cannot acknowledge more than {MAX_ACK_IDS} IDs per call").into(),
            ));
        }
        let mut ids = Vec::with_capacity(req.message_ids.len());
        for raw in &req.message_ids {
            ids.push(canonical_uuid(raw, "message_ids")?);
        }
        let scope = normalize_scope(req.all_sessions, &req.session_id);
        let (acked_through_seq, acked_count) = state.mesh_peers.ack_cursor(
            &auth_ctx.org_id,
            &peer_id,
            &scope,
            req.ack_all,
            req.through_seq,
            &ids,
        );
        Ok::<_, AppError>(AckSelfInboxResponse {
            acked_through_seq,
            acked_count,
            ..Default::default()
        })
    })
    .await
    .map_err(|e| rpc_app_error(&e, &ctx))?;
    connectrpc::Response::ok(res)
}

pub(super) async fn wait_mesh_events(
    state: AppState,
    ctx: RequestContext,
    req: WaitMeshEventsRequest,
) -> ServiceResult<WaitMeshEventsResponse> {
    let res = wait_mesh_events_inner(&state, &ctx, &req)
        .await
        .map_err(|e| rpc_app_error(&e, &ctx))?;
    connectrpc::Response::ok(res)
}

async fn wait_mesh_events_inner(
    state: &AppState,
    ctx: &RequestContext,
    req: &WaitMeshEventsRequest,
) -> AppResult<WaitMeshEventsResponse> {
    if req.message_ids.is_empty() && !req.watch_inbox {
        return Err(AppError::BadRequest(
            "WaitMeshEvents requires at least one message_id or watch_inbox=true".into(),
        ));
    }
    if req.message_ids.len() > MAX_WAIT_MESSAGE_IDS {
        return Err(AppError::BadRequest(
            format!("WaitMeshEvents supports at most {MAX_WAIT_MESSAGE_IDS} message_ids").into(),
        ));
    }
    let _ = report_status_from_proto(req.status_filter.as_known())?;

    if !req.message_ids.is_empty() && !req.from_local_peer_id.trim().is_empty() {
        let caller = resolve_caller_for_network(
            state,
            ctx,
            &req.org_id,
            None,
            &req.from_local_peer_id,
            SandboxCapability::MeshMessage,
        )
        .await?;
        if !caller.capabilities.allows(SandboxCapability::MeshMessage) {
            return Err(AppError::Forbidden);
        }
    }

    let mut unique_ids = Vec::with_capacity(req.message_ids.len());
    let mut seen = HashSet::new();
    for raw in &req.message_ids {
        let id = canonical_uuid(raw, "message_ids")?;
        if seen.insert(id.clone()) {
            unique_ids.push(id);
        }
    }

    let watch_wake = if req.watch_inbox && !req.from_local_peer_id.trim().is_empty() {
        let peer_id = canonical_uuid(&req.from_local_peer_id, "from_local_peer_id")?;
        Some(state.mesh_peers.inbox_wake_for(&peer_id))
    } else {
        None
    };

    let wait_secs = req.wait_up_to_seconds.min(MAX_WAIT_UP_TO_SECONDS);
    let deadline = Instant::now() + Duration::from_secs(u64::from(wait_secs));

    loop {
        let mut settled = Vec::new();
        for msg_id in &unique_ids {
            let msg = get_mesh_message_inner(
                state,
                ctx,
                &GetMeshMessageRequest {
                    org_id: req.org_id.clone(),
                    message_id: msg_id.clone(),
                    wait_up_to_seconds: 0,
                    from_local_peer_id: req.from_local_peer_id.clone(),
                    ..Default::default()
                },
            )
            .await?;
            let state_str = match msg.state.as_known() {
                Some(MeshMessageState::Completed) => "completed",
                Some(MeshMessageState::Error) => "error",
                Some(MeshMessageState::Interrupted) => "interrupted",
                Some(MeshMessageState::Unknown) => "unknown",
                _ => "running",
            };
            if is_terminal_state(state_str) {
                settled.push(msg);
            }
        }
        let inbox_entries = if req.watch_inbox {
            read_self_inbox_inner(
                state,
                ctx,
                &ReadSelfInboxRequest {
                    org_id: req.org_id.clone(),
                    session_id: req.session_id.clone(),
                    limit: 50,
                    unread_only: true,
                    all_sessions: req.all_sessions,
                    status_filter: req.status_filter,
                    from_peer_filter: req.from_peer_filter.clone(),
                    from_local_peer_id: req.from_local_peer_id.clone(),
                    ..Default::default()
                },
            )
            .await?
            .entries
        } else {
            Vec::new()
        };

        if !settled.is_empty() || !inbox_entries.is_empty() {
            return Ok(WaitMeshEventsResponse {
                settled_messages: settled,
                inbox_entries,
                timed_out: false,
                ..Default::default()
            });
        }
        if Instant::now() >= deadline {
            return Ok(WaitMeshEventsResponse {
                settled_messages: Vec::new(),
                inbox_entries: Vec::new(),
                timed_out: true,
                ..Default::default()
            });
        }
        let step = deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_millis(300));
        if let Some(ref wake) = watch_wake {
            let _ = tokio::time::timeout(step, wake.notified()).await;
        } else {
            tokio::time::sleep(step).await;
        }
    }
}
