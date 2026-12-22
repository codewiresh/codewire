//! Passive mailbox delivery, validation, and explicit inbox cursor helpers
//! (`MeshPeerService`, #7785 Phase 2).
//!
//! Preserves the metadata-only PostgreSQL invariant: report text and metadata
//! key/value pairs are validated, hashed into `fingerprint_sha256`, and
//! delivered strictly to the target Sandbox daemon (`AppendMeshMailbox`) or
//! host-side bridge (`LocalMeshDeliverMailboxTask`). PostgreSQL stores only
//! routing IDs, `report_status`, monotonic `seq`, and `mesh_inbox_cursors`.

use std::collections::{BTreeMap, HashSet};

use axum::http::StatusCode;
use buffa::EnumValue;
use codewire_daemon_proto::daemon::v1 as daemon_v1;
use codewire_proto::codewire::v1 as proto;
use codewire_server_core::auth::AuthUser;
use codewire_server_core::{AppError, AppResult};
use sha2::{Digest as _, Sha256};

use super::timestamp_from_dt;
use crate::api::ApiState;
use crate::api::environment_daemon::{
    DaemonRequestBudget, authorize, daemon_session_error, session_client_for_target,
};

pub const MAX_MAILBOX_META_KEYS: usize = 16;
pub const MAX_MAILBOX_META_KEY_BYTES: usize = 64;
pub const MAX_MAILBOX_META_VALUE_BYTES: usize = 512;
pub const MAX_MAILBOX_META_TOTAL_BYTES: usize = 4 * 1024;
pub const MAX_WAIT_MESSAGE_IDS: usize = 32;
pub const MAX_ACK_IDS_PER_REQUEST: usize = 256;
pub const MAX_STORED_ACK_IDS: usize = 2048;
pub const SCOPE_ALL: &str = "__all__";
pub const MESH_AGENT_MESSAGES_NOTIFY_CHANNEL: &str = "mesh_agent_messages";

pub(super) fn target_offline_error(detail: impl Into<String>) -> AppError {
    AppError::Coded {
        status: StatusCode::SERVICE_UNAVAILABLE,
        code: "target_offline",
        detail: detail.into().into(),
    }
}

pub(super) fn report_status_from_proto(
    value: EnumValue<proto::MeshReportStatus>,
) -> AppResult<&'static str> {
    match value.as_known() {
        Some(proto::MeshReportStatus::Unspecified) => Ok("unspecified"),
        Some(proto::MeshReportStatus::Done) => Ok("done"),
        Some(proto::MeshReportStatus::Blocked) => Ok("blocked"),
        Some(proto::MeshReportStatus::Waiting) => Ok("waiting"),
        Some(proto::MeshReportStatus::Progress) => Ok("progress"),
        Some(proto::MeshReportStatus::Failed) => Ok("failed"),
        None => Err(AppError::BadRequest("invalid report status".into())),
    }
}

pub(super) fn report_status_to_proto(raw: &str) -> proto::MeshReportStatus {
    match raw {
        "done" => proto::MeshReportStatus::Done,
        "blocked" => proto::MeshReportStatus::Blocked,
        "waiting" => proto::MeshReportStatus::Waiting,
        "progress" => proto::MeshReportStatus::Progress,
        "failed" => proto::MeshReportStatus::Failed,
        _ => proto::MeshReportStatus::Unspecified,
    }
}

/// Validates `report`, `status`, and `metadata` bounds on `SendMeshMessageRequest`.
/// Returns the canonical DB status string (`unspecified` | `done` | ... | `failed`).
pub(super) fn validate_report_and_metadata(
    request: &proto::SendMeshMessageRequest,
) -> AppResult<&'static str> {
    if request.report && request.allow_terminal {
        return Err(AppError::BadRequest(
            "report=true cannot be combined with allow_terminal=true".into(),
        ));
    }
    let status = report_status_from_proto(request.status)?;
    if request.report && status == "unspecified" {
        return Err(AppError::BadRequest(
            "report=true requires status (done, blocked, waiting, progress, or failed)".into(),
        ));
    }
    if request.metadata.len() > MAX_MAILBOX_META_KEYS {
        return Err(AppError::BadRequest(
            format!("metadata exceeds maximum of {MAX_MAILBOX_META_KEYS} keys").into(),
        ));
    }
    let mut total_bytes = 0usize;
    for (key, value) in &request.metadata {
        if key.is_empty()
            || key.len() > MAX_MAILBOX_META_KEY_BYTES
            || !key
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b'-'))
        {
            return Err(AppError::BadRequest(
                "metadata key must be 1..=64 bytes matching [a-z0-9_.-]".into(),
            ));
        }
        if value.len() > MAX_MAILBOX_META_VALUE_BYTES {
            return Err(AppError::BadRequest(
                format!("metadata value for '{key}' exceeds {MAX_MAILBOX_META_VALUE_BYTES} bytes")
                    .into(),
            ));
        }
        total_bytes = total_bytes.saturating_add(key.len() + value.len());
        if total_bytes > MAX_MAILBOX_META_TOTAL_BYTES {
            return Err(AppError::BadRequest(
                format!("metadata exceeds total limit of {MAX_MAILBOX_META_TOTAL_BYTES} bytes")
                    .into(),
            ));
        }
    }
    Ok(status)
}

/// Computes the idempotency fingerprint for a `SendMeshMessageRequest`.
///
/// For legacy non-report messages without status or metadata, this matches the
/// existing `sha256_hex(&request.text)` digest verbatim so retries across a
/// rolling deploy never spuriously conflict. When `report`, `status`, or
/// `metadata` is set, all of those fields are canonically hashed in too so
/// metadata values remain absent from PostgreSQL while still enforcing
/// idempotency.
pub(super) fn fingerprint_send_request(
    request: &proto::SendMeshMessageRequest,
    status: &str,
) -> String {
    if !request.report && status == "unspecified" && request.metadata.is_empty() {
        return super::sha256_hex(&request.text);
    }
    let mut hasher = Sha256::new();
    hasher.update(b"cw-mesh-send-v2\0");
    hasher.update(if request.report { b"1\0" } else { b"0\0" });
    hasher.update(status.as_bytes());
    hasher.update(b"\0");
    hasher.update(request.text.as_bytes());
    hasher.update(b"\0");
    let sorted: BTreeMap<&str, &str> = request
        .metadata
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    for (k, v) in sorted {
        hasher.update(k.as_bytes());
        hasher.update(b"=");
        hasher.update(v.as_bytes());
        hasher.update(b"\0");
    }
    format!("{:x}", hasher.finalize())
}

pub(super) fn normalize_cursor_scope(all_sessions: bool, session_id: &str) -> String {
    if all_sessions || session_id.trim().is_empty() {
        SCOPE_ALL.to_owned()
    } else {
        session_id.trim().to_owned()
    }
}

#[derive(Clone, Debug, Default)]
pub(super) struct InboxCursor {
    pub(super) acked_through_seq: u64,
    pub(super) acked_message_ids: HashSet<String>,
}

impl InboxCursor {
    pub(super) fn is_acked(&self, seq: u64, message_id: &str) -> bool {
        (seq > 0 && seq <= self.acked_through_seq) || self.acked_message_ids.contains(message_id)
    }
}

#[derive(sqlx::FromRow)]
struct CursorRow {
    acked_through_seq: i64,
    acked_message_ids: Vec<String>,
}

pub(super) async fn load_inbox_cursor(
    pool: &sqlx::PgPool,
    org_id: &str,
    environment_id: &str,
    scope: &str,
) -> AppResult<InboxCursor> {
    let row: Option<CursorRow> = sqlx::query_as(
        "SELECT acked_through_seq, acked_message_ids \
         FROM mesh_inbox_cursors \
         WHERE org_id = $1 AND environment_id = $2 AND scope = $3",
    )
    .bind(org_id)
    .bind(environment_id)
    .bind(scope)
    .fetch_optional(pool)
    .await?;
    Ok(match row {
        Some(row) => InboxCursor {
            acked_through_seq: u64::try_from(row.acked_through_seq).unwrap_or(0),
            acked_message_ids: row.acked_message_ids.into_iter().collect(),
        },
        None => InboxCursor::default(),
    })
}

pub(super) async fn notify_mesh_event(pool: &sqlx::PgPool, payload: &str) {
    let _ = sqlx::query("SELECT pg_notify($1, $2)")
        .bind(MESH_AGENT_MESSAGES_NOTIFY_CHANNEL)
        .bind(payload)
        .execute(pool)
        .await;
}

/// Emits an ID-only live change notice (`mesh_message_changes`) so signed-in
/// Agent Mesh Inbox pages re-fetch over SSE without polling (#7478).
pub(super) async fn notify_mesh_live(pool: &sqlx::PgPool, org_id: &str) {
    if org_id.trim().is_empty() {
        return;
    }
    let _ = sqlx::query("SELECT pg_notify($1, $2)")
        .bind(crate::api::live::MESH_MESSAGE_CHANGES_CHANNEL)
        .bind(org_id.trim())
        .execute(pool)
        .await;
}

/// Appends one passive report into a Cloud Sandbox or BYOM Host VM daemon's
/// owner-private mailbox ring buffer (`DaemonService/AppendMeshMailbox`).
pub(super) async fn append_cloud_mailbox(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    environment_id: &str,
    entry: daemon_v1::DaemonMeshMailboxEntry,
) -> AppResult<bool> {
    let (mut client, token) = session_client_for_target(
        state,
        user,
        org_id,
        environment_id,
        &[],
        DaemonRequestBudget::Control,
    )
    .await
    .map_err(|err| match err {
        AppError::Precondition(msg) | AppError::Upstream(msg) => target_offline_error(msg),
        other => other,
    })?;
    let mut req = authorize(
        daemon_v1::AppendMeshMailboxRequest { entry: Some(entry) },
        &token,
    )?;
    req.set_timeout(std::time::Duration::from_secs(10));
    let resp = client
        .append_mesh_mailbox(req)
        .await
        .map_err(|status| match status.code() {
            tonic::Code::Unavailable | tonic::Code::DeadlineExceeded => {
                target_offline_error("target sandbox daemon is unreachable")
            }
            tonic::Code::Unimplemented => AppError::Precondition(
                "target sandbox daemon does not support passive mailbox reports yet; recreate or update the sandbox".into(),
            ),
            _ => daemon_session_error(status),
        })?
        .into_inner();
    Ok(resp.already_present)
}

/// Reads passive mailbox entries from a Cloud Sandbox or BYOM Host VM daemon.
/// Gracefully returns an empty vector when the daemon is older (`UNIMPLEMENTED`)
/// so existing managed-session `ReadSelfInbox` calls keep working across deploys.
pub(super) async fn read_cloud_mailbox(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    environment_id: &str,
    limit: u32,
    status_filter: &str,
    from_peer_filter: &str,
) -> AppResult<Vec<proto::MeshInboxEntry>> {
    let (mut client, token) = match session_client_for_target(
        state,
        user,
        org_id,
        environment_id,
        &[],
        DaemonRequestBudget::Control,
    )
    .await
    {
        Ok(pair) => pair,
        Err(_) => return Ok(Vec::new()),
    };
    let mut req = authorize(
        daemon_v1::ReadMeshMailboxRequest {
            limit,
            status_filter: if status_filter == "unspecified" {
                String::new()
            } else {
                status_filter.to_owned()
            },
            from_peer_filter: from_peer_filter.to_owned(),
        },
        &token,
    )?;
    req.set_timeout(std::time::Duration::from_secs(10));
    match client.read_mesh_mailbox(req).await {
        Ok(resp) => Ok(resp
            .into_inner()
            .entries
            .into_iter()
            .map(daemon_entry_to_proto)
            .collect()),
        Err(status) if status.code() == tonic::Code::Unimplemented => Ok(Vec::new()),
        Err(status) => Err(daemon_session_error(status)),
    }
}

pub(super) fn daemon_entry_to_proto(
    entry: daemon_v1::DaemonMeshMailboxEntry,
) -> proto::MeshInboxEntry {
    let created_at = entry
        .created_at
        .and_then(|ts| {
            codewire_orchestration_core::time_util::from_unix_timestamp_parts(
                ts.seconds,
                u32::try_from(ts.nanos).unwrap_or(0),
            )
        })
        .map(timestamp_from_dt);
    let metadata = entry.metadata.into_iter().collect();
    proto::MeshInboxEntry {
        message_id: entry.message_id,
        action: "report".to_owned(),
        state: proto::MeshMessageState::Completed.into(),
        from_peer_name: entry.from_peer_name,
        from_session_id: entry.from_session_id,
        text: entry.text,
        reply_text: String::new(),
        error_reason: String::new(),
        created_at: created_at.clone().into(),
        updated_at: created_at.into(),
        status: report_status_to_proto(&entry.status).into(),
        metadata,
        seq: entry.seq,
        acked: false,
        ..Default::default()
    }
}
