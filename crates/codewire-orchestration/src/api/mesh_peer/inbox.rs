//! Self-inbox reading for in-sandbox Mesh callers (`MeshPeerService`, #7478).

use chrono::DateTime;
use codewire_proto::codewire::v1 as proto;
use codewire_server_core::connect::{AuthenticatedCaller, sandbox_permission_denied};
use codewire_server_core::{AppError, AppResult};

use super::host_managed::{is_host_placed_environment, read_host_self_inbox};
use super::local_peers::read_local_peer_mailbox;
use super::mailbox::{
    InboxCursor, load_inbox_cursor, normalize_cursor_scope, read_cloud_mailbox,
    report_status_from_proto, report_status_to_proto,
};
use super::{
    DEFAULT_INBOX_LIMIT, MAX_INBOX_LIMIT, managed_driver_id, parse_attested_mesh_header,
    require_agent_mesh_enabled, sandbox_as_creator_user, select_managed_session, timestamp_from_dt,
    to_message_state_proto,
};
use crate::api::environments::require_environment_access;
use crate::api::{ApiState, platform_agents};

pub async fn read_self_inbox(
    state: &ApiState,
    caller: AuthenticatedCaller<'_>,
    request: &proto::ReadSelfInboxRequest,
) -> AppResult<proto::ReadSelfInboxResponse> {
    let limit = if request.limit == 0 {
        DEFAULT_INBOX_LIMIT
    } else {
        request.limit.min(MAX_INBOX_LIMIT)
    };
    let status_filter = report_status_from_proto(request.status_filter)?;
    let from_filter = request.from_peer_filter.trim();
    let scope = normalize_cursor_scope(request.all_sessions, &request.session_id);

    let (user, org_id, environment_id, is_local_peer) = match caller {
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
                false,
            )
        }
        AuthenticatedCaller::User(user) => {
            let local_peer = request.from_local_peer_id.trim();
            let target_peer = request.target_peer_id.trim();
            if local_peer.is_empty() && target_peer.is_empty() {
                return Err(AppError::BadRequest(
                    "ReadSelfInbox is for in-sandbox callers; use EnvironmentAgentService".into(),
                ));
            }
            require_agent_mesh_enabled(state)?;
            let org_id = request.org_id.trim();
            if org_id.is_empty() {
                return Err(AppError::BadRequest("org_id is required".into()));
            }
            if !local_peer.is_empty() {
                let snap =
                    state
                        .local_mesh_peers
                        .verify_caller(&user.user_id, org_id, local_peer)?;
                (user.clone(), snap.org_id, snap.peer_id, true)
            } else if let Ok(snap) =
                state
                    .local_mesh_peers
                    .verify_caller(&user.user_id, org_id, target_peer)
            {
                (user.clone(), snap.org_id, snap.peer_id, true)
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
                (
                    user.clone(),
                    org_id.to_owned(),
                    target_peer.to_owned(),
                    false,
                )
            }
        }
    };

    let cursor = load_inbox_cursor(&state.pool, &org_id, &environment_id, &scope).await?;
    let want_orchestration_mode = request.all_sessions
        || request.unread_only
        || status_filter != "unspecified"
        || !from_filter.is_empty();

    if is_local_peer {
        let raw_entries = read_local_peer_mailbox(
            state,
            &environment_id,
            limit,
            report_status_to_proto(status_filter),
            from_filter,
        )
        .await?;
        let entries = finalize_inbox_entries(
            raw_entries,
            &cursor,
            request.unread_only,
            status_filter,
            from_filter,
            usize::try_from(limit).unwrap_or(usize::MAX),
        );
        return Ok(proto::ReadSelfInboxResponse {
            session_id: String::new(),
            session_name: "mailbox".to_owned(),
            entries,
            acked_through_seq: cursor.acked_through_seq,
            ..Default::default()
        });
    }

    let mut mailbox_entries = read_cloud_mailbox(
        state,
        &user,
        &org_id,
        &environment_id,
        limit,
        status_filter,
        from_filter,
    )
    .await?;

    if is_host_placed_environment(&state.pool, &org_id, &environment_id).await? {
        let mut resp = match read_host_self_inbox(
            state,
            &user,
            &org_id,
            &environment_id,
            request.session_id.trim(),
            limit,
        )
        .await
        {
            Ok(resp) => resp,
            Err(_) if want_orchestration_mode || !mailbox_entries.is_empty() => {
                proto::ReadSelfInboxResponse {
                    session_id: String::new(),
                    session_name: "mailbox".to_owned(),
                    entries: Vec::new(),
                    ..Default::default()
                }
            }
            Err(err) => return Err(err),
        };
        if request.all_sessions || request.session_id.trim().is_empty() {
            resp.entries.append(&mut mailbox_entries);
        }
        resp.entries = finalize_inbox_entries(
            resp.entries,
            &cursor,
            request.unread_only,
            status_filter,
            from_filter,
            usize::try_from(limit).unwrap_or(usize::MAX),
        );
        resp.acked_through_seq = cursor.acked_through_seq;
        return Ok(resp);
    }

    let mut session_id_out = String::new();
    let mut session_name_out = String::new();
    let mut combined: Vec<proto::MeshInboxEntry> = Vec::new();
    if request.all_sessions || request.session_id.trim().is_empty() {
        combined.append(&mut mailbox_entries);
    }

    let managed_info = platform_agents::info(
        state,
        &user,
        &proto::GetEnvironmentAgentInfoRequest {
            org_id: org_id.clone(),
            environment_id: environment_id.clone(),
            ..Default::default()
        },
    )
    .await;

    match managed_info {
        Ok(info) => {
            if let Some(scope_obj) = info.scope.into_option() {
                let listed = platform_agents::list(
                    state,
                    &user,
                    &proto::ListEnvironmentAgentsRequest {
                        org_id: org_id.clone(),
                        environment_id: environment_id.clone(),
                        expected_scope: Some(scope_obj.clone()).into(),
                        ..Default::default()
                    },
                )
                .await?;

                let targets: Vec<_> = if request.all_sessions {
                    listed.sessions
                } else {
                    match select_managed_session(&listed.sessions, request.session_id.trim()) {
                        Ok(chosen) => vec![chosen.clone()],
                        Err(_) if want_orchestration_mode || !combined.is_empty() => Vec::new(),
                        Err(err) => return Err(err),
                    }
                };

                for chosen in targets {
                    if session_id_out.is_empty() && !request.all_sessions {
                        session_id_out = chosen.session_id.clone();
                        session_name_out = chosen.name.clone();
                    }
                    if let Ok(read_resp) = platform_agents::read(
                        state,
                        &user,
                        &proto::ReadEnvironmentAgentRequest {
                            org_id: org_id.clone(),
                            environment_id: environment_id.clone(),
                            expected_scope: Some(scope_obj.clone()).into(),
                            session_id: chosen.session_id.clone(),
                            driver_id: managed_driver_id(&chosen.session_id),
                            expected_launch_generation: chosen.launch_generation,
                            kind: proto::EnvironmentAgentRecordKind::Current.into(),
                            limit,
                            ..Default::default()
                        },
                    )
                    .await
                    {
                        combined.extend(parse_inbox_entries(
                            &read_resp.record_json,
                            usize::try_from(limit).unwrap_or(usize::MAX),
                        ));
                    }
                }
            } else if !want_orchestration_mode && combined.is_empty() {
                return Err(AppError::Precondition(
                    "sandbox has no active managed agent runtime".into(),
                ));
            }
        }
        Err(_) if want_orchestration_mode || !combined.is_empty() => {}
        Err(err) => return Err(err),
    }

    if session_name_out.is_empty() && (request.all_sessions || !combined.is_empty()) {
        session_name_out = "mailbox".to_owned();
    }
    let entries = finalize_inbox_entries(
        combined,
        &cursor,
        request.unread_only,
        status_filter,
        from_filter,
        usize::try_from(limit).unwrap_or(usize::MAX),
    );
    Ok(proto::ReadSelfInboxResponse {
        session_id: session_id_out,
        session_name: session_name_out,
        entries,
        acked_through_seq: cursor.acked_through_seq,
        ..Default::default()
    })
}

fn finalize_inbox_entries(
    entries: Vec<proto::MeshInboxEntry>,
    cursor: &InboxCursor,
    unread_only: bool,
    status_filter: &str,
    from_filter: &str,
    limit: usize,
) -> Vec<proto::MeshInboxEntry> {
    let mut filtered: Vec<proto::MeshInboxEntry> = entries
        .into_iter()
        .filter_map(|mut entry| {
            entry.acked = cursor.is_acked(entry.seq, &entry.message_id);
            if unread_only && entry.acked {
                return None;
            }
            if status_filter != "unspecified" {
                let matches = entry
                    .status
                    .as_known()
                    .is_some_and(|st| st == report_status_to_proto(status_filter));
                if !matches {
                    return None;
                }
            }
            if !from_filter.is_empty() && entry.from_peer_name != from_filter {
                return None;
            }
            Some(entry)
        })
        .collect();
    filtered.sort_by_key(|entry| {
        let secs = entry.created_at.as_option().map_or(0, |ts| ts.seconds);
        let nanos = entry.created_at.as_option().map_or(0, |ts| ts.nanos);
        (secs, nanos, entry.seq)
    });
    let start = filtered.len().saturating_sub(limit);
    filtered.drain(..start);
    filtered
}

fn parse_rfc3339_timestamp(raw: Option<&str>) -> Option<buffa_types::Timestamp> {
    let raw = raw?.trim();
    if raw.is_empty() {
        return None;
    }
    let parsed = DateTime::parse_from_rfc3339(raw).ok()?;
    Some(timestamp_from_dt(parsed.with_timezone(&chrono::Utc)))
}

pub(super) fn parse_inbox_entries(record_json: &[u8], limit: usize) -> Vec<proto::MeshInboxEntry> {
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
            let text = item
                .get("text")
                .or_else(|| item.get("prompt"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_owned();
            let attested = parse_attested_mesh_header(&text);
            let explicit_peer = item
                .get("from_peer_name")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let explicit_session = item
                .get("from_session_id")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let from_peer_name = if !explicit_peer.is_empty() {
                explicit_peer.to_owned()
            } else {
                attested
                    .as_ref()
                    .map_or_else(String::new, |a| a.from_peer_name.clone())
            };
            let from_session_id = if !explicit_session.is_empty() {
                explicit_session.to_owned()
            } else {
                attested
                    .as_ref()
                    .map_or_else(String::new, |a| a.from_session_id.clone())
            };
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
                from_peer_name,
                from_session_id,
                text,
                reply_text: item
                    .get("result")
                    .or_else(|| item.get("reply_text"))
                    .or_else(|| item.get("reply"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_owned(),
                error_reason: item
                    .get("error")
                    .or_else(|| item.get("error_reason"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_owned(),
                created_at: parse_rfc3339_timestamp(
                    item.get("created_at").and_then(|v| v.as_str()),
                )
                .into(),
                updated_at: parse_rfc3339_timestamp(
                    item.get("updated_at").and_then(|v| v.as_str()),
                )
                .into(),
                ..Default::default()
            }
        })
        .collect()
}
