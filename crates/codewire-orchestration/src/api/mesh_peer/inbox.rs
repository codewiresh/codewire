//! Self-inbox reading for in-sandbox Mesh callers (`MeshPeerService`, #7478).

use chrono::DateTime;
use codewire_proto::codewire::v1 as proto;
use codewire_server_core::connect::{AuthenticatedCaller, sandbox_permission_denied};
use codewire_server_core::{AppError, AppResult};

use super::host_managed::{is_host_placed_environment, read_host_self_inbox};
use super::{
    DEFAULT_INBOX_LIMIT, MAX_INBOX_LIMIT, managed_driver_id, parse_attested_mesh_header,
    sandbox_as_creator_user, select_managed_session, timestamp_from_dt, to_message_state_proto,
};
use crate::api::{ApiState, platform_agents};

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
    let limit = if request.limit == 0 {
        DEFAULT_INBOX_LIMIT
    } else {
        request.limit.min(MAX_INBOX_LIMIT)
    };
    if is_host_placed_environment(&state.pool, &org_id, &environment_id).await? {
        return read_host_self_inbox(
            state,
            &user,
            &org_id,
            &environment_id,
            request.session_id.trim(),
            limit,
        )
        .await;
    }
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

    let entries = parse_inbox_entries(
        &read_resp.record_json,
        usize::try_from(limit).unwrap_or(usize::MAX),
    );
    Ok(proto::ReadSelfInboxResponse {
        session_id: chosen.session_id.clone(),
        session_name: chosen.name.clone(),
        entries,
        ..Default::default()
    })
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
