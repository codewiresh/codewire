//! Managed agent conversation discovery, inbox reading, and inbound task
//! delivery on Mesh-attached Trusted Local Hosts (#7478).

use codewire_daemon::client::{SessionClient, v1 as daemon_v1};
use codewire_local_vmm::local_mesh_guest::{
    LocalMeshGuestError, daemon_session_to_peer_session, is_daemon_session_running,
    parse_inbox_entries, to_message_state_proto,
};
use codewire_proto::codewire::v1 as proto;

use super::*;

const DEFAULT_HOST_INBOX_LIMIT: u32 = 20;
const MAX_HOST_INBOX_LIMIT: u32 = 100;

fn running_host_managed_conversations(
    environment: &HostEnvironment,
    records: &[daemon_v1::SessionRecord],
) -> Vec<ManagedConversation> {
    records
        .iter()
        .filter(|r| is_daemon_session_running(r))
        .filter_map(|r| {
            managed_conversation(environment, host_environment_session_view(r.clone())).ok()
        })
        .collect()
}

fn select_host_managed_conversation<'a>(
    conversations: &'a [ManagedConversation],
    target_session: &str,
) -> Result<&'a ManagedConversation, LocalMeshGuestError> {
    let trimmed = target_session.trim();
    if !trimmed.is_empty() {
        return conversations
            .iter()
            .find(|c| c.session.session_id == trimmed || c.session.name == trimmed)
            .ok_or_else(|| {
                LocalMeshGuestError::NotFound(format!(
                    "managed session '{trimmed}' not found on target peer"
                ))
            });
    }
    match conversations {
        [] => Err(LocalMeshGuestError::Precondition(
            "no running managed conversation on target peer".into(),
        )),
        [only] => Ok(only),
        many => {
            let names = many
                .iter()
                .map(|c| {
                    let name = c.session.name.trim();
                    if name.is_empty() {
                        c.session.session_id.as_str()
                    } else {
                        name
                    }
                })
                .collect::<Vec<_>>()
                .join(", ");
            Err(LocalMeshGuestError::BadRequest(format!(
                "multiple running managed conversations on target peer ({names}); specify target_session"
            )))
        }
    }
}

/// Converts `_host-daemon` session records into `MeshPeerSession` entries,
/// enriching running managed conversations with their configured `AgentKind`
/// and live `active_message_id` busy state.
pub(crate) fn host_peer_sessions(
    environment: &HostEnvironment,
    records: &[daemon_v1::SessionRecord],
) -> Vec<proto::MeshPeerSession> {
    records
        .iter()
        .filter(|r| is_daemon_session_running(r))
        .map(|r| {
            let mut peer_session = daemon_session_to_peer_session(r);
            if let Ok(conv) =
                managed_conversation(environment, host_environment_session_view(r.clone()))
            {
                peer_session.managed = true;
                peer_session.agent_kind = conv.config.agent.name().to_owned();
                if let Ok(Some(state)) = read_optional::<DriverState>(&conv.dir.join("state.json"))
                {
                    peer_session.busy = state.active_message_id.is_some();
                }
            }
            peer_session
        })
        .collect()
}

/// Reads `ReadSelfInbox` entries for a running managed conversation on a
/// Trusted Local Host, parsing server-attested `[Mesh message …]` and
/// `[Mesh reply …]` headers.
pub(crate) fn read_host_self_inbox(
    environment: &HostEnvironment,
    records: &[daemon_v1::SessionRecord],
    requested_session: &str,
    limit: u32,
) -> Result<proto::ReadSelfInboxResponse, LocalMeshGuestError> {
    let running = running_host_managed_conversations(environment, records);
    let chosen = select_host_managed_conversation(&running, requested_session)?;
    let effective_limit = if limit == 0 {
        DEFAULT_HOST_INBOX_LIMIT
    } else {
        limit.min(MAX_HOST_INBOX_LIMIT)
    };
    let limit_usize = usize::try_from(effective_limit).unwrap_or(usize::MAX);
    let messages = list_messages(&chosen.dir).map_err(|err| {
        LocalMeshGuestError::Upstream(format!("read host managed inbox failed: {err}"))
    })?;
    let start = messages.len().saturating_sub(limit_usize);
    let serialized = serde_json::to_vec(&messages[start..])
        .map_err(|_| LocalMeshGuestError::Upstream("serialize host inbox records".into()))?;
    let entries = parse_inbox_entries(&serialized, limit_usize);
    Ok(proto::ReadSelfInboxResponse {
        session_id: chosen.session.session_id.clone(),
        session_name: chosen.session.name.clone(),
        entries,
        ..Default::default()
    })
}

/// Queues and delivers an inbound Mesh message into a running managed
/// conversation on a Trusted Local Host without blocking on a busy turn.
pub(crate) async fn deliver_host_managed_message(
    client: &SessionClient,
    environment: &HostEnvironment,
    records: &[daemon_v1::SessionRecord],
    message_id: &str,
    target_session: &str,
    framed_text: &str,
) -> Result<proto::LocalMeshDeliverManagedResult, LocalMeshGuestError> {
    let message_id = canonical_uuid(message_id).map_err(|_| {
        LocalMeshGuestError::BadRequest("message_id must be a canonical UUID".into())
    })?;
    let running = running_host_managed_conversations(environment, records);
    let chosen = select_host_managed_conversation(&running, target_session)?;
    let mut record = MessageRecord::new(
        &chosen.config.driver_id,
        &chosen.session.session_id,
        MessageAction::Message,
        framed_text.to_owned(),
    );
    record.id = message_id.clone();

    match write_host_message(client, &chosen.dir, &record).await {
        Ok(Delivery::Written) => Ok(proto::LocalMeshDeliverManagedResult {
            session_id: chosen.session.session_id.clone(),
            session_name: chosen.session.name.clone(),
            driver_id: chosen.config.driver_id.clone(),
            ..Default::default()
        }),
        Ok(Delivery::Failed(failed)) => {
            Err(LocalMeshGuestError::Upstream(failed.error.unwrap_or_else(
                || format!("host driver delivery failed ({})", failed.state.name()),
            )))
        }
        Err(err) => {
            if let Ok(existing) = load_message(&chosen.dir, &message_id)
                && existing.driver_id == chosen.config.driver_id
            {
                return Ok(proto::LocalMeshDeliverManagedResult {
                    session_id: chosen.session.session_id.clone(),
                    session_name: chosen.session.name.clone(),
                    driver_id: chosen.config.driver_id.clone(),
                    ..Default::default()
                });
            }
            Err(LocalMeshGuestError::Upstream(format!(
                "deliver host managed message failed: {err}"
            )))
        }
    }
}

/// Reads a single `MessageRecord` by `(driver_id, message_id)` for Mesh
/// reconciliation without exposing sibling inbox entries.
pub(crate) fn read_host_managed_record(
    environment: &HostEnvironment,
    message_id: &str,
    session_id: &str,
    driver_id: &str,
) -> proto::LocalMeshReadManagedRecordResult {
    let not_found = || proto::LocalMeshReadManagedRecordResult {
        found: false,
        ..Default::default()
    };
    let Ok(message_id) = canonical_uuid(message_id) else {
        return not_found();
    };
    let Ok(driver_id) = canonical_uuid(driver_id) else {
        return not_found();
    };
    let Ok(dir) = driver_dir(environment, &driver_id) else {
        return not_found();
    };
    let Ok(record) = load_message(&dir, &message_id) else {
        return not_found();
    };
    if record.driver_id != driver_id
        || (!session_id.is_empty() && record.target_session_id != session_id)
    {
        return not_found();
    }
    proto::LocalMeshReadManagedRecordResult {
        found: true,
        state: to_message_state_proto(record.state.name()).into(),
        reply_text: record.result.unwrap_or_default(),
        error_reason: record.error.unwrap_or_default(),
        ..Default::default()
    }
}

/// Delivers an attested `[Mesh reply …]` notification back into the sender
/// session on a Trusted Local Host (managed conversation or terminal session).
pub(crate) async fn deliver_host_mesh_reply(
    client: &SessionClient,
    environment: &HostEnvironment,
    records: &[daemon_v1::SessionRecord],
    session_id: &str,
    framed_notification: &str,
) -> bool {
    let Some(target) = records
        .iter()
        .filter(|r| is_daemon_session_running(r))
        .find(|s| s.session_id == session_id || s.name == session_id)
    else {
        return false;
    };
    if let Ok(conv) =
        managed_conversation(environment, host_environment_session_view(target.clone()))
    {
        let record = MessageRecord::new(
            &conv.config.driver_id,
            &conv.session.session_id,
            MessageAction::Message,
            framed_notification.to_owned(),
        );
        matches!(
            write_host_message(client, &conv.dir, &record).await,
            Ok(Delivery::Written)
        )
    } else {
        let mut data = framed_notification.as_bytes().to_vec();
        data.push(if target.pty { b'\r' } else { b'\n' });
        client.send_input(&target.session_id, data).await.is_ok()
    }
}
