//! Managed-agent conversation adapter for BYOM Metal Host VMs
//! (`environments.runtime_backend = 'host'`, #7478).
//!
//! Host-placed VMs run under the host's local VM supervisor (`codewire-local-vmm`)
//! without Kubernetes `sandbox_workspace_bindings` / `cw_runtime_bindings`.
//! Their managed agent conversations run the digest-pinned guest `_agent-driver`
//! binary and store owner-private `MessageRecord` journals inside the VM under
//! `/home/codewire/.local/state/codewire/managed-agents-v1/<guest_env_id>`,
//! accessed strictly through the sealed-memfd `_agent-control` helper over
//! orchestration's authenticated `HostTunnels` daemon channel.

use std::time::Duration;

use codewire_daemon_bridge::client::{DaemonRunInput, DaemonRunOutput, DaemonRunStart};
use codewire_daemon_proto::daemon::v1 as daemon_v1;
use codewire_proto::codewire::v1 as proto;
use codewire_server_core::auth::AuthUser;
use codewire_server_core::{AppError, AppResult};
use serde_json::{Value, json};
use uuid::Uuid;

use super::inbox::parse_inbox_entries;
use super::messages::MeshMessageRow;
use super::peers::is_daemon_session_running;
use super::settlement::{ParsedManagedMessageRecord, parse_single_managed_record};
use crate::api::ApiState;
use crate::api::environment_daemon::{
    connect_running_environment_daemon_bridge_client, list_environment_daemon_sessions_core,
    send_environment_daemon_session_input_core,
};
use crate::workspace_binding::MeshReplyTarget;

const DRIVER_COMMAND: &str = "_agent-driver";
const CONTROL_COMMAND: &str = "_agent-control";
const STATE_ROOT: &str = "/home/codewire/.local/state/codewire/managed-agents-v1";
const HELPER_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_RESPONSE_BYTES: usize = 5 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct HostManagedSessionBinding {
    pub(super) session_id: String,
    pub(super) session_name: String,
    pub(super) executable: String,
    pub(super) guest_environment_id: String,
    pub(super) driver_id: String,
    pub(super) guest_root: String,
}

fn canonical_lowercase_uuid(raw: &str) -> Option<String> {
    let parsed = Uuid::parse_str(raw).ok()?;
    let canonical = parsed.hyphenated().to_string();
    (raw == canonical).then_some(canonical)
}

/// Extracts and verifies the retained guest runtime and `--guest-root` binding
/// from a running or retained `_agent-driver` daemon session record.
pub(super) fn parse_host_managed_session(
    record: &daemon_v1::SessionRecord,
) -> Option<HostManagedSessionBinding> {
    let pos = record
        .command
        .iter()
        .position(|arg| arg == DRIVER_COMMAND)?;
    let executable = record.command.get(pos.checked_sub(1)?)?;
    if !codewire_daemon_proto::verified_guest_runtime::valid_pinned_executable(executable) {
        return None;
    }
    if pos != 1 {
        let expected = codewire_daemon_proto::verified_guest_runtime::command(
            executable,
            &record.command[pos..],
        )
        .ok()?;
        if record.command != expected {
            return None;
        }
    }
    let rest = &record.command[pos + 1..];
    let flag_value = |flag: &str| -> Option<&str> {
        rest.windows(2)
            .find(|pair| pair[0] == flag)
            .map(|pair| pair[1].as_str())
    };
    let guest_environment_id = canonical_lowercase_uuid(flag_value("--environment")?)?;
    let driver_id = canonical_lowercase_uuid(flag_value("--driver-id")?)?;
    let guest_root = flag_value("--guest-root")?;
    let expected_root = format!("{STATE_ROOT}/{guest_environment_id}");
    if guest_root != expected_root {
        return None;
    }
    Some(HostManagedSessionBinding {
        session_id: record.session_id.clone(),
        session_name: record.name.clone(),
        executable: executable.clone(),
        guest_environment_id,
        driver_id,
        guest_root: expected_root,
    })
}

pub(super) fn select_host_managed_session<'a>(
    sessions: &'a [HostManagedSessionBinding],
    target_session: &str,
) -> AppResult<&'a HostManagedSessionBinding> {
    if !target_session.is_empty() {
        return sessions
            .iter()
            .find(|s| s.session_id == target_session || s.session_name == target_session)
            .ok_or_else(|| {
                AppError::NotFound(
                    format!("managed session '{target_session}' not found on target peer").into(),
                )
            });
    }
    match sessions {
        [] => Err(AppError::Precondition(
            "no running managed conversation on target peer".into(),
        )),
        [only] => Ok(only),
        many => {
            let names = many
                .iter()
                .map(|s| super::session_display_label(&s.session_name, &s.session_id))
                .collect::<Vec<_>>()
                .join(", ");
            Err(AppError::BadRequest(
                format!(
                    "multiple running managed conversations on target peer ({names}); specify target_session"
                )
                .into(),
            ))
        }
    }
}

pub(super) async fn is_host_placed_environment(
    pool: &sqlx::PgPool,
    org_id: &str,
    environment_id: &str,
) -> AppResult<bool> {
    let is_host: Option<bool> = sqlx::query_scalar(
        "SELECT (runtime_backend = 'host') FROM environments \
         WHERE id = $1 AND org_id = $2 AND destroyed_at IS NULL",
    )
    .bind(environment_id)
    .bind(org_id)
    .fetch_optional(pool)
    .await?;
    Ok(is_host.unwrap_or(false))
}

pub(super) async fn list_running_host_managed_sessions(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    environment_id: &str,
) -> AppResult<Vec<HostManagedSessionBinding>> {
    let records =
        list_environment_daemon_sessions_core(state, user, org_id, environment_id).await?;
    Ok(records
        .iter()
        .filter(|r| is_daemon_session_running(r))
        .filter_map(parse_host_managed_session)
        .collect())
}

fn driver_deliver_control_line(driver_id: &str, message_id: &str) -> AppResult<Vec<u8>> {
    let mut bytes = serde_json::to_vec(&json!({
        "v": 1,
        "op": "deliver",
        "driver_id": driver_id,
        "message_id": message_id,
    }))
    .map_err(|_| AppError::InternalMsg("encode driver delivery line".into()))?;
    bytes.push(b'\n');
    Ok(bytes)
}

async fn run_guest_agent_control(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    environment_id: &str,
    binding: &HostManagedSessionBinding,
    request: &Value,
) -> AppResult<Vec<u8>> {
    let payload = serde_json::to_vec(request)
        .map_err(|_| AppError::InternalMsg("encode guest control request".into()))?;
    let command = codewire_daemon_proto::verified_guest_runtime::command(
        &binding.executable,
        &[
            CONTROL_COMMAND.to_owned(),
            "--environment".to_owned(),
            binding.guest_environment_id.clone(),
            "--guest-root".to_owned(),
            binding.guest_root.clone(),
        ],
    )
    .map_err(|reason| AppError::Precondition(reason.into()))?;

    let client =
        connect_running_environment_daemon_bridge_client(state, user, org_id, environment_id)
            .await?;
    let (stdout, stderr, exit_code) = tokio::time::timeout(HELPER_TIMEOUT, async move {
        let session = client
            .start_run(DaemonRunStart {
                command,
                working_dir: "/workspace".to_owned(),
                env: Vec::new(),
                user: String::new(),
                allocate_tty: false,
                term: String::new(),
                columns: 0,
                rows: 0,
            })
            .await
            .map_err(|err| {
                AppError::Upstream(format!("start guest agent control failed: {err}").into())
            })?;
        let (input, mut output) = session.into_split();
        input
            .send_input(DaemonRunInput::Stdin(payload))
            .await
            .map_err(|err| {
                AppError::Upstream(format!("write guest agent control stdin failed: {err}").into())
            })?;
        input
            .send_input(DaemonRunInput::CloseStdin)
            .await
            .map_err(|err| {
                AppError::Upstream(format!("close guest agent control stdin failed: {err}").into())
            })?;
        drop(input);

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut exit_code: Option<i32> = None;
        while let Some(frame) = output.next_output().await.map_err(|err| {
            AppError::Upstream(format!("read guest agent control output failed: {err}").into())
        })? {
            match frame {
                DaemonRunOutput::Stdout(chunk) => {
                    if stdout.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
                        return Err(AppError::Upstream(
                            "guest agent control response exceeded 5 MiB limit".into(),
                        ));
                    }
                    stdout.extend_from_slice(&chunk);
                }
                DaemonRunOutput::Stderr(chunk) => {
                    let take = chunk.len().min(4096_usize.saturating_sub(stderr.len()));
                    stderr.extend_from_slice(&chunk[..take]);
                }
                DaemonRunOutput::Exit(code) => exit_code = Some(code),
            }
        }
        Ok::<_, AppError>((stdout, stderr, exit_code))
    })
    .await
    .map_err(|_| AppError::Upstream("guest agent control timed out".into()))??;

    if exit_code != Some(0) {
        let reason = String::from_utf8_lossy(&stderr);
        let trimmed = reason.trim();
        let detail = if trimmed.is_empty() {
            format!("guest managed control exited with {:?}", exit_code)
        } else {
            format!("guest managed control failed: {trimmed}")
        };
        return Err(AppError::Precondition(detail.into()));
    }
    if !stderr.is_empty() {
        return Err(AppError::Upstream(
            "guest managed control emitted unexpected stderr".into(),
        ));
    }
    Ok(stdout)
}

pub(super) async fn queue_and_deliver_host_managed_message(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    environment_id: &str,
    binding: &HostManagedSessionBinding,
    message_id: &str,
    text: &str,
) -> AppResult<()> {
    let queued_bytes = run_guest_agent_control(
        state,
        user,
        org_id,
        environment_id,
        binding,
        &json!({
            "op": "queue",
            "driver_id": binding.driver_id,
            "session_id": binding.session_id,
            "message_id": message_id,
            "action": "message",
            "text": text,
        }),
    )
    .await?;
    let queued: Value = serde_json::from_slice(&queued_bytes)
        .map_err(|_| AppError::Upstream("guest queue returned invalid JSON".into()))?;
    let record = queued
        .get("record")
        .ok_or_else(|| AppError::Upstream("guest queue omitted its message record".into()))?;
    if record.get("id").and_then(Value::as_str) != Some(message_id)
        || record.get("driver_id").and_then(Value::as_str) != Some(binding.driver_id.as_str())
        || record.get("target_session_id").and_then(Value::as_str)
            != Some(binding.session_id.as_str())
    {
        return Err(AppError::Upstream(
            "guest queue returned a mismatched message binding".into(),
        ));
    }
    let initial_state = record
        .get("state")
        .and_then(Value::as_str)
        .unwrap_or("requested");
    if initial_state != "requested" {
        return Ok(());
    }

    let line = driver_deliver_control_line(&binding.driver_id, message_id)?;
    let write_result = send_environment_daemon_session_input_core(
        state,
        user,
        org_id,
        environment_id,
        daemon_v1::SendSessionInputRequest {
            session_id: binding.session_id.clone(),
            data: line,
        },
    )
    .await;
    let (outcome, error_detail) = match &write_result {
        Ok(()) => ("written", Value::Null),
        Err(err) => ("ambiguous_failure", Value::String(err.to_string())),
    };
    // Record the delivery outcome in the guest journal before surfacing any
    // session-input error, matching native_host::deliver.
    let _ = run_guest_agent_control(
        state,
        user,
        org_id,
        environment_id,
        binding,
        &json!({
            "op": "mark_delivery",
            "driver_id": binding.driver_id,
            "session_id": binding.session_id,
            "message_id": message_id,
            "outcome": outcome,
            "error": error_detail,
        }),
    )
    .await?;
    write_result
}

pub(super) async fn read_single_host_managed_message_record(
    state: &ApiState,
    user: &AuthUser,
    row: &MeshMessageRow,
) -> Option<ParsedManagedMessageRecord> {
    let records = list_environment_daemon_sessions_core(state, user, &row.org_id, &row.to_peer_id)
        .await
        .ok()?;
    let session = records.iter().find(|r| r.session_id == row.to_session_id)?;
    let binding = parse_host_managed_session(session)?;
    if !row.to_driver_id.is_empty() && binding.driver_id != row.to_driver_id {
        return None;
    }
    let bytes = run_guest_agent_control(
        state,
        user,
        &row.org_id,
        &row.to_peer_id,
        &binding,
        &json!({
            "op": "get_message",
            "driver_id": binding.driver_id,
            "message_id": row.message_id,
        }),
    )
    .await
    .ok()?;
    let val: Value = serde_json::from_slice(&bytes).ok()?;
    let rec = val.get("record")?;
    if rec.get("id").and_then(Value::as_str) != Some(row.message_id.as_str())
        || rec.get("driver_id").and_then(Value::as_str) != Some(binding.driver_id.as_str())
    {
        return None;
    }
    parse_single_managed_record(&bytes)
}

pub(super) async fn notify_host_sender(
    state: &ApiState,
    user: &AuthUser,
    target: &MeshReplyTarget,
    notify_session: &str,
    framed_text: &str,
) -> AppResult<()> {
    let running =
        list_running_host_managed_sessions(state, user, &target.org_id, &target.from_peer_id)
            .await?;
    let Some(binding) = running
        .iter()
        .find(|s| s.session_id == notify_session || s.session_name == notify_session)
    else {
        return Ok(());
    };
    let notification_id = Uuid::new_v4().hyphenated().to_string();
    queue_and_deliver_host_managed_message(
        state,
        user,
        &target.org_id,
        &target.from_peer_id,
        binding,
        &notification_id,
        framed_text,
    )
    .await
}

pub(super) async fn read_host_self_inbox(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    environment_id: &str,
    requested_session: &str,
    limit: u32,
) -> AppResult<proto::ReadSelfInboxResponse> {
    let running = list_running_host_managed_sessions(state, user, org_id, environment_id).await?;
    let chosen = select_host_managed_session(&running, requested_session)?;
    let limit_usize = usize::try_from(limit).unwrap_or(usize::MAX);
    let bytes = run_guest_agent_control(
        state,
        user,
        org_id,
        environment_id,
        chosen,
        &json!({
            "op": "status",
            "driver_id": chosen.driver_id,
            "session_id": chosen.session_id,
            "limit": limit_usize,
        }),
    )
    .await?;
    let entries = parse_inbox_entries(&bytes, limit_usize);
    Ok(proto::ReadSelfInboxResponse {
        session_id: chosen.session_id.clone(),
        session_name: chosen.session_name.clone(),
        entries,
        ..Default::default()
    })
}
