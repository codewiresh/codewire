//! Guest-daemon Mesh session, inbox, and inbound task execution helpers for
//! local microVMs (#7478).
//!
//! Operates strictly over the supervisor's private `hybrid_vsock` channel into
//! one local VM's guest daemon. Managed conversations run the digest-pinned
//! guest `_agent-driver` binary and store owner-private `MessageRecord`
//! journals under `/home/codewire/.local/state/codewire/managed-agents-v1/<id>`,
//! accessed through the sealed-memfd `_agent-control` helper.

use std::path::PathBuf;
use std::time::Duration;

use buffa_types::Timestamp;
use codewire_daemon::client::{SessionClient, v1 as daemon_v1};
use codewire_daemon_bridge::client::{
    DaemonClient, DaemonRunInput, DaemonRunOutput, DaemonRunStart,
};
use codewire_proto::codewire::v1 as proto;
use connectrpc::ConnectError;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

/// Capability payload served by `cw __native-mesh-peer-bridge` on
/// `GET /_bridge/self` over `mesh-peer.sock`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeSelfPayload {
    pub org_id: String,
    pub capabilities: Vec<String>,
}

const DRIVER_COMMAND: &str = "_agent-driver";
const CONTROL_COMMAND: &str = "_agent-control";
const STATE_ROOT: &str = "/home/codewire/.local/state/codewire/managed-agents-v1";
const HELPER_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_CONTROL_RESPONSE_BYTES: usize = 5 * 1024 * 1024;
const MAX_EXEC_OUTPUT_BYTES: usize = 256 * 1024;
const DEFAULT_EXEC_TIMEOUT_SECONDS: u32 = 60;
const MAX_EXEC_TIMEOUT_SECONDS: u32 = 300;
const DEFAULT_INBOX_LIMIT: u32 = 20;
const MAX_INBOX_LIMIT: u32 = 100;

/// Typed errors for guest-daemon Mesh operations, convertible to Connect RPC
/// errors or the bridge task wire error prefix (`not_found:`, `bad_request:`,
/// `precondition:`, `timeout:`).
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum LocalMeshGuestError {
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    BadRequest(String),
    #[error("{0}")]
    Precondition(String),
    #[error("{0}")]
    Timeout(String),
    #[error("{0}")]
    Upstream(String),
}

impl LocalMeshGuestError {
    pub fn into_connect_error(self) -> ConnectError {
        match self {
            Self::NotFound(msg) => ConnectError::not_found(msg),
            Self::BadRequest(msg) => ConnectError::invalid_argument(msg),
            Self::Precondition(msg) => ConnectError::failed_precondition(msg),
            Self::Timeout(msg) => ConnectError::deadline_exceeded(msg),
            Self::Upstream(msg) => ConnectError::unavailable(msg),
        }
    }

    pub fn to_wire_error(&self) -> String {
        match self {
            Self::NotFound(msg) => format!("not_found: {msg}"),
            Self::BadRequest(msg) => format!("bad_request: {msg}"),
            Self::Precondition(msg) => format!("precondition: {msg}"),
            Self::Timeout(msg) => format!("timeout: {msg}"),
            Self::Upstream(msg) => msg.clone(),
        }
    }
}

/// Paired `SessionClient` + `DaemonClient` sharing one `hybrid_vsock` channel.
#[derive(Clone)]
pub struct LocalGuestDaemonClients {
    pub sessions: SessionClient,
    pub daemon: DaemonClient,
}

impl LocalGuestDaemonClients {
    pub async fn connect(
        hybrid_socket: PathBuf,
        guest_port: u32,
        generation_capability: &str,
    ) -> Result<Self, LocalMeshGuestError> {
        let target = crate::hybrid_vsock::HybridVsockTarget::new(hybrid_socket, guest_port)
            .map_err(|_| {
                LocalMeshGuestError::Upstream("local environment daemon is unavailable".into())
            })?;
        let channel = target.connect_channel().await.map_err(|_| {
            LocalMeshGuestError::Upstream("local environment daemon is unavailable".into())
        })?;
        let sessions = SessionClient::from_channel(channel.clone(), generation_capability)
            .map_err(|_| {
                LocalMeshGuestError::Upstream("local environment daemon is unavailable".into())
            })?;
        let daemon = DaemonClient::from_channel(channel, generation_capability).map_err(|_| {
            LocalMeshGuestError::Upstream("local environment daemon is unavailable".into())
        })?;
        Ok(Self { sessions, daemon })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalManagedSessionBinding {
    pub session_id: String,
    pub session_name: String,
    pub executable: String,
    pub guest_environment_id: String,
    pub driver_id: String,
    pub guest_root: String,
}

fn canonical_lowercase_uuid(raw: &str) -> Option<String> {
    let parsed = Uuid::parse_str(raw).ok()?;
    let canonical = parsed.hyphenated().to_string();
    (raw == canonical).then_some(canonical)
}

pub fn is_managed_driver_command(command: &[String]) -> bool {
    command
        .iter()
        .any(|arg| arg == DRIVER_COMMAND || arg == "__platform-agent-driver")
}

pub fn is_daemon_session_running(record: &daemon_v1::SessionRecord) -> bool {
    let public = codewire_daemon_bridge::session::public_session(record.clone());
    matches!(
        public.state.as_known(),
        Some(proto::EnvironmentSessionState::Running | proto::EnvironmentSessionState::Starting)
    )
}

pub fn daemon_session_to_peer_session(record: &daemon_v1::SessionRecord) -> proto::MeshPeerSession {
    let public = codewire_daemon_bridge::session::public_session(record.clone());
    let managed = is_managed_driver_command(&record.command);
    let state = match public.state.as_known() {
        Some(proto::EnvironmentSessionState::Starting) => "starting",
        Some(proto::EnvironmentSessionState::Running) => "running",
        Some(proto::EnvironmentSessionState::Exited) => "exited",
        Some(proto::EnvironmentSessionState::Stopped) => "stopped",
        Some(proto::EnvironmentSessionState::Failed) => "failed",
        _ => "unspecified",
    };
    let (agent_kind, busy) = match public.program_status.as_option() {
        Some(status) => (
            if managed {
                status.app.clone()
            } else {
                String::new()
            },
            matches!(
                status.state.as_known(),
                Some(proto::EnvironmentSessionProgramStatusState::Working)
            ),
        ),
        None => (String::new(), false),
    };
    proto::MeshPeerSession {
        session_id: record.session_id.clone(),
        name: record.name.clone(),
        managed,
        agent_kind,
        state: state.to_owned(),
        busy,
        ..Default::default()
    }
}

pub fn parse_local_managed_session(
    record: &daemon_v1::SessionRecord,
) -> Option<LocalManagedSessionBinding> {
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
    Some(LocalManagedSessionBinding {
        session_id: record.session_id.clone(),
        session_name: record.name.clone(),
        executable: executable.clone(),
        guest_environment_id,
        driver_id,
        guest_root: expected_root,
    })
}

pub async fn list_running_peer_sessions(
    clients: &LocalGuestDaemonClients,
) -> Result<Vec<proto::MeshPeerSession>, LocalMeshGuestError> {
    clients.sessions.require_ready().await.map_err(|err| {
        LocalMeshGuestError::Upstream(format!("local environment daemon is not ready: {err}"))
    })?;
    let records = clients.sessions.list().await.map_err(|err| {
        LocalMeshGuestError::Upstream(format!("list local daemon sessions failed: {err}"))
    })?;
    Ok(records
        .iter()
        .filter(|r| is_daemon_session_running(r))
        .map(daemon_session_to_peer_session)
        .collect())
}

fn select_managed_session<'a>(
    sessions: &'a [LocalManagedSessionBinding],
    target_session: &str,
) -> Result<&'a LocalManagedSessionBinding, LocalMeshGuestError> {
    let trimmed = target_session.trim();
    if !trimmed.is_empty() {
        return sessions
            .iter()
            .find(|s| s.session_id == trimmed || s.session_name == trimmed)
            .ok_or_else(|| {
                LocalMeshGuestError::NotFound(format!(
                    "managed session '{trimmed}' not found on target peer"
                ))
            });
    }
    match sessions {
        [] => Err(LocalMeshGuestError::Precondition(
            "no running managed conversation on target peer".into(),
        )),
        [only] => Ok(only),
        many => {
            let names = many
                .iter()
                .map(|s| {
                    let name = s.session_name.trim();
                    if name.is_empty() {
                        s.session_id.as_str()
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

pub fn select_terminal_daemon_session<'a>(
    sessions: &'a [daemon_v1::SessionRecord],
    target_session: &str,
) -> Result<&'a daemon_v1::SessionRecord, LocalMeshGuestError> {
    let trimmed = target_session.trim();
    if !trimmed.is_empty() {
        let chosen = sessions
            .iter()
            .find(|s| s.session_id == trimmed || s.name == trimmed)
            .ok_or_else(|| {
                LocalMeshGuestError::NotFound(format!(
                    "running session '{trimmed}' not found on target peer"
                ))
            })?;
        if is_managed_driver_command(&chosen.command) {
            return Err(LocalMeshGuestError::BadRequest(format!(
                "session '{trimmed}' is a managed agent conversation; omit --terminal to message it"
            )));
        }
        return Ok(chosen);
    }
    let terminals: Vec<_> = sessions
        .iter()
        .filter(|s| !is_managed_driver_command(&s.command))
        .collect();
    match terminals.as_slice() {
        [] => Err(LocalMeshGuestError::Precondition(
            "no running terminal session on target peer".into(),
        )),
        [only] => Ok(*only),
        _ => Err(LocalMeshGuestError::BadRequest(
            "multiple terminal sessions on target peer; specify target_session".into(),
        )),
    }
}

async fn run_guest_agent_control(
    daemon: &DaemonClient,
    binding: &LocalManagedSessionBinding,
    request: &Value,
) -> Result<Vec<u8>, LocalMeshGuestError> {
    let payload = serde_json::to_vec(request)
        .map_err(|_| LocalMeshGuestError::Upstream("encode guest control request".into()))?;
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
    .map_err(|reason| LocalMeshGuestError::Precondition(reason.to_owned()))?;

    let daemon = daemon.clone();
    let (stdout, stderr, exit_code) = tokio::time::timeout(HELPER_TIMEOUT, async move {
        let session = daemon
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
                LocalMeshGuestError::Upstream(format!("start guest agent control failed: {err}"))
            })?;
        let (input, mut output) = session.into_split();
        input
            .send_input(DaemonRunInput::Stdin(payload))
            .await
            .map_err(|err| {
                LocalMeshGuestError::Upstream(format!(
                    "write guest agent control stdin failed: {err}"
                ))
            })?;
        input
            .send_input(DaemonRunInput::CloseStdin)
            .await
            .map_err(|err| {
                LocalMeshGuestError::Upstream(format!(
                    "close guest agent control stdin failed: {err}"
                ))
            })?;
        drop(input);

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut exit_code: Option<i32> = None;
        while let Some(frame) = output.next_output().await.map_err(|err| {
            LocalMeshGuestError::Upstream(format!("read guest agent control output failed: {err}"))
        })? {
            match frame {
                DaemonRunOutput::Stdout(chunk) => {
                    if stdout.len().saturating_add(chunk.len()) > MAX_CONTROL_RESPONSE_BYTES {
                        return Err(LocalMeshGuestError::Upstream(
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
        Ok::<_, LocalMeshGuestError>((stdout, stderr, exit_code))
    })
    .await
    .map_err(|_| LocalMeshGuestError::Timeout("guest agent control timed out".into()))??;

    if exit_code != Some(0) {
        let reason = String::from_utf8_lossy(&stderr);
        let trimmed = reason.trim();
        let detail = if trimmed.is_empty() {
            format!("guest managed control exited with {exit_code:?}")
        } else {
            format!("guest managed control failed: {trimmed}")
        };
        return Err(LocalMeshGuestError::Precondition(detail));
    }
    if !stderr.is_empty() {
        return Err(LocalMeshGuestError::Upstream(
            "guest managed control emitted unexpected stderr".into(),
        ));
    }
    Ok(stdout)
}

fn driver_deliver_control_line(
    driver_id: &str,
    message_id: &str,
) -> Result<Vec<u8>, LocalMeshGuestError> {
    let mut bytes = serde_json::to_vec(&json!({
        "v": 1,
        "op": "deliver",
        "driver_id": driver_id,
        "message_id": message_id,
    }))
    .map_err(|_| LocalMeshGuestError::Upstream("encode driver delivery line".into()))?;
    bytes.push(b'\n');
    Ok(bytes)
}

async fn queue_and_deliver_managed(
    daemon: &DaemonClient,
    binding: &LocalManagedSessionBinding,
    message_id: &str,
    text: &str,
) -> Result<(), LocalMeshGuestError> {
    let queued_bytes = run_guest_agent_control(
        daemon,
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
        .map_err(|_| LocalMeshGuestError::Upstream("guest queue returned invalid JSON".into()))?;
    let record = queued.get("record").ok_or_else(|| {
        LocalMeshGuestError::Upstream("guest queue omitted its message record".into())
    })?;
    if record.get("id").and_then(Value::as_str) != Some(message_id)
        || record.get("driver_id").and_then(Value::as_str) != Some(binding.driver_id.as_str())
        || record.get("target_session_id").and_then(Value::as_str)
            != Some(binding.session_id.as_str())
    {
        return Err(LocalMeshGuestError::Upstream(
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
    let write_result = daemon
        .send_session_input(daemon_v1::SendSessionInputRequest {
            session_id: binding.session_id.clone(),
            data: line,
        })
        .await
        .map_err(|err| LocalMeshGuestError::Upstream(format!("deliver session input: {err}")));
    let (outcome, error_detail) = match &write_result {
        Ok(()) => ("written", Value::Null),
        Err(err) => ("ambiguous_failure", Value::String(err.to_string())),
    };
    let _ = run_guest_agent_control(
        daemon,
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

pub async fn read_self_inbox_via_daemon(
    clients: &LocalGuestDaemonClients,
    requested_session: &str,
    limit: u32,
) -> Result<proto::ReadSelfInboxResponse, LocalMeshGuestError> {
    clients.sessions.require_ready().await.map_err(|err| {
        LocalMeshGuestError::Upstream(format!("local environment daemon is not ready: {err}"))
    })?;
    let records = clients.sessions.list().await.map_err(|err| {
        LocalMeshGuestError::Upstream(format!("list local daemon sessions failed: {err}"))
    })?;
    let running: Vec<_> = records
        .iter()
        .filter(|r| is_daemon_session_running(r))
        .filter_map(parse_local_managed_session)
        .collect();
    let chosen = select_managed_session(&running, requested_session)?;
    let effective_limit = if limit == 0 {
        DEFAULT_INBOX_LIMIT
    } else {
        limit.min(MAX_INBOX_LIMIT)
    };
    let limit_usize = usize::try_from(effective_limit).unwrap_or(usize::MAX);
    let bytes = run_guest_agent_control(
        &clients.daemon,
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

pub async fn execute_local_mesh_task(
    clients: &LocalGuestDaemonClients,
    task: proto::LocalMeshPeerTask,
) -> Result<Option<proto::complete_local_mesh_peer_task_request::Output>, LocalMeshGuestError> {
    use proto::complete_local_mesh_peer_task_request::Output;
    use proto::local_mesh_peer_task::Kind;

    let Some(kind) = task.kind else {
        return Err(LocalMeshGuestError::BadRequest("missing task kind".into()));
    };
    match kind {
        Kind::DeliverManaged(req) => {
            clients.sessions.require_ready().await.map_err(|err| {
                LocalMeshGuestError::Upstream(format!("local daemon not ready: {err}"))
            })?;
            let records = clients.sessions.list().await.map_err(|err| {
                LocalMeshGuestError::Upstream(format!("list daemon sessions: {err}"))
            })?;
            let running: Vec<_> = records
                .iter()
                .filter(|r| is_daemon_session_running(r))
                .filter_map(parse_local_managed_session)
                .collect();
            let chosen = select_managed_session(&running, &req.target_session)?;
            queue_and_deliver_managed(&clients.daemon, chosen, &req.message_id, &req.framed_text)
                .await?;
            Ok(Some(Output::DeliverManaged(Box::new(
                proto::LocalMeshDeliverManagedResult {
                    session_id: chosen.session_id.clone(),
                    session_name: chosen.session_name.clone(),
                    driver_id: chosen.driver_id.clone(),
                    ..Default::default()
                },
            ))))
        }
        Kind::SendTerminal(req) => {
            clients.sessions.require_ready().await.map_err(|err| {
                LocalMeshGuestError::Upstream(format!("local daemon not ready: {err}"))
            })?;
            let records = clients.sessions.list().await.map_err(|err| {
                LocalMeshGuestError::Upstream(format!("list daemon sessions: {err}"))
            })?;
            let running: Vec<_> = records
                .into_iter()
                .filter(is_daemon_session_running)
                .collect();
            let chosen = select_terminal_daemon_session(&running, &req.target_session)?;
            let mut data = req.framed_text.into_bytes();
            data.push(b'\n');
            clients
                .daemon
                .send_session_input(daemon_v1::SendSessionInputRequest {
                    session_id: chosen.session_id.clone(),
                    data,
                })
                .await
                .map_err(|err| {
                    LocalMeshGuestError::Upstream(format!("deliver terminal input: {err}"))
                })?;
            Ok(Some(Output::SendTerminal(Box::new(
                proto::LocalMeshSendTerminalResult {
                    session_id: chosen.session_id.clone(),
                    session_name: chosen.name.clone(),
                    ..Default::default()
                },
            ))))
        }
        Kind::ReadManagedRecord(req) => {
            let not_found = || {
                Ok(Some(Output::ReadManagedRecord(Box::new(
                    proto::LocalMeshReadManagedRecordResult {
                        found: false,
                        ..Default::default()
                    },
                ))))
            };
            let Ok(records) = clients.sessions.list().await else {
                return not_found();
            };
            let Some(session) = records.iter().find(|r| r.session_id == req.session_id) else {
                return not_found();
            };
            let Some(binding) = parse_local_managed_session(session) else {
                return not_found();
            };
            if !req.driver_id.is_empty() && binding.driver_id != req.driver_id {
                return not_found();
            }
            let Ok(bytes) = run_guest_agent_control(
                &clients.daemon,
                &binding,
                &json!({
                    "op": "get_message",
                    "driver_id": binding.driver_id,
                    "message_id": req.message_id,
                }),
            )
            .await
            else {
                return not_found();
            };
            let Some(parsed) = parse_managed_record(&bytes, &req.message_id, &binding.driver_id)
            else {
                return not_found();
            };
            Ok(Some(Output::ReadManagedRecord(Box::new(parsed))))
        }
        Kind::DeliverReply(req) => {
            let Ok(records) = clients.sessions.list().await else {
                return Ok(Some(Output::DeliverReply(Box::default())));
            };
            let running: Vec<_> = records
                .iter()
                .filter(|r| is_daemon_session_running(r))
                .collect();
            let Some(target) = running
                .iter()
                .find(|s| s.session_id == req.session_id || s.name == req.session_id)
            else {
                return Ok(Some(Output::DeliverReply(Box::default())));
            };
            if let Some(binding) = parse_local_managed_session(target) {
                let notification_id = Uuid::new_v4().hyphenated().to_string();
                let _ = queue_and_deliver_managed(
                    &clients.daemon,
                    &binding,
                    &notification_id,
                    &req.framed_notification,
                )
                .await;
            } else {
                let mut data = req.framed_notification.into_bytes();
                data.push(b'\n');
                let _ = clients
                    .daemon
                    .send_session_input(daemon_v1::SendSessionInputRequest {
                        session_id: target.session_id.clone(),
                        data,
                    })
                    .await;
            }
            Ok(Some(Output::DeliverReply(Box::default())))
        }
        Kind::ExecCommand(req) => {
            let resp = exec_daemon_command(
                &clients.daemon,
                req.command,
                req.working_dir,
                req.timeout_seconds,
            )
            .await?;
            Ok(Some(Output::ExecCommand(Box::new(resp))))
        }
        Kind::LaunchSession(req) => {
            let resp = launch_daemon_session(
                &clients.sessions,
                req.name,
                req.command,
                req.working_dir,
                req.pty,
            )
            .await?;
            Ok(Some(Output::LaunchSession(Box::new(resp))))
        }
        Kind::DeliverMailbox(req) => {
            let status_str = match req.status.as_known() {
                Some(proto::MeshReportStatus::Done) => "done",
                Some(proto::MeshReportStatus::Blocked) => "blocked",
                Some(proto::MeshReportStatus::Waiting) => "waiting",
                Some(proto::MeshReportStatus::Progress) => "progress",
                Some(proto::MeshReportStatus::Failed) => "failed",
                _ => "unspecified",
            };
            let resp = clients
                .daemon
                .append_mesh_mailbox(daemon_v1::DaemonMeshMailboxEntry {
                    message_id: req.message_id,
                    seq: req.seq,
                    from_peer_name: req.from_peer_name,
                    from_session_id: req.from_session_id,
                    status: status_str.to_owned(),
                    text: req.text,
                    metadata: req.metadata.into_iter().collect(),
                    created_at: None,
                })
                .await
                .map_err(|err| {
                    LocalMeshGuestError::Upstream(format!(
                        "append guest mesh mailbox failed: {err}"
                    ))
                })?;
            Ok(Some(Output::DeliverMailbox(Box::new(
                proto::LocalMeshDeliverMailboxResult {
                    delivered: resp.accepted,
                    already_present: resp.already_present,
                    ..Default::default()
                },
            ))))
        }
        Kind::ReadMailbox(req) => {
            let status_filter = match req.status_filter.as_known() {
                Some(proto::MeshReportStatus::Done) => "done",
                Some(proto::MeshReportStatus::Blocked) => "blocked",
                Some(proto::MeshReportStatus::Waiting) => "waiting",
                Some(proto::MeshReportStatus::Progress) => "progress",
                Some(proto::MeshReportStatus::Failed) => "failed",
                _ => "",
            };
            let resp = clients
                .daemon
                .read_mesh_mailbox(daemon_v1::ReadMeshMailboxRequest {
                    limit: req.limit,
                    status_filter: status_filter.to_owned(),
                    from_peer_filter: req.from_peer_filter,
                })
                .await
                .map_err(|err| {
                    LocalMeshGuestError::Upstream(format!("read guest mesh mailbox failed: {err}"))
                })?;
            let entries = resp
                .entries
                .into_iter()
                .map(|entry| {
                    let status = match entry.status.as_str() {
                        "done" => proto::MeshReportStatus::Done,
                        "blocked" => proto::MeshReportStatus::Blocked,
                        "waiting" => proto::MeshReportStatus::Waiting,
                        "progress" => proto::MeshReportStatus::Progress,
                        "failed" => proto::MeshReportStatus::Failed,
                        _ => proto::MeshReportStatus::Unspecified,
                    };
                    let created_at = entry.created_at.map(|ts| buffa_types::Timestamp {
                        seconds: ts.seconds,
                        nanos: ts.nanos,
                        ..Default::default()
                    });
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
                        status: status.into(),
                        metadata: entry.metadata.into_iter().collect(),
                        seq: entry.seq,
                        acked: false,
                        ..Default::default()
                    }
                })
                .collect();
            Ok(Some(Output::ReadMailbox(Box::new(
                proto::LocalMeshReadMailboxResult {
                    entries,
                    ..Default::default()
                },
            ))))
        }
    }
}

pub async fn exec_daemon_command_from_channel(
    channel: tonic::transport::Channel,
    token: &str,
    command: Vec<String>,
    working_dir: String,
    timeout_seconds: u32,
) -> Result<proto::ExecMeshPeerCommandResponse, LocalMeshGuestError> {
    let daemon = DaemonClient::from_channel(channel, token).map_err(|_| {
        LocalMeshGuestError::Upstream("local environment daemon is unavailable".into())
    })?;
    exec_daemon_command(&daemon, command, working_dir, timeout_seconds).await
}

pub async fn exec_daemon_command(
    daemon: &DaemonClient,
    command: Vec<String>,
    working_dir: String,
    timeout_seconds: u32,
) -> Result<proto::ExecMeshPeerCommandResponse, LocalMeshGuestError> {
    let timeout_secs = if timeout_seconds == 0 {
        DEFAULT_EXEC_TIMEOUT_SECONDS
    } else {
        timeout_seconds.min(MAX_EXEC_TIMEOUT_SECONDS)
    };
    let mut session = daemon
        .start_run(DaemonRunStart {
            command,
            working_dir,
            env: Vec::new(),
            user: String::new(),
            allocate_tty: false,
            term: String::new(),
            columns: 0,
            rows: 0,
        })
        .await
        .map_err(|err| {
            LocalMeshGuestError::Upstream(format!("peer command failed to start: {err}"))
        })?;
    session
        .send_input(DaemonRunInput::CloseStdin)
        .await
        .map_err(|err| {
            LocalMeshGuestError::Upstream(format!("peer command stdin close failed: {err}"))
        })?;
    tokio::time::timeout(Duration::from_secs(u64::from(timeout_secs)), async move {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut truncated = false;
        loop {
            match session.next_output().await {
                Ok(Some(DaemonRunOutput::Stdout(chunk))) => {
                    append_bounded(&mut stdout, &stderr, &chunk, &mut truncated);
                }
                Ok(Some(DaemonRunOutput::Stderr(chunk))) => {
                    append_bounded(&mut stderr, &stdout, &chunk, &mut truncated);
                }
                Ok(Some(DaemonRunOutput::Exit(exit_code))) => {
                    return Ok(proto::ExecMeshPeerCommandResponse {
                        exit_code,
                        stdout,
                        stderr,
                        truncated,
                        ..Default::default()
                    });
                }
                Ok(None) => {
                    return Err(LocalMeshGuestError::Upstream(
                        "peer command ended without an exit status".into(),
                    ));
                }
                Err(err) => {
                    return Err(LocalMeshGuestError::Upstream(format!(
                        "peer command failed: {err}"
                    )));
                }
            }
        }
    })
    .await
    .map_err(|_| LocalMeshGuestError::Timeout("peer command timed out".into()))?
}

pub async fn launch_daemon_session(
    sessions: &SessionClient,
    name: String,
    command: Vec<String>,
    working_dir: String,
    pty: bool,
) -> Result<proto::LaunchMeshPeerSessionResponse, LocalMeshGuestError> {
    sessions
        .require_ready()
        .await
        .map_err(|err| LocalMeshGuestError::Upstream(format!("local daemon not ready: {err}")))?;
    let record = sessions
        .launch(daemon_v1::LaunchSessionRequest {
            command,
            working_dir,
            env: Default::default(),
            pty,
            term: String::new(),
            width: 0,
            height: 0,
            name,
            parent_session_id: None,
            end_after_detached_seconds: 0,
        })
        .await
        .map_err(|err| {
            LocalMeshGuestError::Upstream(format!("launch peer session failed: {err}"))
        })?;
    Ok(proto::LaunchMeshPeerSessionResponse {
        session: Some(daemon_session_to_peer_session(&record)).into(),
        ..Default::default()
    })
}

fn append_bounded(target: &mut Vec<u8>, other: &[u8], chunk: &[u8], truncated: &mut bool) {
    let used = target.len().saturating_add(other.len());
    let remaining = MAX_EXEC_OUTPUT_BYTES.saturating_sub(used);
    if chunk.len() <= remaining {
        target.extend_from_slice(chunk);
    } else {
        target.extend_from_slice(&chunk[..remaining]);
        *truncated = true;
    }
}

pub fn to_message_state_proto(raw: &str) -> proto::MeshMessageState {
    match raw {
        "requested" | "pipe_written" | "accepted" | "written" => proto::MeshMessageState::Accepted,
        "running" | "paused" => proto::MeshMessageState::Running,
        "completed" => proto::MeshMessageState::Completed,
        "error" | "failed" | "ambiguous_failure" | "undelivered" => proto::MeshMessageState::Error,
        "interrupted" | "cancelled" | "canceled" => proto::MeshMessageState::Interrupted,
        "unknown" => proto::MeshMessageState::Unknown,
        _ => proto::MeshMessageState::Unspecified,
    }
}

fn parse_managed_record(
    bytes: &[u8],
    expected_message_id: &str,
    expected_driver_id: &str,
) -> Option<proto::LocalMeshReadManagedRecordResult> {
    let val: Value = serde_json::from_slice(bytes).ok()?;
    let rec = val.get("record").unwrap_or(&val);
    if rec.get("id").and_then(Value::as_str) != Some(expected_message_id)
        || rec.get("driver_id").and_then(Value::as_str) != Some(expected_driver_id)
    {
        return None;
    }
    let state_str = rec.get("state").and_then(Value::as_str).unwrap_or("");
    let state = to_message_state_proto(state_str);
    let reply_text = rec
        .get("result")
        .or_else(|| rec.get("reply_text"))
        .or_else(|| rec.get("reply"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let error_reason = rec
        .get("error")
        .or_else(|| rec.get("error_reason"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    Some(proto::LocalMeshReadManagedRecordResult {
        found: true,
        state: state.into(),
        reply_text,
        error_reason,
        ..Default::default()
    })
}

fn parse_attested_mesh_header(text: &str) -> Option<(String, String)> {
    let first_line = text.lines().next()?;
    let inner = first_line.strip_prefix('[')?.strip_suffix(']')?;
    let origin = if let Some(rest) = inner.strip_prefix("Mesh message ") {
        let (msg_id, origin) = rest.split_once(" from ")?;
        Uuid::parse_str(msg_id).ok()?;
        origin
    } else {
        let rest = inner.strip_prefix("Mesh reply to ")?;
        let (msg_id, origin_and_state) = rest.split_once(" from ")?;
        Uuid::parse_str(msg_id).ok()?;
        match origin_and_state.rsplit_once(" (") {
            Some((orig, state_part)) if state_part.ends_with(')') => orig,
            _ => origin_and_state,
        }
    };
    let (peer, session) = match origin.split_once('/') {
        Some((peer, session)) => (peer.trim(), session.trim()),
        None => (origin.trim(), ""),
    };
    if peer.is_empty() {
        return None;
    }
    Some((peer.to_owned(), session.to_owned()))
}

fn parse_rfc3339_timestamp(raw: Option<&str>) -> Option<Timestamp> {
    let raw = raw?.trim();
    if raw.is_empty() {
        return None;
    }
    let parsed =
        time::OffsetDateTime::parse(raw, &time::format_description::well_known::Rfc3339).ok()?;
    let nanos = i32::try_from(parsed.nanosecond()).ok()?;
    Timestamp::from_unix_checked(parsed.unix_timestamp(), nanos)
}

pub fn parse_inbox_entries(record_json: &[u8], limit: usize) -> Vec<proto::MeshInboxEntry> {
    let Ok(val) = serde_json::from_slice::<Value>(record_json) else {
        return Vec::new();
    };
    let Some(items) = val
        .as_array()
        .or_else(|| val.get("messages").and_then(Value::as_array))
        .or_else(|| val.get("entries").and_then(Value::as_array))
    else {
        return Vec::new();
    };
    let start = items.len().saturating_sub(limit);
    items[start..]
        .iter()
        .map(|item| {
            let state_str = item.get("state").and_then(Value::as_str).unwrap_or("");
            let text = item
                .get("text")
                .or_else(|| item.get("prompt"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            let attested = parse_attested_mesh_header(&text);
            let explicit_peer = item
                .get("from_peer_name")
                .and_then(Value::as_str)
                .unwrap_or("");
            let explicit_session = item
                .get("from_session_id")
                .and_then(Value::as_str)
                .unwrap_or("");
            let from_peer_name = if !explicit_peer.is_empty() {
                explicit_peer.to_owned()
            } else {
                attested
                    .as_ref()
                    .map_or_else(String::new, |(peer, _)| peer.clone())
            };
            let from_session_id = if !explicit_session.is_empty() {
                explicit_session.to_owned()
            } else {
                attested
                    .as_ref()
                    .map_or_else(String::new, |(_, sess)| sess.clone())
            };
            proto::MeshInboxEntry {
                message_id: item
                    .get("message_id")
                    .or_else(|| item.get("id"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned(),
                action: item
                    .get("action")
                    .and_then(Value::as_str)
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
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned(),
                error_reason: item
                    .get("error")
                    .or_else(|| item.get("error_reason"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned(),
                created_at: parse_rfc3339_timestamp(item.get("created_at").and_then(Value::as_str))
                    .into(),
                updated_at: parse_rfc3339_timestamp(item.get("updated_at").and_then(Value::as_str))
                    .into(),
                ..Default::default()
            }
        })
        .collect()
}
