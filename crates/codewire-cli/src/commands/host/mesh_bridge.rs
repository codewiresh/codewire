//! In-process `cw-api.sock` and `MeshPeerService` bridge integration for
//! Mesh-attached Trusted Local Hosts (`_host-daemon`, #7478).

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use codewire_local_vmm::host_mesh_peer_bridge::{
    BoxFuture, HostMeshPeerBackend, serve_host_mesh_peer_bridge,
};
use codewire_local_vmm::local_mesh_guest::{
    LocalMeshGuestError, is_daemon_session_running, launch_daemon_session,
    select_terminal_daemon_session,
};
use codewire_local_vmm::mesh_ingress::MeshAttachment;
use codewire_proto::codewire::v1 as proto;
use tokio::io::AsyncReadExt as _;
use tokio::sync::watch;
use uuid::Uuid;

use super::{
    HostEnvironment, OsEnv, REQUEST_TIMEOUT, ResolvePaths, check_socket_path, connect_host,
    read_private,
};
use crate::commands::sessions::agents::{
    deliver_host_managed_message, deliver_host_mesh_reply, host_peer_sessions,
    read_host_managed_record, read_host_self_inbox,
};

const DEFAULT_HOST_EXEC_TIMEOUT_SECONDS: u32 = 60;
const MAX_HOST_EXEC_TIMEOUT_SECONDS: u32 = 300;
const MAX_HOST_EXEC_OUTPUT_BYTES: usize = 256 * 1024;

pub(super) struct HostMeshBridgeGuard {
    stop_tx: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl HostMeshBridgeGuard {
    pub(super) async fn shutdown(self) {
        let _ = self.stop_tx.send(true);
        let _ = self.task.await;
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum LocalHostAccessCeiling {
    Ports,
    Managed,
    Commands,
}

impl LocalHostAccessCeiling {
    fn parse(raw: Option<&str>) -> Result<Self, LocalMeshGuestError> {
        match raw.map(str::trim) {
            Some("ports") => Ok(Self::Ports),
            Some("managed") => Ok(Self::Managed),
            Some("commands") => Ok(Self::Commands),
            _ => Err(LocalMeshGuestError::Precondition(
                "trusted host Mesh attachment is missing an explicit --access level".into(),
            )),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Ports => "ports",
            Self::Managed => "managed",
            Self::Commands => "commands",
        }
    }
}

/// Enforces the Trusted Local Host's own `host.json` `--access` ceiling before
/// executing any inbound `LocalMeshPeerTask` (defence in depth independent of
/// control-plane enforcement).
fn require_local_host_task_access(
    ceiling: LocalHostAccessCeiling,
    kind: &proto::local_mesh_peer_task::Kind,
) -> Result<(), LocalMeshGuestError> {
    use proto::local_mesh_peer_task::Kind;
    let needed = match kind {
        Kind::ReadMailbox(_) => LocalHostAccessCeiling::Ports,
        Kind::DeliverManaged(_)
        | Kind::ReadManagedRecord(_)
        | Kind::DeliverReply(_)
        | Kind::DeliverMailbox(_) => LocalHostAccessCeiling::Managed,
        Kind::SendTerminal(_) | Kind::ExecCommand(_) | Kind::LaunchSession(_) => {
            LocalHostAccessCeiling::Commands
        }
    };
    if ceiling >= needed {
        Ok(())
    } else {
        Err(LocalMeshGuestError::Precondition(format!(
            "trusted host environment is restricted to --access {} and refuses {} Mesh tasks",
            ceiling.as_str(),
            needed.as_str()
        )))
    }
}

struct HostDaemonMeshBackend {
    environment: HostEnvironment,
    ceiling: LocalHostAccessCeiling,
}

impl HostDaemonMeshBackend {
    fn resolve_working_dir(&self, requested: &str) -> PathBuf {
        let trimmed = requested.trim();
        if trimmed.is_empty() {
            self.environment.path.clone()
        } else {
            let candidate = Path::new(trimmed);
            if candidate.is_absolute() {
                candidate.to_path_buf()
            } else {
                self.environment.path.join(candidate)
            }
        }
    }
}

async fn read_bounded_pipe<R: tokio::io::AsyncRead + Unpin>(
    mut reader: R,
    cap: usize,
) -> std::io::Result<(Vec<u8>, bool)> {
    let mut out = Vec::new();
    let mut truncated = false;
    let mut buf = [0_u8; 8192];
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        let remaining = cap.saturating_sub(out.len());
        if remaining == 0 {
            truncated = true;
            continue;
        }
        let take = n.min(remaining);
        out.extend_from_slice(&buf[..take]);
        if take < n {
            truncated = true;
        }
    }
    Ok((out, truncated))
}

async fn exec_host_peer_command(
    environment: &HostEnvironment,
    command: Vec<String>,
    working_dir: PathBuf,
    timeout_seconds: u32,
) -> Result<proto::ExecMeshPeerCommandResponse, LocalMeshGuestError> {
    use std::os::unix::process::ExitStatusExt as _;

    if command.is_empty() || command[0].trim().is_empty() {
        return Err(LocalMeshGuestError::BadRequest(
            "command is required".into(),
        ));
    }
    let timeout_secs = if timeout_seconds == 0 {
        DEFAULT_HOST_EXEC_TIMEOUT_SECONDS
    } else {
        timeout_seconds.min(MAX_HOST_EXEC_TIMEOUT_SECONDS)
    };

    let mut cmd = crate::process::tokio_command(&command[0], &[]);
    cmd.args(&command[1..])
        .current_dir(&working_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .process_group(0)
        .env_remove("CW_ENVIRONMENT")
        .env_remove("CW_SESSION_ID")
        .env(
            crate::sandbox_api_client::SANDBOX_API_SOCKET_ENV,
            environment.root().join("cw-api.sock"),
        );

    let mut child = cmd.spawn().map_err(|err| {
        LocalMeshGuestError::Upstream(format!("peer command failed to start: {err}"))
    })?;
    let pid = child.id();
    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| LocalMeshGuestError::Upstream("peer command stdout unavailable".into()))?;
    let stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| LocalMeshGuestError::Upstream("peer command stderr unavailable".into()))?;

    let outcome = tokio::time::timeout(Duration::from_secs(u64::from(timeout_secs)), async {
        let (stdout_res, stderr_res, status) = tokio::join!(
            read_bounded_pipe(stdout_pipe, MAX_HOST_EXEC_OUTPUT_BYTES),
            read_bounded_pipe(stderr_pipe, MAX_HOST_EXEC_OUTPUT_BYTES),
            child.wait()
        );
        let status = status.map_err(|err| {
            LocalMeshGuestError::Upstream(format!("peer command wait failed: {err}"))
        })?;
        let (stdout_bytes, out_trunc) = stdout_res.map_err(|err| {
            LocalMeshGuestError::Upstream(format!("peer command stdout read failed: {err}"))
        })?;
        let (mut stderr_bytes, err_trunc) = stderr_res.map_err(|err| {
            LocalMeshGuestError::Upstream(format!("peer command stderr read failed: {err}"))
        })?;
        let mut truncated = out_trunc || err_trunc;
        let remaining_for_stderr = MAX_HOST_EXEC_OUTPUT_BYTES.saturating_sub(stdout_bytes.len());
        if stderr_bytes.len() > remaining_for_stderr {
            stderr_bytes.truncate(remaining_for_stderr);
            truncated = true;
        }
        let exit_code = status
            .code()
            .or_else(|| status.signal().map(|sig| 128 + sig))
            .unwrap_or(1);
        Ok(proto::ExecMeshPeerCommandResponse {
            exit_code,
            stdout: stdout_bytes,
            stderr: stderr_bytes,
            truncated,
            ..Default::default()
        })
    })
    .await;

    match outcome {
        Ok(res) => res,
        Err(_) => {
            if let Some(group) = pid
                .and_then(|raw| i32::try_from(raw).ok())
                .filter(|&raw| raw > 1)
                .and_then(rustix::process::Pid::from_raw)
            {
                // Process group may already have exited between timeout and signal delivery.
                let _ = rustix::process::kill_process_group(group, rustix::process::Signal::KILL);
            }
            // Child may already have exited once its process group received SIGKILL.
            let _ = child.kill().await;
            Err(LocalMeshGuestError::Timeout(
                "peer command timed out".into(),
            ))
        }
    }
}

impl HostMeshPeerBackend for HostDaemonMeshBackend {
    fn list_sessions(
        &self,
    ) -> BoxFuture<'_, Result<Vec<proto::MeshPeerSession>, LocalMeshGuestError>> {
        Box::pin(async move {
            let client = connect_host(&self.environment, REQUEST_TIMEOUT)
                .await
                .map_err(|err| {
                    LocalMeshGuestError::Upstream(format!("host daemon unavailable: {err}"))
                })?;
            let records = client.list().await.map_err(|err| {
                LocalMeshGuestError::Upstream(format!("list host sessions failed: {err}"))
            })?;
            Ok(host_peer_sessions(&self.environment, &records))
        })
    }

    fn read_self_inbox(
        &self,
        session_id: String,
        limit: u32,
    ) -> BoxFuture<'_, Result<proto::ReadSelfInboxResponse, LocalMeshGuestError>> {
        Box::pin(async move {
            let client = connect_host(&self.environment, REQUEST_TIMEOUT)
                .await
                .map_err(|err| {
                    LocalMeshGuestError::Upstream(format!("host daemon unavailable: {err}"))
                })?;
            let records = client.list().await.map_err(|err| {
                LocalMeshGuestError::Upstream(format!("list host sessions failed: {err}"))
            })?;
            read_host_self_inbox(&self.environment, &records, &session_id, limit)
        })
    }

    fn execute_task(
        &self,
        task: proto::LocalMeshPeerTask,
    ) -> BoxFuture<
        '_,
        Result<Option<proto::complete_local_mesh_peer_task_request::Output>, LocalMeshGuestError>,
    > {
        Box::pin(async move {
            use proto::complete_local_mesh_peer_task_request::Output;
            use proto::local_mesh_peer_task::Kind;

            let Some(kind) = task.kind else {
                return Err(LocalMeshGuestError::BadRequest("missing task kind".into()));
            };
            require_local_host_task_access(self.ceiling, &kind)?;

            match kind {
                Kind::DeliverManaged(req) => {
                    let client = connect_host(&self.environment, REQUEST_TIMEOUT)
                        .await
                        .map_err(|err| {
                            LocalMeshGuestError::Upstream(format!("host daemon unavailable: {err}"))
                        })?;
                    let records = client.list().await.map_err(|err| {
                        LocalMeshGuestError::Upstream(format!("list host sessions failed: {err}"))
                    })?;
                    let res = deliver_host_managed_message(
                        &client,
                        &self.environment,
                        &records,
                        &req.message_id,
                        &req.target_session,
                        &req.framed_text,
                    )
                    .await?;
                    Ok(Some(Output::DeliverManaged(Box::new(res))))
                }
                Kind::SendTerminal(req) => {
                    let client = connect_host(&self.environment, REQUEST_TIMEOUT)
                        .await
                        .map_err(|err| {
                            LocalMeshGuestError::Upstream(format!("host daemon unavailable: {err}"))
                        })?;
                    let records = client.list().await.map_err(|err| {
                        LocalMeshGuestError::Upstream(format!("list host sessions failed: {err}"))
                    })?;
                    let running: Vec<_> = records
                        .into_iter()
                        .filter(is_daemon_session_running)
                        .collect();
                    let chosen = select_terminal_daemon_session(&running, &req.target_session)?;
                    let mut data = req.framed_text.into_bytes();
                    data.push(if chosen.pty { b'\r' } else { b'\n' });
                    client
                        .send_input(&chosen.session_id, data)
                        .await
                        .map_err(|err| {
                            LocalMeshGuestError::Upstream(format!(
                                "deliver host terminal input failed: {err}"
                            ))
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
                    let res = read_host_managed_record(
                        &self.environment,
                        &req.message_id,
                        &req.session_id,
                        &req.driver_id,
                    );
                    Ok(Some(Output::ReadManagedRecord(Box::new(res))))
                }
                Kind::DeliverReply(req) => {
                    let delivered = if let Ok(client) =
                        connect_host(&self.environment, REQUEST_TIMEOUT).await
                        && let Ok(records) = client.list().await
                    {
                        deliver_host_mesh_reply(
                            &client,
                            &self.environment,
                            &records,
                            &req.session_id,
                            &req.framed_notification,
                        )
                        .await
                    } else {
                        false
                    };
                    Ok(Some(Output::DeliverReply(Box::new(
                        proto::LocalMeshDeliverReplyResult {
                            delivered,
                            ..Default::default()
                        },
                    ))))
                }
                Kind::ExecCommand(req) => {
                    let working_dir = self.resolve_working_dir(&req.working_dir);
                    let resp = exec_host_peer_command(
                        &self.environment,
                        req.command,
                        working_dir,
                        req.timeout_seconds,
                    )
                    .await?;
                    Ok(Some(Output::ExecCommand(Box::new(resp))))
                }
                Kind::LaunchSession(req) => {
                    let working_dir = self
                        .resolve_working_dir(&req.working_dir)
                        .to_string_lossy()
                        .into_owned();
                    let client = connect_host(&self.environment, REQUEST_TIMEOUT)
                        .await
                        .map_err(|err| {
                            LocalMeshGuestError::Upstream(format!("host daemon unavailable: {err}"))
                        })?;
                    let resp =
                        launch_daemon_session(&client, req.name, req.command, working_dir, req.pty)
                            .await?;
                    Ok(Some(Output::LaunchSession(Box::new(resp))))
                }
                Kind::DeliverMailbox(req) => {
                    use crate::commands::report_types::ReportStatus;
                    use crate::commands::sessions::agents::mailbox::{
                        EnvironmentMailbox, NewMailboxReport,
                    };
                    let status = match req.status.as_known() {
                        Some(proto::MeshReportStatus::Done) => ReportStatus::Done,
                        Some(proto::MeshReportStatus::Blocked) => ReportStatus::Blocked,
                        Some(proto::MeshReportStatus::Waiting) => ReportStatus::Waiting,
                        Some(proto::MeshReportStatus::Progress) => ReportStatus::Progress,
                        Some(proto::MeshReportStatus::Failed) => ReportStatus::Failed,
                        _ => {
                            return Err(LocalMeshGuestError::BadRequest(
                                "mailbox report requires a valid status".into(),
                            ));
                        }
                    };
                    let mailbox = EnvironmentMailbox::new(self.environment.root());
                    let outcome = mailbox
                        .append(NewMailboxReport {
                            request_id: req.message_id.clone(),
                            from_peer: req.from_peer_name,
                            from_session: (!req.from_session_id.is_empty())
                                .then_some(req.from_session_id),
                            to_peer: self.environment.name.clone(),
                            to_session: None,
                            status,
                            metadata: req.metadata.into_iter().collect(),
                            text: req.text,
                        })
                        .map_err(|err| {
                            LocalMeshGuestError::Upstream(format!(
                                "append host mailbox failed: {err}"
                            ))
                        })?;
                    Ok(Some(Output::DeliverMailbox(Box::new(
                        proto::LocalMeshDeliverMailboxResult {
                            delivered: true,
                            already_present: outcome.deduplicated,
                            ..Default::default()
                        },
                    ))))
                }
                Kind::ReadMailbox(req) => {
                    use crate::commands::report_types::ReportStatus;
                    use crate::commands::sessions::agents::mailbox::{
                        EnvironmentMailbox, SCOPE_ALL, is_mailbox_entry_acked,
                    };
                    let mailbox = EnvironmentMailbox::new(self.environment.root());
                    let status_filter = match req.status_filter.as_known() {
                        Some(proto::MeshReportStatus::Done) => Some(ReportStatus::Done),
                        Some(proto::MeshReportStatus::Blocked) => Some(ReportStatus::Blocked),
                        Some(proto::MeshReportStatus::Waiting) => Some(ReportStatus::Waiting),
                        Some(proto::MeshReportStatus::Progress) => Some(ReportStatus::Progress),
                        Some(proto::MeshReportStatus::Failed) => Some(ReportStatus::Failed),
                        _ => None,
                    };
                    let from_filter = req.from_peer_filter.trim();
                    let limit = if req.limit == 0 {
                        50
                    } else {
                        usize::try_from(req.limit).unwrap_or(50).min(200)
                    };
                    let cursor = mailbox.read_cursor(SCOPE_ALL).map_err(|err| {
                        LocalMeshGuestError::Upstream(format!("read host cursor failed: {err}"))
                    })?;
                    let rows = mailbox.list_entries().map_err(|err| {
                        LocalMeshGuestError::Upstream(format!("read host mailbox failed: {err}"))
                    })?;
                    let mut entries: Vec<proto::MeshInboxEntry> = rows
                        .into_iter()
                        .filter(|entry| {
                            if let Some(st) = status_filter
                                && entry.status != st
                            {
                                return false;
                            }
                            from_filter.is_empty() || entry.from_peer == from_filter
                        })
                        .map(|entry| {
                            let acked = is_mailbox_entry_acked(&cursor, &entry);
                            let status = match entry.status {
                                ReportStatus::Done => proto::MeshReportStatus::Done,
                                ReportStatus::Blocked => proto::MeshReportStatus::Blocked,
                                ReportStatus::Waiting => proto::MeshReportStatus::Waiting,
                                ReportStatus::Progress => proto::MeshReportStatus::Progress,
                                ReportStatus::Failed => proto::MeshReportStatus::Failed,
                            };
                            let created_at =
                                chrono::DateTime::parse_from_rfc3339(&entry.created_at)
                                    .ok()
                                    .map(|dt| {
                                        let utc = dt.with_timezone(&chrono::Utc);
                                        buffa_types::Timestamp {
                                            seconds: utc.timestamp(),
                                            nanos: i32::try_from(utc.timestamp_subsec_nanos())
                                                .unwrap_or(0),
                                            ..Default::default()
                                        }
                                    });
                            proto::MeshInboxEntry {
                                message_id: entry.id,
                                action: "report".to_owned(),
                                state: proto::MeshMessageState::Completed.into(),
                                from_peer_name: entry.from_peer,
                                from_session_id: entry.from_session.unwrap_or_default(),
                                text: entry.text,
                                reply_text: String::new(),
                                error_reason: String::new(),
                                created_at: created_at.clone().into(),
                                updated_at: created_at.into(),
                                status: status.into(),
                                metadata: entry.metadata.into_iter().collect(),
                                seq: entry.seq,
                                acked,
                                ..Default::default()
                            }
                        })
                        .collect();
                    let start = entries.len().saturating_sub(limit);
                    entries.drain(..start);
                    Ok(Some(Output::ReadMailbox(Box::new(
                        proto::LocalMeshReadMailboxResult {
                            entries,
                            ..Default::default()
                        },
                    ))))
                }
            }
        })
    }
}

pub(super) fn start_host_mesh_bridge(
    environment: &HostEnvironment,
) -> anyhow::Result<HostMeshBridgeGuard> {
    let environment_id = Uuid::parse_str(&environment.id)
        .context("trusted host environment ID is not a canonical UUID")?;
    let root = environment.root();
    let api_socket = root.join("cw-api.sock");
    check_socket_path(&api_socket)?;

    let ceiling = LocalHostAccessCeiling::parse(environment.network_access.as_deref())
        .map_err(|err| anyhow::anyhow!("{err}"))?;
    let mut attachment: MeshAttachment = read_private(&root.join("mesh-attachment.json"))
        .context("load trusted host Mesh attachment")?;
    attachment.network_access = Some(ceiling.as_str().to_owned());
    attachment
        .validate()
        .context("validate trusted host Mesh attachment")?;

    let paths = ResolvePaths::from_env(&OsEnv)?;
    let client = crate::commands::resolve_bridge_client(&paths, &attachment)
        .context("resolve trusted host Mesh peer bridge credentials")?;

    let backend: Arc<dyn HostMeshPeerBackend> = Arc::new(HostDaemonMeshBackend {
        environment: environment.clone(),
        ceiling,
    });
    let (stop_tx, mut stop_rx) = watch::channel(false);
    let task = tokio::spawn(async move {
        let shutdown = async move {
            let _ = stop_rx.wait_for(|stopped| *stopped).await;
        };
        if let Err(err) = serve_host_mesh_peer_bridge(
            environment_id,
            attachment,
            client,
            backend,
            api_socket,
            shutdown,
        )
        .await
        {
            eprintln!("cw host daemon: Mesh peer bridge stopped: {err}");
        }
    });

    Ok(HostMeshBridgeGuard { stop_tx, task })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_host_access_ceiling_enforces_ports_managed_and_commands_boundaries() {
        use proto::local_mesh_peer_task::Kind;

        assert!(LocalHostAccessCeiling::parse(None).is_err());
        assert!(LocalHostAccessCeiling::parse(Some("")).is_err());

        let ports = LocalHostAccessCeiling::parse(Some("ports")).unwrap();
        let managed = LocalHostAccessCeiling::parse(Some("managed")).unwrap();
        let commands = LocalHostAccessCeiling::parse(Some("commands")).unwrap();

        let deliver_managed = Kind::DeliverManaged(Box::default());
        let read_record = Kind::ReadManagedRecord(Box::default());
        let deliver_reply = Kind::DeliverReply(Box::default());
        let send_terminal = Kind::SendTerminal(Box::default());
        let exec_cmd = Kind::ExecCommand(Box::default());
        let launch_sess = Kind::LaunchSession(Box::default());

        // `ports` refuses all message and command tasks locally.
        for kind in [
            &deliver_managed,
            &read_record,
            &deliver_reply,
            &send_terminal,
            &exec_cmd,
            &launch_sess,
        ] {
            assert!(
                require_local_host_task_access(ports, kind).is_err(),
                "ports host must refuse {kind:?}"
            );
        }

        // `managed` admits managed message tasks and refuses command/terminal tasks.
        for allowed in [&deliver_managed, &read_record, &deliver_reply] {
            assert!(
                require_local_host_task_access(managed, allowed).is_ok(),
                "managed host must admit {allowed:?}"
            );
        }
        for refused in [&send_terminal, &exec_cmd, &launch_sess] {
            assert!(
                require_local_host_task_access(managed, refused).is_err(),
                "managed host must refuse {refused:?}"
            );
        }

        // `commands` admits both managed and command/terminal tasks.
        for allowed in [
            &deliver_managed,
            &read_record,
            &deliver_reply,
            &send_terminal,
            &exec_cmd,
            &launch_sess,
        ] {
            assert!(
                require_local_host_task_access(commands, allowed).is_ok(),
                "commands host must admit {allowed:?}"
            );
        }
    }

    #[tokio::test]
    async fn exec_host_peer_command_runs_in_host_folder_with_socket_and_bounds_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        let rt = dir.path().join("rt");
        std::fs::create_dir_all(ws.join("sub")).unwrap();
        std::fs::create_dir_all(&rt).unwrap();

        let environment = HostEnvironment {
            id: Uuid::new_v4().to_string(),
            name: "host-cmd-test".into(),
            path: ws.clone(),
            created_at: "2026-12-13T00:00:00Z".into(),
            state: "running".into(),
            network: Some("local:test-net".into()),
            network_access: Some("commands".into()),
            runtime_root: Some(rt.clone()),
        };
        let backend = HostDaemonMeshBackend {
            environment: environment.clone(),
            ceiling: LocalHostAccessCeiling::Commands,
        };

        let resolved_sub = backend.resolve_working_dir("sub");
        let resp = exec_host_peer_command(
            &environment,
            vec![
                "sh".into(),
                "-c".into(),
                "printf '%s|%s|%s' \"${PWD##*/}\" \"$CODEWIRE_SANDBOX_API_SOCKET\" \"${CW_SESSION_ID:-none}\""
                    .into(),
            ],
            resolved_sub,
            10,
        )
        .await
        .unwrap();
        assert_eq!(resp.exit_code, 0);
        assert!(!resp.truncated);
        assert_eq!(
            String::from_utf8(resp.stdout).unwrap(),
            format!("sub|{}|none", rt.join("cw-api.sock").display())
        );

        let timed_out = exec_host_peer_command(
            &environment,
            vec!["sh".into(), "-c".into(), "sleep 10".into()],
            ws,
            1,
        )
        .await
        .unwrap_err();
        assert!(matches!(timed_out, LocalMeshGuestError::Timeout(_)));
    }
}
