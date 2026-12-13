//! In-process `cw-api.sock` and `MeshPeerService` bridge integration for
//! Mesh-attached Trusted Local Hosts (`_host-daemon`, #7478).

use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use codewire_local_vmm::host_mesh_peer_bridge::{
    BoxFuture, HostMeshPeerBackend, serve_host_mesh_peer_bridge,
};
use codewire_local_vmm::local_mesh_guest::{
    LocalMeshGuestError, exec_daemon_command_from_channel, is_daemon_session_running,
    launch_daemon_session, select_terminal_daemon_session,
};
use codewire_local_vmm::mesh_ingress::MeshAttachment;
use codewire_proto::codewire::v1 as proto;
use tokio::sync::watch;
use uuid::Uuid;

use super::{
    HostEnvironment, OsEnv, REQUEST_TIMEOUT, ResolvePaths, check_socket_path, connect_host,
    connect_host_channel, read_private,
};
use crate::commands::sessions::agents::{
    deliver_host_managed_message, deliver_host_mesh_reply, host_peer_sessions,
    read_host_managed_record, read_host_self_inbox,
};

const EXEC_CHANNEL_TIMEOUT: Duration = Duration::from_secs(310);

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
        Kind::DeliverManaged(_) | Kind::ReadManagedRecord(_) | Kind::DeliverReply(_) => {
            LocalHostAccessCeiling::Managed
        }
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
    fn resolve_working_dir(&self, requested: &str) -> String {
        let trimmed = requested.trim();
        if trimmed.is_empty() {
            self.environment.path.to_string_lossy().into_owned()
        } else {
            trimmed.to_owned()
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
                    let (channel, token) =
                        connect_host_channel(&self.environment, EXEC_CHANNEL_TIMEOUT)
                            .await
                            .map_err(|err| {
                                LocalMeshGuestError::Upstream(format!(
                                    "host daemon channel unavailable: {err}"
                                ))
                            })?;
                    let resp = exec_daemon_command_from_channel(
                        channel,
                        &token,
                        req.command,
                        working_dir,
                        req.timeout_seconds,
                    )
                    .await?;
                    Ok(Some(Output::ExecCommand(Box::new(resp))))
                }
                Kind::LaunchSession(req) => {
                    let working_dir = self.resolve_working_dir(&req.working_dir);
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
}
