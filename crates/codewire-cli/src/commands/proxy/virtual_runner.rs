//! In-process virtual runner, guest daemon, and front-door pairing sockets
//! for `cw proxy`.
//!
//! By speaking the exact same three local Unix sockets as a local VM boot,
//! `cw proxy` reuses the existing confined credential broker, local authority,
//! 600-second overlapping broker rotation, and cloud owner-local delegation
//! without starting a VM or modifying any server protocol.

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use codewire_credential_bridge::{
    CredentialBridge, CredentialBridgeOutput, EpochReplacement, FRONT_DOOR_SESSION_ROLE_TAG,
    serve_front_door_session,
};
use codewire_daemon_proto::DAEMON_AUTH_TOKEN_HEADER;
use codewire_daemon_proto::codewire::bridge::v1 as bridge_v1;
use codewire_daemon_proto::daemon::v1 as daemon_v1;
use codewire_daemon_proto::daemon::v1::daemon_service_server::{
    DaemonService, DaemonServiceServer,
};
use codewire_local_credentials::{BOOT_SECRET_BYTES, BootSecretPurpose, BrokerBootSecrets};
use codewire_local_vmm::control::v1 as runner_v1;
use codewire_local_vmm::control::v1::environment_runner_service_server::{
    EnvironmentRunnerService, EnvironmentRunnerServiceServer,
};
use codewire_local_vmm::runner_service::NATIVE_RUNNER_PROTOCOL_VERSION;
use rand::RngCore as _;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio_stream::wrappers::{ReceiverStream, UnixListenerStream};
use tokio_util::sync::CancellationToken;
use tonic::{Request, Response, Status, Streaming};
use uuid::Uuid;

const VIRTUAL_GUEST_PORT: u32 = 50051;
const PAIRING_READ_TIMEOUT: Duration = Duration::from_secs(5);
const HANDSHAKE_READ_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CONNECT_LINE_BYTES: usize = 64;

/// Running virtual runner + guest daemon + front-door pairing server.
pub(super) struct VirtualRunner {
    pub(super) runner_socket: PathBuf,
    pub(super) guest_bridge: CredentialBridge,
    pub(super) front_door_bridge: CredentialBridge,
    pub(super) boot_secrets: BrokerBootSecrets,
    stop: CancellationToken,
    tasks: JoinSet<()>,
}

impl VirtualRunner {
    pub(super) async fn start(
        session_dir: &Path,
        environment_id: Uuid,
        environment_generation: u64,
        intercepted: bool,
    ) -> anyhow::Result<Self> {
        let guest_bridge = CredentialBridge::new(environment_id, environment_generation)
            .map_err(|_| anyhow::anyhow!("initialize host-proxy guest credential bridge"))?;
        let front_door_bridge = CredentialBridge::new(environment_id, environment_generation)
            .map_err(|_| anyhow::anyhow!("initialize host-proxy front-door credential bridge"))?;

        let mut daemon_token_bytes = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut daemon_token_bytes);
        let daemon_token = hex_encode(&daemon_token_bytes);

        let mut pairing_secret = [0u8; BOOT_SECRET_BYTES];
        let boot_secrets = if intercepted {
            rand::rngs::OsRng.fill_bytes(&mut pairing_secret);
            BrokerBootSecrets::new([(BootSecretPurpose::FrontDoorPairing, pairing_secret.to_vec())])
                .map_err(|e| anyhow::anyhow!("build front-door pairing secret: {e}"))?
        } else {
            BrokerBootSecrets::default()
        };

        let runner_socket = session_dir.join(format!("{environment_id}.sock"));
        let daemon_socket = session_dir.join("daemon.sock");
        let front_door_socket = intercepted.then(|| session_dir.join("front-door.sock"));

        let runner_listener = bind_private_unix(&runner_socket)?;
        let daemon_listener = bind_private_unix(&daemon_socket)?;
        let front_door_listener = front_door_socket
            .as_deref()
            .map(bind_private_unix)
            .transpose()?;

        let stop = CancellationToken::new();
        let mut tasks = JoinSet::new();

        // 1. Virtual Runner gRPC server (`{environment_id}.sock`).
        let runner_service = VirtualRunnerRpc {
            environment_id,
            environment_generation,
            daemon_socket: daemon_socket.clone(),
            daemon_token: daemon_token.clone(),
            front_door_socket: front_door_socket.clone(),
        };
        let runner_stop = stop.clone();
        tasks.spawn(async move {
            let incoming = UnixListenerStream::new(runner_listener);
            let _ = tonic::transport::Server::builder()
                .add_service(EnvironmentRunnerServiceServer::new(runner_service))
                .serve_with_incoming_shutdown(incoming, runner_stop.cancelled())
                .await;
        });

        // 2. Virtual Guest Daemon (HybridVsock handshake -> tonic `DaemonService::credential_bridge`).
        let (conn_tx, conn_rx) = mpsc::channel::<Result<UnixStream, std::io::Error>>(16);
        let vsock_stop = stop.clone();
        tasks.spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    () = vsock_stop.cancelled() => break,
                    accepted = daemon_listener.accept() => {
                        let Ok((stream, _)) = accepted else { continue; };
                        let tx = conn_tx.clone();
                        tokio::spawn(async move {
                            if let Ok(stream) = accept_hybrid_vsock(stream, VIRTUAL_GUEST_PORT).await {
                                let _ = tx.send(Ok(stream)).await;
                            }
                        });
                    }
                }
            }
        });

        let daemon_service = VirtualDaemonRpc {
            expected_token: daemon_token.clone(),
            bridge: guest_bridge.clone(),
        };
        let daemon_stop = stop.clone();
        tasks.spawn(async move {
            let incoming = ReceiverStream::new(conn_rx);
            let _ = tonic::transport::Server::builder()
                .add_service(DaemonServiceServer::new(daemon_service))
                .serve_with_incoming_shutdown(incoming, daemon_stop.cancelled())
                .await;
        });

        // 3. Front-door pairing socket (`front-door.sock`), accepting the initial
        // broker and each 600s overlapping successor.
        if let Some(listener) = front_door_listener {
            let fd_bridge = front_door_bridge.clone();
            let fd_stop = stop.clone();
            let expected_secret = Arc::new(pairing_secret);
            tasks.spawn(async move {
                let mut sessions = JoinSet::new();
                loop {
                    tokio::select! {
                        biased;
                        () = fd_stop.cancelled() => break,
                        Some(_) = sessions.join_next(), if !sessions.is_empty() => {}
                        accepted = listener.accept() => {
                            let Ok((stream, _)) = accepted else { continue; };
                            let secret = Arc::clone(&expected_secret);
                            let bridge = fd_bridge.clone();
                            sessions.spawn(async move {
                                if let Ok(stream) = verify_front_door_pairing(stream, secret.as_slice()).await {
                                    let _ = serve_front_door_session(&bridge, stream).await;
                                }
                            });
                        }
                    }
                }
                sessions.abort_all();
                while sessions.join_next().await.is_some() {}
            });
        }

        Ok(Self {
            runner_socket,
            guest_bridge,
            front_door_bridge,
            boot_secrets,
            stop,
            tasks,
        })
    }

    pub(super) async fn shutdown(mut self) {
        self.stop.cancel();
        self.tasks.abort_all();
        while self.tasks.join_next().await.is_some() {}
    }
}

fn bind_private_unix(path: &Path) -> anyhow::Result<UnixListener> {
    if path.exists() {
        let _ = std::fs::remove_file(path);
    }
    let listener = UnixListener::bind(path)
        .with_context(|| format!("bind virtual runner socket {}", path.display()))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .with_context(|| format!("restrict permissions on {}", path.display()))?;
    Ok(listener)
}

async fn accept_hybrid_vsock(
    mut stream: UnixStream,
    expected_port: u32,
) -> anyhow::Result<UnixStream> {
    let expected = format!("CONNECT {expected_port}\n");
    let mut line = Vec::with_capacity(expected.len());
    tokio::time::timeout(HANDSHAKE_READ_TIMEOUT, async {
        loop {
            if line.len() >= MAX_CONNECT_LINE_BYTES {
                anyhow::bail!("hybrid vsock CONNECT line too long");
            }
            let mut byte = [0u8; 1];
            let n = stream.read(&mut byte).await?;
            if n == 0 {
                anyhow::bail!("hybrid vsock peer closed before CONNECT");
            }
            line.push(byte[0]);
            if byte[0] == b'\n' {
                break;
            }
        }
        Ok::<(), anyhow::Error>(())
    })
    .await
    .context("hybrid vsock CONNECT timed out")??;

    anyhow::ensure!(
        line == expected.as_bytes(),
        "unexpected hybrid vsock CONNECT request"
    );
    stream.write_all(b"OK 1\n").await?;
    stream.flush().await?;
    Ok(stream)
}

async fn verify_front_door_pairing(
    mut stream: UnixStream,
    expected_secret: &[u8],
) -> anyhow::Result<UnixStream> {
    tokio::time::timeout(PAIRING_READ_TIMEOUT, async {
        let len = usize::from(stream.read_u16().await?);
        anyhow::ensure!(len == expected_secret.len(), "unexpected pairing length");
        let mut received = vec![0u8; len];
        stream.read_exact(&mut received).await?;
        anyhow::ensure!(
            constant_time_eq(&received, expected_secret),
            "front-door pairing secret mismatch"
        );
        let mut role = [0u8; 1];
        stream.read_exact(&mut role).await?;
        anyhow::ensure!(
            role[0] == FRONT_DOOR_SESSION_ROLE_TAG,
            "unexpected front-door role tag"
        );
        Ok::<(), anyhow::Error>(())
    })
    .await
    .context("front-door pairing timed out")??;
    Ok(stream)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[derive(Clone)]
struct VirtualRunnerRpc {
    environment_id: Uuid,
    environment_generation: u64,
    daemon_socket: PathBuf,
    daemon_token: String,
    front_door_socket: Option<PathBuf>,
}

type EmptyRunnerStream = Pin<
    Box<dyn tokio_stream::Stream<Item = Result<runner_v1::RunnerEvent, Status>> + Send + 'static>,
>;

#[tonic::async_trait]
impl EnvironmentRunnerService for VirtualRunnerRpc {
    type WatchRunnerStream = EmptyRunnerStream;

    async fn get_runner_protocol_info(
        &self,
        _request: Request<runner_v1::GetRunnerProtocolInfoRequest>,
    ) -> Result<Response<runner_v1::RunnerProtocolInfo>, Status> {
        Ok(Response::new(runner_v1::RunnerProtocolInfo {
            protocol_version: NATIVE_RUNNER_PROTOCOL_VERSION,
        }))
    }

    async fn get_generation_daemon_access(
        &self,
        request: Request<runner_v1::GetGenerationDaemonAccessRequest>,
    ) -> Result<Response<runner_v1::DaemonAccess>, Status> {
        let req = request.into_inner();
        let env_id = Uuid::parse_str(&req.environment_id)
            .map_err(|_| Status::invalid_argument("invalid environment_id"))?;
        if env_id != self.environment_id || req.generation != self.environment_generation {
            return Err(Status::not_found("generation not active"));
        }
        Ok(Response::new(runner_v1::DaemonAccess {
            hybrid_socket: self.daemon_socket.to_string_lossy().into_owned(),
            guest_port: VIRTUAL_GUEST_PORT,
            generation_capability: self.daemon_token.clone(),
            front_door_socket: self
                .front_door_socket
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default(),
        }))
    }

    async fn get_boot_secrets(
        &self,
        _request: Request<runner_v1::GetBootSecretsRequest>,
    ) -> Result<Response<runner_v1::GetBootSecretsResponse>, Status> {
        Err(Status::unimplemented(
            "cw proxy passes boot secrets directly",
        ))
    }

    async fn adopt_runner(
        &self,
        _request: Request<runner_v1::AdoptRunnerRequest>,
    ) -> Result<Response<runner_v1::RunnerInfo>, Status> {
        Err(Status::unimplemented("virtual proxy runner"))
    }

    async fn get_runner_info(
        &self,
        _request: Request<runner_v1::GetRunnerInfoRequest>,
    ) -> Result<Response<runner_v1::RunnerInfo>, Status> {
        Err(Status::unimplemented("virtual proxy runner"))
    }

    async fn watch_runner(
        &self,
        _request: Request<runner_v1::WatchRunnerRequest>,
    ) -> Result<Response<Self::WatchRunnerStream>, Status> {
        Err(Status::unimplemented("virtual proxy runner"))
    }

    async fn start_vm(
        &self,
        _request: Request<runner_v1::StartVmRequest>,
    ) -> Result<Response<runner_v1::RunnerInfo>, Status> {
        Err(Status::unimplemented("virtual proxy runner"))
    }

    async fn stop_vm(
        &self,
        _request: Request<runner_v1::StopVmRequest>,
    ) -> Result<Response<runner_v1::RunnerInfo>, Status> {
        Err(Status::unimplemented("virtual proxy runner"))
    }

    async fn replace_interception(
        &self,
        _request: Request<runner_v1::ReplaceInterceptionRequest>,
    ) -> Result<Response<runner_v1::ReplaceInterceptionResponse>, Status> {
        Err(Status::unimplemented("virtual proxy runner"))
    }

    async fn prepare_retire_runner(
        &self,
        _request: Request<runner_v1::PrepareRetireRunnerRequest>,
    ) -> Result<Response<runner_v1::PrepareRetireRunnerResponse>, Status> {
        Err(Status::unimplemented("virtual proxy runner"))
    }

    async fn shutdown_runner(
        &self,
        _request: Request<runner_v1::ShutdownRunnerRequest>,
    ) -> Result<Response<runner_v1::ShutdownRunnerResponse>, Status> {
        Err(Status::unimplemented("virtual proxy runner"))
    }

    async fn grow_state_disk(
        &self,
        _request: Request<runner_v1::GrowStateDiskRequest>,
    ) -> Result<Response<runner_v1::GrowStateDiskResponse>, Status> {
        Err(Status::unimplemented("virtual proxy runner"))
    }

    async fn set_host_ports(
        &self,
        _request: Request<runner_v1::SetHostPortsRequest>,
    ) -> Result<Response<runner_v1::SetHostPortsResponse>, Status> {
        Err(Status::unimplemented("virtual proxy runner"))
    }

    async fn replace_network_policy(
        &self,
        _request: Request<runner_v1::ReplaceNetworkPolicyRequest>,
    ) -> Result<Response<runner_v1::ReplaceNetworkPolicyResponse>, Status> {
        Err(Status::unimplemented("virtual proxy runner"))
    }

    async fn get_egress_refusals(
        &self,
        _request: Request<runner_v1::GetEgressRefusalsRequest>,
    ) -> Result<Response<runner_v1::EgressRefusals>, Status> {
        Err(Status::unimplemented("virtual proxy runner"))
    }

    async fn suspend_vm(
        &self,
        _request: Request<runner_v1::SuspendVmRequest>,
    ) -> Result<Response<runner_v1::SuspendVmResponse>, Status> {
        Err(Status::unimplemented("virtual proxy runner"))
    }

    async fn resume_vm(
        &self,
        _request: Request<runner_v1::ResumeVmRequest>,
    ) -> Result<Response<runner_v1::ResumeVmResponse>, Status> {
        Err(Status::unimplemented("virtual proxy runner"))
    }

    async fn hibernate_vm(
        &self,
        _request: Request<runner_v1::HibernateVmRequest>,
    ) -> Result<Response<runner_v1::HibernateVmResponse>, Status> {
        Err(Status::unimplemented("virtual proxy runner"))
    }

    async fn checkpoint_vm(
        &self,
        _request: Request<runner_v1::CheckpointVmRequest>,
    ) -> Result<Response<runner_v1::CheckpointVmResponse>, Status> {
        Err(Status::unimplemented("virtual proxy runner"))
    }

    async fn get_daemon_access(
        &self,
        _request: Request<runner_v1::GetDaemonAccessRequest>,
    ) -> Result<Response<runner_v1::DaemonAccess>, Status> {
        Err(Status::unimplemented("virtual proxy runner"))
    }
}

#[derive(Clone)]
struct VirtualDaemonRpc {
    expected_token: String,
    bridge: CredentialBridge,
}

#[tonic::async_trait]
impl DaemonService for VirtualDaemonRpc {
    type ExecSessionStream = ReceiverStream<Result<daemon_v1::ExecMessage, Status>>;
    type PtySessionStream = ReceiverStream<Result<daemon_v1::PtyMessage, Status>>;
    type ForwardTcpStream = ReceiverStream<Result<daemon_v1::ForwardTcpMessage, Status>>;
    type ForwardUnixStream = ReceiverStream<Result<daemon_v1::ForwardTcpMessage, Status>>;
    type AttachSessionStream = ReceiverStream<Result<daemon_v1::SessionAttachMessage, Status>>;
    type StreamMetricsStream = ReceiverStream<Result<daemon_v1::StreamMetricsResponse, Status>>;
    type CredentialBridgeStream = CredentialBridgeOutput;
    type IdentityBridgeStream =
        ReceiverStream<Result<daemon_v1::IdentityBridgeGuestMessage, Status>>;
    type ReadStreamStream = ReceiverStream<Result<daemon_v1::ReadResponse, Status>>;

    async fn credential_bridge(
        &self,
        request: Request<Streaming<bridge_v1::CredentialBridgeHostMessage>>,
    ) -> Result<Response<Self::CredentialBridgeStream>, Status> {
        let token = request
            .metadata()
            .get(DAEMON_AUTH_TOKEN_HEADER)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !constant_time_eq(token.as_bytes(), self.expected_token.as_bytes()) {
            return Err(Status::unauthenticated("invalid daemon capability"));
        }
        let mut incoming = request.into_inner();
        let Some(first) = incoming.message().await? else {
            return Err(Status::invalid_argument(
                "credential bridge closed before Open",
            ));
        };
        let Some(bridge_v1::credential_bridge_host_message::Payload::Open(open)) = first.payload
        else {
            return Err(Status::invalid_argument(
                "first credential bridge message must be Open",
            ));
        };
        let (prepared, output) = self.bridge.prepare_connection()?;
        let connection = prepared
            .activate_with_replacement(incoming, &open.capabilities, EpochReplacement::Drain)
            .await?;
        tokio::spawn(connection.run());
        Ok(Response::new(output))
    }

    async fn get_capabilities(
        &self,
        _request: Request<daemon_v1::GetCapabilitiesRequest>,
    ) -> Result<Response<daemon_v1::GetCapabilitiesResponse>, Status> {
        Err(Status::unimplemented("virtual proxy daemon"))
    }

    async fn get_health(
        &self,
        _request: Request<daemon_v1::GetHealthRequest>,
    ) -> Result<Response<daemon_v1::GetHealthResponse>, Status> {
        Err(Status::unimplemented("virtual proxy daemon"))
    }

    async fn read_daemon_log(
        &self,
        _request: Request<daemon_v1::ReadDaemonLogRequest>,
    ) -> Result<Response<daemon_v1::ReadDaemonLogResponse>, Status> {
        Err(Status::unimplemented("virtual proxy daemon"))
    }

    async fn suspend(
        &self,
        _request: Request<daemon_v1::SuspendRequest>,
    ) -> Result<Response<daemon_v1::SuspendResponse>, Status> {
        Err(Status::unimplemented("virtual proxy daemon"))
    }

    async fn hibernate(
        &self,
        _request: Request<daemon_v1::HibernateRequest>,
    ) -> Result<Response<daemon_v1::HibernateResponse>, Status> {
        Err(Status::unimplemented("virtual proxy daemon"))
    }

    async fn poweroff_guest(
        &self,
        _request: Request<daemon_v1::PoweroffGuestRequest>,
    ) -> Result<Response<daemon_v1::PoweroffGuestResponse>, Status> {
        Err(Status::unimplemented("virtual proxy daemon"))
    }

    async fn set_app_ports(
        &self,
        _request: Request<daemon_v1::SetAppPortsRequest>,
    ) -> Result<Response<daemon_v1::SetAppPortsResponse>, Status> {
        Err(Status::unimplemented("virtual proxy daemon"))
    }

    async fn refresh_workspace_access(
        &self,
        _request: Request<daemon_v1::RefreshWorkspaceAccessRequest>,
    ) -> Result<Response<daemon_v1::RefreshWorkspaceAccessResponse>, Status> {
        Err(Status::unimplemented("virtual proxy daemon"))
    }

    async fn get_activity(
        &self,
        _request: Request<daemon_v1::GetActivityRequest>,
    ) -> Result<Response<daemon_v1::GetActivityResponse>, Status> {
        Err(Status::unimplemented("virtual proxy daemon"))
    }

    async fn notify_idle_stop_warning(
        &self,
        _request: Request<daemon_v1::NotifyIdleStopWarningRequest>,
    ) -> Result<Response<daemon_v1::NotifyIdleStopWarningResponse>, Status> {
        Err(Status::unimplemented("virtual proxy daemon"))
    }

    async fn stream_metrics(
        &self,
        _request: Request<daemon_v1::StreamMetricsRequest>,
    ) -> Result<Response<Self::StreamMetricsStream>, Status> {
        Err(Status::unimplemented("virtual proxy daemon"))
    }

    async fn identity_bridge(
        &self,
        _request: Request<Streaming<daemon_v1::IdentityBridgeHostMessage>>,
    ) -> Result<Response<Self::IdentityBridgeStream>, Status> {
        Err(Status::unimplemented("virtual proxy daemon"))
    }

    async fn launch_session(
        &self,
        _request: Request<daemon_v1::LaunchSessionRequest>,
    ) -> Result<Response<daemon_v1::LaunchSessionResponse>, Status> {
        Err(Status::unimplemented("virtual proxy daemon"))
    }

    async fn list_sessions(
        &self,
        _request: Request<daemon_v1::ListSessionsRequest>,
    ) -> Result<Response<daemon_v1::ListSessionsResponse>, Status> {
        Err(Status::unimplemented("virtual proxy daemon"))
    }

    async fn get_session(
        &self,
        _request: Request<daemon_v1::GetSessionRequest>,
    ) -> Result<Response<daemon_v1::GetSessionResponse>, Status> {
        Err(Status::unimplemented("virtual proxy daemon"))
    }

    async fn stop_session(
        &self,
        _request: Request<daemon_v1::StopSessionRequest>,
    ) -> Result<Response<daemon_v1::StopSessionResponse>, Status> {
        Err(Status::unimplemented("virtual proxy daemon"))
    }

    async fn restart_session(
        &self,
        _request: Request<daemon_v1::RestartSessionRequest>,
    ) -> Result<Response<daemon_v1::RestartSessionResponse>, Status> {
        Err(Status::unimplemented("virtual proxy daemon"))
    }

    async fn send_session_input(
        &self,
        _request: Request<daemon_v1::SendSessionInputRequest>,
    ) -> Result<Response<daemon_v1::SendSessionInputResponse>, Status> {
        Err(Status::unimplemented("virtual proxy daemon"))
    }

    async fn read_session_output(
        &self,
        _request: Request<daemon_v1::ReadSessionOutputRequest>,
    ) -> Result<Response<daemon_v1::ReadSessionOutputResponse>, Status> {
        Err(Status::unimplemented("virtual proxy daemon"))
    }

    async fn attach_session(
        &self,
        _request: Request<Streaming<daemon_v1::SessionAttachMessage>>,
    ) -> Result<Response<Self::AttachSessionStream>, Status> {
        Err(Status::unimplemented("virtual proxy daemon"))
    }

    async fn exec_session(
        &self,
        _request: Request<Streaming<daemon_v1::ExecMessage>>,
    ) -> Result<Response<Self::ExecSessionStream>, Status> {
        Err(Status::unimplemented("virtual proxy daemon"))
    }

    async fn start_desktop(
        &self,
        _request: Request<daemon_v1::StartDesktopRequest>,
    ) -> Result<Response<daemon_v1::StartDesktopResponse>, Status> {
        Err(Status::unimplemented("virtual proxy daemon"))
    }

    async fn get_desktop(
        &self,
        _request: Request<daemon_v1::GetDesktopRequest>,
    ) -> Result<Response<daemon_v1::GetDesktopResponse>, Status> {
        Err(Status::unimplemented("virtual proxy daemon"))
    }

    async fn stop_desktop(
        &self,
        _request: Request<daemon_v1::StopDesktopRequest>,
    ) -> Result<Response<daemon_v1::StopDesktopResponse>, Status> {
        Err(Status::unimplemented("virtual proxy daemon"))
    }

    async fn start_browser(
        &self,
        _request: Request<daemon_v1::StartBrowserRequest>,
    ) -> Result<Response<daemon_v1::StartBrowserResponse>, Status> {
        Err(Status::unimplemented("virtual proxy daemon"))
    }

    async fn get_browser(
        &self,
        _request: Request<daemon_v1::GetBrowserRequest>,
    ) -> Result<Response<daemon_v1::GetBrowserResponse>, Status> {
        Err(Status::unimplemented("virtual proxy daemon"))
    }

    async fn stop_browser(
        &self,
        _request: Request<daemon_v1::StopBrowserRequest>,
    ) -> Result<Response<daemon_v1::StopBrowserResponse>, Status> {
        Err(Status::unimplemented("virtual proxy daemon"))
    }

    async fn forward_tcp(
        &self,
        _request: Request<Streaming<daemon_v1::ForwardTcpMessage>>,
    ) -> Result<Response<Self::ForwardTcpStream>, Status> {
        Err(Status::unimplemented("virtual proxy daemon"))
    }

    async fn forward_unix(
        &self,
        _request: Request<Streaming<daemon_v1::ForwardTcpMessage>>,
    ) -> Result<Response<Self::ForwardUnixStream>, Status> {
        Err(Status::unimplemented("virtual proxy daemon"))
    }

    async fn pty_session(
        &self,
        _request: Request<Streaming<daemon_v1::PtyMessage>>,
    ) -> Result<Response<Self::PtySessionStream>, Status> {
        Err(Status::unimplemented("virtual proxy daemon"))
    }

    async fn list(
        &self,
        _request: Request<daemon_v1::ListRequest>,
    ) -> Result<Response<daemon_v1::ListResponse>, Status> {
        Err(Status::unimplemented("virtual proxy daemon"))
    }

    async fn stat(
        &self,
        _request: Request<daemon_v1::StatRequest>,
    ) -> Result<Response<daemon_v1::StatResponse>, Status> {
        Err(Status::unimplemented("virtual proxy daemon"))
    }

    async fn open_file(
        &self,
        _request: Request<daemon_v1::OpenFileRequest>,
    ) -> Result<Response<daemon_v1::OperationStatus>, Status> {
        Err(Status::unimplemented("virtual proxy daemon"))
    }

    async fn read(
        &self,
        _request: Request<daemon_v1::ReadRequest>,
    ) -> Result<Response<daemon_v1::ReadResponse>, Status> {
        Err(Status::unimplemented("virtual proxy daemon"))
    }

    async fn read_stream(
        &self,
        _request: Request<daemon_v1::ReadRequest>,
    ) -> Result<Response<Self::ReadStreamStream>, Status> {
        Err(Status::unimplemented("virtual proxy daemon"))
    }

    async fn write(
        &self,
        _request: Request<daemon_v1::WriteRequest>,
    ) -> Result<Response<daemon_v1::WriteResponse>, Status> {
        Err(Status::unimplemented("virtual proxy daemon"))
    }

    async fn mkdir(
        &self,
        _request: Request<daemon_v1::MkdirRequest>,
    ) -> Result<Response<daemon_v1::OperationStatus>, Status> {
        Err(Status::unimplemented("virtual proxy daemon"))
    }

    async fn remove(
        &self,
        _request: Request<daemon_v1::RemoveRequest>,
    ) -> Result<Response<daemon_v1::OperationStatus>, Status> {
        Err(Status::unimplemented("virtual proxy daemon"))
    }

    async fn rename(
        &self,
        _request: Request<daemon_v1::RenameRequest>,
    ) -> Result<Response<daemon_v1::OperationStatus>, Status> {
        Err(Status::unimplemented("virtual proxy daemon"))
    }

    async fn set_stat(
        &self,
        _request: Request<daemon_v1::SetStatRequest>,
    ) -> Result<Response<daemon_v1::OperationStatus>, Status> {
        Err(Status::unimplemented("virtual proxy daemon"))
    }

    async fn readlink(
        &self,
        _request: Request<daemon_v1::ReadlinkRequest>,
    ) -> Result<Response<daemon_v1::ReadlinkResponse>, Status> {
        Err(Status::unimplemented("virtual proxy daemon"))
    }

    async fn append_mesh_mailbox(
        &self,
        _request: Request<daemon_v1::AppendMeshMailboxRequest>,
    ) -> Result<Response<daemon_v1::AppendMeshMailboxResponse>, Status> {
        Err(Status::unimplemented("virtual proxy daemon"))
    }

    async fn read_mesh_mailbox(
        &self,
        _request: Request<daemon_v1::ReadMeshMailboxRequest>,
    ) -> Result<Response<daemon_v1::ReadMeshMailboxResponse>, Status> {
        Err(Status::unimplemented("virtual proxy daemon"))
    }
}
