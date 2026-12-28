//! End-to-end unit tests for `HostCredentialTunnelService` over
//! `HOST_TUNNEL_KIND_CREDENTIAL_BRIDGE` (#3609, slice 3b, capability 4).

use std::os::unix::fs::PermissionsExt as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request as HttpRequest, StatusCode};
use codewire_access::{ManagedCredentialClients, Refusal};
use codewire_credential_bridge::{
    CredentialBridge, FRONT_DOOR_SESSION_ROLE_TAG, MANAGED_OPENAI_API_PREFIX,
    front_door_capabilities, serve_front_door_session, wire_refusal,
};
use codewire_daemon_proto::broker::v1::host_credential_tunnel_service_client::HostCredentialTunnelServiceClient;
use codewire_daemon_proto::codewire::bridge::v1 as bridge_v1;
use codewire_daemon_proto::daemon::v1 as daemon_v1;
use codewire_daemon_proto::daemon::v1::daemon_service_server::{
    DaemonService, DaemonServiceServer,
};
use codewire_daemon_proto::{
    CREDENTIAL_BRIDGE_INTERCEPTED_HEADER, CREDENTIAL_BRIDGE_MAX_GRPC_MESSAGE_BYTES,
    CREDENTIAL_BRIDGE_PROTOCOL_VERSION, DAEMON_AUTH_TOKEN_HEADER,
};
use codewire_local_vmm::control::v1 as local;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::UnixListener;
use tokio::sync::{Mutex as AsyncMutex, mpsc};
use tokio_stream::wrappers::{ReceiverStream, UnixListenerStream};
use tonic::transport::{Channel, Endpoint, Server};
use tonic::{Code, Request, Response, Status, Streaming};
use uuid::Uuid;

use super::{PreparedCredentialBridge, serve_stream};

const BOUND: Duration = Duration::from_secs(30);
const LOCAL_ENV_ID: &str = "33333333-3333-4333-8333-333333333333";
const GENERATION: u64 = 7;
const GUEST_PORT: u32 = 50_051;
const DAEMON_CAPABILITY: &str = "cap-secret-42";
const PAIRING_SECRET: [u8; 32] = [0x5a; 32];

struct DaemonCall {
    open: bridge_v1::CredentialBridgeOpen,
    incoming: Streaming<bridge_v1::CredentialBridgeHostMessage>,
    outgoing: mpsc::Sender<Result<bridge_v1::CredentialBridgeGuestMessage, Status>>,
}

#[derive(Clone)]
struct SyntheticLocalDaemon {
    environment_id: Uuid,
    generation: u64,
    invocations: Arc<AtomicUsize>,
    calls: mpsc::Sender<DaemonCall>,
}

macro_rules! stub_daemon_service {
    ($( $method:ident($input:ty) -> $output:ty ),* $(,)?) => {
        #[tonic::async_trait]
        impl DaemonService for SyntheticLocalDaemon {
            type ExecSessionStream = ReceiverStream<Result<daemon_v1::ExecMessage, Status>>;
            type PtySessionStream = ReceiverStream<Result<daemon_v1::PtyMessage, Status>>;
            type ForwardTcpStream = ReceiverStream<Result<daemon_v1::ForwardTcpMessage, Status>>;
            type ForwardUnixStream = ReceiverStream<Result<daemon_v1::ForwardTcpMessage, Status>>;
            type AttachSessionStream = ReceiverStream<Result<daemon_v1::SessionAttachMessage, Status>>;
            type CredentialBridgeStream =
                ReceiverStream<Result<bridge_v1::CredentialBridgeGuestMessage, Status>>;
            type IdentityBridgeStream =
                ReceiverStream<Result<daemon_v1::IdentityBridgeGuestMessage, Status>>;
            type StreamMetricsStream =
                ReceiverStream<Result<daemon_v1::StreamMetricsResponse, Status>>;
            type ReadStreamStream = ReceiverStream<Result<daemon_v1::ReadResponse, Status>>;

            async fn read_stream(
                &self,
                _request: Request<daemon_v1::ReadRequest>,
            ) -> Result<Response<Self::ReadStreamStream>, Status> {
                Err(Status::unimplemented("fixture unused read stream RPC"))
            }

            async fn identity_bridge(
                &self,
                _request: Request<Streaming<daemon_v1::IdentityBridgeHostMessage>>,
            ) -> Result<Response<Self::IdentityBridgeStream>, Status> {
                Err(Status::unimplemented("unused in credential bridge tests"))
            }

            async fn credential_bridge(
                &self,
                request: Request<Streaming<bridge_v1::CredentialBridgeHostMessage>>,
            ) -> Result<Response<Self::CredentialBridgeStream>, Status> {
                self.invocations.fetch_add(1, Ordering::AcqRel);
                let auth = request
                    .metadata()
                    .get(DAEMON_AUTH_TOKEN_HEADER)
                    .and_then(|value| value.to_str().ok())
                    .unwrap_or_default();
                if auth != DAEMON_CAPABILITY {
                    return Err(Status::unauthenticated("wrong daemon capability"));
                }
                // Local VM guest daemons (`CredentialBridgeTransport::Local`) read
                // `Open` first before emitting `Ready`.
                let mut incoming = request.into_inner();
                let first = incoming
                    .message()
                    .await?
                    .ok_or_else(|| Status::invalid_argument("missing Open"))?;
                let Some(bridge_v1::credential_bridge_host_message::Payload::Open(open)) =
                    first.payload
                else {
                    return Err(Status::invalid_argument("first frame must be Open"));
                };
                let (outgoing, rx) = mpsc::channel(16);
                outgoing
                    .send(Ok(bridge_v1::CredentialBridgeGuestMessage {
                        payload: Some(
                            bridge_v1::credential_bridge_guest_message::Payload::Ready(
                                bridge_v1::CredentialBridgeReady {
                                    protocol_version: CREDENTIAL_BRIDGE_PROTOCOL_VERSION,
                                    environment_id: self.environment_id.to_string(),
                                    environment_generation: self.generation,
                                },
                            ),
                        ),
                    }))
                    .await
                    .map_err(|_| Status::cancelled("receiver dropped"))?;
                self.calls
                    .send(DaemonCall {
                        open,
                        incoming,
                        outgoing,
                    })
                    .await
                    .map_err(|_| Status::cancelled("call recorder dropped"))?;
                Ok(Response::new(ReceiverStream::new(rx)))
            }

            $(
                async fn $method(
                    &self,
                    _request: Request<$input>,
                ) -> Result<Response<$output>, Status> {
                    Err(Status::unimplemented("unused in credential bridge tests"))
                }
            )*
        }
    };
}

stub_daemon_service! {
    poweroff_guest(daemon_v1::PoweroffGuestRequest) -> daemon_v1::PoweroffGuestResponse,
    set_app_ports(daemon_v1::SetAppPortsRequest) -> daemon_v1::SetAppPortsResponse,
    refresh_workspace_access(daemon_v1::RefreshWorkspaceAccessRequest) -> daemon_v1::RefreshWorkspaceAccessResponse,
    get_activity(daemon_v1::GetActivityRequest) -> daemon_v1::GetActivityResponse,
    notify_idle_stop_warning(daemon_v1::NotifyIdleStopWarningRequest) -> daemon_v1::NotifyIdleStopWarningResponse,
    stream_metrics(daemon_v1::StreamMetricsRequest) -> Self::StreamMetricsStream,
    suspend(daemon_v1::SuspendRequest) -> daemon_v1::SuspendResponse,
    hibernate(daemon_v1::HibernateRequest) -> daemon_v1::HibernateResponse,
    get_capabilities(daemon_v1::GetCapabilitiesRequest) -> daemon_v1::GetCapabilitiesResponse,
    get_health(daemon_v1::GetHealthRequest) -> daemon_v1::GetHealthResponse,
    read_daemon_log(daemon_v1::ReadDaemonLogRequest) -> daemon_v1::ReadDaemonLogResponse,
    launch_session(daemon_v1::LaunchSessionRequest) -> daemon_v1::LaunchSessionResponse,
    list_sessions(daemon_v1::ListSessionsRequest) -> daemon_v1::ListSessionsResponse,
    get_session(daemon_v1::GetSessionRequest) -> daemon_v1::GetSessionResponse,
    stop_session(daemon_v1::StopSessionRequest) -> daemon_v1::StopSessionResponse,
    restart_session(daemon_v1::RestartSessionRequest) -> daemon_v1::RestartSessionResponse,
    send_session_input(daemon_v1::SendSessionInputRequest) -> daemon_v1::SendSessionInputResponse,
    read_session_output(daemon_v1::ReadSessionOutputRequest) -> daemon_v1::ReadSessionOutputResponse,
    attach_session(Streaming<daemon_v1::SessionAttachMessage>) -> Self::AttachSessionStream,
    exec_session(Streaming<daemon_v1::ExecMessage>) -> Self::ExecSessionStream,
    pty_session(Streaming<daemon_v1::PtyMessage>) -> Self::PtySessionStream,
    forward_tcp(Streaming<daemon_v1::ForwardTcpMessage>) -> Self::ForwardTcpStream,
    forward_unix(Streaming<daemon_v1::ForwardTcpMessage>) -> Self::ForwardUnixStream,
    start_desktop(daemon_v1::StartDesktopRequest) -> daemon_v1::StartDesktopResponse,
    get_desktop(daemon_v1::GetDesktopRequest) -> daemon_v1::GetDesktopResponse,
    stop_desktop(daemon_v1::StopDesktopRequest) -> daemon_v1::StopDesktopResponse,
    start_browser(daemon_v1::StartBrowserRequest) -> daemon_v1::StartBrowserResponse,
    get_browser(daemon_v1::GetBrowserRequest) -> daemon_v1::GetBrowserResponse,
    stop_browser(daemon_v1::StopBrowserRequest) -> daemon_v1::StopBrowserResponse,
    list(daemon_v1::ListRequest) -> daemon_v1::ListResponse,
    stat(daemon_v1::StatRequest) -> daemon_v1::StatResponse,
    open_file(daemon_v1::OpenFileRequest) -> daemon_v1::OperationStatus,
    read(daemon_v1::ReadRequest) -> daemon_v1::ReadResponse,
    write(daemon_v1::WriteRequest) -> daemon_v1::WriteResponse,
    mkdir(daemon_v1::MkdirRequest) -> daemon_v1::OperationStatus,
    remove(daemon_v1::RemoveRequest) -> daemon_v1::OperationStatus,
    rename(daemon_v1::RenameRequest) -> daemon_v1::OperationStatus,
    set_stat(daemon_v1::SetStatRequest) -> daemon_v1::OperationStatus,
    readlink(daemon_v1::ReadlinkRequest) -> daemon_v1::ReadlinkResponse,
    append_mesh_mailbox(daemon_v1::AppendMeshMailboxRequest) -> daemon_v1::AppendMeshMailboxResponse,
    read_mesh_mailbox(daemon_v1::ReadMeshMailboxRequest) -> daemon_v1::ReadMeshMailboxResponse,
}

fn private_tempdir() -> tempfile::TempDir {
    tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap()
}

fn privatize(path: &std::path::Path) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

async fn read_connect_line(stream: &mut tokio::net::UnixStream) -> Option<String> {
    let mut line = Vec::with_capacity(32);
    loop {
        let mut byte = [0_u8; 1];
        stream.read_exact(&mut byte).await.ok()?;
        line.push(byte[0]);
        if byte[0] == b'\n' {
            return String::from_utf8(line).ok();
        }
        if line.len() > 64 {
            return None;
        }
    }
}

fn spawn_hybrid_vsock_daemon(
    hybrid_path: &std::path::Path,
    daemon: SyntheticLocalDaemon,
) -> tokio::task::JoinHandle<()> {
    let listener = UnixListener::bind(hybrid_path).unwrap();
    privatize(hybrid_path);
    let (grpc_dir_tx, grpc_rx) = mpsc::channel::<Result<tokio::net::UnixStream, std::io::Error>>(8);
    let server = tokio::spawn(async move {
        // Ends cleanly when the test drops the hybrid listener task.
        let _ = Server::builder()
            .add_service(DaemonServiceServer::new(daemon))
            .serve_with_incoming(ReceiverStream::new(grpc_rx))
            .await;
    });
    tokio::spawn(async move {
        let _server = server;
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let Some(line) = read_connect_line(&mut stream).await else {
                continue;
            };
            if line != format!("CONNECT {GUEST_PORT}\n") {
                continue;
            }
            if stream
                .write_all(format!("OK {GUEST_PORT}\n").as_bytes())
                .await
                .is_err()
            {
                continue;
            }
            if grpc_dir_tx.send(Ok(stream)).await.is_err() {
                break;
            }
        }
    })
}

fn spawn_front_door_listener(
    front_door_path: &std::path::Path,
    bridge: CredentialBridge,
) -> (Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let listener = UnixListener::bind(front_door_path).unwrap();
    privatize(front_door_path);
    let accepted = Arc::new(AtomicUsize::new(0));
    let accepted_counter = Arc::clone(&accepted);
    let handle = tokio::spawn(async move {
        let mut incoming = UnixListenerStream::new(listener);
        while let Some(Ok(mut stream)) = tokio_stream::StreamExt::next(&mut incoming).await {
            let Ok(len) = stream.read_u16().await else {
                continue;
            };
            let mut secret = vec![0_u8; usize::from(len)];
            if stream.read_exact(&mut secret).await.is_err() || secret != PAIRING_SECRET {
                continue;
            }
            let mut role = [0_u8; 1];
            if stream.read_exact(&mut role).await.is_err() || role[0] != FRONT_DOOR_SESSION_ROLE_TAG
            {
                continue;
            }
            accepted_counter.fetch_add(1, Ordering::AcqRel);
            let bridge = bridge.clone();
            tokio::spawn(async move {
                // Session lifecycle errors are asserted via CredentialBridge responses.
                let _ = serve_front_door_session(&bridge, stream).await;
            });
        }
    });
    (accepted, handle)
}

async fn connect_tunnel_client(
    prepared: PreparedCredentialBridge,
) -> (
    HostCredentialTunnelServiceClient<Channel>,
    tokio::task::JoinHandle<()>,
) {
    let (server_io, client_io) = tokio::io::duplex(64 * 1024);
    let server_task = tokio::spawn(serve_stream(prepared, server_io));
    let slot = Arc::new(AsyncMutex::new(Some(client_io)));
    let channel = Endpoint::from_static("http://host-credential-tunnel")
        .connect_with_connector(tower::service_fn(move |_| {
            let slot = Arc::clone(&slot);
            async move {
                slot.lock().await.take().map(TokioIo::new).ok_or_else(|| {
                    std::io::Error::new(std::io::ErrorKind::NotConnected, "consumed")
                })
            }
        }))
        .await
        .unwrap();
    let client = HostCredentialTunnelServiceClient::new(channel)
        .max_decoding_message_size(CREDENTIAL_BRIDGE_MAX_GRPC_MESSAGE_BYTES)
        .max_encoding_message_size(CREDENTIAL_BRIDGE_MAX_GRPC_MESSAGE_BYTES);
    (client, server_task)
}

#[tokio::test]
async fn intercepted_tunnel_relays_daemon_and_multiple_front_door_sessions_without_overwriting_local_ca()
 {
    tokio::time::timeout(BOUND, async {
        let dir = private_tempdir();
        let local_id = Uuid::parse_str(LOCAL_ENV_ID).unwrap();
        let hybrid_path = dir.path().join("hybrid.sock");
        let front_door_path = dir.path().join("front-door.sock");

        let (calls_tx, mut calls_rx) = mpsc::channel(4);
        let invocations = Arc::new(AtomicUsize::new(0));
        let _hybrid = spawn_hybrid_vsock_daemon(
            &hybrid_path,
            SyntheticLocalDaemon {
                environment_id: local_id,
                generation: GENERATION,
                invocations: Arc::clone(&invocations),
                calls: calls_tx,
            },
        );
        let front_door_bridge = CredentialBridge::new(local_id, GENERATION).unwrap();
        let mut front_door_epochs = front_door_bridge.subscribe_epochs();
        let (paired_sessions, _fd) =
            spawn_front_door_listener(&front_door_path, front_door_bridge.clone());

        let prepared = PreparedCredentialBridge::from_access(
            local_id,
            GENERATION,
            local::CredentialBridgeAccess {
                daemon: Some(local::DaemonAccess {
                    hybrid_socket: hybrid_path.to_str().unwrap().to_owned(),
                    guest_port: GUEST_PORT,
                    generation_capability: DAEMON_CAPABILITY.to_owned(),
                    front_door_socket: front_door_path.to_str().unwrap().to_owned(),
                }),
                front_door_pairing: Some(local::BootSecret {
                    purpose: local::BootSecretPurpose::FrontDoorPairing as i32,
                    value: PAIRING_SECRET.to_vec(),
                }),
            },
        )
        .unwrap();

        let (mut client, _server) = connect_tunnel_client(prepared).await;

        let (daemon_host_tx, daemon_host_rx) = mpsc::channel(8);
        let response = client
            .credential_bridge(ReceiverStream::new(daemon_host_rx))
            .await
            .unwrap();
        assert_eq!(
            response
                .metadata()
                .get(CREDENTIAL_BRIDGE_INTERCEPTED_HEADER)
                .unwrap(),
            "true"
        );
        let mut daemon_guest = response.into_inner();
        let first = daemon_guest.message().await.unwrap().unwrap();
        assert!(matches!(
            first.payload,
            Some(bridge_v1::credential_bridge_guest_message::Payload::Ready(ref ready))
                if ready.environment_id == LOCAL_ENV_ID
                    && ready.environment_generation == GENERATION
        ));
        // Before `Open`, the guest daemon has not been opened yet.
        assert_eq!(invocations.load(Ordering::Acquire), 0);

        let managed_clients = ManagedCredentialClients::from_profile_slots(["github"])
            .unwrap()
            .encode()
            .to_owned();
        daemon_host_tx
            .send(bridge_v1::CredentialBridgeHostMessage {
                payload: Some(bridge_v1::credential_bridge_host_message::Payload::Open(
                    bridge_v1::CredentialBridgeOpen {
                        protocol_version: CREDENTIAL_BRIDGE_PROTOCOL_VERSION,
                        environment_id: LOCAL_ENV_ID.to_owned(),
                        environment_generation: GENERATION,
                        capabilities: vec![
                            codewire_daemon_proto::CREDENTIAL_BRIDGE_CAPABILITY_REQUEST_BODY_STREAM
                                .to_owned(),
                        ],
                        placeholders: vec![
                            bridge_v1::CredentialBridgePlaceholder {
                                capability_slot: "github".to_owned(),
                                placeholder: "cwp1_github_placeholder".to_owned(),
                            },
                            bridge_v1::CredentialBridgePlaceholder {
                                capability_slot: "anthropic".to_owned(),
                                placeholder: "cwp1_anthropic_placeholder".to_owned(),
                            },
                        ],
                        managed_credential_clients: managed_clients.clone(),
                        bound_credentials: vec![bridge_v1::CredentialBridgeBoundCredential {
                            hosts: vec!["api.example.com".to_owned()],
                            presentation: "header".to_owned(),
                            env_var: Some("API_TOKEN".to_owned()),
                            placeholder: "cwp1_bound_placeholder".to_owned(),
                            ..Default::default()
                        }],
                        ..Default::default()
                    },
                )),
            })
            .await
            .unwrap();

        let mut call = calls_rx.recv().await.unwrap();
        // Non-GitHub slot placeholders (`anthropic`, `openai`, `gemini`, etc.)
        // are forwarded so the local VM daemon projects them dynamically, while
        // `"github"` is omitted so `/run/codewire-host/ca-certificates.crt` is
        // never replaced with the hosted Pod CA path.
        assert_eq!(call.open.placeholders.len(), 1);
        assert_eq!(call.open.placeholders[0].capability_slot, "anthropic");
        assert_eq!(
            call.open.placeholders[0].placeholder,
            "cwp1_anthropic_placeholder"
        );
        assert_eq!(call.open.managed_credential_clients, managed_clients);
        assert_eq!(call.open.bound_credentials.len(), 1);

        call.outgoing
            .send(Ok(bridge_v1::CredentialBridgeGuestMessage {
                payload: Some(
                    bridge_v1::credential_bridge_guest_message::Payload::EnvironmentProjection(
                        bridge_v1::EnvironmentProjectionRequest {
                            request_id: "proj-1".to_owned(),
                            ..Default::default()
                        },
                    ),
                ),
            }))
            .await
            .unwrap();
        let relayed_guest = daemon_guest.message().await.unwrap().unwrap();
        assert!(matches!(
            relayed_guest.payload,
            Some(
                bridge_v1::credential_bridge_guest_message::Payload::EnvironmentProjection(ref req)
            ) if req.request_id == "proj-1"
        ));

        daemon_host_tx
            .send(bridge_v1::CredentialBridgeHostMessage {
                payload: Some(
                    bridge_v1::credential_bridge_host_message::Payload::EnvironmentProjection(
                        bridge_v1::EnvironmentProjectionResponse {
                            request_id: "proj-1".to_owned(),
                            result: Some(
                                bridge_v1::environment_projection_response::Result::SealedProjection(
                                    b"ciphertext".to_vec(),
                                ),
                            ),
                        },
                    ),
                ),
            })
            .await
            .unwrap();
        let relayed_host = call.incoming.message().await.unwrap().unwrap();
        assert!(matches!(
            relayed_host.payload,
            Some(
                bridge_v1::credential_bridge_host_message::Payload::EnvironmentProjection(ref resp)
            ) if resp.request_id == "proj-1"
        ));

        // Open and relay two sequential FrontDoorBridge sessions (initial + idle reconnect).
        for round in 1..=2_u32 {
            let (fd_host_tx, fd_host_rx) = mpsc::channel(8);
            let mut fd_guest = client
                .front_door_bridge(ReceiverStream::new(fd_host_rx))
                .await
                .unwrap()
                .into_inner();
            let fd_ready = fd_guest.message().await.unwrap().unwrap();
            assert!(matches!(
                fd_ready.payload,
                Some(bridge_v1::credential_bridge_guest_message::Payload::Ready(ref r))
                    if r.environment_id == LOCAL_ENV_ID && r.environment_generation == GENERATION
            ));
            fd_host_tx
                .send(bridge_v1::CredentialBridgeHostMessage {
                    payload: Some(bridge_v1::credential_bridge_host_message::Payload::Open(
                        bridge_v1::CredentialBridgeOpen {
                            protocol_version: CREDENTIAL_BRIDGE_PROTOCOL_VERSION,
                            environment_id: LOCAL_ENV_ID.to_owned(),
                            environment_generation: GENERATION,
                            capabilities: front_door_capabilities(false)
                                .into_iter()
                                .map(str::to_owned)
                                .collect(),
                            ..Default::default()
                        },
                    )),
                })
                .await
                .unwrap();
            front_door_epochs.changed().await.unwrap();

            let bridge_for_req = front_door_bridge.clone();
            let respond_task = tokio::spawn(async move {
                let req = HttpRequest::post(format!("{MANAGED_OPENAI_API_PREFIX}/responses"))
                    .header("content-type", "application/json")
                    .body(Body::from("{}"))
                    .unwrap();
                bridge_for_req
                    .respond_intercepted("api.openai.com", req)
                    .await
            });

            let guest_http = fd_guest.message().await.unwrap().unwrap();
            let Some(bridge_v1::credential_bridge_guest_message::Payload::Request(http_req)) =
                guest_http.payload
            else {
                panic!("expected front-door HTTP request frame");
            };
            let body_bytes = format!("round-{round}").into_bytes();
            fd_host_tx
                .send(bridge_v1::CredentialBridgeHostMessage {
                    payload: Some(
                        bridge_v1::credential_bridge_host_message::Payload::ResponseStart(
                            bridge_v1::CredentialBridgeResponseStart {
                                request_id: http_req.request_id.clone(),
                                status_code: 200,
                                headers: Vec::new(),
                            },
                        ),
                    ),
                })
                .await
                .unwrap();
            fd_host_tx
                .send(bridge_v1::CredentialBridgeHostMessage {
                    payload: Some(
                        bridge_v1::credential_bridge_host_message::Payload::ResponseBody(
                            bridge_v1::CredentialBridgeResponseBody {
                                request_id: http_req.request_id.clone(),
                                data: body_bytes.clone(),
                            },
                        ),
                    ),
                })
                .await
                .unwrap();
            fd_host_tx
                .send(bridge_v1::CredentialBridgeHostMessage {
                    payload: Some(
                        bridge_v1::credential_bridge_host_message::Payload::ResponseEnd(
                            bridge_v1::CredentialBridgeResponseEnd {
                                request_id: http_req.request_id,
                            },
                        ),
                    ),
                })
                .await
                .unwrap();

            let http_resp = respond_task.await.unwrap();
            assert_eq!(http_resp.status(), StatusCode::OK);
            let received = axum::body::to_bytes(http_resp.into_body(), 4096)
                .await
                .unwrap();
            assert_eq!(received.as_ref(), body_bytes.as_slice());
        }
        assert_eq!(paired_sessions.load(Ordering::Acquire), 2);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn unintercepted_tunnel_relays_daemon_and_refuses_front_door_or_duplicate_daemon() {
    tokio::time::timeout(BOUND, async {
        let dir = private_tempdir();
        let local_id = Uuid::parse_str(LOCAL_ENV_ID).unwrap();
        let hybrid_path = dir.path().join("hybrid.sock");
        let (calls_tx, _calls_rx) = mpsc::channel(4);
        let _hybrid = spawn_hybrid_vsock_daemon(
            &hybrid_path,
            SyntheticLocalDaemon {
                environment_id: local_id,
                generation: GENERATION,
                invocations: Arc::new(AtomicUsize::new(0)),
                calls: calls_tx,
            },
        );

        let prepared = PreparedCredentialBridge::from_access(
            local_id,
            GENERATION,
            local::CredentialBridgeAccess {
                daemon: Some(local::DaemonAccess {
                    hybrid_socket: hybrid_path.to_str().unwrap().to_owned(),
                    guest_port: GUEST_PORT,
                    generation_capability: DAEMON_CAPABILITY.to_owned(),
                    front_door_socket: String::new(),
                }),
                front_door_pairing: None,
            },
        )
        .unwrap();

        let (mut client, _server) = connect_tunnel_client(prepared).await;
        let (_tx1, rx1) = mpsc::channel(4);
        let first = client
            .credential_bridge(ReceiverStream::new(rx1))
            .await
            .unwrap();
        assert_eq!(
            first
                .metadata()
                .get(CREDENTIAL_BRIDGE_INTERCEPTED_HEADER)
                .unwrap(),
            "false"
        );

        let (_tx2, rx2) = mpsc::channel(4);
        let dup = client
            .credential_bridge(ReceiverStream::new(rx2))
            .await
            .unwrap_err();
        assert_eq!(dup.code(), Code::AlreadyExists);

        let (_fd_tx, fd_rx) = mpsc::channel(4);
        let fd_err = client
            .front_door_bridge(ReceiverStream::new(fd_rx))
            .await
            .unwrap_err();
        assert_eq!(fd_err.code(), Code::FailedPrecondition);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn epoch_refused_skips_opening_guest_daemon_and_records_named_refusal_on_front_door() {
    tokio::time::timeout(BOUND, async {
        let dir = private_tempdir();
        let local_id = Uuid::parse_str(LOCAL_ENV_ID).unwrap();
        let hybrid_path = dir.path().join("hybrid.sock");
        let front_door_path = dir.path().join("front-door.sock");

        let (calls_tx, _calls_rx) = mpsc::channel(4);
        let invocations = Arc::new(AtomicUsize::new(0));
        let _hybrid = spawn_hybrid_vsock_daemon(
            &hybrid_path,
            SyntheticLocalDaemon {
                environment_id: local_id,
                generation: GENERATION,
                invocations: Arc::clone(&invocations),
                calls: calls_tx,
            },
        );
        let front_door_bridge = CredentialBridge::new(local_id, GENERATION).unwrap();
        let mut refusals = front_door_bridge.subscribe_refusals();
        let (_paired_sessions, _fd) =
            spawn_front_door_listener(&front_door_path, front_door_bridge.clone());

        let prepared = PreparedCredentialBridge::from_access(
            local_id,
            GENERATION,
            local::CredentialBridgeAccess {
                daemon: Some(local::DaemonAccess {
                    hybrid_socket: hybrid_path.to_str().unwrap().to_owned(),
                    guest_port: GUEST_PORT,
                    generation_capability: DAEMON_CAPABILITY.to_owned(),
                    front_door_socket: front_door_path.to_str().unwrap().to_owned(),
                }),
                front_door_pairing: Some(local::BootSecret {
                    purpose: local::BootSecretPurpose::FrontDoorPairing as i32,
                    value: PAIRING_SECRET.to_vec(),
                }),
            },
        )
        .unwrap();

        let (mut client, _server) = connect_tunnel_client(prepared).await;

        let (daemon_tx, daemon_rx) = mpsc::channel(4);
        let mut daemon_guest = client
            .credential_bridge(ReceiverStream::new(daemon_rx))
            .await
            .unwrap()
            .into_inner();
        assert!(daemon_guest.message().await.unwrap().is_some());
        daemon_tx
            .send(bridge_v1::CredentialBridgeHostMessage {
                payload: Some(
                    bridge_v1::credential_bridge_host_message::Payload::EpochRefused(
                        bridge_v1::CredentialBridgeEpochRefused {
                            protocol_version: CREDENTIAL_BRIDGE_PROTOCOL_VERSION,
                            environment_id: LOCAL_ENV_ID.to_owned(),
                            environment_generation: GENERATION,
                            refusal: wire_refusal(Refusal::CredentialOwnerDeparted) as i32,
                        },
                    ),
                ),
            })
            .await
            .unwrap();
        assert!(daemon_guest.message().await.unwrap().is_none());
        assert_eq!(invocations.load(Ordering::Acquire), 0);

        let (fd_tx, fd_rx) = mpsc::channel(4);
        let mut fd_guest = client
            .front_door_bridge(ReceiverStream::new(fd_rx))
            .await
            .unwrap()
            .into_inner();
        assert!(fd_guest.message().await.unwrap().is_some());
        fd_tx
            .send(bridge_v1::CredentialBridgeHostMessage {
                payload: Some(
                    bridge_v1::credential_bridge_host_message::Payload::EpochRefused(
                        bridge_v1::CredentialBridgeEpochRefused {
                            protocol_version: CREDENTIAL_BRIDGE_PROTOCOL_VERSION,
                            environment_id: LOCAL_ENV_ID.to_owned(),
                            environment_generation: GENERATION,
                            refusal: wire_refusal(Refusal::CredentialOwnerDeparted) as i32,
                        },
                    ),
                ),
            })
            .await
            .unwrap();
        refusals.changed().await.unwrap();

        let req = HttpRequest::post(format!("{MANAGED_OPENAI_API_PREFIX}/responses"))
            .header("content-type", "application/json")
            .body(Body::from("{}"))
            .unwrap();
        let resp = front_door_bridge
            .respond_intercepted("api.openai.com", req)
            .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            resp.headers()[codewire_access::REFUSAL_HEADER],
            "credential_owner_departed"
        );
    })
    .await
    .unwrap();
}

#[test]
fn prepared_credential_bridge_refuses_missing_or_malformed_secrets() {
    let dir = private_tempdir();
    let hybrid_path = dir.path().join("hybrid.sock");
    let _bound = std::os::unix::net::UnixListener::bind(&hybrid_path).unwrap();
    privatize(&hybrid_path);
    let local_id = Uuid::parse_str(LOCAL_ENV_ID).unwrap();
    let valid_daemon = local::DaemonAccess {
        hybrid_socket: hybrid_path.to_str().unwrap().to_owned(),
        guest_port: GUEST_PORT,
        generation_capability: DAEMON_CAPABILITY.to_owned(),
        front_door_socket: dir
            .path()
            .join("front-door.sock")
            .to_str()
            .unwrap()
            .to_owned(),
    };

    // Valid baseline succeeds when pairing secret is supplied.
    assert!(
        PreparedCredentialBridge::from_access(
            local_id,
            GENERATION,
            local::CredentialBridgeAccess {
                daemon: Some(valid_daemon.clone()),
                front_door_pairing: Some(local::BootSecret {
                    purpose: local::BootSecretPurpose::FrontDoorPairing as i32,
                    value: PAIRING_SECRET.to_vec(),
                }),
            },
        )
        .is_ok()
    );

    assert!(
        PreparedCredentialBridge::from_access(
            Uuid::nil(),
            GENERATION,
            local::CredentialBridgeAccess {
                daemon: Some(valid_daemon.clone()),
                front_door_pairing: None,
            },
        )
        .is_err()
    );
    assert!(
        PreparedCredentialBridge::from_access(
            local_id,
            GENERATION,
            local::CredentialBridgeAccess {
                daemon: Some(valid_daemon.clone()),
                front_door_pairing: None,
            },
        )
        .is_err()
    );
    assert!(
        PreparedCredentialBridge::from_access(
            local_id,
            GENERATION,
            local::CredentialBridgeAccess {
                daemon: Some(local::DaemonAccess {
                    generation_capability: "   ".to_owned(),
                    front_door_socket: String::new(),
                    ..valid_daemon
                }),
                front_door_pairing: None,
            },
        )
        .is_err()
    );
}
