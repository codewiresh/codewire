//! Host-side `MeshPeerService` bridge runtime for Mesh-attached local microVMs (#7478).
//!
//! Invoked by `cw __native-mesh-peer-bridge` once the CLI has resolved the
//! owner's `CodewireClient` in memory:
//! - Registers the local VM on `MeshPeerService` via `HeartbeatLocalMeshPeer`
//!   and long-polls inbound peer tasks via `PollLocalMeshPeerTask`.
//! - Dispatches inbound tasks to the local VM's guest daemon over the
//!   supervisor's owner-only `mesh-guest.sock` and reports outcomes via
//!   `CompleteLocalMeshPeerTask`.
//! - Serves owner-only `mesh-peer.sock` (`/_bridge/self` + capability-gated
//!   outbound `ListMeshPeers`, `SendMeshMessage`, `GetMeshMessage`,
//!   `ExecMeshPeerCommand`, and `LaunchMeshPeerSession`).

use std::future::Future;
use std::io;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::response::Response;
use axum::routing::get;
use buffa::Message as _;
use codewire_client::{
    AckSelfInboxRequest, AckSelfInboxResponse, ClientError, CodewireClient,
    CompleteLocalMeshPeerTaskRequest, ErrorCode, ExecMeshPeerCommandRequest,
    ExecMeshPeerCommandResponse, GetMeshMessageRequest, GetMeshMessageResponse,
    HeartbeatLocalMeshPeerRequest, LaunchMeshPeerSessionRequest, LaunchMeshPeerSessionResponse,
    ListMeshPeersRequest, ListMeshPeersResponse, LocalMeshPeerTask, MeshNetworkAccess,
    MeshPeerPlacement, MeshPeerSession, PollLocalMeshPeerTaskRequest, ReadSelfInboxRequest,
    ReadSelfInboxResponse, SendMeshMessageRequest, SendMeshMessageResponse, WaitMeshEventsRequest,
    WaitMeshEventsResponse,
};
use codewire_proto::codewire::v1 as proto;
use connectrpc::{ConnectError, RequestContext, ServiceResult, handler_fn};
use http::StatusCode;
use http::header::{CACHE_CONTROL, CONTENT_TYPE, HeaderValue};
use tokio::net::UnixListener;
use tokio::sync::{Notify, watch};
use uuid::Uuid;

use crate::local_mesh_guest::BridgeSelfPayload;
use crate::mesh_ingress::MeshAttachment;

const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(15);
const HEARTBEAT_RETRY_INTERVAL: Duration = Duration::from_secs(3);
const POLL_WAIT_SECONDS: u32 = 8;
const DISCONNECT_TIMEOUT: Duration = Duration::from_millis(1_000);
const GUEST_BOOT_RETRY_WINDOW: Duration = Duration::from_secs(4);
const GUEST_BOOT_RETRY_STEP: Duration = Duration::from_millis(250);

#[derive(Debug, thiserror::Error)]
pub enum MeshPeerBridgeError {
    #[error("query local VM Mesh attachment failed: {0}")]
    AttachmentQuery(String),
    #[error("bind Mesh peer bridge socket failed: {0}")]
    BindSocket(#[source] io::Error),
}

pub async fn fetch_guest_attachment(
    guest_socket: &Path,
) -> Result<MeshAttachment, MeshPeerBridgeError> {
    let client = reqwest::Client::builder()
        .unix_socket(guest_socket)
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .map_err(|err| MeshPeerBridgeError::AttachmentQuery(err.to_string()))?;
    let resp = client
        .get("http://localhost/_guest/attachment")
        .send()
        .await
        .map_err(|err| MeshPeerBridgeError::AttachmentQuery(err.to_string()))?;
    if !resp.status().is_success() {
        return Err(MeshPeerBridgeError::AttachmentQuery(format!(
            "supervisor returned HTTP {}",
            resp.status()
        )));
    }
    resp.json::<MeshAttachment>()
        .await
        .map_err(|err| MeshPeerBridgeError::AttachmentQuery(err.to_string()))
}

async fn fetch_guest_sessions(guest_socket: &Path) -> Vec<MeshPeerSession> {
    let Ok(client) = reqwest::Client::builder()
        .unix_socket(guest_socket)
        .no_proxy()
        .timeout(Duration::from_secs(3))
        .build()
    else {
        return Vec::new();
    };
    let Ok(resp) = client.get("http://localhost/_guest/sessions").send().await else {
        return Vec::new();
    };
    if !resp.status().is_success() {
        return Vec::new();
    }
    let Ok(bytes) = resp.bytes().await else {
        return Vec::new();
    };
    proto::ListSelfSessionsResponse::decode_from_slice(&bytes)
        .map(|decoded| decoded.sessions)
        .unwrap_or_default()
}

async fn execute_guest_task(
    guest_socket: &Path,
    task: &LocalMeshPeerTask,
) -> CompleteLocalMeshPeerTaskRequest {
    let encoded = task.encode_to_vec();
    let Ok(client) = reqwest::Client::builder()
        .unix_socket(guest_socket)
        .no_proxy()
        .timeout(Duration::from_secs(310))
        .build()
    else {
        return CompleteLocalMeshPeerTaskRequest {
            task_id: task.task_id.clone(),
            error: "initialize guest task HTTP client".to_owned(),
            ..Default::default()
        };
    };

    let deadline = tokio::time::Instant::now() + GUEST_BOOT_RETRY_WINDOW;
    loop {
        let send_res = client
            .post("http://localhost/_guest/task")
            .header(CONTENT_TYPE, "application/proto")
            .body(encoded.clone())
            .send()
            .await;
        let Ok(resp) = send_res else {
            return CompleteLocalMeshPeerTaskRequest {
                task_id: task.task_id.clone(),
                error: "precondition: local VM guest bridge is unavailable".to_owned(),
                ..Default::default()
            };
        };
        let Ok(bytes) = resp.bytes().await else {
            return CompleteLocalMeshPeerTaskRequest {
                task_id: task.task_id.clone(),
                error: "read local VM guest bridge response".to_owned(),
                ..Default::default()
            };
        };
        let Ok(decoded) = CompleteLocalMeshPeerTaskRequest::decode_from_slice(&bytes) else {
            return CompleteLocalMeshPeerTaskRequest {
                task_id: task.task_id.clone(),
                error: "decode local VM guest bridge response".to_owned(),
                ..Default::default()
            };
        };
        let booting = decoded.error.contains("local sandbox is not running")
            || decoded
                .error
                .contains("local environment daemon is unavailable");
        if booting && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(GUEST_BOOT_RETRY_STEP).await;
            continue;
        }
        return decoded;
    }
}

fn to_access_proto(raw: Option<&str>) -> MeshNetworkAccess {
    match raw {
        Some("ports") => MeshNetworkAccess::Ports,
        Some("managed") => MeshNetworkAccess::Managed,
        Some("commands") => MeshNetworkAccess::Commands,
        _ => MeshNetworkAccess::Unspecified,
    }
}

fn normalize_capabilities(raw: Vec<String>) -> Vec<String> {
    let mut caps = Vec::with_capacity(raw.len().saturating_add(1));
    caps.push("self-read".to_owned());
    for cap in raw {
        if cap != "self-read" && !caps.contains(&cap) {
            caps.push(cap);
        }
    }
    caps
}

fn client_to_connect_error(err: ClientError) -> ConnectError {
    let msg = err.message().to_owned();
    match err.code() {
        ErrorCode::InvalidArgument => ConnectError::invalid_argument(msg),
        ErrorCode::NotFound => ConnectError::not_found(msg),
        ErrorCode::AlreadyExists => ConnectError::already_exists(msg),
        ErrorCode::PermissionDenied => ConnectError::permission_denied(msg),
        ErrorCode::FailedPrecondition => ConnectError::failed_precondition(msg),
        ErrorCode::ResourceExhausted => ConnectError::resource_exhausted(msg),
        ErrorCode::Unauthenticated => ConnectError::unauthenticated(msg),
        ErrorCode::DeadlineExceeded => ConnectError::deadline_exceeded(msg),
        ErrorCode::Unavailable => ConnectError::unavailable(msg),
        ErrorCode::Unimplemented => ConnectError::unimplemented(msg),
        _ => ConnectError::internal(msg),
    }
}

#[derive(Clone)]
struct BridgeOutboundState {
    peer_id: String,
    org_id: String,
    network_id: String,
    client: CodewireClient,
    capabilities: watch::Receiver<Vec<String>>,
}

impl BridgeOutboundState {
    fn require_capability(
        &self,
        required: &str,
        message: &'static str,
    ) -> Result<(), ConnectError> {
        let allowed = self.capabilities.borrow().iter().any(|cap| cap == required);
        if allowed {
            Ok(())
        } else {
            Err(ConnectError::permission_denied(message))
        }
    }
}

fn build_bridge_outbound_router(state: BridgeOutboundState) -> Router {
    let list_state = state.clone();
    let send_state = state.clone();
    let get_state = state.clone();
    let wait_state = state.clone();
    let ack_state = state.clone();
    let read_inbox_state = state.clone();
    let exec_state = state.clone();
    let launch_state = state.clone();

    let connect_router = connectrpc::Router::new()
        .route(
            "codewire.v1.MeshPeerService",
            "ListMeshPeers",
            handler_fn(move |_ctx: RequestContext, mut req: ListMeshPeersRequest| {
                let st = list_state.clone();
                async move { handle_outbound_list_peers(st, &mut req).await }
            }),
        )
        .route(
            "codewire.v1.MeshPeerService",
            "SendMeshMessage",
            handler_fn(
                move |_ctx: RequestContext, mut req: SendMeshMessageRequest| {
                    let st = send_state.clone();
                    async move { handle_outbound_send_message(st, &mut req).await }
                },
            ),
        )
        .route(
            "codewire.v1.MeshPeerService",
            "GetMeshMessage",
            handler_fn(
                move |_ctx: RequestContext, mut req: GetMeshMessageRequest| {
                    let st = get_state.clone();
                    async move { handle_outbound_get_message(st, &mut req).await }
                },
            ),
        )
        .route(
            "codewire.v1.MeshPeerService",
            "ReadSelfInbox",
            handler_fn(move |_ctx: RequestContext, mut req: ReadSelfInboxRequest| {
                let st = read_inbox_state.clone();
                async move { handle_outbound_read_self_inbox(st, &mut req).await }
            }),
        )
        .route(
            "codewire.v1.MeshPeerService",
            "WaitMeshEvents",
            handler_fn(
                move |_ctx: RequestContext, mut req: WaitMeshEventsRequest| {
                    let st = wait_state.clone();
                    async move { handle_outbound_wait_events(st, &mut req).await }
                },
            ),
        )
        .route(
            "codewire.v1.MeshPeerService",
            "AckSelfInbox",
            handler_fn(move |_ctx: RequestContext, mut req: AckSelfInboxRequest| {
                let st = ack_state.clone();
                async move { handle_outbound_ack_inbox(st, &mut req).await }
            }),
        )
        .route(
            "codewire.v1.MeshPeerService",
            "ExecMeshPeerCommand",
            handler_fn(
                move |_ctx: RequestContext, mut req: ExecMeshPeerCommandRequest| {
                    let st = exec_state.clone();
                    async move { handle_outbound_exec_command(st, &mut req).await }
                },
            ),
        )
        .route(
            "codewire.v1.MeshPeerService",
            "LaunchMeshPeerSession",
            handler_fn(
                move |_ctx: RequestContext, mut req: LaunchMeshPeerSessionRequest| {
                    let st = launch_state.clone();
                    async move { handle_outbound_launch_session(st, &mut req).await }
                },
            ),
        );
    let connect_service = connectrpc::ConnectRpcService::new(connect_router);

    Router::new()
        .route("/_bridge/self", get(handle_bridge_self))
        .route_service(
            "/codewire.v1.MeshPeerService/ListMeshPeers",
            connect_service.clone(),
        )
        .route_service(
            "/codewire.v1.MeshPeerService/SendMeshMessage",
            connect_service.clone(),
        )
        .route_service(
            "/codewire.v1.MeshPeerService/GetMeshMessage",
            connect_service.clone(),
        )
        .route_service(
            "/codewire.v1.MeshPeerService/ReadSelfInbox",
            connect_service.clone(),
        )
        .route_service(
            "/codewire.v1.MeshPeerService/WaitMeshEvents",
            connect_service.clone(),
        )
        .route_service(
            "/codewire.v1.MeshPeerService/AckSelfInbox",
            connect_service.clone(),
        )
        .route_service(
            "/codewire.v1.MeshPeerService/ExecMeshPeerCommand",
            connect_service.clone(),
        )
        .route_service(
            "/codewire.v1.MeshPeerService/LaunchMeshPeerSession",
            connect_service,
        )
        .with_state(state)
}

async fn handle_bridge_self(State(state): State<BridgeOutboundState>) -> Response {
    let payload = BridgeSelfPayload {
        org_id: state.org_id.clone(),
        capabilities: state.capabilities.borrow().clone(),
    };
    let bytes = serde_json::to_vec(&payload).unwrap_or_default();
    let mut response = Response::new(Body::from(bytes));
    *response.status_mut() = StatusCode::OK;
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn handle_outbound_list_peers(
    state: BridgeOutboundState,
    req: &mut ListMeshPeersRequest,
) -> ServiceResult<ListMeshPeersResponse> {
    state.require_capability(
        "mesh-message",
        "this Mesh network or local VM is restricted to ports-only access",
    )?;
    req.org_id = state.org_id;
    req.network_id = state.network_id;
    req.from_local_peer_id = state.peer_id;
    let resp = state
        .client
        .list_mesh_peers(req.clone())
        .await
        .map_err(client_to_connect_error)?;
    connectrpc::Response::ok(resp)
}

async fn handle_outbound_send_message(
    state: BridgeOutboundState,
    req: &mut SendMeshMessageRequest,
) -> ServiceResult<SendMeshMessageResponse> {
    state.require_capability(
        "mesh-message",
        "this sandbox lacks the mesh-message capability",
    )?;
    if req.allow_terminal {
        state.require_capability(
            "mesh-command",
            "sending to a terminal session requires commands access on the Mesh network",
        )?;
    }
    req.org_id = state.org_id;
    req.from_local_peer_id = state.peer_id;
    let resp = state
        .client
        .send_mesh_message(req.clone())
        .await
        .map_err(client_to_connect_error)?;
    connectrpc::Response::ok(resp)
}

async fn handle_outbound_get_message(
    state: BridgeOutboundState,
    req: &mut GetMeshMessageRequest,
) -> ServiceResult<GetMeshMessageResponse> {
    state.require_capability(
        "mesh-message",
        "this sandbox lacks the mesh-message capability",
    )?;
    req.org_id = state.org_id;
    req.from_local_peer_id = state.peer_id;
    let resp = state
        .client
        .get_mesh_message(req.clone())
        .await
        .map_err(client_to_connect_error)?;
    connectrpc::Response::ok(resp)
}

async fn handle_outbound_read_self_inbox(
    state: BridgeOutboundState,
    req: &mut ReadSelfInboxRequest,
) -> ServiceResult<ReadSelfInboxResponse> {
    req.org_id = state.org_id;
    req.from_local_peer_id = state.peer_id;
    let resp = state
        .client
        .read_self_inbox(req.clone())
        .await
        .map_err(client_to_connect_error)?;
    connectrpc::Response::ok(resp)
}

async fn handle_outbound_wait_events(
    state: BridgeOutboundState,
    req: &mut WaitMeshEventsRequest,
) -> ServiceResult<WaitMeshEventsResponse> {
    if !req.message_ids.is_empty() {
        state.require_capability(
            "mesh-message",
            "this sandbox lacks the mesh-message capability",
        )?;
    }
    req.org_id = state.org_id;
    req.from_local_peer_id = state.peer_id;
    let resp = state
        .client
        .wait_mesh_events(req.clone())
        .await
        .map_err(client_to_connect_error)?;
    connectrpc::Response::ok(resp)
}

async fn handle_outbound_ack_inbox(
    state: BridgeOutboundState,
    req: &mut AckSelfInboxRequest,
) -> ServiceResult<AckSelfInboxResponse> {
    req.org_id = state.org_id;
    req.from_local_peer_id = state.peer_id;
    let resp = state
        .client
        .ack_self_inbox(req.clone())
        .await
        .map_err(client_to_connect_error)?;
    connectrpc::Response::ok(resp)
}

async fn handle_outbound_exec_command(
    state: BridgeOutboundState,
    req: &mut ExecMeshPeerCommandRequest,
) -> ServiceResult<ExecMeshPeerCommandResponse> {
    state.require_capability(
        "mesh-command",
        "this sandbox lacks the mesh-command capability",
    )?;
    req.org_id = state.org_id;
    req.from_local_peer_id = state.peer_id;
    let resp = state
        .client
        .exec_mesh_peer_command(req.clone())
        .await
        .map_err(client_to_connect_error)?;
    connectrpc::Response::ok(resp)
}

async fn handle_outbound_launch_session(
    state: BridgeOutboundState,
    req: &mut LaunchMeshPeerSessionRequest,
) -> ServiceResult<LaunchMeshPeerSessionResponse> {
    state.require_capability(
        "mesh-command",
        "this sandbox lacks the mesh-command capability",
    )?;
    req.org_id = state.org_id;
    req.from_local_peer_id = state.peer_id;
    let resp = state
        .client
        .launch_mesh_peer_session(req.clone())
        .await
        .map_err(client_to_connect_error)?;
    connectrpc::Response::ok(resp)
}

fn bind_private_unix_listener(path: &Path) -> Result<UnixListener, MeshPeerBridgeError> {
    let _ = std::fs::remove_file(path); // Best-effort cleanup of any stale socket file.
    let listener = UnixListener::bind(path).map_err(MeshPeerBridgeError::BindSocket)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .map_err(MeshPeerBridgeError::BindSocket)?;
    Ok(listener)
}

async fn send_heartbeat(
    client: &CodewireClient,
    attachment: &MeshAttachment,
    peer_id: &str,
    session_id: &str,
    generation: u64,
    sessions: Vec<MeshPeerSession>,
    disconnect: bool,
) -> Result<Vec<String>, ClientError> {
    let resp = client
        .heartbeat_local_mesh_peer(HeartbeatLocalMeshPeerRequest {
            org_id: attachment.organization_id.clone(),
            network_id: attachment.network_id.clone(),
            peer_id: peer_id.to_owned(),
            node_name: attachment.node_name.clone(),
            placement: MeshPeerPlacement::LocalVm.into(),
            network_access: to_access_proto(attachment.network_access.as_deref()).into(),
            session_id: session_id.to_owned(),
            generation,
            sessions,
            disconnect,
            ..Default::default()
        })
        .await?;
    Ok(normalize_capabilities(resp.capabilities))
}

pub async fn serve_mesh_peer_bridge(
    environment_id: Uuid,
    generation: u64,
    attachment: MeshAttachment,
    client: CodewireClient,
    bridge_socket: PathBuf,
    guest_socket: PathBuf,
    shutdown: impl Future<Output = ()>,
) -> Result<(), MeshPeerBridgeError> {
    let peer_id = environment_id.hyphenated().to_string();
    let bridge_session_id = Uuid::new_v4().hyphenated().to_string();
    let initial_sessions = fetch_guest_sessions(&guest_socket).await;

    let (initial_caps, initially_registered) = match send_heartbeat(
        &client,
        &attachment,
        &peer_id,
        &bridge_session_id,
        generation,
        initial_sessions,
        false,
    )
    .await
    {
        Ok(caps) => (caps, true),
        Err(_) => (vec!["self-read".to_owned()], false),
    };

    let (caps_tx, caps_rx) = watch::channel(initial_caps);
    let (registered_tx, mut registered_rx) = watch::channel(initially_registered);
    let (stop_tx, stop_rx) = watch::channel(false);
    let reheartbeat_now = Arc::new(Notify::new());

    let listener = bind_private_unix_listener(&bridge_socket)?;
    let router = build_bridge_outbound_router(BridgeOutboundState {
        peer_id: peer_id.clone(),
        org_id: attachment.organization_id.clone(),
        network_id: attachment.network_id.clone(),
        client: client.clone(),
        capabilities: caps_rx,
    });

    let hb_client = client.clone();
    let hb_attachment = attachment.clone();
    let hb_peer_id = peer_id.clone();
    let hb_session_id = bridge_session_id.clone();
    let hb_guest_socket = guest_socket.clone();
    let hb_registered_tx = registered_tx.clone();
    let hb_wake = Arc::clone(&reheartbeat_now);
    let mut hb_stop = stop_rx.clone();
    let heartbeat_task = tokio::spawn(async move {
        loop {
            let interval = if *hb_registered_tx.borrow() {
                HEARTBEAT_INTERVAL
            } else {
                HEARTBEAT_RETRY_INTERVAL
            };
            tokio::select! {
                _ = hb_stop.wait_for(|stopped| *stopped) => break,
                _ = hb_wake.notified() => {}
                _ = tokio::time::sleep(interval) => {}
            }
            if *hb_stop.borrow() {
                break;
            }
            let sessions = fetch_guest_sessions(&hb_guest_socket).await;
            if let Ok(caps) = send_heartbeat(
                &hb_client,
                &hb_attachment,
                &hb_peer_id,
                &hb_session_id,
                generation,
                sessions,
                false,
            )
            .await
            {
                caps_tx.send_replace(caps);
                hb_registered_tx.send_replace(true);
            }
        }
    });

    let poll_client = client.clone();
    let poll_org_id = attachment.organization_id.clone();
    let poll_peer_id = peer_id.clone();
    let poll_session_id = bridge_session_id.clone();
    let poll_guest_socket = guest_socket;
    let poll_wake = Arc::clone(&reheartbeat_now);
    let mut poll_stop = stop_rx.clone();
    let poll_task = tokio::spawn(async move {
        loop {
            while !*registered_rx.borrow_and_update() {
                tokio::select! {
                    _ = poll_stop.wait_for(|stopped| *stopped) => return,
                    res = registered_rx.changed() => {
                        if res.is_err() {
                            return;
                        }
                    }
                }
            }
            if *poll_stop.borrow() {
                return;
            }
            let poll_fut = poll_client.poll_local_mesh_peer_task(PollLocalMeshPeerTaskRequest {
                org_id: poll_org_id.clone(),
                peer_id: poll_peer_id.clone(),
                session_id: poll_session_id.clone(),
                wait_up_to_seconds: POLL_WAIT_SECONDS,
                ..Default::default()
            });
            let poll_res = tokio::select! {
                _ = poll_stop.wait_for(|stopped| *stopped) => return,
                res = poll_fut => res,
            };
            match poll_res {
                Ok(resp) => {
                    if let Some(task) = resp.task.into_option() {
                        let mut completed = execute_guest_task(&poll_guest_socket, &task).await;
                        completed.org_id = poll_org_id.clone();
                        completed.peer_id = poll_peer_id.clone();
                        completed.session_id = poll_session_id.clone();
                        completed.task_id = task.task_id;
                        let _ = poll_client.complete_local_mesh_peer_task(completed).await; // Best-effort report; server times out orphaned tasks if link dropped.
                    }
                }
                Err(err)
                    if matches!(
                        err.code(),
                        ErrorCode::NotFound | ErrorCode::FailedPrecondition
                    ) =>
                {
                    registered_tx.send_replace(false);
                    poll_wake.notify_one();
                }
                Err(_) => {
                    tokio::select! {
                        _ = poll_stop.wait_for(|stopped| *stopped) => return,
                        _ = tokio::time::sleep(HEARTBEAT_RETRY_INTERVAL) => {}
                    }
                }
            }
        }
    });

    let mut serve_stop = stop_rx.clone();
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                let _ = serve_stop.wait_for(|stopped| *stopped).await;
            })
            .await;
    });

    shutdown.await;
    let _ = stop_tx.send(true);
    let _ = server_task.await;

    let _ = tokio::time::timeout(
        DISCONNECT_TIMEOUT,
        send_heartbeat(
            &client,
            &attachment,
            &peer_id,
            &bridge_session_id,
            generation,
            Vec::new(),
            true,
        ),
    )
    .await; // Best-effort immediate offline transition on shutdown.

    let _ = heartbeat_task.await;
    let _ = poll_task.await;
    let _ = std::fs::remove_file(&bridge_socket); // Best-effort cleanup of own socket file.
    Ok(())
}
