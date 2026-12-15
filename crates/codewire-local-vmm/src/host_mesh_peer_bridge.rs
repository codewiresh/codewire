//! In-process `cw-api.sock` and `MeshPeerService` bridge runtime for
//! Mesh-attached Trusted Local Hosts (`cw create --local --type host --network
//! … --access …`, #7478).
//!
//! Runs inside `_host-daemon`:
//! - Binds owner-only `<host_root>/cw-api.sock` (`0600`) serving
//!   `GET /_codewire/sandbox/self`, self-only `GetEnvironment` /
//!   `GetEnvironmentDaemonStatus` / `ListPorts`, local `ListSelfSessions` /
//!   `ReadSelfInbox`, and capability-gated outbound `MeshPeerService` peer RPCs.
//! - Registers the Trusted Local Host (`MeshPeerPlacement::Host`, mandatory
//!   explicit `network_access`) via `HeartbeatLocalMeshPeer` and dispatches
//!   inbound `PollLocalMeshPeerTask` items through [`HostMeshPeerBackend`].

use std::future::Future;
use std::io;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::response::Response;
use axum::routing::get;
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
use serde::Serialize;
use tokio::net::UnixListener;
use tokio::sync::{Notify, watch};
use uuid::Uuid;

use crate::local_mesh_guest::LocalMeshGuestError;
use crate::mesh_ingress::MeshAttachment;

const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(15);
const HEARTBEAT_RETRY_INTERVAL: Duration = Duration::from_secs(3);
const POLL_WAIT_SECONDS: u32 = 8;
const DISCONNECT_TIMEOUT: Duration = Duration::from_millis(1_000);

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Host-side execution callbacks provided by `_host-daemon` for one
/// Mesh-attached `HostEnvironment`.
pub trait HostMeshPeerBackend: Send + Sync + 'static {
    fn list_sessions(&self) -> BoxFuture<'_, Result<Vec<MeshPeerSession>, LocalMeshGuestError>>;

    fn read_self_inbox(
        &self,
        session_id: String,
        limit: u32,
    ) -> BoxFuture<'_, Result<ReadSelfInboxResponse, LocalMeshGuestError>>;

    fn execute_task(
        &self,
        task: LocalMeshPeerTask,
    ) -> BoxFuture<
        '_,
        Result<Option<proto::complete_local_mesh_peer_task_request::Output>, LocalMeshGuestError>,
    >;
}

#[derive(Debug, thiserror::Error)]
pub enum HostMeshPeerBridgeError {
    #[error("trusted host Mesh attachment requires an explicit network_access")]
    MissingNetworkAccess,
    #[error("bind trusted host cw-api.sock failed: {0}")]
    BindSocket(#[source] io::Error),
}

#[derive(Serialize)]
struct HostSandboxSelfPayload<'a> {
    environment_id: &'a str,
    environment_name: &'a str,
    org_id: &'a str,
    server_url: &'static str,
    capabilities: Vec<String>,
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
struct HostSandboxApiState {
    peer_id: String,
    node_name: String,
    org_id: String,
    network_id: String,
    client: CodewireClient,
    backend: Arc<dyn HostMeshPeerBackend>,
    capabilities: watch::Receiver<Vec<String>>,
    reheartbeat_now: Arc<Notify>,
}

impl HostSandboxApiState {
    fn require_self_environment(&self, requested: &str) -> Result<(), ConnectError> {
        let trimmed = requested.trim();
        if trimmed.is_empty()
            || trimmed == "self"
            || trimmed == self.peer_id
            || trimmed == self.node_name
        {
            Ok(())
        } else {
            Err(ConnectError::permission_denied(
                "a sandbox token can only inspect its own environment",
            ))
        }
    }

    fn require_capability(
        &self,
        required: &str,
        message: &'static str,
    ) -> Result<(), ConnectError> {
        if self.capabilities.borrow().iter().any(|cap| cap == required) {
            Ok(())
        } else {
            Err(ConnectError::permission_denied(message))
        }
    }
}

fn build_host_sandbox_api_router(state: HostSandboxApiState) -> Router {
    let get_env_st = state.clone();
    let daemon_st = state.clone();
    let ports_st = state.clone();
    let self_sessions_st = state.clone();
    let inbox_st = state.clone();
    let list_st = state.clone();
    let send_st = state.clone();
    let get_msg_st = state.clone();
    let wait_st = state.clone();
    let ack_st = state.clone();
    let exec_st = state.clone();
    let launch_st = state.clone();

    let connect_router = connectrpc::Router::new()
        .route(
            "codewire.v1.EnvironmentService",
            "GetEnvironment",
            handler_fn(
                move |_ctx: RequestContext, req: proto::GetEnvironmentRequest| {
                    let st = get_env_st.clone();
                    async move { handle_get_environment(st, req).await }
                },
            ),
        )
        .route(
            "codewire.v1.EnvironmentService",
            "GetEnvironmentDaemonStatus",
            handler_fn(
                move |_ctx: RequestContext, req: proto::GetEnvironmentDaemonStatusRequest| {
                    let st = daemon_st.clone();
                    async move { handle_get_daemon_status(st, req).await }
                },
            ),
        )
        .route(
            "codewire.v1.PortService",
            "ListPorts",
            handler_fn(move |_ctx: RequestContext, req: proto::ListPortsRequest| {
                let st = ports_st.clone();
                async move { handle_list_ports(st, req).await }
            }),
        )
        .route(
            "codewire.v1.MeshPeerService",
            "ListSelfSessions",
            handler_fn(
                move |_ctx: RequestContext, _req: proto::ListSelfSessionsRequest| {
                    let st = self_sessions_st.clone();
                    async move { handle_list_self_sessions(st).await }
                },
            ),
        )
        .route(
            "codewire.v1.MeshPeerService",
            "ReadSelfInbox",
            handler_fn(move |_ctx: RequestContext, req: ReadSelfInboxRequest| {
                let st = inbox_st.clone();
                async move { handle_read_self_inbox(st, req).await }
            }),
        )
        .route(
            "codewire.v1.MeshPeerService",
            "ListMeshPeers",
            handler_fn(move |_ctx: RequestContext, mut req: ListMeshPeersRequest| {
                let st = list_st.clone();
                async move { handle_outbound_list_peers(st, &mut req).await }
            }),
        )
        .route(
            "codewire.v1.MeshPeerService",
            "SendMeshMessage",
            handler_fn(
                move |_ctx: RequestContext, mut req: SendMeshMessageRequest| {
                    let st = send_st.clone();
                    async move { handle_outbound_send_message(st, &mut req).await }
                },
            ),
        )
        .route(
            "codewire.v1.MeshPeerService",
            "GetMeshMessage",
            handler_fn(
                move |_ctx: RequestContext, mut req: GetMeshMessageRequest| {
                    let st = get_msg_st.clone();
                    async move { handle_outbound_get_message(st, &mut req).await }
                },
            ),
        )
        .route(
            "codewire.v1.MeshPeerService",
            "WaitMeshEvents",
            handler_fn(
                move |_ctx: RequestContext, mut req: WaitMeshEventsRequest| {
                    let st = wait_st.clone();
                    async move { handle_outbound_wait_events(st, &mut req).await }
                },
            ),
        )
        .route(
            "codewire.v1.MeshPeerService",
            "AckSelfInbox",
            handler_fn(move |_ctx: RequestContext, mut req: AckSelfInboxRequest| {
                let st = ack_st.clone();
                async move { handle_outbound_ack_inbox(st, &mut req).await }
            }),
        )
        .route(
            "codewire.v1.MeshPeerService",
            "ExecMeshPeerCommand",
            handler_fn(
                move |_ctx: RequestContext, mut req: ExecMeshPeerCommandRequest| {
                    let st = exec_st.clone();
                    async move { handle_outbound_exec_command(st, &mut req).await }
                },
            ),
        )
        .route(
            "codewire.v1.MeshPeerService",
            "LaunchMeshPeerSession",
            handler_fn(
                move |_ctx: RequestContext, mut req: LaunchMeshPeerSessionRequest| {
                    let st = launch_st.clone();
                    async move { handle_outbound_launch_session(st, &mut req).await }
                },
            ),
        );
    let connect_service = connectrpc::ConnectRpcService::new(connect_router);

    Router::new()
        .route(
            codewire_daemon_proto::SANDBOX_API_SELF_PATH,
            get(handle_self_context),
        )
        .route_service(
            "/codewire.v1.EnvironmentService/GetEnvironment",
            connect_service.clone(),
        )
        .route_service(
            "/codewire.v1.EnvironmentService/GetEnvironmentDaemonStatus",
            connect_service.clone(),
        )
        .route_service(
            "/codewire.v1.PortService/ListPorts",
            connect_service.clone(),
        )
        .route_service(
            "/codewire.v1.MeshPeerService/ListSelfSessions",
            connect_service.clone(),
        )
        .route_service(
            "/codewire.v1.MeshPeerService/ReadSelfInbox",
            connect_service.clone(),
        )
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

async fn handle_self_context(State(state): State<HostSandboxApiState>) -> Response {
    let payload = HostSandboxSelfPayload {
        environment_id: &state.peer_id,
        environment_name: &state.node_name,
        org_id: &state.org_id,
        server_url: "local://host-daemon",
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

async fn handle_get_environment(
    state: HostSandboxApiState,
    req: proto::GetEnvironmentRequest,
) -> ServiceResult<proto::GetEnvironmentResponse> {
    state.require_self_environment(&req.environment_id)?;
    connectrpc::Response::ok(proto::GetEnvironmentResponse {
        environment: Some(proto::Environment {
            id: state.peer_id,
            org_id: state.org_id,
            r#type: "host".to_owned(),
            name: state.node_name,
            state: proto::EnvironmentState::Running.into(),
            isolation_tier: proto::IsolationTier::Standard.into(),
            ..Default::default()
        })
        .into(),
        ..Default::default()
    })
}

async fn handle_get_daemon_status(
    state: HostSandboxApiState,
    req: proto::GetEnvironmentDaemonStatusRequest,
) -> ServiceResult<proto::GetEnvironmentDaemonStatusResponse> {
    state.require_self_environment(&req.environment_id)?;
    connectrpc::Response::ok(proto::GetEnvironmentDaemonStatusResponse {
        status: Some(proto::EnvironmentDaemonStatus {
            state: proto::EnvironmentDaemonState::Ready.into(),
            ..Default::default()
        })
        .into(),
        ..Default::default()
    })
}

async fn handle_list_ports(
    state: HostSandboxApiState,
    req: proto::ListPortsRequest,
) -> ServiceResult<proto::ListPortsResponse> {
    state.require_self_environment(&req.environment_id)?;
    connectrpc::Response::ok(proto::ListPortsResponse::default())
}

async fn handle_list_self_sessions(
    state: HostSandboxApiState,
) -> ServiceResult<proto::ListSelfSessionsResponse> {
    let sessions = state
        .backend
        .list_sessions()
        .await
        .map_err(LocalMeshGuestError::into_connect_error)?;
    connectrpc::Response::ok(proto::ListSelfSessionsResponse {
        sessions,
        ..Default::default()
    })
}

async fn handle_read_self_inbox(
    state: HostSandboxApiState,
    mut req: ReadSelfInboxRequest,
) -> ServiceResult<ReadSelfInboxResponse> {
    if req.unread_only
        || req.all_sessions
        || !req.from_peer_filter.trim().is_empty()
        || req.status_filter.as_known() != Some(proto::MeshReportStatus::Unspecified)
    {
        req.org_id = state.org_id;
        req.from_local_peer_id = state.peer_id;
        let resp = state
            .client
            .read_self_inbox(req)
            .await
            .map_err(client_to_connect_error)?;
        return connectrpc::Response::ok(resp);
    }
    let resp = state
        .backend
        .read_self_inbox(req.session_id, req.limit)
        .await
        .map_err(LocalMeshGuestError::into_connect_error)?;
    connectrpc::Response::ok(resp)
}

async fn handle_outbound_list_peers(
    state: HostSandboxApiState,
    req: &mut ListMeshPeersRequest,
) -> ServiceResult<ListMeshPeersResponse> {
    state.require_capability(
        "mesh-message",
        "this Mesh network or trusted host is restricted to ports-only access",
    )?;
    state.reheartbeat_now.notify_one();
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
    state: HostSandboxApiState,
    req: &mut SendMeshMessageRequest,
) -> ServiceResult<SendMeshMessageResponse> {
    state.require_capability(
        "mesh-message",
        "this environment lacks the mesh-message capability",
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
    state: HostSandboxApiState,
    req: &mut GetMeshMessageRequest,
) -> ServiceResult<GetMeshMessageResponse> {
    state.require_capability(
        "mesh-message",
        "this environment lacks the mesh-message capability",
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

async fn handle_outbound_wait_events(
    state: HostSandboxApiState,
    req: &mut WaitMeshEventsRequest,
) -> ServiceResult<WaitMeshEventsResponse> {
    if !req.message_ids.is_empty() {
        state.require_capability(
            "mesh-message",
            "this environment lacks the mesh-message capability",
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
    state: HostSandboxApiState,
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
    state: HostSandboxApiState,
    req: &mut ExecMeshPeerCommandRequest,
) -> ServiceResult<ExecMeshPeerCommandResponse> {
    state.require_capability(
        "mesh-command",
        "this environment lacks the mesh-command capability",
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
    state: HostSandboxApiState,
    req: &mut LaunchMeshPeerSessionRequest,
) -> ServiceResult<LaunchMeshPeerSessionResponse> {
    state.require_capability(
        "mesh-command",
        "this environment lacks the mesh-command capability",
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

fn bind_private_unix_listener(path: &Path) -> Result<UnixListener, HostMeshPeerBridgeError> {
    let _ = std::fs::remove_file(path); // Best-effort cleanup of stale socket file inside owned runtime root.
    let listener = UnixListener::bind(path).map_err(HostMeshPeerBridgeError::BindSocket)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .map_err(HostMeshPeerBridgeError::BindSocket)?;
    Ok(listener)
}

async fn send_host_heartbeat(
    client: &CodewireClient,
    attachment: &MeshAttachment,
    peer_id: &str,
    session_id: &str,
    sessions: Vec<MeshPeerSession>,
    disconnect: bool,
) -> Result<Vec<String>, ClientError> {
    let resp = client
        .heartbeat_local_mesh_peer(HeartbeatLocalMeshPeerRequest {
            org_id: attachment.organization_id.clone(),
            network_id: attachment.network_id.clone(),
            peer_id: peer_id.to_owned(),
            node_name: attachment.node_name.clone(),
            placement: MeshPeerPlacement::Host.into(),
            network_access: to_access_proto(attachment.network_access.as_deref()).into(),
            session_id: session_id.to_owned(),
            generation: 1,
            sessions,
            disconnect,
            ..Default::default()
        })
        .await?;
    Ok(normalize_capabilities(resp.capabilities))
}

pub async fn serve_host_mesh_peer_bridge(
    environment_id: Uuid,
    attachment: MeshAttachment,
    client: CodewireClient,
    backend: Arc<dyn HostMeshPeerBackend>,
    api_socket: PathBuf,
    shutdown: impl Future<Output = ()>,
) -> Result<(), HostMeshPeerBridgeError> {
    let access_proto = to_access_proto(attachment.network_access.as_deref());
    if access_proto == MeshNetworkAccess::Unspecified {
        return Err(HostMeshPeerBridgeError::MissingNetworkAccess);
    }

    let listener = bind_private_unix_listener(&api_socket)?;
    let peer_id = environment_id.hyphenated().to_string();
    let bridge_session_id = Uuid::new_v4().hyphenated().to_string();
    let initial_sessions = backend.list_sessions().await.unwrap_or_default();

    let (initial_caps, initially_registered) = match send_host_heartbeat(
        &client,
        &attachment,
        &peer_id,
        &bridge_session_id,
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

    let router = build_host_sandbox_api_router(HostSandboxApiState {
        peer_id: peer_id.clone(),
        node_name: attachment.node_name.clone(),
        org_id: attachment.organization_id.clone(),
        network_id: attachment.network_id.clone(),
        client: client.clone(),
        backend: Arc::clone(&backend),
        capabilities: caps_rx,
        reheartbeat_now: Arc::clone(&reheartbeat_now),
    });

    let hb_client = client.clone();
    let hb_attachment = attachment.clone();
    let hb_peer_id = peer_id.clone();
    let hb_session_id = bridge_session_id.clone();
    let hb_backend = Arc::clone(&backend);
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
            let sessions = hb_backend.list_sessions().await.unwrap_or_default();
            if let Ok(caps) = send_host_heartbeat(
                &hb_client,
                &hb_attachment,
                &hb_peer_id,
                &hb_session_id,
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
    let poll_backend = backend;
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
                        let task_id = task.task_id.clone();
                        let completed = match poll_backend.execute_task(task).await {
                            Ok(output) => CompleteLocalMeshPeerTaskRequest {
                                org_id: poll_org_id.clone(),
                                peer_id: poll_peer_id.clone(),
                                session_id: poll_session_id.clone(),
                                task_id,
                                output,
                                ..Default::default()
                            },
                            Err(err) => CompleteLocalMeshPeerTaskRequest {
                                org_id: poll_org_id.clone(),
                                peer_id: poll_peer_id.clone(),
                                session_id: poll_session_id.clone(),
                                task_id,
                                error: err.to_wire_error(),
                                ..Default::default()
                            },
                        };
                        let _ = poll_client.complete_local_mesh_peer_task(completed).await; // Best-effort task completion report.
                        poll_wake.notify_one();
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
        send_host_heartbeat(
            &client,
            &attachment,
            &peer_id,
            &bridge_session_id,
            Vec::new(),
            true,
        ),
    )
    .await; // Best-effort immediate offline transition on daemon shutdown.

    let _ = heartbeat_task.await;
    let _ = poll_task.await;
    let _ = std::fs::remove_file(&api_socket); // Best-effort cleanup of own socket file.
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mesh_ingress::MeshEnrollmentAuthSource;
    use codewire_client::{ClientConfig, StaticTokenProvider};
    use tokio::net::TcpListener;
    use tokio::sync::oneshot;

    struct FakeHostBackend;

    impl HostMeshPeerBackend for FakeHostBackend {
        fn list_sessions(
            &self,
        ) -> BoxFuture<'_, Result<Vec<MeshPeerSession>, LocalMeshGuestError>> {
            Box::pin(async {
                Ok(vec![MeshPeerSession {
                    session_id: "session-host-1".to_owned(),
                    name: "lead".to_owned(),
                    managed: true,
                    agent_kind: "claude".to_owned(),
                    state: "running".to_owned(),
                    ..Default::default()
                }])
            })
        }

        fn read_self_inbox(
            &self,
            _session_id: String,
            _limit: u32,
        ) -> BoxFuture<'_, Result<ReadSelfInboxResponse, LocalMeshGuestError>> {
            Box::pin(async {
                Ok(ReadSelfInboxResponse {
                    session_id: "session-host-1".to_owned(),
                    session_name: "lead".to_owned(),
                    ..Default::default()
                })
            })
        }

        fn execute_task(
            &self,
            _task: LocalMeshPeerTask,
        ) -> BoxFuture<
            '_,
            Result<
                Option<proto::complete_local_mesh_peer_task_request::Output>,
                LocalMeshGuestError,
            >,
        > {
            Box::pin(async { Ok(None) })
        }
    }

    #[tokio::test]
    async fn host_bridge_requires_explicit_access_and_serves_capability_gated_cw_api_sock() {
        let env_id = Uuid::parse_str("11111111-1111-4111-8111-111111111111").unwrap();
        let bare_att = MeshAttachment::new_with_auth_source(
            MeshEnrollmentAuthSource::StandaloneLocal,
            "http://127.0.0.1:9",
            "org-local",
            "net-a",
            "host-a",
            std::iter::empty(),
        )
        .unwrap();
        let dummy_client = CodewireClient::with_token_provider(
            ClientConfig::new("http://127.0.0.1:9").unwrap(),
            Arc::new(StaticTokenProvider::new("cw_test").unwrap()),
        )
        .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let err = serve_host_mesh_peer_bridge(
            env_id,
            bare_att,
            dummy_client,
            Arc::new(FakeHostBackend),
            dir.path().join("cw-api.sock"),
            std::future::ready(()),
        )
        .await
        .expect_err("bare host attachment without explicit network_access must fail");
        assert!(matches!(err, HostMeshPeerBridgeError::MissingNetworkAccess));

        // Spin up a mock upstream `MeshPeerService` granting `managed` capabilities (no `mesh-command`).
        let upstream_router = connectrpc::Router::new()
            .route(
                "codewire.v1.MeshPeerService",
                "HeartbeatLocalMeshPeer",
                handler_fn(
                    |_ctx: RequestContext, req: HeartbeatLocalMeshPeerRequest| async move {
                        assert_eq!(req.placement.as_known(), Some(MeshPeerPlacement::Host));
                        connectrpc::Response::ok(proto::HeartbeatLocalMeshPeerResponse {
                            network_access: MeshNetworkAccess::Managed.into(),
                            effective_access: MeshNetworkAccess::Managed.into(),
                            capabilities: vec!["self-read".to_owned(), "mesh-message".to_owned()],
                            ..Default::default()
                        })
                    },
                ),
            )
            .route(
                "codewire.v1.MeshPeerService",
                "PollLocalMeshPeerTask",
                handler_fn(
                    |_ctx: RequestContext, _req: PollLocalMeshPeerTaskRequest| async move {
                        connectrpc::Response::ok(proto::PollLocalMeshPeerTaskResponse::default())
                    },
                ),
            )
            .route(
                "codewire.v1.MeshPeerService",
                "ListMeshPeers",
                handler_fn(
                    |_ctx: RequestContext, req: ListMeshPeersRequest| async move {
                        connectrpc::Response::ok(ListMeshPeersResponse {
                            network_id: req.network_id,
                            network_access: MeshNetworkAccess::Managed.into(),
                            peers: vec![proto::MeshPeer {
                                peer_id: req.from_local_peer_id,
                                node_name: "host-a".to_owned(),
                                placement: MeshPeerPlacement::Host.into(),
                                online: true,
                                is_self: true,
                                effective_access: MeshNetworkAccess::Managed.into(),
                                ..Default::default()
                            }],
                            ..Default::default()
                        })
                    },
                ),
            );
        let upstream_svc = connectrpc::ConnectRpcService::new(upstream_router);
        let upstream_app = Router::new()
            .route_service(
                "/codewire.v1.MeshPeerService/HeartbeatLocalMeshPeer",
                upstream_svc.clone(),
            )
            .route_service(
                "/codewire.v1.MeshPeerService/PollLocalMeshPeerTask",
                upstream_svc.clone(),
            )
            .route_service("/codewire.v1.MeshPeerService/ListMeshPeers", upstream_svc);
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_url = format!("http://{}", upstream_listener.local_addr().unwrap());
        let upstream_task = tokio::spawn(async move {
            let _ = axum::serve(upstream_listener, upstream_app).await;
        });

        let managed_att = MeshAttachment::new_with_auth_source(
            MeshEnrollmentAuthSource::StandaloneLocal,
            &upstream_url,
            "org-local",
            "net-a",
            "host-a",
            std::iter::empty(),
        )
        .unwrap()
        .with_network_access(Some("managed"))
        .unwrap();
        let live_client = CodewireClient::with_token_provider(
            ClientConfig::new(&upstream_url).unwrap(),
            Arc::new(StaticTokenProvider::new("cw_test").unwrap()),
        )
        .unwrap();
        let sock_path = dir.path().join("cw-api.sock");
        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        let sock_for_bridge = sock_path.clone();
        let bridge_task = tokio::spawn(async move {
            serve_host_mesh_peer_bridge(
                env_id,
                managed_att,
                live_client,
                Arc::new(FakeHostBackend),
                sock_for_bridge,
                async move {
                    let _ = stop_rx.await;
                },
            )
            .await
            .unwrap();
        });

        for _ in 0..40 {
            if sock_path.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(sock_path.exists(), "cw-api.sock should be bound");

        // Query `/_codewire/sandbox/self` over `cw-api.sock`.
        let http = reqwest::Client::builder()
            .unix_socket(sock_path.as_path())
            .no_proxy()
            .build()
            .unwrap();
        let self_json: serde_json::Value = http
            .get(format!(
                "http://localhost{}",
                codewire_daemon_proto::SANDBOX_API_SELF_PATH
            ))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(self_json["server_url"], "local://host-daemon");
        assert_eq!(self_json["environment_name"], "host-a");

        // Build `CodewireClient` over `cw-api.sock` and verify self-only + capability boundaries.
        let sock_client = CodewireClient::with_token_provider(
            ClientConfig::new("http://localhost")
                .unwrap()
                .with_unix_socket(&sock_path),
            Arc::new(StaticTokenProvider::new("cw_socket_local").unwrap()),
        )
        .unwrap();

        let self_sessions = sock_client
            .list_self_sessions(proto::ListSelfSessionsRequest::default())
            .await
            .unwrap();
        assert_eq!(self_sessions.sessions.len(), 1);
        assert_eq!(self_sessions.sessions[0].agent_kind, "claude");

        let sibling_denied = sock_client
            .get_environment(proto::GetEnvironmentRequest {
                org_id: "org-local".to_owned(),
                environment_id: "other-env".to_owned(),
                ..Default::default()
            })
            .await
            .expect_err("cw-api.sock must refuse inspecting sibling environments");
        assert_eq!(sibling_denied.code(), ErrorCode::PermissionDenied);

        let peers = sock_client
            .list_mesh_peers(ListMeshPeersRequest::default())
            .await
            .unwrap();
        assert_eq!(peers.peers.len(), 1);
        assert_eq!(peers.peers[0].peer_id, env_id.hyphenated().to_string());

        let exec_denied = sock_client
            .exec_mesh_peer_command(ExecMeshPeerCommandRequest {
                target_peer: "other-peer".to_owned(),
                command: vec!["id".to_owned()],
                ..Default::default()
            })
            .await
            .expect_err("managed-only host socket must refuse outbound ExecMeshPeerCommand");
        assert_eq!(exec_denied.code(), ErrorCode::PermissionDenied);

        let _ = stop_tx.send(());
        bridge_task.await.unwrap();
        assert!(
            !sock_path.exists(),
            "cw-api.sock must be removed on bridge shutdown"
        );
        upstream_task.abort();
    }
}
