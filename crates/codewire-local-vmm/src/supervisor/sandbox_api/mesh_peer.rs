//! Host-side `MeshPeerService` support for local microVMs (#7478):
//!
//! - Serves `ListSelfSessions` and `ReadSelfInbox` directly against this VM's
//!   own guest daemon over `hybrid_vsock` (works offline and when Mesh-attached).
//! - For Mesh-attached local VMs, binds an owner-only `mesh-guest.sock` for
//!   inbound `LocalMeshPeerTask` execution, spawns `cw __native-mesh-peer-bridge`
//!   outside the supervisor's credential-free domain, reads live Mesh
//!   capabilities from `mesh-peer.sock`, and forwards outbound peer RPCs.

use std::io;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::response::Response;
use axum::routing::{get, post};
use buffa::Message as _;
use codewire_proto::codewire::v1 as proto;
use connectrpc::ServiceResult;
use http::StatusCode;
use http::header::{CACHE_CONTROL, CONTENT_TYPE, HeaderValue};
use tokio::sync::{oneshot, watch};
use uuid::Uuid;

use super::{
    LOCAL_SANDBOX_ORG_ID, LocalSandboxApiBackend, MAX_REQUEST_BODY_BYTES, SandboxApiState,
    Supervisor, json_error, require_active_self,
};
use crate::local_mesh_guest::{BridgeSelfPayload, LocalMeshGuestError};
use crate::mesh_ingress::MeshAttachment;
use crate::uds::{bind_owner_only_listener, remove_bound_socket};

pub(super) const MESH_PEER_BRIDGE_SOCKET_NAME: &str = "mesh-peer.sock";
pub(super) const MESH_GUEST_BRIDGE_SOCKET_NAME: &str = "mesh-guest.sock";

pub(super) const LIST_SELF_SESSIONS_PATH: &str = "/codewire.v1.MeshPeerService/ListSelfSessions";
pub(super) const READ_SELF_INBOX_PATH: &str = "/codewire.v1.MeshPeerService/ReadSelfInbox";
pub(super) const WAIT_MESH_EVENTS_PATH: &str = "/codewire.v1.MeshPeerService/WaitMeshEvents";
pub(super) const ACK_SELF_INBOX_PATH: &str = "/codewire.v1.MeshPeerService/AckSelfInbox";
pub(super) const LIST_MESH_PEERS_PATH: &str = "/codewire.v1.MeshPeerService/ListMeshPeers";
pub(super) const SEND_MESH_MESSAGE_PATH: &str = "/codewire.v1.MeshPeerService/SendMeshMessage";
pub(super) const GET_MESH_MESSAGE_PATH: &str = "/codewire.v1.MeshPeerService/GetMeshMessage";
pub(super) const EXEC_MESH_PEER_COMMAND_PATH: &str =
    "/codewire.v1.MeshPeerService/ExecMeshPeerCommand";
pub(super) const LAUNCH_MESH_PEER_SESSION_PATH: &str =
    "/codewire.v1.MeshPeerService/LaunchMeshPeerSession";

pub(super) const GUEST_ATTACHMENT_PATH: &str = "/_guest/attachment";
pub(super) const GUEST_SESSIONS_PATH: &str = "/_guest/sessions";
pub(super) const GUEST_TASK_PATH: &str = "/_guest/task";
pub(super) const BRIDGE_SELF_PATH: &str = "/_bridge/self";

const BRIDGE_SELF_TIMEOUT: Duration = Duration::from_millis(1_500);
const BRIDGE_RPC_TIMEOUT: Duration = Duration::from_secs(315);
const BRIDGE_STOP_GRACE: Duration = Duration::from_millis(1_500);

pub(super) fn is_allowed_mesh_peer_post_path(path: &str) -> bool {
    matches!(
        path,
        LIST_SELF_SESSIONS_PATH
            | READ_SELF_INBOX_PATH
            | WAIT_MESH_EVENTS_PATH
            | ACK_SELF_INBOX_PATH
            | LIST_MESH_PEERS_PATH
            | SEND_MESH_MESSAGE_PATH
            | GET_MESH_MESSAGE_PATH
            | EXEC_MESH_PEER_COMMAND_PATH
            | LAUNCH_MESH_PEER_SESSION_PATH
    )
}

pub(super) async fn resolve_self_org_and_capabilities(
    mesh: Option<&MeshAttachment>,
    bridge_socket: Option<&Path>,
) -> (String, Vec<String>) {
    let Some(mesh) = mesh else {
        return (
            LOCAL_SANDBOX_ORG_ID.to_owned(),
            vec!["self-read".to_owned()],
        );
    };
    if let Some(sock) = bridge_socket
        && let Some(bridge_self) = query_bridge_self(sock).await
    {
        let mut caps = Vec::with_capacity(bridge_self.capabilities.len().saturating_add(1));
        caps.push("self-read".to_owned());
        for cap in bridge_self.capabilities {
            if cap != "self-read" && !caps.contains(&cap) {
                caps.push(cap);
            }
        }
        let org_id = if bridge_self.org_id.trim().is_empty() {
            mesh.organization_id.clone()
        } else {
            bridge_self.org_id
        };
        return (org_id, caps);
    }
    (mesh.organization_id.clone(), vec!["self-read".to_owned()])
}

async fn query_bridge_self(socket: &Path) -> Option<BridgeSelfPayload> {
    if !socket.exists() {
        return None;
    }
    let client = reqwest::Client::builder()
        .unix_socket(socket)
        .no_proxy()
        .timeout(BRIDGE_SELF_TIMEOUT)
        .build()
        .ok()?;
    let resp = client
        .get(format!("http://localhost{BRIDGE_SELF_PATH}"))
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    resp.json::<BridgeSelfPayload>().await.ok()
}

pub(super) async fn handle_list_self_sessions(
    state: SandboxApiState,
    req: proto::ListSelfSessionsRequest,
) -> ServiceResult<proto::ListSelfSessionsResponse> {
    let _snapshot = require_active_self(&state, &req.org_id, "").await?;
    let sessions = state
        .backend
        .list_self_sessions(state.environment_id)
        .await?;
    connectrpc::Response::ok(proto::ListSelfSessionsResponse {
        sessions,
        ..Default::default()
    })
}

pub(super) async fn handle_read_self_inbox(
    state: SandboxApiState,
    req: proto::ReadSelfInboxRequest,
) -> ServiceResult<proto::ReadSelfInboxResponse> {
    let _snapshot = require_active_self(&state, &req.org_id, "").await?;
    let inbox = state
        .backend
        .read_self_inbox(state.environment_id, &req.session_id, req.limit)
        .await?;
    connectrpc::Response::ok(inbox)
}

pub(super) async fn forward_mesh_peer_rpc(
    State(state): State<SandboxApiState>,
    req: Request,
) -> Response {
    let Some(snapshot) = state.backend.self_snapshot(state.environment_id).await else {
        return json_error(
            StatusCode::FORBIDDEN,
            "permission_denied",
            "sandbox is not running",
        );
    };
    if !snapshot.active {
        return json_error(
            StatusCode::FORBIDDEN,
            "permission_denied",
            "sandbox is not running",
        );
    }
    if snapshot.mesh.is_none() {
        return json_error(
            StatusCode::FORBIDDEN,
            "permission_denied",
            "this local environment is not attached to a Mesh network",
        );
    }
    let Some(bridge_socket) = snapshot.mesh_bridge_socket else {
        return json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "unavailable",
            "local Mesh peer bridge is not configured",
        );
    };

    let path = req.uri().path().to_owned();
    let content_type = req.headers().get(CONTENT_TYPE).cloned();
    let connect_version = req.headers().get("connect-protocol-version").cloned();
    let connect_timeout = req.headers().get("connect-timeout-ms").cloned();

    let Ok(body_bytes) = axum::body::to_bytes(req.into_body(), MAX_REQUEST_BODY_BYTES).await else {
        return json_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "resource_exhausted",
            "Mesh peer request exceeded maximum body size",
        );
    };

    let Ok(client) = reqwest::Client::builder()
        .unix_socket(bridge_socket.as_path())
        .no_proxy()
        .timeout(BRIDGE_RPC_TIMEOUT)
        .build()
    else {
        return json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "initialize Mesh peer bridge client",
        );
    };

    let mut builder = client
        .post(format!("http://localhost{path}"))
        .body(body_bytes.to_vec());
    if let Some(ct) = content_type {
        builder = builder.header(CONTENT_TYPE, ct);
    }
    if let Some(ver) = connect_version {
        builder = builder.header("connect-protocol-version", ver);
    }
    if let Some(timeout) = connect_timeout {
        builder = builder.header("connect-timeout-ms", timeout);
    }

    let upstream = match builder.send().await {
        Ok(resp) => resp,
        Err(_) => {
            return json_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "unavailable",
                "local Mesh peer bridge is unavailable; check your Codewire sign-in (`cw whoami` on the host)",
            );
        }
    };

    let status = upstream.status();
    let resp_ct = upstream
        .headers()
        .get(CONTENT_TYPE)
        .cloned()
        .unwrap_or_else(|| HeaderValue::from_static("application/json"));
    let resp_bytes = match upstream.bytes().await {
        Ok(b) => b,
        Err(_) => {
            return json_error(
                StatusCode::BAD_GATEWAY,
                "unavailable",
                "read local Mesh peer bridge response",
            );
        }
    };

    let mut response = Response::new(Body::from(resp_bytes));
    *response.status_mut() = status;
    response.headers_mut().insert(CONTENT_TYPE, resp_ct);
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// Builds the owner-only internal `mesh-guest.sock` router so the credentialed
/// `cw __native-mesh-peer-bridge` process can query running sessions and
/// execute inbound `LocalMeshPeerTask`s without holding `generation_capability`.
pub(crate) fn mesh_guest_router(
    environment_id: Uuid,
    backend: Arc<dyn LocalSandboxApiBackend>,
) -> Router {
    let state = SandboxApiState {
        environment_id,
        backend,
    };
    Router::new()
        .route(GUEST_ATTACHMENT_PATH, get(handle_guest_attachment))
        .route(GUEST_SESSIONS_PATH, get(handle_guest_sessions))
        .route(GUEST_TASK_PATH, post(handle_guest_task))
        .with_state(state)
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BODY_BYTES))
}

async fn handle_guest_attachment(State(state): State<SandboxApiState>) -> Response {
    let Some(snapshot) = state.backend.self_snapshot(state.environment_id).await else {
        return json_error(StatusCode::NOT_FOUND, "not_found", "environment not found");
    };
    let Some(mesh) = snapshot.mesh else {
        return json_error(
            StatusCode::PRECONDITION_FAILED,
            "failed_precondition",
            "environment has no Mesh attachment",
        );
    };
    let Ok(bytes) = serde_json::to_vec(&mesh) else {
        return json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "encode Mesh attachment",
        );
    };
    let mut response = Response::new(Body::from(bytes));
    *response.status_mut() = StatusCode::OK;
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    response
}

async fn handle_guest_sessions(State(state): State<SandboxApiState>) -> Response {
    let sessions = state
        .backend
        .list_self_sessions(state.environment_id)
        .await
        .unwrap_or_default();
    let payload = proto::ListSelfSessionsResponse {
        sessions,
        ..Default::default()
    };
    let mut response = Response::new(Body::from(payload.encode_to_vec()));
    *response.status_mut() = StatusCode::OK;
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/proto"));
    response
}

async fn handle_guest_task(State(state): State<SandboxApiState>, body: Bytes) -> Response {
    let task = match proto::LocalMeshPeerTask::decode_from_slice(&body) {
        Ok(task) => task,
        Err(_) => {
            return json_error(
                StatusCode::BAD_REQUEST,
                "invalid_argument",
                "invalid LocalMeshPeerTask protobuf",
            );
        }
    };
    let task_id = task.task_id.clone();
    let result = match state
        .backend
        .execute_mesh_task(state.environment_id, task)
        .await
    {
        Ok(output) => proto::CompleteLocalMeshPeerTaskRequest {
            task_id,
            output,
            ..Default::default()
        },
        Err(err) => proto::CompleteLocalMeshPeerTaskRequest {
            task_id,
            error: err.to_wire_error(),
            ..Default::default()
        },
    };
    let mut response = Response::new(Body::from(result.encode_to_vec()));
    *response.status_mut() = StatusCode::OK;
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/proto"));
    response
}

/// Arms `mesh-guest.sock` and spawns `cw __native-mesh-peer-bridge` when
/// `environment_id` has a `MeshAttachment`. Returns a `oneshot::Receiver` that
/// resolves once both the guest listener and bridge child have stopped.
pub(super) fn spawn_mesh_bridge_if_attached(
    supervisor: Arc<Supervisor>,
    environment_id: Uuid,
    vsock_dir: &Path,
    backend: Arc<dyn LocalSandboxApiBackend>,
    mut cancel_rx: watch::Receiver<bool>,
) -> Option<oneshot::Receiver<()>> {
    let (generation, has_mesh) = {
        let core = supervisor.core();
        let record = core
            .state
            .environments
            .values()
            .find(|env| env.id == environment_id)?;
        (record.generation.max(1), record.mesh.is_some())
    };
    if !has_mesh {
        return None;
    }

    let guest_socket_path = vsock_dir.join(MESH_GUEST_BRIDGE_SOCKET_NAME);
    let peer_socket_path = vsock_dir.join(MESH_PEER_BRIDGE_SOCKET_NAME);
    let _ = std::fs::remove_file(&peer_socket_path); // Best-effort cleanup of stale bridge socket before spawning.
    let (guest_listener, guest_identity) = bind_owner_only_listener(&guest_socket_path).ok()?;

    let (done_tx, done_rx) = oneshot::channel();
    let mut supervisor_shutdown = supervisor.shutdown.subscribe();
    let guest_router = mesh_guest_router(environment_id, backend);

    let mut child = spawn_bridge_process(
        &supervisor,
        environment_id,
        generation,
        &peer_socket_path,
        &guest_socket_path,
    )
    .ok();

    drop(tokio::spawn(async move {
        let mut guest_cancel = cancel_rx.clone();
        let mut guest_sup_shutdown = supervisor_shutdown.clone();
        let guest_server =
            axum::serve(guest_listener, guest_router).with_graceful_shutdown(async move {
                tokio::select! {
                    _ = guest_cancel.wait_for(|stopped| *stopped) => {}
                    _ = guest_sup_shutdown.wait_for(|stopped| *stopped) => {}
                }
            });
        let guest_handle = tokio::spawn(async move {
            let _ = guest_server.await;
        });

        tokio::select! {
            _ = cancel_rx.wait_for(|stopped| *stopped) => {}
            _ = supervisor_shutdown.wait_for(|stopped| *stopped) => {}
        }

        if let Some(mut proc_child) = child.take() {
            terminate_and_reap_bridge(&mut proc_child).await;
        }
        let _ = guest_handle.await;
        let _ = remove_bound_socket(&guest_socket_path, &guest_identity); // Best-effort cleanup; VM dir may already be gone.
        let _ = std::fs::remove_file(&peer_socket_path); // Best-effort cleanup of child bridge socket.
        let _ = done_tx.send(());
    }));

    Some(done_rx)
}

fn spawn_bridge_process(
    supervisor: &Supervisor,
    environment_id: Uuid,
    generation: u64,
    peer_socket_path: &Path,
    guest_socket_path: &Path,
) -> io::Result<tokio::process::Child> {
    let expected_parent =
        libc::pid_t::try_from(std::process::id()).map_err(|_| io::Error::other("invalid pid"))?;
    let mut command = crate::swept_tokio_command(&supervisor.config.executable, &[]);
    command
        .arg("__native-mesh-peer-bridge")
        .arg("--environment-id")
        .arg(environment_id.to_string())
        .arg("--generation")
        .arg(generation.to_string())
        .arg("--bridge-socket")
        .arg(peer_socket_path)
        .arg("--guest-socket")
        .arg(guest_socket_path)
        .arg("--mesh-data-dir")
        .arg(&supervisor.config.mesh_data_dir)
        .arg("--platform-config-dir")
        .arg(&supervisor.config.platform_config_dir)
        .env_clear()
        .current_dir(&supervisor.config.root)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);

    // SAFETY: only async-signal-safe scalar syscalls run between fork and exec.
    #[cfg(target_os = "linux")]
    unsafe {
        command.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0
                || libc::getppid() != expected_parent
                || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
            {
                return Err(io::Error::last_os_error());
            }
            libc::umask(0o077);
            Ok(())
        });
    }
    // SAFETY: only async-signal-safe scalar syscalls run between fork and exec.
    #[cfg(target_os = "macos")]
    unsafe {
        command.pre_exec(move || {
            if libc::getppid() != expected_parent {
                return Err(io::Error::last_os_error());
            }
            libc::umask(0o077);
            Ok(())
        });
    }

    command.spawn()
}

async fn terminate_and_reap_bridge(child: &mut tokio::process::Child) {
    if let Some(raw_pid) = child.id()
        && let Ok(pid_i32) = i32::try_from(raw_pid)
        && let Some(pid) = rustix::process::Pid::from_raw(pid_i32)
    {
        let _ = rustix::process::kill_process(pid, rustix::process::Signal::TERM); // Best-effort graceful disconnect signal before SIGKILL.
    }
    if tokio::time::timeout(BRIDGE_STOP_GRACE, child.wait())
        .await
        .is_err()
    {
        let _ = child.kill().await; // Best-effort forced termination if child exceeded stop grace.
        let _ = child.wait().await; // Best-effort reap after SIGKILL.
    }
}

pub(super) async fn connect_supervisor_guest_clients(
    supervisor: &Supervisor,
    environment_id: Uuid,
) -> Result<crate::local_mesh_guest::LocalGuestDaemonClients, LocalMeshGuestError> {
    let (name, state) = {
        let core = supervisor.core();
        let Some(record) = core
            .state
            .environments
            .values()
            .find(|env| env.id == environment_id)
        else {
            return Err(LocalMeshGuestError::Precondition(
                "local sandbox is not running".into(),
            ));
        };
        (record.name.clone(), record.state)
    };
    if state != super::StoredEnvironmentState::Running {
        return Err(LocalMeshGuestError::Precondition(
            "local sandbox is not running".into(),
        ));
    }
    let access = supervisor.daemon_access(&name).await.map_err(|_| {
        LocalMeshGuestError::Upstream("local environment daemon is unavailable".into())
    })?;
    if access.hybrid_socket.is_empty() || access.generation_capability.is_empty() {
        return Err(LocalMeshGuestError::Upstream(
            "local environment daemon is unavailable".into(),
        ));
    }
    let capability = zeroize::Zeroizing::new(access.generation_capability);
    crate::local_mesh_guest::LocalGuestDaemonClients::connect(
        PathBuf::from(access.hybrid_socket),
        access.guest_port,
        capability.as_str(),
    )
    .await
}
