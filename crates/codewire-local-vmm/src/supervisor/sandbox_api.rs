//! Host-side L7 HTTP/2 (`h2c`) sandbox API proxy for local microVMs (#7193,
//! `docs/dev/SANDBOX-API-AUTH.md`).
//!
//! Binds one owner-only hybrid-vsock listener per running local VM at
//! `<vsock_socket>_7785` (`HOSTED_API_PROXY_VSOCK_PORT` = 7785), terminates
//! HTTP/1.1 + HTTP/2 (`h2c`) from the guest's `/codewire/run/cw-api.sock`,
//! strips guest authentication/forwarding headers, and serves ONLY the Phase 1
//! `SelfRead` surface against this VM's own live supervisor state with zero
//! credentials in the guest VM and zero cloud account required.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

mod mesh_peer;
#[cfg(test)]
mod mesh_peer_tests;

use async_trait::async_trait;
use axum::Router;
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::get;
use codewire_daemon::client::{SessionClient, v1 as daemon_v1};
use codewire_daemon_bridge::session::{
    EnvironmentSessionAttachment as BridgeAttachment, EnvironmentSessionBackend,
    EnvironmentSessionBridge, FieldViolation,
};
use codewire_daemon_proto::SANDBOX_API_SELF_PATH;
use codewire_proto::codewire::v1 as proto;
use codewire_vmm_guest_probe::hosted_control::{
    HOSTED_API_PROXY_MAX_CONNS, HOSTED_API_PROXY_VSOCK_PORT,
};
use connectrpc::{ConnectError, RequestContext, ServiceResult, handler_fn};
use http::header::{CACHE_CONTROL, CONTENT_TYPE, HeaderValue};
use http::{HeaderMap, Method, StatusCode};
use serde::Serialize;
use tokio::sync::{oneshot, watch};
use tower::limit::ConcurrencyLimitLayer;
use uuid::Uuid;

use super::public_api::daemon_status::{fixed_daemon_status, project_daemon_status};
use super::public_api::session_error::local_session_error;
use super::public_api::{REQUIRED_LOCAL_DAEMON_CAPABILITIES, public_environment};
use super::{StoredEnvironmentState, Supervisor};
use crate::host::path::PrivateRoot;
use crate::host_port::HostPortBinding;
use crate::state::VSOCK_API_PROXY_SOCKET_NAME;
use crate::uds::{bind_owner_only_listener, remove_bound_socket};

/// Organization ID reported by `GET /_codewire/sandbox/self` for local VMs.
pub(crate) const LOCAL_SANDBOX_ORG_ID: &str = "local";
/// Server URL reported by `GET /_codewire/sandbox/self` for local VMs.
pub(crate) const LOCAL_SANDBOX_SERVER_URL: &str = "local://supervisor";

/// Maximum buffered request body size accepted per RPC (16 MiB).
const MAX_REQUEST_BODY_BYTES: usize = 16 * 1024 * 1024;
const GET_ENVIRONMENT_PATH: &str = "/codewire.v1.EnvironmentService/GetEnvironment";
const GET_DAEMON_STATUS_PATH: &str = "/codewire.v1.EnvironmentService/GetEnvironmentDaemonStatus";
const LIST_PORTS_PATH: &str = "/codewire.v1.PortService/ListPorts";
const LAUNCH_SESSION_PATH: &str = "/codewire.v1.EnvironmentSessionService/LaunchSession";
const LIST_SESSIONS_PATH: &str = "/codewire.v1.EnvironmentSessionService/ListSessions";
const GET_SESSION_PATH: &str = "/codewire.v1.EnvironmentSessionService/GetSession";
const STOP_SESSION_PATH: &str = "/codewire.v1.EnvironmentSessionService/StopSession";
const RESTART_SESSION_PATH: &str = "/codewire.v1.EnvironmentSessionService/RestartSession";
const SEND_SESSION_INPUT_PATH: &str = "/codewire.v1.EnvironmentSessionService/SendSessionInput";
const READ_SESSION_OUTPUT_PATH: &str = "/codewire.v1.EnvironmentSessionService/ReadSessionOutput";
const NON_SELF_DENIED_MESSAGE: &str = "a sandbox token can only inspect its own sandbox";

/// JSON response returned on `GET /_codewire/sandbox/self`.
#[derive(Clone, Debug, Serialize)]
struct SelfContextPayload {
    environment_id: String,
    org_id: String,
    server_url: String,
    capabilities: Vec<String>,
}

/// Live snapshot of this local VM's own metadata for self-read RPCs.
#[derive(Clone, Debug)]
pub(crate) struct LocalSandboxSnapshot {
    pub(crate) environment_id: Uuid,
    pub(crate) name: String,
    pub(crate) namespace_id: Uuid,
    pub(crate) environment: proto::Environment,
    pub(crate) host_ports: Vec<HostPortBinding>,
    /// True while the VM is starting or running; false once stopped/error/orphaned.
    pub(crate) active: bool,
    pub(crate) mesh: Option<crate::mesh_ingress::MeshAttachment>,
    pub(crate) mesh_bridge_socket: Option<PathBuf>,
}

/// Abstraction over supervisor state for unit testing without a full VMM.
#[async_trait]
pub(crate) trait LocalSandboxApiBackend: Send + Sync + 'static {
    async fn self_snapshot(&self, environment_id: Uuid) -> Option<LocalSandboxSnapshot>;
    async fn daemon_status(
        &self,
        environment_id: Uuid,
    ) -> Result<proto::EnvironmentDaemonStatus, ConnectError>;
    async fn list_self_sessions(
        &self,
        _environment_id: Uuid,
    ) -> Result<Vec<proto::MeshPeerSession>, ConnectError> {
        Ok(Vec::new())
    }
    async fn read_self_inbox(
        &self,
        _environment_id: Uuid,
        _session_id: &str,
        _limit: u32,
    ) -> Result<proto::ReadSelfInboxResponse, ConnectError> {
        Err(ConnectError::failed_precondition(
            "no running managed conversation on target peer",
        ))
    }
    async fn execute_mesh_task(
        &self,
        _environment_id: Uuid,
        _task: proto::LocalMeshPeerTask,
    ) -> Result<
        Option<proto::complete_local_mesh_peer_task_request::Output>,
        crate::local_mesh_guest::LocalMeshGuestError,
    > {
        Err(crate::local_mesh_guest::LocalMeshGuestError::Precondition(
            "local sandbox is not running".into(),
        ))
    }
    async fn launch_session(
        &self,
        _environment_id: Uuid,
        _request: daemon_v1::LaunchSessionRequest,
    ) -> Result<daemon_v1::SessionRecord, ConnectError> {
        Err(ConnectError::unimplemented(
            "launch_session not implemented",
        ))
    }
    async fn list_sessions(
        &self,
        _environment_id: Uuid,
    ) -> Result<Vec<daemon_v1::SessionRecord>, ConnectError> {
        Err(ConnectError::unimplemented("list_sessions not implemented"))
    }
    async fn get_session(
        &self,
        _environment_id: Uuid,
        _session_id: &str,
    ) -> Result<daemon_v1::SessionRecord, ConnectError> {
        Err(ConnectError::unimplemented("get_session not implemented"))
    }
    async fn stop_session(
        &self,
        _environment_id: Uuid,
        _session_id: &str,
    ) -> Result<daemon_v1::SessionRecord, ConnectError> {
        Err(ConnectError::unimplemented("stop_session not implemented"))
    }
    async fn restart_session(
        &self,
        _environment_id: Uuid,
        _session_id: &str,
        _expected_launch_generation: Option<u64>,
    ) -> Result<daemon_v1::SessionRecord, ConnectError> {
        Err(ConnectError::unimplemented(
            "restart_session not implemented",
        ))
    }
    async fn send_session_input(
        &self,
        _environment_id: Uuid,
        _request: daemon_v1::SendSessionInputRequest,
    ) -> Result<(), ConnectError> {
        Err(ConnectError::unimplemented(
            "send_session_input not implemented",
        ))
    }
    async fn read_session_output(
        &self,
        _environment_id: Uuid,
        _request: daemon_v1::ReadSessionOutputRequest,
    ) -> Result<daemon_v1::ReadSessionOutputResponse, ConnectError> {
        Err(ConnectError::unimplemented(
            "read_session_output not implemented",
        ))
    }
}

struct SupervisorSandboxBackend {
    supervisor: Arc<Supervisor>,
    vm_sockets_dir: PathBuf,
}

impl SupervisorSandboxBackend {
    async fn session_client(&self, environment_id: Uuid) -> Result<SessionClient, ConnectError> {
        let name = {
            let core = self.supervisor.core();
            let Some(record) = core
                .state
                .environments
                .values()
                .find(|env| env.id == environment_id)
            else {
                return Err(ConnectError::permission_denied("sandbox is not running"));
            };
            if record.state != StoredEnvironmentState::Running {
                return Err(ConnectError::permission_denied("sandbox is not running"));
            }
            record.name.clone()
        };
        let access =
            self.supervisor.daemon_access(&name).await.map_err(|_| {
                ConnectError::unavailable("local environment daemon is unavailable")
            })?;
        if access.hybrid_socket.is_empty() || access.generation_capability.is_empty() {
            return Err(ConnectError::unavailable(
                "local environment daemon is unavailable",
            ));
        }
        let capability = zeroize::Zeroizing::new(access.generation_capability);
        let client = crate::hybrid_vsock::connect_daemon(
            Path::new(&access.hybrid_socket),
            access.guest_port,
            capability.as_str(),
        )
        .await
        .map_err(|_| ConnectError::unavailable("local environment daemon is unavailable"))?;
        client.require_ready().await.map_err(local_session_error)?;
        Ok(client)
    }
}

#[async_trait]
impl LocalSandboxApiBackend for SupervisorSandboxBackend {
    async fn self_snapshot(&self, environment_id: Uuid) -> Option<LocalSandboxSnapshot> {
        let (namespace_id, record, selected) = {
            let core = self.supervisor.core();
            let namespace_id = core.store.namespace_id().ok()?;
            let record = core
                .state
                .environments
                .values()
                .find(|env| env.id == environment_id)?
                .clone();
            let selected = core.selected(&record.name);
            (namespace_id, record, selected)
        };
        let active = matches!(
            record.state,
            StoredEnvironmentState::Running | StoredEnvironmentState::Starting
        );
        let env_proto = record.proto(selected);
        let mut environment = public_environment(namespace_id, &env_proto).ok()?;
        let mesh = record.mesh.clone();
        environment.org_id = mesh.as_ref().map_or_else(
            || LOCAL_SANDBOX_ORG_ID.to_owned(),
            |m| m.organization_id.clone(),
        );
        let mesh_bridge_socket = mesh.is_some().then(|| {
            self.vm_sockets_dir
                .join(mesh_peer::MESH_PEER_BRIDGE_SOCKET_NAME)
        });
        Some(LocalSandboxSnapshot {
            environment_id: record.id,
            name: record.name,
            namespace_id,
            environment,
            host_ports: record.host_ports,
            active,
            mesh,
            mesh_bridge_socket,
        })
    }

    async fn daemon_status(
        &self,
        environment_id: Uuid,
    ) -> Result<proto::EnvironmentDaemonStatus, ConnectError> {
        let (name, state) = {
            let core = self.supervisor.core();
            let Some(record) = core
                .state
                .environments
                .values()
                .find(|env| env.id == environment_id)
            else {
                return Err(ConnectError::permission_denied("sandbox is not running"));
            };
            (record.name.clone(), record.state)
        };
        match state {
            StoredEnvironmentState::Starting => {
                return Ok(fixed_daemon_status(
                    proto::EnvironmentDaemonState::Starting,
                    "local environment is starting",
                ));
            }
            StoredEnvironmentState::Running => {}
            StoredEnvironmentState::Stopped
            | StoredEnvironmentState::Error
            | StoredEnvironmentState::Orphaned => {
                return Err(ConnectError::permission_denied("sandbox is not running"));
            }
        }
        let access = match self.supervisor.daemon_access(&name).await {
            Ok(access) => access,
            Err(_) => {
                return Ok(fixed_daemon_status(
                    proto::EnvironmentDaemonState::Unhealthy,
                    "local environment daemon is unavailable",
                ));
            }
        };
        if access.hybrid_socket.is_empty() || access.generation_capability.is_empty() {
            return Ok(fixed_daemon_status(
                proto::EnvironmentDaemonState::Unhealthy,
                "local environment daemon is unavailable",
            ));
        }
        let client = match crate::hybrid_vsock::connect_daemon(
            Path::new(&access.hybrid_socket),
            access.guest_port,
            &access.generation_capability,
        )
        .await
        {
            Ok(client) => client,
            Err(_) => {
                return Ok(fixed_daemon_status(
                    proto::EnvironmentDaemonState::Unhealthy,
                    "local environment daemon is unavailable",
                ));
            }
        };
        let capabilities = match client
            .get_capabilities(REQUIRED_LOCAL_DAEMON_CAPABILITIES)
            .await
        {
            Ok(capabilities) => capabilities,
            Err(_) => {
                return Ok(fixed_daemon_status(
                    proto::EnvironmentDaemonState::Unhealthy,
                    "local environment daemon probe failed",
                ));
            }
        };
        let health = match client.get_health().await {
            Ok(health) => health,
            Err(_) => {
                return Ok(fixed_daemon_status(
                    proto::EnvironmentDaemonState::Unhealthy,
                    "local environment daemon health probe failed",
                ));
            }
        };
        Ok(project_daemon_status(&capabilities, &health))
    }

    async fn list_self_sessions(
        &self,
        environment_id: Uuid,
    ) -> Result<Vec<proto::MeshPeerSession>, ConnectError> {
        let clients = mesh_peer::connect_supervisor_guest_clients(&self.supervisor, environment_id)
            .await
            .map_err(|err| err.into_connect_error())?;
        crate::local_mesh_guest::list_running_peer_sessions(&clients)
            .await
            .map_err(|err| err.into_connect_error())
    }

    async fn read_self_inbox(
        &self,
        environment_id: Uuid,
        session_id: &str,
        limit: u32,
    ) -> Result<proto::ReadSelfInboxResponse, ConnectError> {
        let clients = mesh_peer::connect_supervisor_guest_clients(&self.supervisor, environment_id)
            .await
            .map_err(|err| err.into_connect_error())?;
        crate::local_mesh_guest::read_self_inbox_via_daemon(&clients, session_id, limit)
            .await
            .map_err(|err| err.into_connect_error())
    }

    async fn execute_mesh_task(
        &self,
        environment_id: Uuid,
        task: proto::LocalMeshPeerTask,
    ) -> Result<
        Option<proto::complete_local_mesh_peer_task_request::Output>,
        crate::local_mesh_guest::LocalMeshGuestError,
    > {
        let clients =
            mesh_peer::connect_supervisor_guest_clients(&self.supervisor, environment_id).await?;
        crate::local_mesh_guest::execute_local_mesh_task(&clients, task).await
    }

    async fn launch_session(
        &self,
        environment_id: Uuid,
        request: daemon_v1::LaunchSessionRequest,
    ) -> Result<daemon_v1::SessionRecord, ConnectError> {
        self.session_client(environment_id)
            .await?
            .launch(request)
            .await
            .map_err(local_session_error)
    }

    async fn list_sessions(
        &self,
        environment_id: Uuid,
    ) -> Result<Vec<daemon_v1::SessionRecord>, ConnectError> {
        self.session_client(environment_id)
            .await?
            .list()
            .await
            .map_err(local_session_error)
    }

    async fn get_session(
        &self,
        environment_id: Uuid,
        session_id: &str,
    ) -> Result<daemon_v1::SessionRecord, ConnectError> {
        self.session_client(environment_id)
            .await?
            .get(session_id)
            .await
            .map_err(local_session_error)
    }

    async fn stop_session(
        &self,
        environment_id: Uuid,
        session_id: &str,
    ) -> Result<daemon_v1::SessionRecord, ConnectError> {
        self.session_client(environment_id)
            .await?
            .stop(session_id)
            .await
            .map_err(local_session_error)
    }

    async fn restart_session(
        &self,
        environment_id: Uuid,
        session_id: &str,
        expected_launch_generation: Option<u64>,
    ) -> Result<daemon_v1::SessionRecord, ConnectError> {
        self.session_client(environment_id)
            .await?
            .restart_with_generation(session_id, expected_launch_generation)
            .await
            .map_err(local_session_error)
    }

    async fn send_session_input(
        &self,
        environment_id: Uuid,
        request: daemon_v1::SendSessionInputRequest,
    ) -> Result<(), ConnectError> {
        self.session_client(environment_id)
            .await?
            .send_input(&request.session_id, request.data)
            .await
            .map_err(local_session_error)
    }

    async fn read_session_output(
        &self,
        environment_id: Uuid,
        request: daemon_v1::ReadSessionOutputRequest,
    ) -> Result<daemon_v1::ReadSessionOutputResponse, ConnectError> {
        self.session_client(environment_id)
            .await?
            .read_output(request)
            .await
            .map_err(local_session_error)
    }
}

struct ArmedSandboxApiProxy {
    cancel: watch::Sender<bool>,
    closed: oneshot::Receiver<()>,
}

/// Manages one host-side hybrid-vsock sandbox API proxy listener per running
/// local VM (#7193).
#[derive(Default)]
pub(super) struct SandboxApiProxies {
    armed: Mutex<HashMap<Uuid, ArmedSandboxApiProxy>>,
}

fn supervisor_vm_sandbox_api_dirs(
    supervisor_root: &Path,
    environment_id: Uuid,
) -> Option<(PathBuf, PathBuf)> {
    let engine_root = supervisor_root.join(crate::engine_root::ENGINE_DIRECTORY);
    let sockets = crate::socket_dir::prepare(&engine_root).ok()?;
    let vm_name = environment_id.to_string();
    let vm_sockets_dir =
        crate::socket_dir::ensure_subdirectory(&sockets, &["vms", &vm_name]).ok()?;
    let vm_sockets_root = PrivateRoot::open(&vm_sockets_dir).ok()?;
    let vsock_dir = vm_sockets_root.ensure_dir(Path::new("vsock"), 0o700).ok()?;
    Some((vm_sockets_dir, vsock_dir))
}

impl SandboxApiProxies {
    /// Binds `<engine_sockets_root>/vms/<environment_id>/vsock/<vsock_socket>_7785`
    /// and serves the fail-closed `SelfRead` API for `environment_id`.
    /// Best-effort on bind failure so a socket error never blocks VM start,
    /// matching [`super::hibernate_ports::HibernatePortWakers`].
    pub(super) async fn arm(&self, supervisor: Arc<Supervisor>, environment_id: Uuid) {
        self.release(environment_id).await;
        let Some((vm_sockets_dir, vsock_dir)) =
            supervisor_vm_sandbox_api_dirs(supervisor.root.path(), environment_id)
        else {
            return;
        };
        let socket_path = vsock_dir.join(VSOCK_API_PROXY_SOCKET_NAME);
        let Ok((listener, socket_identity)) = bind_owner_only_listener(&socket_path) else {
            return;
        };
        let (cancel_tx, mut cancel_rx) = watch::channel(false);
        let (closed_tx, closed_rx) = oneshot::channel();
        let mut supervisor_shutdown = supervisor.shutdown.subscribe();
        let backend: Arc<dyn LocalSandboxApiBackend> = Arc::new(SupervisorSandboxBackend {
            supervisor: Arc::clone(&supervisor),
            vm_sockets_dir: vm_sockets_dir.clone(),
        });
        let bridge_done = mesh_peer::spawn_mesh_bridge_if_attached(
            Arc::clone(&supervisor),
            environment_id,
            &vm_sockets_dir,
            Arc::clone(&backend),
            cancel_rx.clone(),
        );
        let router = sandbox_api_router(environment_id, backend);
        drop(tokio::spawn(async move {
            let _ = axum::serve(listener, router)
                .with_graceful_shutdown(async move {
                    tokio::select! {
                        _ = cancel_rx.wait_for(|stopped| *stopped) => {}
                        _ = supervisor_shutdown.wait_for(|stopped| *stopped) => {}
                    }
                })
                .await;
            if let Some(done) = bridge_done {
                let _ = done.await;
            }
            // Best-effort cleanup on shutdown; the VM directory may already be gone.
            let _ = remove_bound_socket(&socket_path, &socket_identity);
            let _ = closed_tx.send(());
        }));
        let mut guard = self
            .armed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.insert(
            environment_id,
            ArmedSandboxApiProxy {
                cancel: cancel_tx,
                closed: closed_rx,
            },
        );
    }

    /// Stops the sandbox API proxy listener for `environment_id` and waits
    /// until its socket is closed and removed.
    pub(super) async fn release(&self, environment_id: Uuid) {
        let removed = {
            let mut guard = self
                .armed
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.remove(&environment_id)
        };
        let Some(armed) = removed else {
            return;
        };
        let _ = armed.cancel.send(true);
        let _ = armed.closed.await;
    }
}

impl Supervisor {
    /// Re-arms host-side sandbox API proxy listeners on supervisor startup for
    /// any local VM that is already running (#7193).
    pub(super) async fn arm_sandbox_api_proxies_for_startup(self: &Arc<Self>) {
        let running_ids: Vec<Uuid> = {
            let core = self.core();
            core.state
                .environments
                .values()
                .filter(|env| env.state == StoredEnvironmentState::Running)
                .map(|env| env.id)
                .collect()
        };
        for id in running_ids {
            self.sandbox_api_proxies.arm(Arc::clone(self), id).await;
        }
    }
}

#[derive(Clone)]
struct SandboxApiState {
    environment_id: Uuid,
    backend: Arc<dyn LocalSandboxApiBackend>,
}

struct DeniedSandboxAttachment;

#[async_trait]
impl BridgeAttachment for DeniedSandboxAttachment {
    async fn send_input(
        &self,
        _message: daemon_v1::SessionAttachMessage,
    ) -> Result<(), ConnectError> {
        Err(ConnectError::permission_denied(
            "AttachSession is not allowed on the sandbox API socket",
        ))
    }

    async fn next_output(
        &mut self,
    ) -> Result<Option<daemon_v1::SessionAttachMessage>, ConnectError> {
        Err(ConnectError::permission_denied(
            "AttachSession is not allowed on the sandbox API socket",
        ))
    }

    async fn session(
        &mut self,
        _session_id: &str,
    ) -> Result<daemon_v1::SessionRecord, ConnectError> {
        Err(ConnectError::permission_denied(
            "AttachSession is not allowed on the sandbox API socket",
        ))
    }
}

#[async_trait]
impl EnvironmentSessionBackend for SandboxApiState {
    type Attachment = DeniedSandboxAttachment;

    fn authorize(&self, _ctx: &RequestContext) -> Result<(), ConnectError> {
        Ok(())
    }

    fn validation_error(
        &self,
        violations: Vec<FieldViolation>,
        _request_id: Option<&str>,
    ) -> ConnectError {
        let fields = violations
            .iter()
            .map(|violation| violation.path.as_ref())
            .collect::<Vec<_>>()
            .join(", ");
        ConnectError::invalid_argument(format!("local session request is invalid: {fields}"))
    }

    fn invalid_daemon_frame(&self, _request_id: Option<&str>) -> ConnectError {
        ConnectError::internal("local environment daemon returned an invalid frame")
    }

    async fn launch(
        &self,
        _ctx: &RequestContext,
        org_id: &str,
        environment_id: &str,
        request: daemon_v1::LaunchSessionRequest,
    ) -> Result<daemon_v1::SessionRecord, ConnectError> {
        let _ = require_active_self(self, org_id, environment_id).await?;
        self.backend
            .launch_session(self.environment_id, request)
            .await
    }

    async fn list(
        &self,
        _ctx: &RequestContext,
        org_id: &str,
        environment_id: &str,
    ) -> Result<Vec<daemon_v1::SessionRecord>, ConnectError> {
        let _ = require_active_self(self, org_id, environment_id).await?;
        self.backend.list_sessions(self.environment_id).await
    }

    async fn get(
        &self,
        _ctx: &RequestContext,
        org_id: &str,
        environment_id: &str,
        session_id: &str,
    ) -> Result<daemon_v1::SessionRecord, ConnectError> {
        let _ = require_active_self(self, org_id, environment_id).await?;
        self.backend
            .get_session(self.environment_id, session_id)
            .await
    }

    async fn stop(
        &self,
        _ctx: &RequestContext,
        org_id: &str,
        environment_id: &str,
        session_id: &str,
    ) -> Result<daemon_v1::SessionRecord, ConnectError> {
        let _ = require_active_self(self, org_id, environment_id).await?;
        self.backend
            .stop_session(self.environment_id, session_id)
            .await
    }

    async fn restart(
        &self,
        _ctx: &RequestContext,
        org_id: &str,
        environment_id: &str,
        session_id: &str,
        expected_launch_generation: Option<u64>,
    ) -> Result<daemon_v1::SessionRecord, ConnectError> {
        let _ = require_active_self(self, org_id, environment_id).await?;
        self.backend
            .restart_session(self.environment_id, session_id, expected_launch_generation)
            .await
    }

    async fn send_input(
        &self,
        _ctx: &RequestContext,
        org_id: &str,
        environment_id: &str,
        request: daemon_v1::SendSessionInputRequest,
    ) -> Result<(), ConnectError> {
        let _ = require_active_self(self, org_id, environment_id).await?;
        self.backend
            .send_session_input(self.environment_id, request)
            .await
    }

    async fn read_output(
        &self,
        _ctx: &RequestContext,
        org_id: &str,
        environment_id: &str,
        request: daemon_v1::ReadSessionOutputRequest,
    ) -> Result<daemon_v1::ReadSessionOutputResponse, ConnectError> {
        let _ = require_active_self(self, org_id, environment_id).await?;
        self.backend
            .read_session_output(self.environment_id, request)
            .await
    }

    async fn attach(
        &self,
        _ctx: &RequestContext,
        _org_id: &str,
        _environment_id: &str,
        _start: daemon_v1::AttachSessionRequest,
    ) -> Result<Self::Attachment, ConnectError> {
        Err(ConnectError::permission_denied(
            "AttachSession is not allowed on the sandbox API socket",
        ))
    }
}

/// Builds the fail-closed Axum router for one local VM's `/codewire/run/cw-api.sock`.
pub(crate) fn sandbox_api_router(
    environment_id: Uuid,
    backend: Arc<dyn LocalSandboxApiBackend>,
) -> Router {
    let state = SandboxApiState {
        environment_id,
        backend,
    };

    let get_env_state = state.clone();
    let daemon_status_state = state.clone();
    let list_ports_state = state.clone();
    let list_self_sessions_state = state.clone();
    let read_self_inbox_state = state.clone();

    let connect_router = connectrpc::Router::new()
        .route(
            "codewire.v1.EnvironmentService",
            "GetEnvironment",
            handler_fn(
                move |_ctx: RequestContext, req: proto::GetEnvironmentRequest| {
                    let state = get_env_state.clone();
                    async move { handle_get_environment(state, req).await }
                },
            ),
        )
        .route(
            "codewire.v1.EnvironmentService",
            "GetEnvironmentDaemonStatus",
            handler_fn(
                move |_ctx: RequestContext, req: proto::GetEnvironmentDaemonStatusRequest| {
                    let state = daemon_status_state.clone();
                    async move { handle_get_daemon_status(state, req).await }
                },
            ),
        )
        .route(
            "codewire.v1.PortService",
            "ListPorts",
            handler_fn(move |_ctx: RequestContext, req: proto::ListPortsRequest| {
                let state = list_ports_state.clone();
                async move { handle_list_ports(state, req).await }
            }),
        )
        .route(
            "codewire.v1.MeshPeerService",
            "ListSelfSessions",
            handler_fn(
                move |_ctx: RequestContext, req: proto::ListSelfSessionsRequest| {
                    let state = list_self_sessions_state.clone();
                    async move { mesh_peer::handle_list_self_sessions(state, req).await }
                },
            ),
        )
        .route(
            "codewire.v1.MeshPeerService",
            "ReadSelfInbox",
            handler_fn(
                move |_ctx: RequestContext, req: proto::ReadSelfInboxRequest| {
                    let state = read_self_inbox_state.clone();
                    async move { mesh_peer::handle_read_self_inbox(state, req).await }
                },
            ),
        )
        .add_service(Arc::new(EnvironmentSessionBridge::new(state.clone())));
    let connect_service = connectrpc::ConnectRpcService::new(connect_router);

    Router::new()
        .route(SANDBOX_API_SELF_PATH, get(handle_self_context))
        .route_service(GET_ENVIRONMENT_PATH, connect_service.clone())
        .route_service(GET_DAEMON_STATUS_PATH, connect_service.clone())
        .route_service(LIST_PORTS_PATH, connect_service.clone())
        .route_service(mesh_peer::LIST_SELF_SESSIONS_PATH, connect_service.clone())
        .route_service(mesh_peer::READ_SELF_INBOX_PATH, connect_service.clone())
        .route_service(LAUNCH_SESSION_PATH, connect_service.clone())
        .route_service(LIST_SESSIONS_PATH, connect_service.clone())
        .route_service(GET_SESSION_PATH, connect_service.clone())
        .route_service(STOP_SESSION_PATH, connect_service.clone())
        .route_service(RESTART_SESSION_PATH, connect_service.clone())
        .route_service(SEND_SESSION_INPUT_PATH, connect_service.clone())
        .route_service(READ_SESSION_OUTPUT_PATH, connect_service)
        .route(
            mesh_peer::LIST_MESH_PEERS_PATH,
            axum::routing::post(mesh_peer::forward_mesh_peer_rpc),
        )
        .route(
            mesh_peer::SEND_MESH_MESSAGE_PATH,
            axum::routing::post(mesh_peer::forward_mesh_peer_rpc),
        )
        .route(
            mesh_peer::GET_MESH_MESSAGE_PATH,
            axum::routing::post(mesh_peer::forward_mesh_peer_rpc),
        )
        .route(
            mesh_peer::WAIT_MESH_EVENTS_PATH,
            axum::routing::post(mesh_peer::forward_mesh_peer_rpc),
        )
        .route(
            mesh_peer::ACK_SELF_INBOX_PATH,
            axum::routing::post(mesh_peer::forward_mesh_peer_rpc),
        )
        .route(
            mesh_peer::EXEC_MESH_PEER_COMMAND_PATH,
            axum::routing::post(mesh_peer::forward_mesh_peer_rpc),
        )
        .route(
            mesh_peer::LAUNCH_MESH_PEER_SESSION_PATH,
            axum::routing::post(mesh_peer::forward_mesh_peer_rpc),
        )
        .fallback(handle_forbidden)
        .with_state(state)
        .layer(middleware::from_fn(enforce_sandbox_boundary))
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BODY_BYTES))
        .layer(ConcurrencyLimitLayer::new(HOSTED_API_PROXY_MAX_CONNS))
}

async fn enforce_sandbox_boundary(mut req: Request, next: Next) -> Response {
    strip_guest_headers(req.headers_mut());

    let method = req.method().clone();
    let uri = req.uri().clone();
    let path = uri.path();

    if uri.query().is_some() {
        return json_error(
            StatusCode::FORBIDDEN,
            "permission_denied",
            "path not allowed on sandbox API socket",
        );
    }

    let allowed = (method == Method::GET && path == SANDBOX_API_SELF_PATH)
        || (method == Method::POST
            && (matches!(
                path,
                GET_ENVIRONMENT_PATH
                    | GET_DAEMON_STATUS_PATH
                    | LIST_PORTS_PATH
                    | LAUNCH_SESSION_PATH
                    | LIST_SESSIONS_PATH
                    | GET_SESSION_PATH
                    | STOP_SESSION_PATH
                    | RESTART_SESSION_PATH
                    | SEND_SESSION_INPUT_PATH
                    | READ_SESSION_OUTPUT_PATH
            ) || mesh_peer::is_allowed_mesh_peer_post_path(path)));
    if !allowed {
        return forbidden_for_path(path);
    }

    let mut response = next.run(req).await;
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn handle_forbidden(req: Request) -> Response {
    forbidden_for_path(req.uri().path())
}

fn forbidden_for_path(path: &str) -> Response {
    if path.starts_with("/codewire.v1.") {
        return json_error(
            StatusCode::FORBIDDEN,
            "permission_denied",
            &format!(
                "a sandbox cannot call {path}; in-sandbox authentication is limited to self-read operations"
            ),
        );
    }
    json_error(
        StatusCode::FORBIDDEN,
        "permission_denied",
        "path not allowed on sandbox API socket",
    )
}

async fn handle_self_context(State(state): State<SandboxApiState>) -> Response {
    let Some(snapshot) = state.backend.self_snapshot(state.environment_id).await else {
        return json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "failed_precondition",
            "local sandbox is unavailable",
        );
    };
    if !snapshot.active {
        return json_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "failed_precondition",
            "local sandbox is not running",
        );
    }
    let (org_id, capabilities) = mesh_peer::resolve_self_org_and_capabilities(
        snapshot.mesh.as_ref(),
        snapshot.mesh_bridge_socket.as_deref(),
    )
    .await;
    let payload = SelfContextPayload {
        environment_id: snapshot.environment_id.to_string(),
        org_id,
        server_url: LOCAL_SANDBOX_SERVER_URL.to_owned(),
        capabilities,
    };
    let Ok(bytes) = serde_json::to_vec(&payload) else {
        return json_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal",
            "encode sandbox self context",
        );
    };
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

async fn require_active_self(
    state: &SandboxApiState,
    requested_org_id: &str,
    requested_environment_id: &str,
) -> Result<LocalSandboxSnapshot, ConnectError> {
    let Some(snapshot) = state.backend.self_snapshot(state.environment_id).await else {
        return Err(ConnectError::permission_denied("sandbox is not running"));
    };
    if !snapshot.active {
        return Err(ConnectError::permission_denied("sandbox is not running"));
    }
    if !targets_self(&snapshot, requested_org_id, requested_environment_id) {
        return Err(ConnectError::permission_denied(NON_SELF_DENIED_MESSAGE));
    }
    Ok(snapshot)
}

async fn handle_get_environment(
    state: SandboxApiState,
    req: proto::GetEnvironmentRequest,
) -> ServiceResult<proto::GetEnvironmentResponse> {
    let snapshot = require_active_self(&state, &req.org_id, &req.environment_id).await?;
    connectrpc::Response::ok(proto::GetEnvironmentResponse {
        environment: Some(snapshot.environment).into(),
        ..Default::default()
    })
}

async fn handle_get_daemon_status(
    state: SandboxApiState,
    req: proto::GetEnvironmentDaemonStatusRequest,
) -> ServiceResult<proto::GetEnvironmentDaemonStatusResponse> {
    let _snapshot = require_active_self(&state, &req.org_id, &req.environment_id).await?;
    let status = state.backend.daemon_status(state.environment_id).await?;
    connectrpc::Response::ok(proto::GetEnvironmentDaemonStatusResponse {
        status: Some(status).into(),
        ..Default::default()
    })
}

async fn handle_list_ports(
    state: SandboxApiState,
    req: proto::ListPortsRequest,
) -> ServiceResult<proto::ListPortsResponse> {
    if !req.page_token.is_empty() {
        return Err(ConnectError::invalid_argument(
            "page_token is not supported",
        ));
    }
    let snapshot = require_active_self(&state, &req.org_id, &req.environment_id).await?;
    let env_id_str = snapshot.environment_id.to_string();
    let ports = snapshot
        .host_ports
        .iter()
        .map(|binding| proto::Port {
            id: format!("local-port-{}-{}", binding.guest_port, binding.host_port),
            environment_id: env_id_str.clone(),
            port: i32::from(binding.guest_port),
            label: format!("port-{}", binding.guest_port),
            access: proto::PortAccess::Creator.into(),
            preview_url: Some(format!("http://127.0.0.1:{}", binding.host_port)),
            ..Default::default()
        })
        .collect();
    connectrpc::Response::ok(proto::ListPortsResponse {
        ports,
        next_page_token: String::new(),
        ..Default::default()
    })
}

/// Checks whether `(requested_org_id, requested_environment_id)` refers to
/// `snapshot` itself. Empty fields, `"local"` / local namespace UUID, and
/// `"self"` / self UUID / self name are accepted; any other value is refused.
pub(crate) fn targets_self(
    snapshot: &LocalSandboxSnapshot,
    requested_org_id: &str,
    requested_environment_id: &str,
) -> bool {
    let org_id = requested_org_id.trim();
    let org_ok = org_id.is_empty()
        || org_id == LOCAL_SANDBOX_ORG_ID
        || Uuid::parse_str(org_id).ok() == Some(snapshot.namespace_id)
        || snapshot
            .mesh
            .as_ref()
            .is_some_and(|mesh| org_id == mesh.organization_id);
    let env_id = requested_environment_id.trim();
    let env_ok = env_id.is_empty()
        || env_id == "self"
        || env_id == snapshot.environment_id.to_string()
        || env_id == snapshot.name;
    org_ok && env_ok
}

/// Strips guest-controlled auth, cookie, forwarding, and internal
/// `x-codewire-*` headers unconditionally before any handler sees the request.
pub(crate) fn strip_guest_headers(headers: &mut HeaderMap) {
    let to_remove: Vec<_> = headers
        .keys()
        .filter(|name| {
            let lower = name.as_str();
            lower == "authorization"
                || lower == "proxy-authorization"
                || lower == "cookie"
                || lower == "forwarded"
                || lower.starts_with("x-forwarded-")
                || lower.starts_with("x-codewire-")
                || lower == "x-real-ip"
        })
        .cloned()
        .collect();
    for name in to_remove {
        headers.remove(name);
    }
}

fn json_error(status: StatusCode, code: &str, message: &str) -> Response {
    let body = serde_json::json!({
        "code": code,
        "message": message,
    })
    .to_string();
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

const _: () = {
    // Keep VSOCK_API_PROXY_SOCKET_NAME aligned with HOSTED_API_PROXY_VSOCK_PORT.
    assert!(HOSTED_API_PROXY_VSOCK_PORT == 7_785);
};

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};

    use tokio::net::UnixListener;

    use super::*;

    struct MockBackend {
        snapshot: LocalSandboxSnapshot,
        active: AtomicBool,
    }

    #[async_trait]
    impl LocalSandboxApiBackend for MockBackend {
        async fn self_snapshot(&self, environment_id: Uuid) -> Option<LocalSandboxSnapshot> {
            if environment_id != self.snapshot.environment_id {
                return None;
            }
            let mut snap = self.snapshot.clone();
            snap.active = self.active.load(Ordering::SeqCst);
            Some(snap)
        }

        async fn daemon_status(
            &self,
            environment_id: Uuid,
        ) -> Result<proto::EnvironmentDaemonStatus, ConnectError> {
            if environment_id != self.snapshot.environment_id || !self.active.load(Ordering::SeqCst)
            {
                return Err(ConnectError::permission_denied("sandbox is not running"));
            }
            Ok(fixed_daemon_status(
                proto::EnvironmentDaemonState::Ready,
                "local daemon ready",
            ))
        }

        async fn launch_session(
            &self,
            environment_id: Uuid,
            request: daemon_v1::LaunchSessionRequest,
        ) -> Result<daemon_v1::SessionRecord, ConnectError> {
            if environment_id != self.snapshot.environment_id || !self.active.load(Ordering::SeqCst)
            {
                return Err(ConnectError::permission_denied("sandbox is not running"));
            }
            Ok(daemon_v1::SessionRecord {
                session_id: "session-00000000-0000-4000-8000-000000000001".to_owned(),
                name: request.name,
                parent_session_id: request.parent_session_id,
                command: request.command,
                state: daemon_v1::SessionLifecycleState::Running as i32,
                launch_generation: 1,
                ..Default::default()
            })
        }

        async fn list_sessions(
            &self,
            environment_id: Uuid,
        ) -> Result<Vec<daemon_v1::SessionRecord>, ConnectError> {
            if environment_id != self.snapshot.environment_id || !self.active.load(Ordering::SeqCst)
            {
                return Err(ConnectError::permission_denied("sandbox is not running"));
            }
            Ok(vec![daemon_v1::SessionRecord {
                session_id: "session-00000000-0000-4000-8000-000000000001".to_owned(),
                name: "worker".to_owned(),
                command: vec!["claude".to_owned()],
                state: daemon_v1::SessionLifecycleState::Running as i32,
                launch_generation: 1,
                ..Default::default()
            }])
        }

        async fn get_session(
            &self,
            environment_id: Uuid,
            session_id: &str,
        ) -> Result<daemon_v1::SessionRecord, ConnectError> {
            if environment_id != self.snapshot.environment_id || !self.active.load(Ordering::SeqCst)
            {
                return Err(ConnectError::permission_denied("sandbox is not running"));
            }
            Ok(daemon_v1::SessionRecord {
                session_id: session_id.to_owned(),
                name: "worker".to_owned(),
                state: daemon_v1::SessionLifecycleState::Running as i32,
                launch_generation: 1,
                ..Default::default()
            })
        }

        async fn stop_session(
            &self,
            environment_id: Uuid,
            session_id: &str,
        ) -> Result<daemon_v1::SessionRecord, ConnectError> {
            if environment_id != self.snapshot.environment_id || !self.active.load(Ordering::SeqCst)
            {
                return Err(ConnectError::permission_denied("sandbox is not running"));
            }
            Ok(daemon_v1::SessionRecord {
                session_id: session_id.to_owned(),
                name: "worker".to_owned(),
                state: daemon_v1::SessionLifecycleState::Stopped as i32,
                launch_generation: 1,
                ..Default::default()
            })
        }

        async fn restart_session(
            &self,
            environment_id: Uuid,
            session_id: &str,
            _expected_launch_generation: Option<u64>,
        ) -> Result<daemon_v1::SessionRecord, ConnectError> {
            if environment_id != self.snapshot.environment_id || !self.active.load(Ordering::SeqCst)
            {
                return Err(ConnectError::permission_denied("sandbox is not running"));
            }
            Ok(daemon_v1::SessionRecord {
                session_id: session_id.to_owned(),
                name: "worker".to_owned(),
                state: daemon_v1::SessionLifecycleState::Running as i32,
                launch_generation: 2,
                ..Default::default()
            })
        }

        async fn send_session_input(
            &self,
            environment_id: Uuid,
            _request: daemon_v1::SendSessionInputRequest,
        ) -> Result<(), ConnectError> {
            if environment_id != self.snapshot.environment_id || !self.active.load(Ordering::SeqCst)
            {
                return Err(ConnectError::permission_denied("sandbox is not running"));
            }
            Ok(())
        }

        async fn read_session_output(
            &self,
            environment_id: Uuid,
            _request: daemon_v1::ReadSessionOutputRequest,
        ) -> Result<daemon_v1::ReadSessionOutputResponse, ConnectError> {
            if environment_id != self.snapshot.environment_id || !self.active.load(Ordering::SeqCst)
            {
                return Err(ConnectError::permission_denied("sandbox is not running"));
            }
            Ok(daemon_v1::ReadSessionOutputResponse::default())
        }
    }

    fn sample_backend() -> (Uuid, Uuid, Arc<MockBackend>) {
        let env_id = Uuid::new_v4();
        let ns_id = Uuid::new_v4();
        let environment = proto::Environment {
            id: env_id.to_string(),
            org_id: LOCAL_SANDBOX_ORG_ID.to_owned(),
            r#type: "local".to_owned(),
            name: "local-dev-vm".to_owned(),
            state: proto::EnvironmentState::Running.into(),
            desired_state: proto::DesiredState::Started.into(),
            isolation_tier: proto::IsolationTier::Standard.into(),
            setup_complete: true,
            cpu_millicores: 2000,
            memory_mb: 4096,
            disk_gb: 20,
            ..Default::default()
        };
        let snapshot = LocalSandboxSnapshot {
            environment_id: env_id,
            name: "local-dev-vm".to_owned(),
            namespace_id: ns_id,
            environment,
            host_ports: vec![HostPortBinding {
                guest_port: 8080,
                host_port: 18080,
            }],
            active: true,
            mesh: None,
            mesh_bridge_socket: None,
        };
        (
            env_id,
            ns_id,
            Arc::new(MockBackend {
                snapshot,
                active: AtomicBool::new(true),
            }),
        )
    }

    #[test]
    fn strip_guest_headers_removes_auth_cookies_and_forwarding() {
        let mut headers = HeaderMap::new();
        headers.insert("authorization", HeaderValue::from_static("Bearer forged"));
        headers.insert("proxy-authorization", HeaderValue::from_static("Basic x"));
        headers.insert("cookie", HeaderValue::from_static("session=stolen"));
        headers.insert("forwarded", HeaderValue::from_static("for=1.2.3.4"));
        headers.insert("x-forwarded-for", HeaderValue::from_static("1.2.3.4"));
        headers.insert("x-codewire-user", HeaderValue::from_static("admin"));
        headers.insert("x-real-ip", HeaderValue::from_static("10.0.0.1"));
        headers.insert("content-type", HeaderValue::from_static("application/json"));

        strip_guest_headers(&mut headers);
        assert!(!headers.contains_key("authorization"));
        assert!(!headers.contains_key("proxy-authorization"));
        assert!(!headers.contains_key("cookie"));
        assert!(!headers.contains_key("forwarded"));
        assert!(!headers.contains_key("x-forwarded-for"));
        assert!(!headers.contains_key("x-codewire-user"));
        assert!(!headers.contains_key("x-real-ip"));
        assert_eq!(
            headers.get("content-type").and_then(|v| v.to_str().ok()),
            Some("application/json")
        );
    }

    #[tokio::test]
    async fn local_sandbox_api_serves_self_read_and_refuses_non_self_and_privileged_paths() {
        let (env_id, _ns_id, backend) = sample_backend();
        let sibling_id = Uuid::new_v4();
        let dir = tempfile::tempdir().expect("tempdir");
        let sock_path = dir.path().join("vsock.sock_7785");
        let listener = UnixListener::bind(&sock_path).expect("bind unix socket");
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let router = sandbox_api_router(env_id, Arc::clone(&backend) as Arc<_>);
        let server_task = tokio::spawn(async move {
            axum::serve(listener, router)
                .with_graceful_shutdown(async move {
                    let _ = shutdown_rx.wait_for(|stopped| *stopped).await;
                })
                .await
                .expect("serve local sandbox api");
        });

        let client = reqwest::Client::builder()
            .unix_socket(sock_path)
            .no_proxy()
            .build()
            .expect("unix client");

        // 1. GET /_codewire/sandbox/self returns local supervisor identity.
        let self_resp = client
            .get(format!("http://localhost{SANDBOX_API_SELF_PATH}"))
            .send()
            .await
            .expect("self request");
        assert_eq!(self_resp.status(), StatusCode::OK);
        assert_eq!(
            self_resp
                .headers()
                .get(CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        let self_json: serde_json::Value = self_resp.json().await.expect("self json");
        assert_eq!(self_json["environment_id"], env_id.to_string());
        assert_eq!(self_json["org_id"], "local");
        assert_eq!(self_json["server_url"], "local://supervisor");
        assert_eq!(self_json["capabilities"], serde_json::json!(["self-read"]));

        // 2. GetEnvironment(self) succeeds even with forged auth/cookie headers (stripped).
        let env_resp = client
            .post(format!("http://localhost{GET_ENVIRONMENT_PATH}"))
            .header("content-type", "application/json")
            .header("authorization", "Bearer forged-token")
            .header("cookie", "codewire.session_token=stolen")
            .header("x-codewire-admin", "1")
            .body(
                serde_json::json!({
                    "orgId": "local",
                    "environmentId": env_id.to_string(),
                })
                .to_string(),
            )
            .send()
            .await
            .expect("get env self");
        assert_eq!(env_resp.status(), StatusCode::OK);
        let env_json: serde_json::Value = env_resp.json().await.expect("env json");
        assert_eq!(env_json["environment"]["id"], env_id.to_string());
        assert_eq!(env_json["environment"]["name"], "local-dev-vm");
        assert_eq!(env_json["environment"]["type"], "local");

        // 3. GetEnvironment("self") and empty fields also target self.
        let env_self_alias = client
            .post(format!("http://localhost{GET_ENVIRONMENT_PATH}"))
            .header("content-type", "application/json")
            .body(r#"{"environmentId":"self"}"#)
            .send()
            .await
            .expect("get env self alias");
        assert_eq!(env_self_alias.status(), StatusCode::OK);

        // 4. GetEnvironmentDaemonStatus(self) succeeds.
        let daemon_resp = client
            .post(format!("http://localhost{GET_DAEMON_STATUS_PATH}"))
            .header("content-type", "application/json")
            .body(
                serde_json::json!({
                    "orgId": "local",
                    "environmentId": env_id.to_string(),
                })
                .to_string(),
            )
            .send()
            .await
            .expect("daemon status self");
        assert_eq!(daemon_resp.status(), StatusCode::OK);
        let daemon_json: serde_json::Value = daemon_resp.json().await.expect("daemon json");
        assert_eq!(daemon_json["status"]["message"], "local daemon ready");

        // 5. ListPorts(self) returns live published host ports.
        let ports_resp = client
            .post(format!("http://localhost{LIST_PORTS_PATH}"))
            .header("content-type", "application/json")
            .body(
                serde_json::json!({
                    "orgId": "local",
                    "environmentId": env_id.to_string(),
                })
                .to_string(),
            )
            .send()
            .await
            .expect("list ports self");
        assert_eq!(ports_resp.status(), StatusCode::OK);
        let ports_json: serde_json::Value = ports_resp.json().await.expect("ports json");
        assert_eq!(ports_json["ports"][0]["port"], 8080);
        assert_eq!(ports_json["ports"][0]["label"], "port-8080");
        assert_eq!(
            ports_json["ports"][0]["previewUrl"],
            "http://127.0.0.1:18080"
        );

        // 5b. Self-VM session LaunchSession and ListSessions succeed.
        let launch_resp = client
            .post(format!("http://localhost{LAUNCH_SESSION_PATH}"))
            .header("content-type", "application/json")
            .body(
                serde_json::json!({
                    "orgId": "local",
                    "environmentId": env_id.to_string(),
                    "name": "worker",
                    "command": ["claude"],
                })
                .to_string(),
            )
            .send()
            .await
            .expect("launch session self");
        assert_eq!(launch_resp.status(), StatusCode::OK);
        let launch_json: serde_json::Value = launch_resp.json().await.expect("launch json");
        assert_eq!(launch_json["session"]["name"], "worker");

        let list_sessions_resp = client
            .post(format!("http://localhost{LIST_SESSIONS_PATH}"))
            .header("content-type", "application/json")
            .body(
                serde_json::json!({
                    "orgId": "local",
                    "environmentId": env_id.to_string(),
                })
                .to_string(),
            )
            .send()
            .await
            .expect("list sessions self");
        assert_eq!(list_sessions_resp.status(), StatusCode::OK);
        let list_sessions_json: serde_json::Value =
            list_sessions_resp.json().await.expect("list sessions json");
        assert_eq!(list_sessions_json["sessions"][0]["name"], "worker");

        // 6. Sibling environment ID is refused with 403 permission_denied.
        for path in [
            GET_ENVIRONMENT_PATH,
            GET_DAEMON_STATUS_PATH,
            LIST_PORTS_PATH,
            LIST_SESSIONS_PATH,
        ] {
            let denied = client
                .post(format!("http://localhost{path}"))
                .header("content-type", "application/json")
                .header("authorization", "Bearer forged-token")
                .body(
                    serde_json::json!({
                        "orgId": "local",
                        "environmentId": sibling_id.to_string(),
                    })
                    .to_string(),
                )
                .send()
                .await
                .expect("sibling call");
            assert_eq!(denied.status(), StatusCode::FORBIDDEN, "path {path}");
            let body: serde_json::Value = denied.json().await.expect("denied json");
            assert_eq!(body["code"], "permission_denied");
            assert!(
                body["message"]
                    .as_str()
                    .unwrap_or_default()
                    .contains("can only inspect its own sandbox"),
                "unexpected message for {path}: {body}"
            );
        }

        // 7. Non-allowlisted paths and query strings are refused with 403.
        for (method, path) in [
            (Method::GET, "/"),
            (Method::GET, "/_codewire/sandbox/self?extra=1"),
            (
                Method::POST,
                "/codewire.v1.EnvironmentSessionService/AttachSession",
            ),
            (
                Method::POST,
                "/codewire.v1.EnvironmentService/CreateEnvironment",
            ),
            (
                Method::POST,
                "/codewire.v1.EnvironmentService/ListEnvironments",
            ),
            (Method::POST, "/codewire.v1.ApiKeyService/CreateApiKey"),
            (
                Method::POST,
                "/codewire.v1.OrganizationService/ListOrganizations",
            ),
            (Method::POST, "/codewire.admin.v1.AdminService/GetOverview"),
            (
                Method::POST,
                "/codewire.local.v1.LocalSupervisorService/ListEnvironments",
            ),
            (Method::POST, "/oauth/token"),
        ] {
            let resp = client
                .request(method.clone(), format!("http://localhost{path}"))
                .header("content-type", "application/json")
                .body("{}")
                .send()
                .await
                .expect("denied path");
            assert_eq!(
                resp.status(),
                StatusCode::FORBIDDEN,
                "expected 403 for {method} {path}"
            );
            let body: serde_json::Value = resp.json().await.expect("denied body");
            assert_eq!(body["code"], "permission_denied");
        }

        // 8. Stopped VM immediately stops serving /self (503) and RPCs (403).
        backend.active.store(false, Ordering::SeqCst);
        let stopped_self = client
            .get(format!("http://localhost{SANDBOX_API_SELF_PATH}"))
            .send()
            .await
            .expect("stopped self");
        assert_eq!(stopped_self.status(), StatusCode::SERVICE_UNAVAILABLE);
        let stopped_rpc = client
            .post(format!("http://localhost{GET_ENVIRONMENT_PATH}"))
            .header("content-type", "application/json")
            .body(r#"{"orgId":"local","environmentId":"self"}"#)
            .send()
            .await
            .expect("stopped rpc");
        assert_eq!(stopped_rpc.status(), StatusCode::FORBIDDEN);

        let _ = shutdown_tx.send(true);
        server_task.await.expect("server shutdown");
    }

    #[test]
    fn sandbox_api_proxy_binds_in_engine_vsock_dir_beside_vmm_vsock() {
        use std::os::unix::fs::PermissionsExt as _;

        let parent = tempfile::tempdir().expect("tempdir");
        std::fs::set_permissions(parent.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let supervisor_root = parent.path().join("native-state");
        let engine_root = supervisor_root.join(crate::engine_root::ENGINE_DIRECTORY);
        std::fs::create_dir_all(&engine_root).unwrap();
        std::fs::set_permissions(&supervisor_root, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&engine_root, std::fs::Permissions::from_mode(0o700)).unwrap();

        let vm_id = Uuid::new_v4();
        let vm_paths =
            crate::state::VmPaths::create(&PrivateRoot::open(&engine_root).unwrap(), vm_id)
                .expect("vm paths");

        let (vm_sockets_dir, vsock_dir) =
            supervisor_vm_sandbox_api_dirs(&supervisor_root, vm_id).expect("api dirs");
        assert_eq!(
            vsock_dir, vm_paths.vsock_dir,
            "vsock.sock_7785 must share the engine vsock directory with Cloud Hypervisor's vsock.sock"
        );
        assert_eq!(vm_sockets_dir, vm_paths.sockets_dir);
    }
}
