//! Workspace access served by the bound hosted daemon (#2460).
//!
//! After binding, the daemon serves SSH (with SFTP and SCP) itself, reaching
//! its own gRPC service in-process. Its SSH host key is per binding generation
//! and stays in the VM; only the public line is recorded with orchestration.
//! Access is marked ready once SSH listens and the key is recorded. In hosted
//! VMs (`standard` and Metal V2), guest PID 1 passes a root-only Unix domain
//! socket listener (`CODEWIRE_WORKSPACE_SSH_LISTEN_FD`) outside the container's
//! mount namespace and splices host-CID vsock `7782` to it, so the daemon
//! never binds guest TCP [`WORKSPACE_SSH_PORT`] and unprivileged in-VM users
//! and Docker containers cannot reach it (#8544).
//!
//! The daemon is also the environment's tailnet peer, started from the
//! binding's access grant once the host key is recorded, and not part of
//! readiness; it serves the same SSH server over the tailnet.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use async_trait::async_trait;
use codewire_daemon::DaemonAuthToken;
use codewire_daemon::access::WorkspaceAccessGrant;
use codewire_daemon::app_ports::AppPortsSender;
use codewire_daemon::hosted_state::HostedStatePaths;
use codewire_daemon::local_transport::LocalDaemonConnector;
use codewire_daemon::platform_sockets::PlatformSocket;
use codewire_daemon_proto::{WORKSPACE_SSH_PORT, WORKSPACE_TAILNET_UDP_PORT};
use codewire_workspace_access::daemon::DaemonSessionClient;
use codewire_workspace_access::daemon_access::{
    AccessControlPlane, ControlPlaneError, DaemonSshRunners, HostKeyStore, PeerRelayAllocation,
    daemon_ssh_server_config, public_key_line, record_host_key_until_accepted, serve_ssh_listener,
    serve_unix_ssh_listener,
};
use codewire_workspace_access::daemon_mesh::{
    self, DaemonMeshConfig, MemberTailnetJoiner, MeshConnectState, MeshControlPlane,
    MeshEnrollment, MeshReport, MeshTiming,
};
use codewire_workspace_access::daemon_tailnet::{
    self, AccessGrants, DaemonTailnetConfig, PublicCoordinator, TailnetSsh,
    record_host_key_per_generation,
};
use codewire_workspace_access::ssh::WorkloadLoopbackDialer;
use connectrpc::ErrorCode;
use tokio::sync::watch;
use uuid::Uuid;

use crate::hosted_binding::{AttemptError, BindingClient};

const RECORD_INITIAL_BACKOFF: Duration = Duration::from_millis(250);
const RECORD_MAX_BACKOFF: Duration = Duration::from_secs(5);
const INITIAL_GRANT_INITIAL_BACKOFF: Duration = Duration::from_millis(25);
const INITIAL_GRANT_MAX_BACKOFF: Duration = Duration::from_secs(5);
const BOUND_NOTIFY_ATTEMPTS: u32 = 3;
const BOUND_NOTIFY_RETRY: Duration = Duration::from_millis(200);
const VM_CONFIDENTIAL_ENV: &str = "CODEWIRE_VM_CONFIDENTIAL";

/// Whether `CODEWIRE_VM_CONFIDENTIAL` is set to a non-empty value in the
/// current process environment.
pub(crate) fn is_confidential_vm_env() -> bool {
    confidential_env_enabled(std::env::var(VM_CONFIDENTIAL_ENV).ok().as_deref())
}

fn confidential_env_enabled(value: Option<&str>) -> bool {
    value.is_some_and(|raw| !raw.trim().is_empty())
}

/// Confidential workspaces never bind Pod-IP `:2222` (`none`-auth SSH); user
/// SSH is served exclusively over the in-guest WireGuard tailnet.
fn pod_ip_ssh_disabled(measured: bool, confidential_env: Option<&str>) -> bool {
    measured || confidential_env_enabled(confidential_env)
}

#[async_trait]
impl AccessControlPlane for BindingClient {
    async fn record_host_key(&self, public_key_openssh: &str) -> Result<(), ControlPlaneError> {
        BindingClient::record_host_key(self, public_key_openssh)
            .await
            .map_err(control_plane_error)
    }

    async fn refresh_access(&self) -> Result<WorkspaceAccessGrant, ControlPlaneError> {
        BindingClient::refresh_access(self)
            .await
            .map_err(control_plane_error)
    }

    async fn allocate_peer_relay(
        &self,
        disco_keys: [String; 2],
        relay_generation: u32,
    ) -> Result<PeerRelayAllocation, ControlPlaneError> {
        let response = BindingClient::allocate_peer_relay(self, disco_keys, relay_generation)
            .await
            .map_err(control_plane_error)?;
        Ok(PeerRelayAllocation {
            relay_generation: response.relay_generation,
            server_disco_key: response.server_disco_key,
            disco_keys: response.disco_keys,
            lamport_id: response.lamport_id,
            vni: response.vni,
            bind_lifetime_ns: response.bind_lifetime_ns,
            steady_state_lifetime_ns: response.steady_state_lifetime_ns,
            addr_ports: response.addr_ports,
        })
    }
}

#[async_trait]
impl MeshControlPlane for BindingClient {
    async fn issue_mesh_enrollment(&self) -> Result<MeshEnrollment, ControlPlaneError> {
        let (code, target) = BindingClient::issue_mesh_enrollment(self)
            .await
            .map_err(control_plane_error)?;
        Ok(MeshEnrollment { code, target })
    }

    async fn report_mesh_attachment(&self, report: MeshReport) -> Result<(), ControlPlaneError> {
        use codewire_proto::codewire::internal::v1::MeshAttachmentReport as Report;
        let report = match report {
            MeshReport::Attached => Report::Attached,
            MeshReport::MeshUnreachable => Report::MeshUnreachable,
            MeshReport::NetworkNotFound => Report::NetworkNotFound,
            MeshReport::NotAMember => Report::NotAMember,
            MeshReport::NodeNameTaken => Report::NodeNameTaken,
            MeshReport::Revoked => Report::Revoked,
            MeshReport::Refused => Report::Refused,
        };
        BindingClient::report_mesh_attachment(self, report)
            .await
            .map_err(control_plane_error)
    }
}

struct HostedTailscaleReporter(Arc<BindingClient>);

impl codewire_daemon::tailscale::TailscaleStatusReporter for HostedTailscaleReporter {
    fn report_tailscale_status<'a>(
        &'a self,
        report: codewire_daemon::tailscale::TailscaleStatusUpdate,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            self.0
                .report_tailscale_status(report)
                .await
                .map_err(|error| format!("{error:?}"))
        })
    }
}

/// A permanent refusal is `failed_precondition`; anything else may pass.
fn control_plane_error(error: AttemptError) -> ControlPlaneError {
    match error {
        AttemptError::Rejected(ErrorCode::FailedPrecondition) => ControlPlaneError::Refused,
        _ => ControlPlaneError::Retryable,
    }
}

/// How workspace access obtains its tailnet grant.
pub(crate) enum InitialAccessGrant {
    /// Already carried by `BindWorkspaceResponse`.
    Provided(Box<WorkspaceAccessGrant>),
    /// Inline vsock binding omits `WorkspaceAccess` to keep warm claims
    /// single-pass; fetch the authoritative grant asynchronously via
    /// `RefreshAccess` once bound without blocking SSH readiness.
    FetchViaRefresh,
    /// Binding carried no tailnet access; serve SSH only.
    None,
}

impl InitialAccessGrant {
    pub(crate) fn from_binding(grant: Option<WorkspaceAccessGrant>, inline_bound: bool) -> Self {
        match grant {
            Some(grant) => Self::Provided(Box::new(grant)),
            None if inline_bound => Self::FetchViaRefresh,
            None => Self::None,
        }
    }
}

/// The accepted binding's identity, as workspace access needs it.
pub(crate) struct BoundAccess {
    pub environment_id: Uuid,
    pub generation: u64,
    pub daemon_credential: DaemonAuthToken,
    /// The tailnet grant or how to obtain it; `InitialAccessGrant::None` serves SSH only.
    pub grant: InitialAccessGrant,
    /// The daemon's own gRPC port, never served as an application port.
    pub daemon_port: Option<u16>,
    /// The workspace's default shell, which runs SSH exec command lines.
    pub exec_shell: String,
    /// A confidential workspace (B2c): trust only the coordinator's WebPKI
    /// roots compiled into the measured daemon, never a mounted bundle.
    pub measured: bool,
    /// A broker-mode daemon's platform path (#4000): the coordinator, Mesh
    /// and DERP at configured addresses by the Pod interface.
    pub platform: Option<codewire_workspace_access::platform::DaemonPlatform>,
    /// The token cache the identity socket shares with the token files.
    pub identity_tokens: crate::hosted_identity::SandboxTokens,
    /// The host key line the bind already recorded for this Pod (#6790).
    pub recorded_host_key: Option<String>,
    /// Notify `pod-runtime` (`bound\n` on vsock `7784`) once SSH is listening
    /// and the host key is recorded, so host-terminated tailnet never contends
    /// with `BindWorkspace` or `RecordHostKey` on orchestration's per-Pod slot.
    pub notify_host_tailnet: bool,
}

/// Serve workspace access for the accepted binding until `shutdown`.
pub(crate) async fn serve(
    paths: HostedStatePaths,
    bound: BoundAccess,
    connector: LocalDaemonConnector,
    plane: Arc<BindingClient>,
    app_ports: AppPortsSender,
    quiet: codewire_workspace_access::quiet::PlatformQuiet,
    shutdown: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    let daemon = DaemonSessionClient::connect_local(connector, bound.daemon_credential)
        .await
        .context("connect workspace access to the local daemon")?;
    let host_key = HostKeyStore::new(&paths.state_directory)
        .for_generation(bound.generation)
        .context("prepare the workspace SSH host key")?;
    let public_key = public_key_line(&host_key);
    let ssh_config = Arc::new(daemon_ssh_server_config(host_key));
    // Process sessions start only once this Pod's host key is recorded;
    // before that they are refused at once instead of waiting out a launch
    // the platform cannot admit yet.
    let (access_ready, access_ready_rx) = watch::channel(false);
    // The platform's own listeners in this Pod (#3068), which neither SSH
    // port forwarding nor the tailnet's application ports ever reach.
    let platform = codewire_daemon_proto::platform_listeners(bound.daemon_port);
    // The daemon runs in the workload's Pod, so its loopback is the
    // workload's: local port forwards dial it directly (#3045).
    // `cw shell` attaches to durable sessions over this server, so a
    // keystroke takes the tailnet's direct path rather than the API (#3827).
    let sessions = daemon.credential_client();
    let runners = DaemonSshRunners::new(daemon, access_ready_rx, bound.exec_shell.clone())
        .with_port_forwarding(Arc::new(WorkloadLoopbackDialer), platform.clone())
        .with_session_attach(sessions, bound.environment_id.to_string());
    let disable_pod_ip_ssh = pod_ip_ssh_disabled(
        bound.measured,
        std::env::var(VM_CONFIDENTIAL_ENV).ok().as_deref(),
    );
    let ssh = if disable_pod_ip_ssh {
        tracing::info!(
            "confidential workspace: Pod-IP SSH listener (:2222) disabled; serving SSH over in-guest tailnet only"
        );
        None
    } else if let Some(inherited_ssh) = crate::hosted_listener::clone_ssh() {
        let listener = tokio::net::UnixListener::from_std(inherited_ssh)
            .context("adopt inherited root-only workspace SSH Unix listener")?;
        let task = tokio::spawn(serve_unix_ssh_listener(
            listener,
            ssh_config.clone(),
            runners.clone(),
            shutdown.clone(),
        ));
        tracing::info!("workspace SSH listening on inherited root-only Unix socket");
        Some(task)
    } else {
        let listener = tokio::net::TcpListener::bind(SocketAddr::from((
            Ipv4Addr::UNSPECIFIED,
            WORKSPACE_SSH_PORT,
        )))
        .await
        .with_context(|| format!("listen workspace SSH on {WORKSPACE_SSH_PORT}"))?;
        let task = tokio::spawn(serve_ssh_listener(
            listener,
            ssh_config.clone(),
            runners.clone(),
            shutdown.clone(),
        ));
        tracing::info!(ssh_port = WORKSPACE_SSH_PORT, "workspace SSH listening");
        Some(task)
    };

    let mesh_plane: Arc<dyn MeshControlPlane> = plane.clone();
    let tailscale_plane: Arc<BindingClient> = plane.clone();
    let plane: Arc<dyn AccessControlPlane> = plane;
    let grant_ctx = GrantTaskContext {
        environment_id: bound.environment_id,
        measured: bound.measured,
        platform: bound.platform,
        identity_tokens: bound.identity_tokens,
        paths: paths.clone(),
        reserved_ports: unserved_application_ports(&platform),
        tailnet_ssh: TailnetSsh {
            config: ssh_config,
            runners,
        },
        plane: plane.clone(),
        mesh_plane,
        tailscale_plane,
        app_ports,
        quiet,
        public_key: public_key.clone(),
        shutdown: shutdown.clone(),
    };
    let initial_grant = bound.grant;
    let start_grant_tasks = move || match initial_grant {
        InitialAccessGrant::Provided(grant) => spawn_grant_tasks(grant_ctx, *grant),
        InitialAccessGrant::FetchViaRefresh => {
            tokio::spawn(async move {
                let mut shutdown = grant_ctx.shutdown.clone();
                if let Some(grant) = fetch_initial_grant_until_accepted(
                    grant_ctx.plane.as_ref(),
                    INITIAL_GRANT_INITIAL_BACKOFF,
                    INITIAL_GRANT_MAX_BACKOFF,
                    &mut shutdown,
                )
                .await
                {
                    tracing::info!(
                        "fetched initial workspace tailnet access grant after inline bind"
                    );
                    spawn_grant_tasks(grant_ctx, grant);
                }
            });
        }
        InitialAccessGrant::None => {
            tracing::info!("binding carries no tailnet access; serving SSH only");
        }
    };

    let recorded = if bound.recorded_host_key.as_deref() == Some(public_key.as_str()) {
        start_grant_tasks();
        true
    } else {
        record_host_key_then_start(plane.as_ref(), &public_key, start_grant_tasks).await
    };
    if recorded {
        paths
            .mark_access_ready()
            .context("mark workspace access ready")?;
        access_ready.send_replace(true);
        if bound.notify_host_tailnet && tailnet_host_terminated_from_env() {
            tokio::spawn(notify_host_tailnet_bound());
        }
        tracing::info!("workspace SSH host key recorded; access ready");
    } else {
        // Another key is recorded for this Pod: clients would refuse this
        // one, so access is never reported ready and SSH sessions stay
        // refused.
        tracing::error!("workspace SSH host key refused for this Pod; access is not ready");
    }
    if let Some(ssh) = ssh {
        ssh.await
            .context("workspace SSH listener task")?
            .context("serve workspace SSH")
    } else {
        let mut shutdown = shutdown;
        let _ = shutdown.wait_for(|stopped| *stopped).await;
        Ok(())
    }
}

struct GrantTaskContext {
    environment_id: Uuid,
    measured: bool,
    platform: Option<codewire_workspace_access::platform::DaemonPlatform>,
    identity_tokens: crate::hosted_identity::SandboxTokens,
    paths: HostedStatePaths,
    reserved_ports: std::collections::BTreeSet<u16>,
    tailnet_ssh: TailnetSsh,
    plane: Arc<dyn AccessControlPlane>,
    mesh_plane: Arc<dyn MeshControlPlane>,
    tailscale_plane: Arc<BindingClient>,
    app_ports: AppPortsSender,
    quiet: codewire_workspace_access::quiet::PlatformQuiet,
    public_key: String,
    shutdown: watch::Receiver<bool>,
}

fn spawn_grant_tasks(ctx: GrantTaskContext, grant: WorkspaceAccessGrant) {
    let initial_ports = grant.app_ports().clone();
    ctx.app_ports.send_if_modified(|current| {
        let changed = *current != initial_ports;
        *current = initial_ports;
        changed
    });
    let recorded_generation = grant.operation_generation();
    let grants = AccessGrants::new(ctx.plane.clone(), grant);
    tokio::spawn(grants.clone().keep_fresh_with_trigger(
        codewire_daemon::tailscale::access_refresh_notify(),
        ctx.shutdown.clone(),
    ));
    // Every grant restates the application ports; pushes replace
    // them in between.
    tokio::spawn(restate_app_ports(
        grants.subscribe(),
        ctx.app_ports.clone(),
        ctx.shutdown.clone(),
    ));
    // The sandbox identity token files follow each grant's list
    // (#4664), minting through the socket's cache.
    tokio::spawn(codewire_daemon::identity_files::serve(
        ctx.paths.identity_files.clone(),
        grants.subscribe(),
        ctx.identity_tokens.clone(),
        ctx.shutdown.clone(),
    ));
    // Managed unprivileged userspace Tailscale client (#5741).
    tokio::spawn(codewire_daemon::tailscale::serve(
        grants.subscribe(),
        ctx.identity_tokens,
        Arc::new(HostedTailscaleReporter(ctx.tailscale_plane)),
        ctx.shutdown.clone(),
    ));
    // The environment's node in its hosted Mesh network, when the
    // grant names one (#3350): separate keys, socket and coordinator.
    let mesh_timing = MeshTiming::default();
    let (current_membership, membership) = watch::channel(MeshConnectState::NotJoined);
    tokio::spawn(daemon_mesh::run(
        DaemonMeshConfig {
            environment_id: ctx.environment_id,
            reserved_ports: ctx.reserved_ports.clone(),
            timing: mesh_timing,
            quiet: ctx.quiet.clone(),
        },
        grants.subscribe(),
        ctx.mesh_plane,
        Arc::new(MemberTailnetJoiner::new(ctx.platform.clone())),
        ctx.app_ports.subscribe(),
        current_membership,
        ctx.shutdown.clone(),
    ));
    spawn_mesh_connect_socket(
        &ctx.paths,
        membership,
        mesh_timing.connect_rejoin_wait,
        ctx.shutdown.clone(),
    );
    if tailnet_host_terminated_from_env() {
        tracing::info!(
            "workspace tailnet is host-terminated in pod-runtime; skipping guest tailnet"
        );
    } else {
        let tailnet = daemon_tailnet::run(
            DaemonTailnetConfig {
                environment_id: ctx.environment_id,
                udp_listen_addr: SocketAddr::from((
                    Ipv4Addr::UNSPECIFIED,
                    WORKSPACE_TAILNET_UDP_PORT,
                )),
                inherited_udp_socket: None,
                reserved_ports: ctx.reserved_ports,
                platform: ctx.platform.clone(),
                quiet: ctx.quiet,
            },
            grants.clone(),
            ctx.plane.clone(),
            Arc::new(tailnet_coordinator(ctx.measured, ctx.platform.as_ref())),
            Arc::new(ctx.tailnet_ssh),
            ctx.app_ports.subscribe(),
            ctx.shutdown.clone(),
        );
        tokio::spawn(async move {
            if let Err(error) = tailnet.await {
                tracing::error!(error = %format!("{error:#}"), "workspace tailnet stopped");
            }
        });
    }
    record_host_key_per_generation_of(
        Some(grants),
        Some(recorded_generation),
        ctx.plane,
        ctx.public_key,
        ctx.shutdown,
    );
}

/// Fetches the initial `WorkspaceAccessGrant` via `RefreshAccess` after an
/// inline vsock binding. Retries retryable control-plane errors (such as
/// `NotFound` while deferred TX3 commits the binding row) with bounded
/// exponential backoff, and fails closed on permanent refusal or shutdown.
async fn fetch_initial_grant_until_accepted(
    plane: &dyn AccessControlPlane,
    initial_backoff: Duration,
    max_backoff: Duration,
    shutdown: &mut watch::Receiver<bool>,
) -> Option<WorkspaceAccessGrant> {
    let mut backoff = initial_backoff;
    loop {
        if *shutdown.borrow() {
            return None;
        }
        let result = tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return None;
                }
                continue;
            }
            result = plane.refresh_access() => result,
        };
        match result {
            Ok(grant) => return Some(grant),
            Err(ControlPlaneError::Refused) => {
                tracing::error!(
                    "initial workspace tailnet access grant refused after inline bind; serving SSH only"
                );
                return None;
            }
            Err(ControlPlaneError::Retryable) => {
                tracing::debug!(
                    retry_ms = u64::try_from(backoff.as_millis()).unwrap_or(u64::MAX),
                    "initial workspace tailnet access grant not ready yet; retrying"
                );
                tokio::select! {
                    biased;
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            return None;
                        }
                    }
                    () = tokio::time::sleep(backoff) => {}
                }
                backoff = (backoff * 2).min(max_backoff);
            }
        }
    }
}

/// Records the host key again for each new operation generation of the
/// grant, when the binding carries one.
fn record_host_key_per_generation_of(
    grants: Option<Arc<AccessGrants>>,
    recorded_generation: Option<u64>,
    plane: Arc<dyn AccessControlPlane>,
    public_key: String,
    shutdown: watch::Receiver<bool>,
) {
    if let (Some(grants), Some(recorded)) = (grants, recorded_generation) {
        tokio::spawn(record_host_key_per_generation(
            plane,
            grants.subscribe(),
            public_key,
            recorded,
            shutdown,
        ));
    }
}

/// Record this Pod's host key, then `start` the grant's tasks (#2238). The
/// client sends one binding call at a time, so readiness's record goes
/// first instead of queueing behind the tasks' first calls. The tasks start
/// once the record is accepted or refused; while the listener is
/// unavailable they wait with it, which loses nothing: until the key is
/// recorded, clients refuse this host and sessions are refused.
async fn record_host_key_then_start(
    plane: &dyn AccessControlPlane,
    public_key: &str,
    start: impl FnOnce(),
) -> bool {
    let recorded = record_host_key_until_accepted(
        plane,
        public_key,
        RECORD_INITIAL_BACKOFF,
        RECORD_MAX_BACKOFF,
    )
    .await
    .is_ok();
    start();
    recorded
}

/// Serve `cw network connect` in the workspace, which reaches other members
/// through this owner-only socket.
fn spawn_mesh_connect_socket(
    paths: &HostedStatePaths,
    membership: watch::Receiver<MeshConnectState>,
    rejoin_wait: Duration,
    shutdown: watch::Receiver<bool>,
) {
    match bind_mesh_socket(paths) {
        Ok((listener, platform)) => {
            let serve = daemon_mesh::serve_connect(listener, membership, rejoin_wait, shutdown);
            // Recorded while served, so SSH socket forwards refuse it.
            tokio::spawn(async move {
                let _platform = platform;
                serve.await
            });
        }
        Err(error) => {
            tracing::warn!(error = %error, "workspace Mesh connect socket unavailable");
        }
    }
}

/// Whether `pod-runtime` terminates the workspace tailnet on the host side so
/// the guest daemon skips starting its own tailnet peer.
fn tailnet_host_terminated(value: Option<&str>) -> bool {
    value == Some("true")
}

pub(crate) fn tailnet_host_terminated_from_env() -> bool {
    tailnet_host_terminated(
        std::env::var(codewire_daemon_proto::TAILNET_HOST_TERMINATED_ENV)
            .ok()
            .as_deref(),
    )
}

/// Best-effort notification to `pod-runtime` over control vsock `7784` once
/// `BindWorkspace` has succeeded and `CODEWIRE_TAILNET_HOST_TERMINATED=true`.
/// Non-fatal if an older guest `sleep_relay` closes `bound\n` unanswered
/// (`UnexpectedEof`) or if `pod-runtime` refuses it (`Ok(false)`), while
/// published-port (`7777`/`2222`) notifications remain active as well.
pub(crate) async fn notify_host_tailnet_bound() {
    for attempt in 1..=BOUND_NOTIFY_ATTEMPTS {
        match codewire_vmm_guest_probe::hosted_control::notify_bound().await {
            Ok(true) => {
                tracing::debug!("notified Pod runtime that workspace binding succeeded");
                return;
            }
            Ok(false) => {
                tracing::debug!(attempt, "Pod runtime refused bound notification");
                return;
            }
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => {
                tracing::debug!(
                    "sleep relay closed bound notification unanswered; relying on published-port notify"
                );
                return;
            }
            Err(error) => {
                tracing::debug!(
                    attempt,
                    error = %error,
                    "could not notify Pod runtime of workspace binding"
                );
            }
        }
        if attempt < BOUND_NOTIFY_ATTEMPTS {
            tokio::time::sleep(BOUND_NOTIFY_RETRY).await;
        }
    }
}

/// The tailnet's coordinator: web PKI roots only in a measured Sandbox, and
/// through the platform's path when the binding names one.
pub(crate) fn tailnet_coordinator(
    measured: bool,
    platform: Option<&codewire_workspace_access::platform::DaemonPlatform>,
) -> PublicCoordinator {
    let coordinator = if measured {
        PublicCoordinator::webpki_only()
    } else {
        PublicCoordinator::new()
    };
    match platform {
        Some(platform) => coordinator.on_platform(platform),
        None => coordinator,
    }
}

/// Bind the Mesh connect socket in the owner-only state directory, owner
/// read and write only, replacing a socket a previous daemon left. It is one
/// of the platform's sockets, which SSH socket forwards refuse (#5608).
fn bind_mesh_socket(
    paths: &HostedStatePaths,
) -> std::io::Result<(tokio::net::UnixListener, PlatformSocket)> {
    use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};
    paths.prepare()?;
    // `HOSTED_DAEMON_MESH_SOCKET` below the state directory.
    let path = paths.state_directory.join("mesh.sock");
    match std::fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.file_type().is_socket() => std::fs::remove_file(&path)?,
        Ok(_) => {
            return Err(std::io::Error::other(
                "the Mesh connect socket path is not a socket",
            ));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let bound = codewire_daemon::platform_sockets::bind(&path, "the daemon's Mesh socket")?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    Ok(bound)
}

/// Replace the application ports with each renewed grant's set.
async fn restate_app_ports(
    mut grants: watch::Receiver<WorkspaceAccessGrant>,
    app_ports: AppPortsSender,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            _ = shutdown.changed() => return,
            changed = grants.changed() => {
                if changed.is_err() {
                    return;
                }
            }
        }
        let ports = grants.borrow_and_update().app_ports().clone();
        app_ports.send_if_modified(|current| {
            let changed = *current != ports;
            *current = ports;
            changed
        });
    }
}

/// The ports the tailnet and Mesh never serve as application ports, whatever
/// orchestration names: the platform's own listeners, and the desktop's and
/// the browser's debugging port, which are not among those because SSH
/// forwards do reach them.
fn unserved_application_ports(
    platform: &codewire_daemon_proto::PlatformListeners,
) -> std::collections::BTreeSet<u16> {
    platform
        .keys()
        .copied()
        .chain(codewire_daemon_proto::UNPUBLISHED_WORKLOAD_PORTS)
        .collect()
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    #[test]
    fn the_tailnet_never_serves_the_desktop_port_and_ssh_forwards_still_reach_it() {
        let platform = codewire_daemon_proto::platform_listeners(Some(7777));
        let desktop = codewire_daemon_proto::DESKTOP_VNC_PORT;
        let unserved = unserved_application_ports(&platform);
        assert!(unserved.contains(&desktop));
        assert!(unserved.contains(&codewire_daemon_proto::BROWSER_DEBUG_PORT));
        assert!(!platform.contains_key(&codewire_daemon_proto::BROWSER_DEBUG_PORT));
        for port in platform.keys() {
            assert!(unserved.contains(port), "{port}");
        }
        assert!(!unserved.contains(&(desktop + 1)));
        // Forwarding refuses the platform's listeners only.
        assert!(!platform.contains_key(&desktop));
    }

    /// Answers the record from a script and logs every call in order.
    struct OrderedPlane {
        answers: Mutex<Vec<Result<(), ControlPlaneError>>>,
        calls: Arc<Mutex<Vec<&'static str>>>,
    }

    #[async_trait]
    impl AccessControlPlane for OrderedPlane {
        async fn record_host_key(&self, _public_key: &str) -> Result<(), ControlPlaneError> {
            self.calls.lock().unwrap().push("record_host_key");
            let mut answers = self.answers.lock().unwrap();
            if answers.is_empty() {
                Ok(())
            } else {
                answers.remove(0)
            }
        }

        async fn refresh_access(&self) -> Result<WorkspaceAccessGrant, ControlPlaneError> {
            unreachable!("only the started tasks refresh")
        }

        async fn allocate_peer_relay(
            &self,
            _disco_keys: [String; 2],
            _relay_generation: u32,
        ) -> Result<PeerRelayAllocation, ControlPlaneError> {
            unreachable!("only the started tasks allocate relays")
        }
    }

    async fn record_then_start(
        answers: Vec<Result<(), ControlPlaneError>>,
    ) -> (bool, Vec<&'static str>) {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let plane = OrderedPlane {
            answers: Mutex::new(answers),
            calls: calls.clone(),
        };
        let started = calls.clone();
        let recorded = record_host_key_then_start(&plane, "ssh-ed25519 AAAA", move || {
            started.lock().unwrap().push("start");
        })
        .await;
        let calls = calls.lock().unwrap().clone();
        (recorded, calls)
    }

    /// #2238: nothing else calls the binding listener until the record is
    /// settled, so it is never refused for a concurrent call of this Pod.
    #[tokio::test(start_paused = true)]
    async fn the_host_key_is_recorded_before_the_grant_tasks_start() {
        assert_eq!(
            record_then_start(vec![]).await,
            (true, vec!["record_host_key", "start"])
        );
        assert_eq!(
            record_then_start(vec![Err(ControlPlaneError::Retryable)]).await,
            (true, vec!["record_host_key", "record_host_key", "start"])
        );
    }

    /// A refused key still starts the grant's tasks; access stays not ready.
    #[tokio::test(start_paused = true)]
    async fn a_refused_host_key_still_starts_the_grant_tasks() {
        assert_eq!(
            record_then_start(vec![Err(ControlPlaneError::Refused)]).await,
            (false, vec!["record_host_key", "start"])
        );
    }

    #[test]
    fn host_terminated_tailnet_opt_out_matches_exact_true() {
        assert!(tailnet_host_terminated(Some("true")));
        assert!(!tailnet_host_terminated(None));
        assert!(!tailnet_host_terminated(Some("")));
        assert!(!tailnet_host_terminated(Some("false")));
        assert!(!tailnet_host_terminated(Some("1")));
    }

    #[test]
    fn pod_ip_ssh_is_disabled_for_measured_or_confidential_env() {
        assert!(!pod_ip_ssh_disabled(false, None));
        assert!(!pod_ip_ssh_disabled(false, Some("")));
        assert!(!pod_ip_ssh_disabled(false, Some("   ")));
        assert!(pod_ip_ssh_disabled(true, None));
        assert!(pod_ip_ssh_disabled(false, Some("sev-snp")));
        assert!(pod_ip_ssh_disabled(true, Some("sev-snp")));
    }

    #[test]
    fn only_failed_precondition_is_a_permanent_refusal() {
        assert_eq!(
            control_plane_error(AttemptError::Rejected(ErrorCode::FailedPrecondition)),
            ControlPlaneError::Refused
        );
        for error in [
            AttemptError::NotFound,
            AttemptError::Rejected(ErrorCode::Unavailable),
            AttemptError::Rejected(ErrorCode::PermissionDenied),
            AttemptError::IdentityUnavailable,
            AttemptError::InvalidResponse,
        ] {
            assert_eq!(control_plane_error(error), ControlPlaneError::Retryable);
        }
    }

    fn sample_grant(generation: i64) -> WorkspaceAccessGrant {
        use std::time::{SystemTime, UNIX_EPOCH};
        let now = SystemTime::now();
        let expires =
            i64::try_from(now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() + 600)
                .unwrap();
        WorkspaceAccessGrant::validate(
            &codewire_daemon::access::AccessFields {
                peer_token: "test-peer-token",
                peer_token_expires_at: expires,
                operation_generation: generation,
                coordinator_url: "https://coordinator.example.test",
                direct_udp_endpoints: &[],
                peer_relay_endpoints: &[],
                app_ports: &[8080],
                mesh: None,
                identity_files: None,
                tailscale: None,
            },
            now,
        )
        .expect("valid sample grant")
    }

    #[test]
    fn initial_access_grant_selects_fetch_via_refresh_only_for_inline_without_grant() {
        let grant = sample_grant(1);
        assert!(matches!(
            InitialAccessGrant::from_binding(Some(grant.clone()), false),
            InitialAccessGrant::Provided(_)
        ));
        assert!(matches!(
            InitialAccessGrant::from_binding(Some(grant), true),
            InitialAccessGrant::Provided(_)
        ));
        assert!(matches!(
            InitialAccessGrant::from_binding(None, true),
            InitialAccessGrant::FetchViaRefresh
        ));
        assert!(matches!(
            InitialAccessGrant::from_binding(None, false),
            InitialAccessGrant::None
        ));
    }

    struct RefreshPlane {
        answers: Mutex<Vec<Result<WorkspaceAccessGrant, ControlPlaneError>>>,
        calls: Arc<Mutex<usize>>,
    }

    #[async_trait]
    impl AccessControlPlane for RefreshPlane {
        async fn record_host_key(&self, _public_key: &str) -> Result<(), ControlPlaneError> {
            unreachable!("not called by initial grant fetch")
        }

        async fn refresh_access(&self) -> Result<WorkspaceAccessGrant, ControlPlaneError> {
            *self.calls.lock().unwrap() += 1;
            let mut answers = self.answers.lock().unwrap();
            if answers.is_empty() {
                Err(ControlPlaneError::Retryable)
            } else {
                answers.remove(0)
            }
        }

        async fn allocate_peer_relay(
            &self,
            _disco_keys: [String; 2],
            _relay_generation: u32,
        ) -> Result<PeerRelayAllocation, ControlPlaneError> {
            unreachable!("not called by initial grant fetch")
        }
    }

    #[tokio::test(start_paused = true)]
    async fn fetch_initial_grant_succeeds_immediately_and_retries_retryable_errors() {
        let grant = sample_grant(2);
        let calls = Arc::new(Mutex::new(0));
        let plane = RefreshPlane {
            answers: Mutex::new(vec![
                Err(ControlPlaneError::Retryable),
                Err(ControlPlaneError::Retryable),
                Ok(grant.clone()),
            ]),
            calls: calls.clone(),
        };
        let (_shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let fetched = fetch_initial_grant_until_accepted(
            &plane,
            Duration::from_millis(25),
            Duration::from_secs(5),
            &mut shutdown_rx,
        )
        .await;
        assert_eq!(fetched, Some(grant));
        assert_eq!(*calls.lock().unwrap(), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn fetch_initial_grant_stops_fail_closed_on_refusal() {
        let calls = Arc::new(Mutex::new(0));
        let plane = RefreshPlane {
            answers: Mutex::new(vec![Err(ControlPlaneError::Refused), Ok(sample_grant(1))]),
            calls: calls.clone(),
        };
        let (_shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let fetched = fetch_initial_grant_until_accepted(
            &plane,
            Duration::from_millis(25),
            Duration::from_secs(5),
            &mut shutdown_rx,
        )
        .await;
        assert_eq!(fetched, None);
        assert_eq!(*calls.lock().unwrap(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn fetch_initial_grant_cancels_cleanly_on_shutdown() {
        let calls = Arc::new(Mutex::new(0));
        let plane = RefreshPlane {
            answers: Mutex::new(vec![Err(ControlPlaneError::Retryable)]),
            calls: calls.clone(),
        };
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let task = tokio::spawn(async move {
            fetch_initial_grant_until_accepted(
                &plane,
                Duration::from_secs(10),
                Duration::from_secs(10),
                &mut shutdown_rx,
            )
            .await
        });
        tokio::task::yield_now().await;
        shutdown_tx.send_replace(true);
        let fetched = task.await.expect("fetch task");
        assert_eq!(fetched, None);
        assert_eq!(*calls.lock().unwrap(), 1);
    }
}
