//! The supervisor's per-VM OIDC sandbox identity proxy (#6755).
//!
//! For each running local VM, one task opens `DaemonService.IdentityBridge`
//! over the VM's authenticated hybrid-vsock daemon connection, forwards token
//! mint requests to the platform using the host's `cw login` session, and
//! pushes the active organization's `--file` audience list so the guest daemon
//! keeps `/codewire/run/identity/<NAME>.jwt` current.
//!
//! The guest never supplies its `vm_id`, `org_id`, or `owner_user_id`: the
//! supervisor binds every mint request to the running environment's own
//! authoritative UUID and name, and the platform derives `owner_user_id` from
//! the host's authenticated `cw login` OAuth token. When the host has no active
//! organization login, every mint request is refused with
//! `local_login_required`.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use codewire_daemon::client::{IdentityBridgeConnection, SessionClient, SessionClientError};
use codewire_daemon::identity_socket::IdentityRefusal;
use codewire_daemon_proto::daemon::v1::IdentityBridgeFileAudience;
use tokio::sync::{Semaphore, watch};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::SupervisorRpc;
use crate::supervisor_metadata::StoredEnvironmentState;

/// How often the supervisor reconciles running VMs when no operation event fires.
const RECONCILE_INTERVAL: Duration = Duration::from_secs(5);
/// How often an authenticated bridge refreshes the org's `--file` audience list.
const AUTHENTICATED_FILES_REFRESH: Duration = Duration::from_secs(5 * 60);
/// How often an unauthenticated bridge rechecks whether the user ran `cw login`.
const UNAUTHENTICATED_FILES_REFRESH: Duration = Duration::from_secs(30);
/// Backoff before reconnecting a dropped per-VM bridge while the VM still runs.
const RECONNECT_BACKOFF: Duration = Duration::from_secs(2);
/// Backoff when a guest daemon does not implement `IdentityBridge` (older image).
const UNIMPLEMENTED_BACKOFF: Duration = Duration::from_secs(60);
/// Maximum concurrent platform mint calls per local VM.
const MAX_CONCURRENT_MINTS_PER_VM: usize = 8;

/// One registered `--file` audience for the active organization.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalIdentityFileAudience {
    pub audience: String,
    pub file_name: String,
}

/// An issued OIDC token from the platform. Never logged.
pub struct LocalIdentityMintResult {
    pub token: Zeroizing<String>,
    pub expires_at: i64,
}

/// Why a local VM mint or file-audience list did not succeed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalIdentityMintError {
    /// Host has no active `cw login` organization session.
    LoginRequired,
    /// Platform refused with a canonical sandbox identity refusal name.
    Refused(IdentityRefusal),
}

impl LocalIdentityMintError {
    pub(crate) fn refusal_name(self) -> &'static str {
        match self {
            Self::LoginRequired => IdentityRefusal::LocalLoginRequired.name(),
            Self::Refused(refusal) => refusal.name(),
        }
    }
}

/// Host-side platform client injected by `codewire-cli` into the supervisor so
/// the supervisor can mint local VM OIDC tokens using the host's `cw login`
/// session without coupling `codewire-local-vmm` to CLI config storage.
#[async_trait]
pub trait LocalIdentityPlatformClient: Send + Sync + 'static {
    /// Mint a short-lived OIDC identity token for local VM `vm_id`
    /// (`environment_name`) and `resource` using the host's active `cw login`
    /// organization session.
    async fn mint_local_identity_token(
        &self,
        vm_id: Uuid,
        environment_name: &str,
        resource: &str,
    ) -> Result<LocalIdentityMintResult, LocalIdentityMintError>;

    /// List the active organization's `--file` audiences, or
    /// `Err(LocalIdentityMintError::LoginRequired)` when not signed in.
    async fn list_file_audiences(
        &self,
    ) -> Result<Vec<LocalIdentityFileAudience>, LocalIdentityMintError>;
}

/// Default offline client used when no host platform client is configured
/// (such as isolated unit tests): fails every request closed with
/// [`LocalIdentityMintError::LoginRequired`].
#[derive(Clone, Copy, Debug, Default)]
pub struct OfflineLocalIdentityClient;

#[async_trait]
impl LocalIdentityPlatformClient for OfflineLocalIdentityClient {
    async fn mint_local_identity_token(
        &self,
        _vm_id: Uuid,
        _environment_name: &str,
        _resource: &str,
    ) -> Result<LocalIdentityMintResult, LocalIdentityMintError> {
        Err(LocalIdentityMintError::LoginRequired)
    }

    async fn list_file_audiences(
        &self,
    ) -> Result<Vec<LocalIdentityFileAudience>, LocalIdentityMintError> {
        Err(LocalIdentityMintError::LoginRequired)
    }
}

struct RunningVmProxy {
    generation: u64,
    stop: watch::Sender<bool>,
}

async fn wait_stopped(stop: &mut watch::Receiver<bool>) {
    if *stop.borrow() {
        return;
    }
    while stop.changed().await.is_ok() {
        if *stop.borrow() {
            return;
        }
    }
}

/// Reconciles running local VMs and keeps one `IdentityBridge` proxy task
/// attached to each running VM for the life of the supervisor.
pub(super) struct IdentityProxyTask {
    platform: Arc<dyn LocalIdentityPlatformClient>,
}

impl IdentityProxyTask {
    pub(super) fn new(platform: Arc<dyn LocalIdentityPlatformClient>) -> Self {
        Self { platform }
    }

    pub(super) fn spawn(self, rpc: SupervisorRpc) {
        drop(tokio::spawn(self.run(rpc)));
    }

    async fn run(self, rpc: SupervisorRpc) {
        let mut operations = rpc.operation_events.subscribe();
        let mut ticks = tokio::time::interval(RECONCILE_INTERVAL);
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut active: HashMap<Uuid, RunningVmProxy> = HashMap::new();
        loop {
            let running: HashMap<Uuid, (u64, String)> = {
                let core = rpc.supervisor.core();
                core.state
                    .environments
                    .values()
                    .filter(|env| env.state == StoredEnvironmentState::Running)
                    .map(|env| (env.id, (env.generation, env.name.clone())))
                    .collect()
            };

            // Stop proxy tasks for stopped VMs or superseded generations.
            active.retain(|id, proxy| match running.get(id) {
                Some((generation, _)) if *generation == proxy.generation => true,
                _ => {
                    let _ = proxy.stop.send(true);
                    false
                }
            });

            // Start a proxy task for every newly running VM generation.
            for (vm_id, (generation, name)) in running {
                if active.contains_key(&vm_id) {
                    continue;
                }
                let (stop, stop_rx) = watch::channel(false);
                let rpc = rpc.clone();
                let platform = Arc::clone(&self.platform);
                drop(tokio::spawn(async move {
                    serve_vm_identity_loop(rpc, platform, vm_id, generation, name, stop_rx).await;
                }));
                active.insert(vm_id, RunningVmProxy { generation, stop });
            }

            tokio::select! {
                _ = ticks.tick() => {}
                _ = operations.recv() => {}
            }
        }
    }
}

async fn serve_vm_identity_loop(
    rpc: SupervisorRpc,
    platform: Arc<dyn LocalIdentityPlatformClient>,
    vm_id: Uuid,
    generation: u64,
    environment_name: String,
    mut stop: watch::Receiver<bool>,
) {
    loop {
        if *stop.borrow() {
            return;
        }
        let connected = tokio::select! {
            () = wait_stopped(&mut stop) => return,
            access = rpc.environment_daemon_access(vm_id) => match access {
                Ok(access) => crate::guest_loopback::connect_daemon_access(access).await.ok(),
                Err(_) => None,
            },
        };
        let Some(daemon) = connected else {
            tokio::select! {
                () = wait_stopped(&mut stop) => return,
                () = tokio::time::sleep(RECONNECT_BACKOFF) => continue,
            }
        };
        let session_client = daemon.credential_client();
        let backoff = match serve_session_identity_bridge(
            &session_client,
            Arc::clone(&platform),
            vm_id,
            &environment_name,
            stop.clone(),
        )
        .await
        {
            BridgeExit::Cancelled => return,
            BridgeExit::Unimplemented => UNIMPLEMENTED_BACKOFF,
            BridgeExit::Disconnected => RECONNECT_BACKOFF,
        };
        // Verify this generation is still running before reconnecting.
        let still_running = {
            let core = rpc.supervisor.core();
            core.state.environments.values().any(|env| {
                env.id == vm_id
                    && env.generation == generation
                    && env.state == StoredEnvironmentState::Running
            })
        };
        if !still_running {
            return;
        }
        tokio::select! {
            () = wait_stopped(&mut stop) => return,
            () = tokio::time::sleep(backoff) => {}
        }
    }
}

pub(crate) enum BridgeExit {
    Cancelled,
    Unimplemented,
    Disconnected,
}

/// Serve one `IdentityBridge` connection against a daemon [`SessionClient`].
/// Extracted from the supervisor loop so unit and integration tests can drive
/// the exact proxy logic directly over an in-memory daemon transport.
pub(crate) async fn serve_session_identity_bridge(
    client: &SessionClient,
    platform: Arc<dyn LocalIdentityPlatformClient>,
    vm_id: Uuid,
    environment_name: &str,
    stop: watch::Receiver<bool>,
) -> BridgeExit {
    serve_session_identity_bridge_with_refresh(
        client,
        platform,
        vm_id,
        environment_name,
        stop,
        AUTHENTICATED_FILES_REFRESH,
        UNAUTHENTICATED_FILES_REFRESH,
    )
    .await
}

async fn serve_session_identity_bridge_with_refresh(
    client: &SessionClient,
    platform: Arc<dyn LocalIdentityPlatformClient>,
    vm_id: Uuid,
    environment_name: &str,
    stop: watch::Receiver<bool>,
    authenticated_refresh: Duration,
    unauthenticated_refresh: Duration,
) -> BridgeExit {
    let initial = platform.list_file_audiences().await;
    let (mut last_authenticated, mut last_files) = match &initial {
        Ok(files) => (true, to_wire_files(files)),
        Err(LocalIdentityMintError::LoginRequired) => (false, Vec::new()),
        // Transient platform error at connect time: keep bridge open and wait
        // for token requests or next refresh rather than refusing login.
        Err(LocalIdentityMintError::Refused(_)) => (true, Vec::new()),
    };

    let connection = match client
        .open_identity_bridge(last_authenticated, last_files.clone())
        .await
    {
        Ok(connection) => connection,
        Err(SessionClientError::Status(status)) if status.code() == tonic::Code::Unimplemented => {
            return BridgeExit::Unimplemented;
        }
        Err(_) => return BridgeExit::Disconnected,
    };

    drive_identity_bridge(
        connection,
        platform,
        vm_id,
        environment_name,
        &mut last_authenticated,
        &mut last_files,
        stop,
        authenticated_refresh,
        unauthenticated_refresh,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn drive_identity_bridge(
    mut connection: IdentityBridgeConnection,
    platform: Arc<dyn LocalIdentityPlatformClient>,
    vm_id: Uuid,
    environment_name: &str,
    last_authenticated: &mut bool,
    last_files: &mut Vec<IdentityBridgeFileAudience>,
    mut stop: watch::Receiver<bool>,
    authenticated_refresh: Duration,
    unauthenticated_refresh: Duration,
) -> BridgeExit {
    let sender = connection.sender();
    let in_flight = Arc::new(Semaphore::new(MAX_CONCURRENT_MINTS_PER_VM));
    let mut refresh = tokio::time::interval(if *last_authenticated {
        authenticated_refresh
    } else {
        unauthenticated_refresh
    });
    refresh.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // First tick fires immediately; consume it because Open already sent the initial state.
    refresh.tick().await;

    loop {
        tokio::select! {
            () = wait_stopped(&mut stop) => return BridgeExit::Cancelled,
            _ = refresh.tick() => {
                match platform.list_file_audiences().await {
                    Ok(files) => {
                        let wire = to_wire_files(&files);
                        if !*last_authenticated || *last_files != wire {
                            *last_authenticated = true;
                            *last_files = wire.clone();
                            refresh = tokio::time::interval(authenticated_refresh);
                            refresh.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                            refresh.tick().await;
                            if sender.send_files_update(true, wire).await.is_err() {
                                return BridgeExit::Disconnected;
                            }
                        }
                    }
                    Err(LocalIdentityMintError::LoginRequired) => {
                        if *last_authenticated || !last_files.is_empty() {
                            *last_authenticated = false;
                            last_files.clear();
                            refresh = tokio::time::interval(unauthenticated_refresh);
                            refresh.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                            refresh.tick().await;
                            if sender.send_files_update(false, Vec::new()).await.is_err() {
                                return BridgeExit::Disconnected;
                            }
                        }
                    }
                    Err(LocalIdentityMintError::Refused(_)) => {
                        // Transient refusal: keep the guest's existing files until their exp.
                    }
                }
            }
            next = connection.next_request() => {
                let Ok(Some(request)) = next else {
                    return BridgeExit::Disconnected;
                };
                if request.resource.is_empty()
                    || request.resource.len() > codewire_daemon_proto::IDENTITY_RESOURCE_MAX_BYTES
                {
                    if sender
                        .send_refusal(request.request_id, IdentityRefusal::InvalidTarget.name())
                        .await
                        .is_err()
                    {
                        return BridgeExit::Disconnected;
                    }
                    continue;
                }
                let Ok(permit) = Arc::clone(&in_flight).try_acquire_owned() else {
                    if sender
                        .send_refusal(request.request_id, IdentityRefusal::ResourceExhausted.name())
                        .await
                        .is_err()
                    {
                        return BridgeExit::Disconnected;
                    }
                    continue;
                };
                let platform = Arc::clone(&platform);
                let sender = sender.clone();
                let name = environment_name.to_owned();
                drop(tokio::spawn(async move {
                    let _permit = permit;
                    match platform
                        .mint_local_identity_token(vm_id, &name, &request.resource)
                        .await
                    {
                        Ok(issued) => {
                            let _ = sender
                                .send_issued(
                                    request.request_id,
                                    issued.token.to_string(),
                                    issued.expires_at,
                                )
                                .await;
                        }
                        Err(error) => {
                            let _ = sender
                                .send_refusal(request.request_id, error.refusal_name())
                                .await;
                        }
                    }
                }));
            }
        }
    }
}

fn to_wire_files(files: &[LocalIdentityFileAudience]) -> Vec<IdentityBridgeFileAudience> {
    files
        .iter()
        .map(|entry| IdentityBridgeFileAudience {
            audience: entry.audience.clone(),
            file_name: entry.file_name.clone(),
        })
        .collect()
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::sync::Mutex;

    use codewire_daemon::identity_bridge::LocalIdentityConfig;
    use codewire_daemon::identity_socket::{FetchError, fetch};
    use codewire_daemon::local_transport::local_transport;

    use super::*;

    struct FakePlatform {
        signed_in: Mutex<bool>,
        expected_vm_id: Uuid,
        expected_name: String,
        files: Mutex<Vec<LocalIdentityFileAudience>>,
        requests: Mutex<Vec<(Uuid, String, String)>>,
    }

    #[async_trait]
    impl LocalIdentityPlatformClient for FakePlatform {
        async fn mint_local_identity_token(
            &self,
            vm_id: Uuid,
            environment_name: &str,
            resource: &str,
        ) -> Result<LocalIdentityMintResult, LocalIdentityMintError> {
            self.requests.lock().unwrap().push((
                vm_id,
                environment_name.to_owned(),
                resource.to_owned(),
            ));
            if !*self.signed_in.lock().unwrap() {
                return Err(LocalIdentityMintError::LoginRequired);
            }
            assert_eq!(vm_id, self.expected_vm_id);
            assert_eq!(environment_name, self.expected_name);
            let token = match resource {
                "https://k8s.walk.example" => {
                    "eyJ0eXAiOiJKV1QifQ.eyJwbGFjZW1lbnQiOiJsb2NhbCIsImF1ZCI6Ims4cyJ9.sig"
                }
                "https://vault.walk.example" => {
                    "eyJ0eXAiOiJKV1QifQ.eyJwbGFjZW1lbnQiOiJsb2NhbCIsImF1ZCI6InZhdWx0In0.sig"
                }
                _ => {
                    return Err(LocalIdentityMintError::Refused(
                        IdentityRefusal::InvalidTarget,
                    ));
                }
            };
            let exp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs() as i64
                + 300;
            Ok(LocalIdentityMintResult {
                token: Zeroizing::new(token.into()),
                expires_at: exp,
            })
        }

        async fn list_file_audiences(
            &self,
        ) -> Result<Vec<LocalIdentityFileAudience>, LocalIdentityMintError> {
            if !*self.signed_in.lock().unwrap() {
                return Err(LocalIdentityMintError::LoginRequired);
            }
            Ok(self.files.lock().unwrap().clone())
        }
    }

    #[tokio::test]
    async fn host_proxy_forwards_local_vm_identity_and_refuses_when_signed_out() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let mem_dir = tempfile::tempdir_in("/dev/shm").unwrap();
        let socket_path = mem_dir.path().join("identity.sock");
        let files_dir = mem_dir.path().join("identity");
        let vault_jwt_path = files_dir.join("vault.jwt");
        let vm_id = Uuid::new_v4();
        let (connector, incoming) = local_transport();
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();

        let token = codewire_daemon::DaemonAuthToken::new("supervisor-test-token").unwrap();
        let config = codewire_daemon::Config {
            listen_addr: "127.0.0.1:0".into(),
            workspace_root: dir.path().to_path_buf(),
            home_root: dir.path().to_path_buf(),
            mount_roots: Vec::new(),
            file_roots: Vec::new(),
            auth_token: token.clone(),
            managed_credential_clients: Default::default(),
            interception: None,
            process_execution: codewire_daemon::execution::ProcessExecution::Native,
            host: None,
            launch_projection: None,
            credential_bridge: None,
            session_working_dir: None,
            sandbox_server_url: None,
            cache_env: Vec::new(),
        };
        let codex_home = codewire_daemon::codex_home::CodexHome::native(
            dir.path().join("codex"),
            codewire_daemon::codex_home::FileOwner {
                uid: unsafe { libc::geteuid() },
                gid: unsafe { libc::getegid() },
            },
        );
        let server = tokio::spawn(codewire_daemon::serve_native_grpc_with_incoming(
            config,
            codex_home,
            None,
            codewire_daemon::recent_log::RecentLog::new(),
            Some(LocalIdentityConfig {
                socket_path: socket_path.clone(),
                files_dir: files_dir.clone(),
                owner: None,
            }),
            incoming,
            async move {
                let _ = shutdown_rx.await;
            },
        ));

        for _ in 0..50 {
            if socket_path.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let socket_mode = std::fs::symlink_metadata(&socket_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(socket_mode, 0o600);

        let platform = Arc::new(FakePlatform {
            signed_in: Mutex::new(false),
            expected_vm_id: vm_id,
            expected_name: "local-dev".into(),
            files: Mutex::new(vec![LocalIdentityFileAudience {
                audience: "https://vault.walk.example".into(),
                file_name: "vault".into(),
            }]),
            requests: Mutex::new(Vec::new()),
        });
        let channel = tonic::transport::Endpoint::from_static("http://codewire-daemon.local")
            .connect_with_connector(tower::service_fn(move |_| {
                let connector = connector.clone();
                async move { connector.connect().await.map(hyper_util::rt::TokioIo::new) }
            }))
            .await
            .unwrap();
        let client = SessionClient::from_channel(channel, token.expose_secret()).unwrap();
        let (stop_tx, stop_rx) = watch::channel(false);
        let proxy_platform = Arc::clone(&platform);
        let proxy = tokio::spawn(async move {
            serve_session_identity_bridge_with_refresh(
                &client,
                proxy_platform,
                vm_id,
                "local-dev",
                stop_rx,
                Duration::from_millis(50),
                Duration::from_millis(50),
            )
            .await
        });

        // Give the proxy a moment to send Open.
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Offline / signed out: refused with LocalLoginRequired and no token file exists.
        assert_eq!(
            fetch(&socket_path, "https://k8s.walk.example").await,
            Err(FetchError::Refused(IdentityRefusal::LocalLoginRequired))
        );
        assert!(!vault_jwt_path.exists());

        // User signs in via `cw login` on host: socket minting succeeds and
        // `/codewire/run/identity/vault.jwt` is projected at mode 0600 (dir 0700).
        *platform.signed_in.lock().unwrap() = true;
        let jwt = fetch(&socket_path, "https://k8s.walk.example")
            .await
            .unwrap();
        assert_eq!(
            jwt.as_str(),
            "eyJ0eXAiOiJKV1QifQ.eyJwbGFjZW1lbnQiOiJsb2NhbCIsImF1ZCI6Ims4cyJ9.sig"
        );

        let mut projected = None;
        for _ in 0..60 {
            if let Ok(contents) = std::fs::read_to_string(&vault_jwt_path) {
                projected = Some(contents);
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(
            projected.as_deref(),
            Some("eyJ0eXAiOiJKV1QifQ.eyJwbGFjZW1lbnQiOiJsb2NhbCIsImF1ZCI6InZhdWx0In0.sig"),
            "vault.jwt must be projected on tmpfs once signed in"
        );
        let dir_mode = std::fs::symlink_metadata(&files_dir)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let file_mode = std::fs::symlink_metadata(&vault_jwt_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(file_mode, 0o600);

        // Unregistered audience is refused with InvalidTarget.
        assert_eq!(
            fetch(&socket_path, "https://other.example").await,
            Err(FetchError::Refused(IdentityRefusal::InvalidTarget))
        );

        // User signs out on the host: projected JWT file is removed and cached
        // socket tokens are cleared so the next fetch fails closed with LocalLoginRequired.
        *platform.signed_in.lock().unwrap() = false;
        for _ in 0..60 {
            if !vault_jwt_path.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            !vault_jwt_path.exists(),
            "vault.jwt must be removed once host signs out"
        );
        assert_eq!(
            fetch(&socket_path, "https://k8s.walk.example").await,
            Err(FetchError::Refused(IdentityRefusal::LocalLoginRequired))
        );

        // Supervisor bound the authoritative vm_id & name to every forwarded call.
        let calls = platform.requests.lock().unwrap().clone();
        assert!(calls.len() >= 4);
        assert!(
            calls
                .iter()
                .all(|(id, name, _)| *id == vm_id && name == "local-dev")
        );

        let _ = stop_tx.send(true);
        let _ = proxy.await;
        let _ = shutdown_tx.send(());
        let _ = server.await;
    }
}
