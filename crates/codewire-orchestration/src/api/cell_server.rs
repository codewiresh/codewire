//! Execution-cell runtime entrypoint and mTLS cell listeners (#7669).
//!
//! Keeps `main.rs` within size limits while cleanly separating:
//! - Primary-mode EU `CellControlService` mTLS listener (`serve_primary_cell_control`)
//! - Primary-mode EU -> US `CellDispatcher` builder (`build_primary_cell_dispatcher`)
//! - Execution-cell standalone startup (`serve_execution_cell`) with zero SQL
//!   connection to EU `codewire-db`, local `cell-pool-db` schema & leader
//!   election, local Temporal worker/client, and inbound mTLS dispatch listener.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use codewire_orchestration_core::cell_control::{
    CellConfig, CellControlClient, CellControlServerConfig, CellDispatchServerConfig,
    CellDispatcher, CellId, CellIdentityAuthorizer, CellRole, ConnectCellControlClient,
    MtlsCellDispatcher, PgCellControlStore, cell_control_app, cell_dispatch_app,
};
use codewire_orchestration_core::drain::{DRAIN_WINDOW, Drain};
use codewire_orchestration_core::egress;
use codewire_orchestration_core::runtime::kubernetes::KubernetesDriver;
use codewire_orchestration_core::runtime::routing::build_runtime_driver_from_env_with_kube;
use codewire_orchestration_core::sandbox::direct_pool::cell_pool_db::ensure_cell_pool_schema;
use codewire_orchestration_core::workspace_binding::{
    self, AccessSettings, BindingNotifications, HostKeyNotifications, HttpDiscoKeyAdmission,
    HttpRelayAllocator, InterceptionNotifications, PgBindingStore, RelayAllocatorTls,
    WorkspaceBindingState, WorkspaceBindingTls,
};
use codewire_orchestration_worker::temporal::{
    DEFAULT_TASK_QUEUE, TemporalTrigger, spawn_temporal_worker_for_role,
};
use codewire_orchestration_worker::worker;
use codewire_server_core::AppBuilder;
use codewire_tls::{PeerTlsListener, ServerTlsFiles, TlsListener, TlsPeer};
use sqlx::PgPool;
use tokio::net::TcpListener;

const ORCHESTRATION_INTERNAL_TLS_PORT_ENV: &str = "ORCHESTRATION_INTERNAL_TLS_PORT";
const ORCHESTRATION_INTERNAL_TLS_CERT_FILE_ENV: &str = "ORCHESTRATION_INTERNAL_TLS_CERT_FILE";
const ORCHESTRATION_INTERNAL_TLS_KEY_FILE_ENV: &str = "ORCHESTRATION_INTERNAL_TLS_KEY_FILE";
const UDP_RELAY_ALLOCATOR_ROOTS_FILE_ENV: &str = "CODEWIRE_UDP_RELAY_ALLOCATOR_ROOTS_FILE";
const UDP_RELAY_ALLOCATOR_CLIENT_CERT_FILE_ENV: &str =
    "CODEWIRE_UDP_RELAY_ALLOCATOR_CLIENT_CERT_FILE";
const UDP_RELAY_ALLOCATOR_CLIENT_KEY_FILE_ENV: &str =
    "CODEWIRE_UDP_RELAY_ALLOCATOR_CLIENT_KEY_FILE";
const PEER_RELAY_ADMISSION_URL_ENV: &str = "CODEWIRE_PEER_RELAY_ADMISSION_URL";

/// Builds the primary control plane's outbound mTLS dispatcher when remote
/// execution cells are configured in `CODEWIRE_REMOTE_CELLS_JSON`.
pub fn build_primary_cell_dispatcher(
    cell_config: &CellConfig,
) -> anyhow::Result<Option<Arc<dyn CellDispatcher>>> {
    if cell_config.remote_cells.is_empty() {
        return Ok(None);
    }
    let dispatcher = MtlsCellDispatcher::from_configs(&cell_config.remote_cells)
        .context("initialize remote cell mTLS dispatcher")?;
    tracing::info!(
        remote_cells = cell_config.remote_cells.len(),
        "remote execution-cell mTLS dispatcher configured"
    );
    Ok(Some(Arc::new(dispatcher)))
}

/// Prepared EU primary `CellControlService` mTLS listener ready to serve.
pub struct BoundCellControlListener {
    listener: PeerTlsListener,
    app: axum::Router,
    addr: SocketAddr,
}

impl BoundCellControlListener {
    /// Binds and validates the EU `CellControlService` mTLS listener.
    pub async fn bind(
        public_bind_addr: SocketAddr,
        cfg: &CellControlServerConfig,
        pool: PgPool,
    ) -> anyhow::Result<Self> {
        let addr = SocketAddr::new(public_bind_addr.ip(), cfg.port);
        let files = ServerTlsFiles::new(cfg.cert_file.clone(), cfg.key_file.clone())
            .context("cell-control server TLS cert/key paths")?
            .with_client_roots(cfg.client_ca_file.clone())
            .context("cell-control server client CA path")?;
        files
            .validate()
            .await
            .context("validate cell-control server mTLS files")?;
        let authorizer = Arc::new(
            CellIdentityAuthorizer::from_entries(cfg.allowed_identities.clone())
                .context("build cell-control identity authorizer")?,
        );
        let tcp = TcpListener::bind(addr)
            .await
            .with_context(|| format!("bind cell-control mTLS listener on {addr}"))?;
        let bound_addr = tcp.local_addr().unwrap_or(addr);
        let listener =
            PeerTlsListener::new(tcp, files).context("create cell-control mTLS listener")?;
        let store = Arc::new(PgCellControlStore::new(pool));
        let app = cell_control_app(store, authorizer);
        Ok(Self {
            listener,
            app,
            addr: bound_addr,
        })
    }

    /// Serves `CellControlService` with verified `ConnectInfo<TlsPeer>`.
    pub async fn serve(self) -> anyhow::Result<()> {
        tracing::info!(addr = %self.addr, "cell-control mTLS listener serving");
        axum::serve(
            self.listener,
            self.app.into_make_service_with_connect_info::<TlsPeer>(),
        )
        .await
        .context("serve cell-control mTLS listener")
    }
}

/// Serves an optional [`BoundCellControlListener`] alongside the main server.
pub async fn serve_optional_cell_control(
    listener: Option<BoundCellControlListener>,
) -> anyhow::Result<()> {
    let Some(listener) = listener else {
        return Ok(());
    };
    listener.serve().await
}

/// Prepared execution-cell inbound EU -> US dispatch mTLS listener.
struct BoundCellDispatchListener {
    listener: PeerTlsListener,
    app: axum::Router,
    addr: SocketAddr,
}

impl BoundCellDispatchListener {
    async fn bind(
        public_bind_addr: SocketAddr,
        cell_id: CellId,
        cfg: &CellDispatchServerConfig,
        executor: Arc<dyn codewire_orchestration_core::cell_control::CellCommandExecutor>,
    ) -> anyhow::Result<Self> {
        let addr = SocketAddr::new(public_bind_addr.ip(), cfg.port);
        let files = ServerTlsFiles::new(cfg.cert_file.clone(), cfg.key_file.clone())
            .context("cell-dispatch server TLS cert/key paths")?
            .with_client_roots(cfg.client_ca_file.clone())
            .context("cell-dispatch server client CA path")?;
        files
            .validate()
            .await
            .context("validate cell-dispatch server mTLS files")?;
        let primary_id = CellId::parse("primary").expect("literal 'primary' is a valid CellId");
        let entries = cfg
            .allowed_primary_dns
            .iter()
            .map(|dns| (dns.clone(), primary_id.clone()));
        let authorizer = Arc::new(
            CellIdentityAuthorizer::from_entries(entries)
                .context("build cell-dispatch primary authorizer")?,
        );
        let tcp = TcpListener::bind(addr)
            .await
            .with_context(|| format!("bind cell-dispatch mTLS listener on {addr}"))?;
        let bound_addr = tcp.local_addr().unwrap_or(addr);
        let listener =
            PeerTlsListener::new(tcp, files).context("create cell-dispatch mTLS listener")?;
        let app = cell_dispatch_app(cell_id, authorizer, executor);
        Ok(Self {
            listener,
            app,
            addr: bound_addr,
        })
    }

    async fn serve(self) -> anyhow::Result<()> {
        tracing::info!(addr = %self.addr, "cell-dispatch mTLS listener serving");
        axum::serve(
            self.listener,
            self.app.into_make_service_with_connect_info::<TlsPeer>(),
        )
        .await
        .context("serve cell-dispatch mTLS listener")
    }
}

/// Resolved listener bind addresses and internal TLS identity for an execution
/// cell (`:8084` health+preview, `:8087` workspace binding, `:8088` internal
/// TLS / egress).
#[derive(Debug)]
pub(crate) struct ExecutionListenerConfig {
    pub(crate) public_addr: SocketAddr,
    pub(crate) workspace_binding_addr: SocketAddr,
    pub(crate) internal_tls_addr: Option<SocketAddr>,
    pub(crate) internal_tls: Option<ServerTlsFiles>,
}

fn parse_port_env(
    public_addr: SocketAddr,
    env_name: &str,
    raw: Option<&str>,
    default_port: u16,
) -> anyhow::Result<SocketAddr> {
    let port = match raw.map(str::trim).filter(|v| !v.is_empty()) {
        Some(value) => value
            .parse::<u16>()
            .with_context(|| format!("invalid {env_name} '{value}'"))?,
        None => default_port,
    };
    anyhow::ensure!(port != 0, "{env_name} must be non-zero");
    Ok(SocketAddr::new(public_addr.ip(), port))
}

pub(crate) fn parse_execution_listener_config(
    getenv: impl Fn(&str) -> Option<String>,
) -> anyhow::Result<ExecutionListenerConfig> {
    let public_addr = match getenv("BIND_ADDR")
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => raw
            .parse::<SocketAddr>()
            .with_context(|| format!("invalid BIND_ADDR '{raw}'"))?,
        None => {
            let port = match getenv("ORCHESTRATION_PORT")
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(raw) => raw
                    .parse::<u16>()
                    .with_context(|| format!("invalid ORCHESTRATION_PORT '{raw}'"))?,
                None => 8084,
            };
            SocketAddr::from(([0, 0, 0, 0], port))
        }
    };

    let workspace_binding_addr = parse_port_env(
        public_addr,
        workspace_binding::ORCHESTRATION_WORKSPACE_BINDING_PORT_ENV,
        getenv(workspace_binding::ORCHESTRATION_WORKSPACE_BINDING_PORT_ENV).as_deref(),
        codewire_daemon_proto::WORKSPACE_BINDING_PORT,
    )?;

    let cert = getenv(ORCHESTRATION_INTERNAL_TLS_CERT_FILE_ENV)
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let key = getenv(ORCHESTRATION_INTERNAL_TLS_KEY_FILE_ENV)
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let internal_tls = match (cert, key) {
        (None, None) => None,
        (Some(cert_file), Some(key_file)) => Some(
            ServerTlsFiles::new(cert_file.into(), key_file.into())
                .context("execution-cell internal TLS cert/key paths")?,
        ),
        _ => anyhow::bail!(
            "{ORCHESTRATION_INTERNAL_TLS_CERT_FILE_ENV} and \
             {ORCHESTRATION_INTERNAL_TLS_KEY_FILE_ENV} must be set together"
        ),
    };

    let in_cluster = getenv("KUBERNETES_SERVICE_HOST")
        .as_deref()
        .is_some_and(|h| !h.trim().is_empty());
    if in_cluster && internal_tls.is_none() {
        anyhow::bail!(
            "execution cell in cluster requires {ORCHESTRATION_INTERNAL_TLS_CERT_FILE_ENV} \
             and {ORCHESTRATION_INTERNAL_TLS_KEY_FILE_ENV}"
        );
    }

    let internal_tls_addr = internal_tls
        .as_ref()
        .map(|_| {
            parse_port_env(
                public_addr,
                ORCHESTRATION_INTERNAL_TLS_PORT_ENV,
                getenv(ORCHESTRATION_INTERNAL_TLS_PORT_ENV).as_deref(),
                codewire_daemon_proto::ORCHESTRATION_INTERNAL_TLS_PORT,
            )
        })
        .transpose()?;

    Ok(ExecutionListenerConfig {
        public_addr,
        workspace_binding_addr,
        internal_tls_addr,
        internal_tls,
    })
}

fn execution_relay_allocator(
    getenv: impl Fn(&str) -> Option<String>,
) -> anyhow::Result<HttpRelayAllocator> {
    let file = |name: &str| {
        getenv(name)
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
    };
    let allocator = HttpRelayAllocator::new();
    match (
        file(UDP_RELAY_ALLOCATOR_ROOTS_FILE_ENV),
        file(UDP_RELAY_ALLOCATOR_CLIENT_CERT_FILE_ENV),
        file(UDP_RELAY_ALLOCATOR_CLIENT_KEY_FILE_ENV),
    ) {
        (None, None, None) => Ok(allocator),
        (Some(roots), Some(cert_chain), Some(key)) => {
            anyhow::ensure!(
                roots.is_absolute()
                    && cert_chain.is_absolute()
                    && key.is_absolute()
                    && cert_chain != key,
                "the UDP relay allocator TLS files must be distinct absolute paths"
            );
            Ok(allocator.with_tls(RelayAllocatorTls {
                roots,
                cert_chain,
                key,
            }))
        }
        _ => anyhow::bail!(
            "{UDP_RELAY_ALLOCATOR_ROOTS_FILE_ENV}, {UDP_RELAY_ALLOCATOR_CLIENT_CERT_FILE_ENV} and \
             {UDP_RELAY_ALLOCATOR_CLIENT_KEY_FILE_ENV} must be set together"
        ),
    }
}

fn parse_execution_loops() -> Vec<String> {
    match std::env::var("WORKER_LOOPS") {
        Ok(raw) => raw
            .split(',')
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect(),
        Err(_) => codewire_orchestration_core::cell_control::EXECUTION_CELL_ALLOWED_LOOPS
            .iter()
            .map(|s| (*s).to_owned())
            .collect(),
    }
}

fn build_execution_public_app(
    pool_db: PgPool,
    ctx: &worker::WorkerContext,
    temporal_trigger: Option<Arc<TemporalTrigger>>,
    drain: &Drain,
    session_secret: String,
    frontend_url: String,
    network_policy_flags: crate::api::network_policies::NetworkPolicyFlags,
) -> anyhow::Result<axum::Router> {
    let health_app = AppBuilder::new("codewire-orchestration-cell")
        .with_health_and_db_probe(pool_db.clone(), || async { true })
        .into_router();
    if ctx.preview_base_domain.trim().is_empty() {
        return Ok(health_app);
    }
    let preview_state = crate::api::ApiState {
        credit_enforcement: Default::default(),
        idle_stop: Default::default(),
        pool: pool_db.clone(),
        preview_base_domain: ctx.preview_base_domain.clone(),
        regions: crate::api::regions::RegionRegistry::default_single(&ctx.preview_base_domain),
        local_cell_id: ctx.cell_id.clone(),
        cell_dispatcher: None,
        frontend_url,
        http_client: crate::api::preview::http_client()?,
        preview_upstream: crate::api::preview::PreviewUpstream::new(
            pool_db.clone(),
            ctx.runtime.clone(),
            session_secret.clone(),
            Default::default(),
        ),
        temporal_trigger,
        secrets: ctx.secrets.clone(),
        auth: codewire_server_core::auth::AuthState { pool: pool_db },
        kube: ctx.kube.clone(),
        runtime: ctx.runtime.clone(),
        environment_daemon_endpoints: Default::default(),
        session_secret,
        terminal_ticket_replays: Arc::default(),
        org_slugs: Arc::new(crate::api::preview::OrgSlugCache::new(Duration::from_secs(
            5,
        ))),
        sandbox_cfg: ctx.sandbox_cfg.clone(),
        confidential_storage_flags: crate::confidential_storage::FeatureFlags { enabled: false },
        network_policy_flags,
        environment_logs: crate::api::log_notifications::EnvironmentLogNotifications::new(1),
        live: crate::api::live::LiveNotifications::new(
            crate::api::live::MAX_WATCHES_PER_ACCOUNT,
            crate::api::live::MAX_WATCHES_PER_PROCESS,
        ),
        host_tunnels: crate::api::host_tunnels::HostTunnels::new(),
        local_mesh_peers: Arc::new(crate::api::mesh_peer::LocalMeshPeerHub::new()),
        drain: drain.clone(),
        cw_runtime_staging: crate::api::cw_runtime::staging::Staging::from_env()?,
        revocation: codewire_server_core::revocation::Fence::new(),
        inline_worker: None,
        lease_owner: crate::lease_owner::LeaseOwner::none(),
        agent_mesh_enabled: false,
        mesh_network_admission: None,
        artifact_store: None,
        artifact_completion_limiter: Arc::new(
            super::artifacts::ArtifactCompletionMemoryLimiter::default(),
        ),
        org_otel_test_rate_limiter: Arc::new(super::org_otel::OrgOtelTestRateLimiter::default()),
        storage_replica_sync_configured: ctx.storage_replica_sync.is_some(),
    };
    Ok(crate::api::preview::mount_outside(
        health_app,
        preview_state,
    ))
}

struct ExecutionWorkspaceBindingInputs<'a> {
    ctx: &'a worker::WorkerContext,
    binding_store: Arc<PgBindingStore>,
    binding_notifications: Arc<BindingNotifications>,
    host_key_notifications: Arc<HostKeyNotifications>,
    interception_notifications: Arc<InterceptionNotifications>,
    egress_settings: egress::settings::EgressSettings,
    session_secret: &'a str,
    frontend_url: &'a str,
}

fn build_execution_workspace_binding_app(
    inputs: ExecutionWorkspaceBindingInputs<'_>,
) -> anyhow::Result<axum::Router> {
    let ExecutionWorkspaceBindingInputs {
        ctx,
        binding_store,
        binding_notifications,
        host_key_notifications,
        interception_notifications,
        egress_settings,
        session_secret,
        frontend_url,
    } = inputs;
    let disco_admission = Arc::new(HttpDiscoKeyAdmission::new(
        std::env::var(PEER_RELAY_ADMISSION_URL_ENV).ok().as_deref(),
    )?);
    let state = Arc::new(
        WorkspaceBindingState::new(
            ctx.runtime.clone(),
            binding_store,
            binding_notifications,
            &ctx.sandbox_cfg.sandbox_namespace,
            session_secret,
        )
        .with_access(
            AccessSettings {
                coordinator_url: workspace_binding::public_coordinator_url(
                    &ctx.sandbox_cfg.api_base_url,
                ),
                mesh_url: ctx.sandbox_cfg.mesh_public_url.clone(),
            },
            Arc::new(execution_relay_allocator(|name| std::env::var(name).ok())?),
        )
        .with_disco_admission(disco_admission)
        .with_host_key_notifications(host_key_notifications)
        .with_interception_notifications(interception_notifications)
        .with_egress(egress_settings)
        .with_reserved_hosts(ctx.secrets.reserved_hosts().clone())
        .with_server_url(frontend_url)
        .with_sandbox_api_auth(codewire_server_core::sandbox_api_token::enabled_from_env()),
    );
    Ok(workspace_binding::app(
        workspace_binding::workspace_binding_router(state),
    ))
}

/// Standalone execution-cell entrypoint (`CODEWIRE_CELL_ROLE=execution`).
///
/// Guarantees **zero** SQL access to EU `codewire-db`:
/// - Connects only to local `cell-pool-db` (`CELL_POOL_DATABASE_URL`)
/// - Runs cell-local leader election against `cell-pool-db` with a cell-scoped
///   advisory lock ID
/// - Connects to local Temporal (`TEMPORAL_HOST_PORT`) and registers only
///   cell-local workflows
/// - Talks to EU exclusively via mTLS `ConnectCellControlClient`
/// - Serves `/healthz` / `/readyz` + preview (`:8084`), workspace binding
///   (`:8087`), internal TLS / egress (`:8088`), and inbound mTLS EU -> US
///   dispatch listener
pub async fn serve_execution_cell(cell_config: CellConfig) -> anyhow::Result<()> {
    anyhow::ensure!(
        cell_config.role == CellRole::Execution,
        "serve_execution_cell requires CODEWIRE_CELL_ROLE=execution"
    );
    let listeners = parse_execution_listener_config(|name| std::env::var(name).ok())?;
    if let Some(files) = &listeners.internal_tls {
        files
            .validate()
            .await
            .context("validate execution-cell internal TLS listener identity")?;
    }
    let pool_db_url = cell_config
        .cell_pool_database_url
        .as_deref()
        .context("CELL_POOL_DATABASE_URL is required in execution-cell mode")?
        .to_owned();
    let cc_cfg = cell_config
        .cell_control_client
        .as_ref()
        .context("CellControlService mTLS client config is required in execution-cell mode")?;

    tracing::info!(
        cell_id = %cell_config.cell_id,
        role = cell_config.role.as_str(),
        bind_addr = %listeners.public_addr,
        workspace_binding_addr = %listeners.workspace_binding_addr,
        internal_tls_addr = ?listeners.internal_tls_addr,
        "starting codewire-orchestration in execution-cell mode (zero EU SQL)"
    );

    codewire_orchestration_core::sandbox::runtime_images::init().map_err(anyhow::Error::msg)?;
    ensure_cell_pool_schema(&pool_db_url)
        .await
        .context("initialize local cell-pool-db schema")?;
    let pool_db = codewire_server_core::db::connect_published(&pool_db_url, "cell-pool").await?;

    let cell_control: Arc<dyn CellControlClient> = Arc::new(
        ConnectCellControlClient::from_mtls_files(
            &cc_cfg.origin,
            &cc_cfg.ca_roots,
            &cc_cfg.client_cert,
            &cc_cfg.client_key,
            cc_cfg.timeout,
        )
        .context("initialize EU CellControlService mTLS client")?,
    );

    let temporal_settings = if worker::jobs::temporal_disabled() {
        tracing::info!(
            "execution cell: Temporal disabled (CODEWIRE_TEMPORAL_DISABLED=1); running on NVMe Postgres orchestration_jobs + reconciler"
        );
        None
    } else {
        let host_port = std::env::var("TEMPORAL_HOST_PORT")
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .context("execution-cell mode requires local TEMPORAL_HOST_PORT unless CODEWIRE_TEMPORAL_DISABLED=1")?;
        let namespace =
            std::env::var("TEMPORAL_NAMESPACE").unwrap_or_else(|_| "default".to_owned());
        let task_queue =
            std::env::var("TEMPORAL_TASK_QUEUE").unwrap_or_else(|_| DEFAULT_TASK_QUEUE.to_owned());
        Some((host_port, namespace, task_queue))
    };
    let temporal_trigger = match temporal_settings.as_ref() {
        Some((host_port, namespace, task_queue)) => Some(Arc::new(
            TemporalTrigger::connect(host_port, namespace, task_queue)
                .await
                .context("connect local cell Temporal trigger")?,
        )),
        None => None,
    };

    let preferred_api_servers =
        codewire_server_core::kube_api_dial::PreferredApiServers::from_env()?;
    let kube = match codewire_server_core::span_free::kube_client_default_preferring(
        preferred_api_servers,
    )
    .await
    {
        Ok(client) => Some(client),
        Err(error) => {
            tracing::warn!(%error, "execution cell: kube client unavailable");
            None
        }
    };
    let mut sandbox_cfg = worker::create::SandboxWorkerCfg::from_env_for_cluster(kube.is_some());
    let egress_settings =
        egress::startup::configure(&mut sandbox_cfg, kube.as_ref(), &pool_db).await?;
    let network_policy_flags = crate::api::network_policies::NetworkPolicyFlags::from_env()?
        .with_hosted_egress(egress_settings.enabled);
    let secrets = Arc::new(worker::secrets::SecretStore::from_env_with_kube(
        pool_db.clone(),
        kube.clone(),
    )?);
    let binding_notifications = Arc::new(BindingNotifications::default());
    let host_key_notifications = Arc::new(HostKeyNotifications::default());
    let interception_notifications = Arc::new(InterceptionNotifications::default());

    let interception_cas = egress::build_interception_cas(
        sandbox_cfg
            .credential_runtime
            .as_ref()
            .map(|runtime| runtime.broker_https_origin())
            .as_deref(),
    )?;
    let ram_blob_store =
        codewire_orchestration_core::ram_blob::RamBlobRuntimeStore::from_env(kube.clone())?;
    let ctx = Arc::new(worker::WorkerContext {
        pool: pool_db.clone(),
        pool_db: pool_db.clone(),
        cell_id: cell_config.cell_id.clone(),
        cell_role: CellRole::Execution,
        cell_control: Some(cell_control),
        cell_dispatcher: None,
        cloudflare: worker::cloudflare::CloudflareClient::from_env(),
        preview_base_domain: std::env::var("PREVIEW_BASE_DOMAIN").unwrap_or_default(),
        kube: kube.clone(),
        runtime: build_runtime_driver_from_env_with_kube(
            kube.clone()
                .map(|k| KubernetesDriver::shared(k, (&sandbox_cfg).into())),
            kube,
            Some((&sandbox_cfg).into()),
        )?,
        secrets,
        sandbox_cfg,
        confidential_storage: None,
        temporal_trigger: temporal_trigger.clone(),
        credit_enforcement: Default::default(),
        idle_stop: worker::idle_stop::IdleStop::from_env()?,
        unverified_signup_purge: Default::default(),
        front_doors: None,
        interception_cas: interception_cas.clone(),
        binding_notifications: Some(binding_notifications.clone()),
        host_key_notifications: Some(host_key_notifications.clone()),
        synthetic_user_ids: Arc::default(),
        storage_replica_sync: worker::migrate::HttpStorageReplicaSyncClient::from_env()?,
        ram_blob_store,
    });
    let policies_reapplied = worker::egress_reapply::start(&ctx);

    let drain = Drain::default();
    {
        let drain = drain.clone();
        tokio::spawn(async move {
            codewire_server_core::shutdown_signal().await;
            tracing::info!(
                window = ?DRAIN_WINDOW,
                "execution cell draining: releasing cell leadership and local Temporal tasks"
            );
            drain.begin(DRAIN_WINDOW);
        });
    }

    let requested_loops = parse_execution_loops();
    let leader_handle = worker::loops::start_loops_for_cell(
        ctx.clone(),
        pool_db_url.clone(),
        cell_config.advisory_lock_id(),
        CellRole::Execution,
        &requested_loops,
        drain.begun(),
    )
    .map(|started| started.leader_handle);

    let temporal_handle = temporal_settings.map(|(host_port, namespace, task_queue)| {
        spawn_temporal_worker_for_role(
            ctx.clone(),
            host_port,
            namespace,
            task_queue,
            CellRole::Execution,
            drain.begun(),
        )
    });
    let jobs_worker_owner = format!(
        "cell-{}-jobs-{}",
        cell_config.cell_id.as_str(),
        uuid::Uuid::new_v4().simple()
    );
    let jobs_worker_handle = worker::jobs::runner::spawn_orchestration_job_worker(
        ctx.clone(),
        jobs_worker_owner,
        drain.begun(),
    );

    let session_secret = std::env::var("SESSION_SECRET").unwrap_or_default();
    let frontend_url =
        std::env::var("FRONTEND_URL").unwrap_or_else(|_| "https://codewire.sh".to_owned());
    let public_listener = TcpListener::bind(listeners.public_addr)
        .await
        .with_context(|| {
            format!(
                "bind execution-cell public listener on {}",
                listeners.public_addr
            )
        })?;
    let public_app = build_execution_public_app(
        pool_db.clone(),
        &ctx,
        temporal_trigger.clone(),
        &drain,
        session_secret.clone(),
        frontend_url.clone(),
        network_policy_flags,
    )?;

    let binding_store = Arc::new(PgBindingStore::connect_lazy(&pool_db_url)?);
    let workspace_binding_listener = TcpListener::bind(listeners.workspace_binding_addr)
        .await
        .with_context(|| {
            format!(
                "bind execution-cell workspace-binding listener on {}",
                listeners.workspace_binding_addr
            )
        })?;
    let workspace_binding_app =
        build_execution_workspace_binding_app(ExecutionWorkspaceBindingInputs {
            ctx: &ctx,
            binding_store: binding_store.clone(),
            binding_notifications,
            host_key_notifications,
            interception_notifications: interception_notifications.clone(),
            egress_settings,
            session_secret: &session_secret,
            frontend_url: &frontend_url,
        })?;
    let workspace_binding_tls = listeners.internal_tls.clone().map(WorkspaceBindingTls);

    let internal_tls_server = match (listeners.internal_tls_addr, listeners.internal_tls) {
        (Some(addr), Some(files)) => {
            let tcp = TcpListener::bind(addr)
                .await
                .with_context(|| format!("bind execution-cell internal TLS listener on {addr}"))?;
            let internal_app = egress::mount(
                AppBuilder::new("codewire-orchestration-cell-internal"),
                egress::EgressMountContext {
                    broker_enabled: ctx.sandbox_cfg.hosted_egress.broker.is_some(),
                    runtime: ctx.runtime.clone(),
                    pool: pool_db,
                    pod_namespace: &ctx.sandbox_cfg.pod_namespace,
                    sandbox_namespace: &ctx.sandbox_cfg.sandbox_namespace,
                    network_policies: network_policy_flags.enabled,
                    credential_broker: ctx
                        .sandbox_cfg
                        .credential_runtime
                        .as_ref()
                        .map(|runtime| runtime.broker_https_origin()),
                    draining: drain.begun(),
                    kube: ctx.kube.clone(),
                    bindings: Some(binding_store),
                    interception_cas,
                },
                &pool_db_url,
                egress_settings,
                ctx.front_doors.clone(),
                policies_reapplied,
                Some(interception_notifications),
            )?;
            Some((
                TlsListener::new(tcp, files).context("execution-cell internal TLS listener")?,
                internal_app,
            ))
        }
        _ => None,
    };

    let dispatch_executor: Arc<dyn codewire_orchestration_core::cell_control::CellCommandExecutor> =
        match temporal_trigger {
            Some(trigger) => trigger,
            None => Arc::new(worker::jobs::dispatch::NativeJobCommandExecutor::new(
                ctx.pool.clone(),
            )),
        };
    let dispatch_listener = match cell_config.cell_dispatch_server.as_ref() {
        Some(cfg) => Some(
            BoundCellDispatchListener::bind(
                listeners.public_addr,
                cell_config.cell_id.clone(),
                cfg,
                dispatch_executor,
            )
            .await?,
        ),
        None => None,
    };

    let served = tokio::try_join!(
        codewire_server_core::serve_with_listener(public_app, public_listener),
        async {
            match workspace_binding_tls {
                Some(tls) => {
                    codewire_server_core::bounded_http1::serve_bounded_http1_upgraded(
                        workspace_binding_app,
                        workspace_binding_listener,
                        workspace_binding::LISTENER_LIMITS,
                        tls,
                    )
                    .await
                }
                None => Ok(()),
            }
        },
        async {
            let Some((listener, app)) = internal_tls_server else {
                return Ok(());
            };
            codewire_server_core::serve_with_axum_listener(app, listener).await
        },
        async {
            let Some(listener) = dispatch_listener else {
                return Ok(());
            };
            listener.serve().await
        },
    );

    drain.begin(DRAIN_WINDOW);
    worker::loops::drain_background_workers(
        temporal_handle,
        leader_handle,
        worker::loops::BACKGROUND_SHUTDOWN_GRACE,
    )
    .await;
    if tokio::time::timeout(worker::loops::BACKGROUND_SHUTDOWN_GRACE, jobs_worker_handle)
        .await
        .is_err()
    {
        tracing::warn!(
            "execution cell: orchestration_jobs worker did not finish within shutdown grace"
        );
    }
    served?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use async_trait::async_trait;
    use codewire_orchestration_core::cell_control::{CellControlError, CellDispatcher, CellId};
    use sqlx::PgPool;

    #[derive(Default)]
    struct StubDispatcher {
        dispatched: Mutex<Vec<(String, String, String)>>,
    }

    #[async_trait]
    impl CellDispatcher for StubDispatcher {
        async fn dispatch_environment_command(
            &self,
            target_cell: &CellId,
            environment_id: &str,
            action: &str,
        ) -> Result<(), CellControlError> {
            self.dispatched.lock().expect("lock").push((
                target_cell.as_str().to_owned(),
                environment_id.to_owned(),
                action.to_owned(),
            ));
            Ok(())
        }
    }

    #[tokio::test]
    async fn trigger_environment_for_cell_routes_remote_cell_and_fails_closed_without_dispatcher() {
        let pool = PgPool::connect_lazy("postgres://synthetic@127.0.0.1:1/none").unwrap();
        let mut state = crate::api::test_state::offline(pool).await;

        // Without a configured dispatcher, remote-cell dispatch fails closed
        // instead of falling back to EU local Temporal.
        let err = crate::api::environments::trigger_environment_for_cell(
            &state, "env-us-1", "us-1", "create",
        )
        .await
        .expect_err("remote cell without dispatcher must fail closed");
        assert!(
            err.to_string()
                .contains("no remote cell dispatcher is configured"),
            "unexpected error: {err}"
        );

        // With a configured dispatcher, remote-cell commands go strictly to the dispatcher.
        let stub = Arc::new(StubDispatcher::default());
        state.cell_dispatcher = Some(stub.clone());
        crate::api::environments::trigger_environment_for_cell(
            &state, "env-us-1", "us-1", "create",
        )
        .await
        .expect("remote cell dispatch succeeds");
        crate::api::environments::trigger_environment_for_cell(&state, "env-us-1", "us-1", "stop")
            .await
            .expect("remote cell stop dispatch succeeds");

        let recorded = stub.dispatched.lock().expect("lock").clone();
        assert_eq!(
            recorded,
            vec![
                (
                    "us-1".to_owned(),
                    "env-us-1".to_owned(),
                    "create".to_owned()
                ),
                ("us-1".to_owned(), "env-us-1".to_owned(), "stop".to_owned()),
            ]
        );
    }

    #[test]
    fn parse_execution_listener_config_defaults_and_in_cluster_tls_requirement() {
        let lookup = |entries: &[(&str, &str)]| {
            let map: std::collections::BTreeMap<String, String> = entries
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect();
            move |key: &str| map.get(key).cloned()
        };

        let cfg = super::parse_execution_listener_config(lookup(&[
            ("ORCHESTRATION_INTERNAL_TLS_CERT_FILE", "/run/tls/tls.crt"),
            ("ORCHESTRATION_INTERNAL_TLS_KEY_FILE", "/run/tls/tls.key"),
            ("KUBERNETES_SERVICE_HOST", "10.96.0.1"),
        ]))
        .expect("valid in-cluster execution listener config");
        assert_eq!(cfg.public_addr.port(), 8084);
        assert_eq!(cfg.workspace_binding_addr.port(), 8087);
        assert_eq!(cfg.internal_tls_addr.map(|a| a.port()), Some(8088));
        assert!(cfg.internal_tls.is_some());

        let custom = super::parse_execution_listener_config(lookup(&[
            ("ORCHESTRATION_PORT", "18084"),
            ("ORCHESTRATION_WORKSPACE_BINDING_PORT", "18087"),
            ("ORCHESTRATION_INTERNAL_TLS_PORT", "18088"),
            ("ORCHESTRATION_INTERNAL_TLS_CERT_FILE", "/run/tls/tls.crt"),
            ("ORCHESTRATION_INTERNAL_TLS_KEY_FILE", "/run/tls/tls.key"),
        ]))
        .expect("custom execution listener ports");
        assert_eq!(custom.public_addr.port(), 18084);
        assert_eq!(custom.workspace_binding_addr.port(), 18087);
        assert_eq!(custom.internal_tls_addr.map(|a| a.port()), Some(18088));

        let err = super::parse_execution_listener_config(lookup(&[(
            "KUBERNETES_SERVICE_HOST",
            "10.96.0.1",
        )]))
        .expect_err("in-cluster execution cell without internal TLS must fail closed");
        assert!(
            err.to_string()
                .contains("ORCHESTRATION_INTERNAL_TLS_CERT_FILE"),
            "unexpected error: {err}"
        );

        let half = super::parse_execution_listener_config(lookup(&[(
            "ORCHESTRATION_INTERNAL_TLS_CERT_FILE",
            "/run/tls/tls.crt",
        )]))
        .expect_err("cert without key must fail closed");
        assert!(
            half.to_string().contains("must be set together"),
            "unexpected error: {half}"
        );
    }
}
