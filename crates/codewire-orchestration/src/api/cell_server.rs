//! Execution-cell runtime entrypoint and mTLS cell listeners (#7669).
//!
//! Keeps `main.rs` within size limits while cleanly separating:
//! - Primary-mode EU `CellControlService` mTLS listener (`serve_primary_cell_control`)
//! - Primary-mode EU -> US `CellDispatcher` builder (`build_primary_cell_dispatcher`)
//! - Execution-cell standalone startup (`serve_execution_cell`) with zero SQL
//!   connection to EU `codewire-db`, local `cell-pool-db` schema & leader
//!   election, local Temporal worker/client, and inbound mTLS dispatch listener.

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::Context;
use codewire_orchestration_core::cell_control::{
    CellConfig, CellControlClient, CellControlServerConfig, CellDispatchServerConfig,
    CellDispatcher, CellId, CellIdentityAuthorizer, CellRole, ConnectCellControlClient,
    MtlsCellDispatcher, PgCellControlStore, cell_control_app, cell_dispatch_app,
};
use codewire_orchestration_core::drain::{DRAIN_WINDOW, Drain};
use codewire_orchestration_core::runtime::kubernetes::KubernetesDriver;
use codewire_orchestration_core::runtime::routing::build_runtime_driver_from_env;
use codewire_orchestration_core::sandbox::direct_pool::cell_pool_db::ensure_cell_pool_schema;
use codewire_orchestration_worker::temporal::{
    DEFAULT_TASK_QUEUE, TemporalTrigger, spawn_temporal_worker_for_role,
};
use codewire_orchestration_worker::worker;
use codewire_server_core::AppBuilder;
use codewire_tls::{PeerTlsListener, ServerTlsFiles, TlsPeer};
use sqlx::PgPool;
use tokio::net::TcpListener;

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

fn parse_execution_bind_addr() -> anyhow::Result<SocketAddr> {
    let raw = std::env::var("BIND_ADDR")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "0.0.0.0:8084".to_owned());
    raw.parse::<SocketAddr>()
        .with_context(|| format!("invalid BIND_ADDR '{raw}'"))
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

/// Standalone execution-cell entrypoint (`CODEWIRE_CELL_ROLE=execution`).
///
/// Guarantees **zero** SQL access to EU `codewire-db`:
/// - Connects only to local `cell-pool-db` (`CELL_POOL_DATABASE_URL`)
/// - Runs cell-local leader election against `cell-pool-db` with a cell-scoped
///   advisory lock ID
/// - Connects to local Temporal (`TEMPORAL_HOST_PORT`) and registers only
///   cell-local workflows
/// - Talks to EU exclusively via mTLS `ConnectCellControlClient`
/// - Serves `/healthz` / `/readyz` and inbound mTLS EU -> US dispatch listener
pub async fn serve_execution_cell(cell_config: CellConfig) -> anyhow::Result<()> {
    anyhow::ensure!(
        cell_config.role == CellRole::Execution,
        "serve_execution_cell requires CODEWIRE_CELL_ROLE=execution"
    );
    let bind_addr = parse_execution_bind_addr()?;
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
        bind_addr = %bind_addr,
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

    let temporal_host_port = std::env::var("TEMPORAL_HOST_PORT")
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
        .context("execution-cell mode requires local TEMPORAL_HOST_PORT")?;
    let temporal_namespace =
        std::env::var("TEMPORAL_NAMESPACE").unwrap_or_else(|_| "default".to_owned());
    let temporal_task_queue =
        std::env::var("TEMPORAL_TASK_QUEUE").unwrap_or_else(|_| DEFAULT_TASK_QUEUE.to_owned());
    let temporal_trigger = Arc::new(
        TemporalTrigger::connect(
            &temporal_host_port,
            &temporal_namespace,
            &temporal_task_queue,
        )
        .await
        .context("connect local cell Temporal trigger")?,
    );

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
    let sandbox_cfg = worker::create::SandboxWorkerCfg::from_env_for_cluster(kube.is_some());
    let secrets = Arc::new(worker::secrets::SecretStore::from_env_with_kube(
        pool_db.clone(),
        kube.clone(),
    )?);

    let ram_blob_store =
        codewire_orchestration_core::ram_blob::RamBlobRuntimeStore::from_env(kube.clone())?;
    let ctx = Arc::new(worker::WorkerContext {
        pool: pool_db.clone(),
        pool_db: pool_db.clone(),
        cell_id: cell_config.cell_id.clone(),
        cell_role: CellRole::Execution,
        cell_control: Some(cell_control),
        cloudflare: worker::cloudflare::CloudflareClient::from_env(),
        preview_base_domain: std::env::var("PREVIEW_BASE_DOMAIN").unwrap_or_default(),
        kube: kube.clone(),
        runtime: build_runtime_driver_from_env(
            kube.map(|k| KubernetesDriver::shared(k, (&sandbox_cfg).into())),
        )?,
        secrets,
        sandbox_cfg,
        confidential_storage: None,
        temporal_trigger: temporal_trigger.clone(),
        credit_enforcement: Default::default(),
        idle_stop: worker::idle_stop::IdleStop::from_env()?,
        unverified_signup_purge: Default::default(),
        front_doors: None,
        binding_notifications: None,
        host_key_notifications: None,
        synthetic_user_ids: Arc::default(),
        storage_replica_sync: worker::migrate::HttpStorageReplicaSyncClient::from_env()?,
        ram_blob_store,
    });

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
        pool_db_url,
        cell_config.advisory_lock_id(),
        CellRole::Execution,
        &requested_loops,
        drain.begun(),
    )
    .map(|started| started.leader_handle);

    let temporal_handle = spawn_temporal_worker_for_role(
        ctx,
        temporal_host_port,
        temporal_namespace,
        temporal_task_queue,
        CellRole::Execution,
        drain.begun(),
    );

    let public_listener = TcpListener::bind(bind_addr)
        .await
        .with_context(|| format!("bind execution-cell health listener on {bind_addr}"))?;
    let health_app = AppBuilder::new("codewire-orchestration-cell")
        .with_health_and_db_probe(pool_db, || async { true })
        .into_router();

    let dispatch_listener = match cell_config.cell_dispatch_server.as_ref() {
        Some(cfg) => Some(
            BoundCellDispatchListener::bind(
                bind_addr,
                cell_config.cell_id.clone(),
                cfg,
                temporal_trigger,
            )
            .await?,
        ),
        None => None,
    };

    let served = tokio::try_join!(
        codewire_server_core::serve_with_listener(health_app, public_listener),
        async {
            let Some(listener) = dispatch_listener else {
                return Ok(());
            };
            listener.serve().await
        },
    );

    drain.begin(DRAIN_WINDOW);
    worker::loops::drain_background_workers(
        Some(temporal_handle),
        leader_handle,
        worker::loops::BACKGROUND_SHUTDOWN_GRACE,
    )
    .await;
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
}
