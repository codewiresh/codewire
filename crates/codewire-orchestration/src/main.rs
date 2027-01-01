//! `codewire-orchestration` — entry point.
//!
//! Serves health/readiness plus two execution planes that share the
//! same handlers:
//!
//! - the Temporal worker (`TEMPORAL_HOST_PORT`) — the only trigger
//!   path after the D3 NATS retirement (owner decision 2026-06-12)
//! - leader-gated background loops (`WORKER_LOOPS`): the env reconciler,
//!   sandbox-liveness, and billing-session controller, whose enqueues
//!   SignalWithStart workflows; the warm-pool reconciler, inert until
//!   `SANDBOX_WARM_POOL_SHAPES` names a shape; the credential relay, inert
//!   without the platform credential runtime; the abandoned-leases sweep,
//!   which settles runtime requests whose owner died (#4518); the audit log's
//!   upkeep (#6189); plus the per-replica
//!   `image-cache` reconciler for the runtime-node image cache DaemonSet
//!
//! NATS is gone: there is no consumer plane and no `TENANT_LOCKS`
//! distributed lock — one workflow per environment id serializes
//! commands structurally.

use codewire_orchestration::egress;
use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::Context;
use codewire_orchestration::api::network_policies::NetworkPolicyFlags;
use codewire_orchestration::confidential_storage::{ConfidentialStorageManager, FeatureFlags};
use codewire_orchestration::connect::live::MountLive as _;
use codewire_orchestration::drain::{DRAIN_WINDOW, Drain};
use codewire_orchestration::identity::config::{IDENTITY_PORT, ORCHESTRATION_IDENTITY_PORT_ENV};
use codewire_orchestration::identity::{IdentityConfig, IdentitySettings};
use codewire_orchestration::runtime::kubernetes::KubernetesDriver;
use codewire_orchestration::runtime::routing::build_runtime_driver_from_env_with_kube;
use codewire_orchestration::worker::{self, cloudflare::CloudflareClient};
use codewire_server_core::{AppBuilder, ServiceConfig};
use codewire_tls::{ServerTlsFiles, TlsListener};
use tokio::net::TcpListener;

const DEFAULT_WORKER_LOOPS: &[&str] = &[
    "env-reconciler",
    "sandbox-liveness",
    "billing-session",
    "image-cache",
    "warm-pool",
    "credential-relay",
    "abandoned-leases",
    "audit-log",
    "automations",
];
const CONNECT_SYNTHETIC_USER_IDS_ENV: &str = "CONNECT_SYNTHETIC_USER_IDS";

const PUBLIC_CONNECT_METHODS: [&str; 1] = ["/codewire.v1.OrganizationService/GetInvitationByToken"];
// The internal Connect app (Mesh authorization) is served only behind TLS.
const ORCHESTRATION_INTERNAL_TLS_PORT_ENV: &str = "ORCHESTRATION_INTERNAL_TLS_PORT";
const DEFAULT_ORCHESTRATION_INTERNAL_TLS_PORT: u16 =
    codewire_daemon_proto::ORCHESTRATION_INTERNAL_TLS_PORT;
const ORCHESTRATION_INTERNAL_TLS_CERT_FILE_ENV: &str = "ORCHESTRATION_INTERNAL_TLS_CERT_FILE";
const ORCHESTRATION_INTERNAL_TLS_KEY_FILE_ENV: &str = "ORCHESTRATION_INTERNAL_TLS_KEY_FILE";
const ORCHESTRATION_WORKSPACE_BINDING_PORT_ENV: &str =
    codewire_orchestration::workspace_binding::ORCHESTRATION_WORKSPACE_BINDING_PORT_ENV;

/// Public origin of the coordinator a workspace daemon joins its tailnet
/// through. Defaults to the public API origin, whose ingress routes
/// `CoordinatorService` to the coordinator.
// Orchestration's client certificate for the UDP relay allocator and the
// public roots that verify the relay (#4011): all three, or none.
const UDP_RELAY_ALLOCATOR_ROOTS_FILE_ENV: &str = "CODEWIRE_UDP_RELAY_ALLOCATOR_ROOTS_FILE";
const UDP_RELAY_ALLOCATOR_CLIENT_CERT_FILE_ENV: &str =
    "CODEWIRE_UDP_RELAY_ALLOCATOR_CLIENT_CERT_FILE";
const UDP_RELAY_ALLOCATOR_CLIENT_KEY_FILE_ENV: &str =
    "CODEWIRE_UDP_RELAY_ALLOCATOR_CLIENT_KEY_FILE";
/// The coordinator's closed 8097 origin, where every relay allocation's disco
/// keys are checked (#5962). Without it no relay is allocated.
const PEER_RELAY_ADMISSION_URL_ENV: &str = "CODEWIRE_PEER_RELAY_ADMISSION_URL";

/// The relay allocator client. With none of the TLS files named it allocates
/// nothing; with some but not all it refuses to start, so a half-configured
/// Pod never looks configured.
fn relay_allocator(
    getenv: impl Fn(&str) -> Option<String>,
) -> anyhow::Result<codewire_orchestration::workspace_binding::HttpRelayAllocator> {
    use codewire_orchestration::workspace_binding::{HttpRelayAllocator, RelayAllocatorTls};
    let file = |name: &str| {
        getenv(name)
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
            .map(std::path::PathBuf::from)
    };
    let allocator = HttpRelayAllocator::new();
    match (
        file(UDP_RELAY_ALLOCATOR_ROOTS_FILE_ENV),
        file(UDP_RELAY_ALLOCATOR_CLIENT_CERT_FILE_ENV),
        file(UDP_RELAY_ALLOCATOR_CLIENT_KEY_FILE_ENV),
    ) {
        (None, None, None) => Ok(allocator),
        (Some(roots), Some(cert_chain), Some(key)) => {
            // Paths the TLS client would refuse on every allocation.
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

/// The coordinator's lookup of a relay allocation's disco keys (#5962). With
/// no URL every allocation is refused; a malformed URL refuses to start.
fn disco_admission()
-> anyhow::Result<Arc<codewire_orchestration::workspace_binding::HttpDiscoKeyAdmission>> {
    Ok(Arc::new(
        codewire_orchestration::workspace_binding::HttpDiscoKeyAdmission::new(
            std::env::var(PEER_RELAY_ADMISSION_URL_ENV).ok().as_deref(),
        )?,
    ))
}

fn env_list(name: &str) -> Vec<String> {
    env_list_from(std::env::var(name).ok().as_deref())
}

fn env_list_from(value: Option<&str>) -> Vec<String> {
    value
        .map(parse_env_list)
        .unwrap_or_else(|| DEFAULT_WORKER_LOOPS.iter().map(|s| s.to_string()).collect())
}

fn parse_env_list(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn parse_synthetic_user_ids(value: Option<&str>) -> anyhow::Result<BTreeSet<String>> {
    let Some(value) = value else {
        return Ok(BTreeSet::new());
    };
    if value.is_empty() {
        return Ok(BTreeSet::new());
    }

    let mut user_ids = BTreeSet::new();
    for (index, user_id) in value.split(',').enumerate() {
        if user_id.is_empty() || user_id.trim() != user_id || user_id.chars().any(char::is_control)
        {
            anyhow::bail!(
                "{CONNECT_SYNTHETIC_USER_IDS_ENV} entry {} must be a nonempty exact user ID",
                index + 1
            );
        }
        if !user_ids.insert(user_id.to_owned()) {
            anyhow::bail!(
                "{CONNECT_SYNTHETIC_USER_IDS_ENV} entry {} duplicates an earlier user ID",
                index + 1
            );
        }
    }
    Ok(user_ids)
}

fn internal_tls_bind_addr(
    public_bind_addr: SocketAddr,
    configured_port: Option<&str>,
) -> anyhow::Result<SocketAddr> {
    listener_bind_addr(
        public_bind_addr,
        ORCHESTRATION_INTERNAL_TLS_PORT_ENV,
        configured_port,
        DEFAULT_ORCHESTRATION_INTERNAL_TLS_PORT,
    )
}

/// The mounted identity of the internal TLS listener: both files or neither.
/// Neither serves no internal API at all.
fn internal_tls_files(
    cert_file: Option<&str>,
    key_file: Option<&str>,
) -> anyhow::Result<Option<ServerTlsFiles>> {
    fn present(value: Option<&str>) -> Option<&str> {
        value.map(str::trim).filter(|value| !value.is_empty())
    }
    match (present(cert_file), present(key_file)) {
        (None, None) => Ok(None),
        (Some(cert_file), Some(key_file)) => Ok(Some(
            ServerTlsFiles::new(cert_file.into(), key_file.into()).with_context(|| {
                format!(
                    "{ORCHESTRATION_INTERNAL_TLS_CERT_FILE_ENV} and \
                     {ORCHESTRATION_INTERNAL_TLS_KEY_FILE_ENV} must be distinct absolute files"
                )
            })?,
        )),
        _ => anyhow::bail!(
            "{ORCHESTRATION_INTERNAL_TLS_CERT_FILE_ENV} and \
             {ORCHESTRATION_INTERNAL_TLS_KEY_FILE_ENV} must be set together"
        ),
    }
}

/// Inside a cluster, Mesh reaches the internal API, so it is served there,
/// and only over TLS. A process outside a cluster (the checked-in
/// `scripts/dev/dev-stack.sh` and integration verification, which blanks
/// `KUBERNETES_SERVICE_HOST`) has no Mesh to serve and runs without it; there
/// is no plaintext form.
fn internal_tls_required(in_cluster: bool, tls_configured: bool) -> anyhow::Result<()> {
    anyhow::ensure!(
        !in_cluster || tls_configured,
        "inside a cluster the internal API is served only over TLS: set \
         {ORCHESTRATION_INTERNAL_TLS_CERT_FILE_ENV} and {ORCHESTRATION_INTERNAL_TLS_KEY_FILE_ENV}"
    );
    Ok(())
}

/// Fail closed unless the public roots workspaces mount exist in the sandbox
/// namespace and verify the mounted leaf for the names their clients use. A
/// daemon rendered against missing or mismatched roots would otherwise retry
/// its binding forever.
async fn verify_internal_tls_roots(
    kube: Option<&kube::Client>,
    files: &ServerTlsFiles,
    sandbox_namespace: &str,
    roots_configmap: &str,
    server_namespace: &str,
) -> anyhow::Result<()> {
    let kube = kube.context(
        "the internal TLS listener needs the Kubernetes API to check its published roots",
    )?;
    anyhow::ensure!(
        !server_namespace.trim().is_empty(),
        "the internal TLS listener needs POD_NAMESPACE for its DNS name"
    );
    let configmaps: kube::Api<k8s_openapi::api::core::v1::ConfigMap> =
        kube::Api::namespaced(kube.clone(), sandbox_namespace);
    let roots = configmaps
        .get_opt(roots_configmap)
        .await
        .with_context(|| format!("read ConfigMap {sandbox_namespace}/{roots_configmap}"))?
        .with_context(|| {
            format!(
                "internal TLS roots ConfigMap {sandbox_namespace}/{roots_configmap} does not exist"
            )
        })?
        .data
        .and_then(|mut data| data.remove("ca.crt"))
        .with_context(|| {
            format!(
                "internal TLS roots ConfigMap {sandbox_namespace}/{roots_configmap} has no ca.crt"
            )
        })?;
    // Mesh verifies the internal API's name; workspace daemons verify the
    // binding listener's name with the same roots.
    for host in [
        codewire_orchestration::sandbox::template::orchestration_internal_tls_host(
            server_namespace,
        ),
        codewire_orchestration::worker::create::workspace_binding_tls_host(server_namespace),
    ] {
        files
            .verify_against_roots(roots.as_bytes(), &host)
            .await
            .with_context(|| {
                format!(
                    "the internal TLS leaf is not trusted for {host} by ConfigMap \
                     {sandbox_namespace}/{roots_configmap}"
                )
            })?;
    }
    Ok(())
}

/// The binding listener's public roots that confidential workspaces measure
/// (Program #2238 B2c): the issuing CA that cert-manager publishes as
/// `ca.crt` beside the mounted internal leaf. It comes from orchestration's
/// own Secret, never the tenant-namespace ConfigMap, and must verify that
/// leaf for the binding listener's name. Best effort: without it no
/// confidential workspace renders, and nothing else depends on it. A CA
/// change applies to confidential renders after the next restart.
async fn confidential_binding_roots(
    files: Option<&ServerTlsFiles>,
    cert_file: Option<&str>,
    server_namespace: &str,
) -> String {
    let (Some(files), Some(cert_file)) = (files, cert_file) else {
        return String::new();
    };
    let Some(ca_file) = std::path::Path::new(cert_file.trim())
        .parent()
        .map(|directory| directory.join("ca.crt"))
    else {
        return String::new();
    };
    let pem = match tokio::fs::read(&ca_file).await {
        Ok(pem)
            if pem.len() <= codewire_daemon_proto::WORKSPACE_MEASURED_BINDING_ROOTS_MAX_BYTES =>
        {
            pem
        }
        Ok(_) => {
            tracing::error!(
                "internal TLS issuing CA is too large to measure; confidential workspaces are unavailable"
            );
            return String::new();
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            tracing::info!(
                "no internal TLS issuing CA beside the leaf; confidential workspaces are unavailable"
            );
            return String::new();
        }
        Err(error) => {
            tracing::error!(error = %error, "read internal TLS issuing CA; confidential workspaces are unavailable");
            return String::new();
        }
    };
    let host = codewire_orchestration::worker::create::workspace_binding_tls_host(server_namespace);
    if let Err(error) = files.verify_against_roots(&pem, &host).await {
        tracing::error!(error = %error, "the internal TLS issuing CA does not verify the binding listener; confidential workspaces are unavailable");
        return String::new();
    }
    match String::from_utf8(pem) {
        Ok(pem) => pem,
        Err(_) => {
            tracing::error!(
                "internal TLS issuing CA is not text; confidential workspaces are unavailable"
            );
            String::new()
        }
    }
}

fn workspace_binding_bind_addr(
    public_bind_addr: SocketAddr,
    configured_port: Option<&str>,
) -> anyhow::Result<SocketAddr> {
    listener_bind_addr(
        public_bind_addr,
        ORCHESTRATION_WORKSPACE_BINDING_PORT_ENV,
        configured_port,
        codewire_daemon_proto::WORKSPACE_BINDING_PORT,
    )
}

fn listener_bind_addr(
    public_bind_addr: SocketAddr,
    variable: &str,
    configured_port: Option<&str>,
    default_port: u16,
) -> anyhow::Result<SocketAddr> {
    let port = match configured_port
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        Some(value) => value
            .parse::<u16>()
            .with_context(|| format!("{variable}={value:?} must be a TCP port"))?,
        None => default_port,
    };
    Ok(SocketAddr::new(public_bind_addr.ip(), port))
}

/// The sandbox identity issuer's settings and listener address; `None` unless
/// identity is enabled. Fail closed: an invalid configuration never starts.
fn identity_issuer(
    public_bind_addr: SocketAddr,
) -> anyhow::Result<Option<(Box<IdentitySettings>, SocketAddr)>> {
    let IdentityConfig::Enabled(settings) = IdentityConfig::from_env()? else {
        return Ok(None);
    };
    let addr = listener_bind_addr(
        public_bind_addr,
        ORCHESTRATION_IDENTITY_PORT_ENV,
        std::env::var(ORCHESTRATION_IDENTITY_PORT_ENV)
            .ok()
            .as_deref(),
        IDENTITY_PORT,
    )?;
    Ok(Some((settings, addr)))
}

struct Listeners {
    public: TcpListener,
    /// The TLS internal listener; `None` when no internal API is served.
    internal: Option<TcpListener>,
    workspace_binding: TcpListener,
    /// The sandbox identity listener; `None` unless identity is enabled.
    identity: Option<TcpListener>,
}

/// Bind every orchestration listener before any one serves. If a later port
/// cannot bind, the earlier listeners are dropped while this error unwinds, so
/// startup cannot leave a partial process running.
async fn bind_listeners(
    public_bind_addr: SocketAddr,
    internal_bind_addr: Option<SocketAddr>,
    workspace_binding_bind_addr: SocketAddr,
    identity_bind_addr: Option<SocketAddr>,
) -> anyhow::Result<Listeners> {
    let public = TcpListener::bind(public_bind_addr)
        .await
        .with_context(|| format!("bind public orchestration listener {public_bind_addr}"))?;
    let internal = match internal_bind_addr {
        Some(addr) => Some(
            TcpListener::bind(addr)
                .await
                .with_context(|| format!("bind internal TLS orchestration listener {addr}"))?,
        ),
        None => None,
    };
    let workspace_binding = TcpListener::bind(workspace_binding_bind_addr)
        .await
        .with_context(|| {
            format!("bind workspace-binding orchestration listener {workspace_binding_bind_addr}")
        })?;
    let identity = match identity_bind_addr {
        Some(addr) => Some(
            TcpListener::bind(addr)
                .await
                .with_context(|| format!("bind sandbox identity listener {addr}"))?,
        ),
        None => None,
    };
    tracing::info!(
        %public_bind_addr,
        ?internal_bind_addr,
        %workspace_binding_bind_addr,
        ?identity_bind_addr,
        "orchestration listeners bound"
    );
    Ok(Listeners {
        public,
        internal,
        workspace_binding,
        identity,
    })
}

/// The deployment names the workspace image repositories it accepts; there are
/// no defaults (docs/CONFIGURATION.md). The Kubernetes daemon image is
/// required only when a Kubernetes cluster is attached.
fn init_runtime_images() -> anyhow::Result<()> {
    codewire_orchestration::sandbox::runtime_images::init().map_err(anyhow::Error::msg)?;
    Ok(())
}

fn require_daemon_image() -> anyhow::Result<()> {
    use codewire_orchestration::sandbox::runtime_images;
    if std::env::var(runtime_images::DAEMON_IMAGE_ENV).is_ok_and(|image| !image.trim().is_empty()) {
        Ok(())
    } else {
        anyhow::bail!(runtime_images::missing(runtime_images::DAEMON_IMAGE_ENV))
    }
}

/// The migrated schema, the pool, and this process's lease owner, which
/// exists before anything here can admit a runtime lease (#4523).
async fn database(
    database_url: &str,
) -> anyhow::Result<(
    sqlx::PgPool,
    codewire_orchestration::lease_owner::LeaseOwner,
)> {
    codewire_server_core::migrate::ensure_schema_logged(database_url).await?;
    let pool = codewire_server_core::db::connect_published(database_url, "main").await?;
    let lease_owner = codewire_orchestration::lease_owner::spawn(database_url.to_owned());
    Ok((pool, lease_owner))
}

/// Where the Temporal worker and the trigger client connect when Temporal is
/// enabled. Unless `CODEWIRE_TEMPORAL_DISABLED=1` is set explicitly, a missing
/// `TEMPORAL_HOST_PORT` is fatal so a deployment cannot silently lose Temporal
/// orchestration without opting into native `orchestration_jobs`-only mode.
#[derive(Debug, PartialEq, Eq)]
struct TemporalSettings {
    host_port: String,
    namespace: String,
    task_queue: String,
}

impl TemporalSettings {
    fn from_env() -> anyhow::Result<Option<Self>> {
        Self::from_values(
            codewire_orchestration::worker::jobs::temporal_disabled(),
            std::env::var("TEMPORAL_HOST_PORT").ok(),
            std::env::var("TEMPORAL_NAMESPACE").ok(),
            std::env::var("TEMPORAL_TASK_QUEUE").ok(),
        )
    }

    fn from_values(
        disabled: bool,
        host_port: Option<String>,
        namespace: Option<String>,
        task_queue: Option<String>,
    ) -> anyhow::Result<Option<Self>> {
        if disabled {
            return Ok(None);
        }
        let host_port = host_port
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "codewire-orchestration requires TEMPORAL_HOST_PORT unless CODEWIRE_TEMPORAL_DISABLED=1"
                )
            })?;
        let namespace = namespace
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "default".into());
        let task_queue = task_queue
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| codewire_orchestration::temporal::DEFAULT_TASK_QUEUE.into());
        Ok(Some(Self {
            host_port,
            namespace,
            task_queue,
        }))
    }

    /// Connect the Temporal trigger client. Connection failure is fatal when
    /// Temporal is enabled.
    async fn connect_trigger(
        &self,
    ) -> anyhow::Result<Arc<codewire_orchestration::temporal::TemporalTrigger>> {
        Ok(Arc::new(
            codewire_orchestration::temporal::TemporalTrigger::connect(
                &self.host_port,
                &self.namespace,
                &self.task_queue,
            )
            .await?,
        ))
    }
}

/// Sandbox identity's groups, audiences and stop switches for the public app
/// (#4663). Registration refuses audiences under the deployment's dashboard,
/// preview and issuer hosts.
fn sandbox_identity_router(
    api_state: &codewire_orchestration::api::ApiState,
    identity: Option<&(Box<IdentitySettings>, SocketAddr)>,
    minting: Option<Arc<codewire_orchestration::identity::mint::IdentityMinting>>,
) -> connectrpc::Router {
    let denylist = codewire_orchestration::identity::audience::AudienceDenylist::for_deployment(
        &api_state.frontend_url,
        &api_state.preview_base_domain,
        identity.map(|(settings, _)| settings.issuer_base.as_str()),
    );
    codewire_orchestration::connect::sandbox_identity::router(
        api_state.pool.clone(),
        denylist,
        minting,
    )
}

/// Organization Tailscale / Headscale connections and per-Sandbox attachment
/// state (#5741). Shares the deployment audience denylist and OIDC issuer
/// metadata with Sandbox Identity.
fn tailscale_connections_router(
    api_state: &codewire_orchestration::api::ApiState,
    identity: Option<&(Box<IdentitySettings>, SocketAddr)>,
    identity_enabled: bool,
) -> connectrpc::Router {
    let denylist = codewire_orchestration::identity::audience::AudienceDenylist::for_deployment(
        &api_state.frontend_url,
        &api_state.preview_base_domain,
        identity.map(|(settings, _)| settings.issuer_base.as_str()),
    );
    let trust_domain = codewire_orchestration::identity::token::TrustDomain::from_public_origin(
        &api_state.frontend_url,
    )
    .ok()
    .map(|domain| domain.as_str().to_owned());
    let oidc_info = codewire_orchestration::api::tailscale_connections::TailscaleOidcInfo {
        issuer_base: identity.map(|(settings, _)| settings.issuer_base.as_str().to_owned()),
        trust_domain,
        enabled: identity_enabled,
    };
    codewire_orchestration::connect::tailscale_connections::router(
        api_state.clone(),
        denylist,
        oidc_info,
    )
}

/// The routes of what a Sandbox may reach and do, and what it did: platform
/// network policies (#4000), behind their deployment switch, access
/// profiles, and the Sandbox audit log's read (#6189).
fn with_policy_routes(
    app: AppBuilder,
    pool: &sqlx::PgPool,
    network_policy_flags: NetworkPolicyFlags,
    connect_auth: &codewire_server_core::connect::ConnectAuthLayer,
) -> AppBuilder {
    app.with_unary_connect_routes_auth(
        codewire_orchestration::connect::network_policies::router(
            pool.clone(),
            network_policy_flags,
        ),
        connect_auth.clone(),
    )
    .with_unary_connect_routes_auth(
        codewire_orchestration::connect::access_profiles::router(pool.clone()),
        connect_auth.clone(),
    )
    .with_unary_connect_routes_auth(
        codewire_orchestration::connect::audit::router(pool.clone()),
        connect_auth.clone(),
    )
}

/// The issuer's discovery router and the binding listener's minting, both
/// `None` unless identity is enabled.
fn identity_serving(
    identity: Option<&(Box<IdentitySettings>, SocketAddr)>,
    kube: Option<kube::Client>,
    database_url: &str,
) -> anyhow::Result<(
    Option<axum::Router>,
    Option<Arc<codewire_orchestration::identity::mint::IdentityMinting>>,
)> {
    let Some((settings, _)) = identity else {
        return Ok((None, None));
    };
    let discovery =
        codewire_orchestration::identity::discovery_router(settings, kube.clone(), database_url)?;
    let minting = codewire_orchestration::identity::minting(settings, kube, database_url)?;
    Ok((Some(discovery), Some(Arc::new(minting))))
}

/// Stack size for `tokio-rt-worker` threads. Async handlers are boxed to stay
/// well inside Tokio's 2 MiB default, and 8 MiB (matching Linux's default main
/// thread stack; virtual address space only committed as pages are touched)
/// provides headroom for deeply nested Connect/Axum/SQLx/kube call stacks.
const ORCHESTRATION_WORKER_STACK_BYTES: usize = 8 * 1024 * 1024;

fn build_orchestration_runtime() -> anyhow::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_stack_size(ORCHESTRATION_WORKER_STACK_BYTES)
        .build()
        .context("build orchestration Tokio runtime")
}

fn main() -> anyhow::Result<()> {
    let runtime = build_orchestration_runtime()?;
    runtime.block_on(async {
        if codewire_orchestration::identity::rotate_requested(std::env::args().skip(1))? {
            return codewire_orchestration::identity::rotate_command().await;
        }
        serve_orchestration().await
    })
}

async fn serve_orchestration() -> anyhow::Result<()> {
    let cell_config = codewire_orchestration::cell_control::CellConfig::from_env()
        .context("parse cell orchestration configuration")?;
    if cell_config.role.is_execution() {
        return codewire_orchestration::api::cell_server::serve_execution_cell(cell_config).await;
    }
    let cfg = ServiceConfig::from_env("orchestration")?;
    let tracing_guard = codewire_server_core::obs::init_with_traces(&cfg)?;
    // The abuse alerts must see the first refusal after a restart (#3297),
    // for every limit orchestration takes.
    {
        use codewire_server_core::rate_limit::{
            INVITATION_LOOKUP, ORG_CREATE, SANDBOX_CREATE, SANDBOX_CREATE_HOURLY, SANDBOX_START,
            SNAPSHOT_CREATE, expose_limits, expose_valkey_limits,
        };
        expose_limits(&[
            &SANDBOX_CREATE,
            &SANDBOX_CREATE_HOURLY,
            &SANDBOX_START,
            &SNAPSHOT_CREATE,
            &ORG_CREATE,
            &INVITATION_LOOKUP,
        ]);
        expose_valkey_limits(&[&SANDBOX_CREATE, &SANDBOX_CREATE_HOURLY, &SANDBOX_START]);
    }
    init_runtime_images()?;
    // Before anything serves: a server that cannot stage a cw runtime upload
    // in its own private directory never starts, and never stages anywhere
    // else (docs/dev/CW-RUNTIME-JOURNAL.md, "Where an upload is staged").
    let cw_runtime_staging = codewire_orchestration::api::cw_runtime::staging::Staging::from_env()?;
    let workspace_binding_bind_addr = workspace_binding_bind_addr(
        cfg.bind_addr,
        std::env::var(ORCHESTRATION_WORKSPACE_BINDING_PORT_ENV)
            .ok()
            .as_deref(),
    )?;
    let internal_tls = internal_tls_files(
        std::env::var(ORCHESTRATION_INTERNAL_TLS_CERT_FILE_ENV)
            .ok()
            .as_deref(),
        std::env::var(ORCHESTRATION_INTERNAL_TLS_KEY_FILE_ENV)
            .ok()
            .as_deref(),
    )?;
    internal_tls_required(
        std::env::var("KUBERNETES_SERVICE_HOST").is_ok_and(|host| !host.trim().is_empty()),
        internal_tls.is_some(),
    )?;
    if let Some(files) = &internal_tls {
        // Fail closed: a configured identity that cannot serve never starts.
        // Each handshake then reloads the mounted files, so rotation needs no
        // restart.
        files
            .validate()
            .await
            .context("validate the internal TLS listener identity")?;
    }
    let internal_bind_addr = internal_tls
        .as_ref()
        .map(|_| {
            internal_tls_bind_addr(
                cfg.bind_addr,
                std::env::var(ORCHESTRATION_INTERNAL_TLS_PORT_ENV)
                    .ok()
                    .as_deref(),
            )
        })
        .transpose()?;
    let identity = identity_issuer(cfg.bind_addr)?;
    let listeners = bind_listeners(
        cfg.bind_addr,
        internal_bind_addr,
        workspace_binding_bind_addr,
        identity.as_ref().map(|(_, addr)| *addr),
    )
    .await?;

    let (pool, lease_owner) = database(&cfg.database_url).await?;
    codewire_orchestration::resize_metrics::start_active_refresh(pool.clone());
    codewire_orchestration::terminal_session_metrics::init();
    let confidential_storage_flags = FeatureFlags::from_env()?;
    let network_policy_flags = NetworkPolicyFlags::from_env()?;

    let loops = env_list("WORKER_LOOPS");

    let temporal = TemporalSettings::from_env()?;
    let temporal_trigger = match temporal.as_ref() {
        Some(settings) => Some(settings.connect_trigger().await?),
        None => {
            tracing::info!(
                "Temporal disabled (CODEWIRE_TEMPORAL_DISABLED=1); running on NVMe Postgres orchestration_jobs + reconciler"
            );
            None
        }
    };

    // Ambient kube client (in-cluster or KUBECONFIG). Unavailable
    // mirrors the Go worker with a nil sandbox backend: setup health
    // checks pass and workspace execs fail warn-only.
    // Span-free connections (#3581): a request that opens a connection
    // must not keep its span open for the connection's life. New
    // connections prefer the near API servers when configured (#2238); an
    // invalid list stops startup rather than silently dropping the client.
    let preferred_api_servers =
        codewire_server_core::kube_api_dial::PreferredApiServers::from_env()?;
    let kube = match codewire_server_core::span_free::kube_client_default_preferring(
        preferred_api_servers,
    )
    .await
    {
        Ok(c) => Some(c),
        Err(e) => {
            tracing::warn!(error = %e, "kube client unavailable; workspace exec disabled");
            None
        }
    };
    let (identity_app, identity_minting) =
        identity_serving(identity.as_ref(), kube.clone(), &cfg.database_url)?;
    let confidential_storage = ConfidentialStorageManager::from_env(
        pool.clone(),
        confidential_storage_flags,
        kube.clone(),
    )?
    .map(Arc::new);

    if kube.is_some() {
        require_daemon_image()?;
    }
    let mut sandbox_cfg = worker::create::SandboxWorkerCfg::from_env_for_cluster(kube.is_some());
    // Hosted egress and the standard runtime, read once here (#4000, #6070, #5602).
    let egress_settings =
        egress::startup::configure(&mut sandbox_cfg, kube.as_ref(), &pool).await?;
    let network_policy_flags = network_policy_flags.with_hosted_egress(egress_settings.enabled);
    if kube.is_some()
        && let Err(error) = sandbox_cfg.require_workspace_binding_config()
    {
        panic!("{error}");
    }
    // The cluster's Sandbox network and admission policies select the Sandbox
    // namespace by its labels. Refuse to start against one without them, so
    // no Sandbox or pool member is ever placed outside those policies.
    if let Some(kube) = kube.as_ref() {
        codewire_orchestration::sandbox::client::SandboxClient::new(
            kube.clone(),
            &sandbox_cfg.sandbox_namespace,
        )
        .ensure_namespace()
        .await
        .context("check the Sandbox namespace")?;
    }
    if let Some(files) = &internal_tls {
        verify_internal_tls_roots(
            kube.as_ref(),
            files,
            &sandbox_cfg.sandbox_namespace,
            codewire_orchestration::sandbox::template::ORCHESTRATION_INTERNAL_ROOTS_CONFIGMAP,
            &sandbox_cfg.pod_namespace,
        )
        .await?;
    }
    sandbox_cfg.confidential_binding_roots_pem = confidential_binding_roots(
        internal_tls.as_ref(),
        std::env::var(ORCHESTRATION_INTERNAL_TLS_CERT_FILE_ENV)
            .ok()
            .as_deref(),
        &sandbox_cfg.pod_namespace,
    )
    .await;
    let synced_zones = codewire_orchestration::runtime_transport::sync_catalog_json(
        &pool,
        &sandbox_cfg.runtime_transport_zones_json,
    )
    .await?;
    if !synced_zones.is_empty() {
        tracing::info!(
            count = synced_zones.len(),
            "runtime transport-zone catalog synced"
        );
    }

    #[cfg(any(test, feature = "kind-e2e"))]
    let secrets = Arc::new(
        worker::secrets::SecretStore::from_env_with_kube_and_kind_provider(
            pool.clone(),
            kube.clone(),
            Some(Arc::new(
                codewire_protected_store::secret_envelope::TestKekProvider,
            )),
        )?,
    );
    #[cfg(not(any(test, feature = "kind-e2e")))]
    let secrets = Arc::new(worker::secrets::SecretStore::from_env_with_kube(
        pool.clone(),
        kube.clone(),
    )?);
    let credit_enforcement =
        codewire_server_core::credit_enforcement::CreditEnforcement::from_env()?;
    let idle_stop = worker::idle_stop::IdleStop::from_env()?;
    // Read once: the relay and EgressService share one front-door registry
    // whenever broker-mode Sandboxes are served (#4001, #4002).
    let front_doors = sandbox_cfg
        .hosted_egress
        .broker
        .is_some()
        .then(Arc::<codewire_orchestration::front_door::FrontDoorEpochs>::default);
    // One process-wide hub each: a binding this process records wakes its own
    // parked `BindWorkspace` at once, a host key it records wakes its own
    // access probe, and an interception decision it stores wakes any
    // concurrent `EgressService.Admit`; the LISTEN loop carries all three from
    // other replicas (#6790).
    let workspace_binding_notifications =
        Arc::new(codewire_orchestration::workspace_binding::BindingNotifications::default());
    let host_key_notifications =
        Arc::new(codewire_orchestration::workspace_binding::HostKeyNotifications::default());
    let interception_notifications =
        Arc::new(codewire_orchestration::workspace_binding::InterceptionNotifications::default());
    codewire_orchestration::workspace_binding::spawn_workspace_binding_notification_listeners(
        pool.clone(),
        workspace_binding_notifications.clone(),
        host_key_notifications.clone(),
        interception_notifications.clone(),
    );
    let synthetic_user_ids = Arc::new(parse_synthetic_user_ids(
        std::env::var(CONNECT_SYNTHETIC_USER_IDS_ENV)
            .ok()
            .as_deref(),
    )?);
    let interception_cas = egress::build_interception_cas(
        sandbox_cfg
            .credential_runtime
            .as_ref()
            .map(|runtime| runtime.broker_https_origin())
            .as_deref(),
    )?;
    let cell_dispatcher =
        codewire_orchestration::api::cell_server::build_primary_cell_dispatcher(&cell_config)?;
    let ctx = Arc::new(worker::WorkerContext {
        pool: pool.clone(),
        pool_db: pool.clone(),
        cell_id: cell_config.cell_id.clone(),
        cell_role: cell_config.role,
        cell_control: None,
        cell_dispatcher: cell_dispatcher.clone(),
        cloudflare: CloudflareClient::from_env(),
        preview_base_domain: std::env::var("PREVIEW_BASE_DOMAIN").unwrap_or_default(),
        kube: kube.clone(),
        runtime: build_runtime_driver_from_env_with_kube(
            kube.clone()
                .map(|kube| KubernetesDriver::shared(kube, (&sandbox_cfg).into())),
            kube.clone(),
            Some((&sandbox_cfg).into()),
        )?,
        secrets: secrets.clone(),
        sandbox_cfg,
        confidential_storage: confidential_storage.clone(),
        temporal_trigger: temporal_trigger.clone(),
        credit_enforcement,
        idle_stop,
        unverified_signup_purge: worker::unverified_purge::UnverifiedSignupPurge::from_env()?,
        front_doors: front_doors.clone(),
        interception_cas: interception_cas.clone(),
        binding_notifications: Some(workspace_binding_notifications.clone()),
        host_key_notifications: Some(host_key_notifications.clone()),
        synthetic_user_ids: Arc::clone(&synthetic_user_ids),
        storage_replica_sync: worker::migrate::HttpStorageReplicaSyncClient::from_env()?,
        ram_blob_store: codewire_orchestration_core::ram_blob::RamBlobRuntimeStore::from_env(
            kube.clone(),
        )?,
    });
    // Before its egress service decides any lockdown, this process applies
    // every bound broker Sandbox's policy again as it now renders it, so a
    // release that changed the rendering refuses no running Sandbox (#6070).
    let policies_reapplied = worker::egress_reapply::start(&ctx);

    // #4426: SIGTERM, which a rollout sends only after the preStop delay has
    // taken this replica out of the gateway, begins the drain. The listeners
    // finish their open streams, ending those whose clients re-attach at once
    // and the rest at the drain's deadline; meanwhile this replica gives up
    // leadership and takes no new Temporal tasks, so the next revision runs
    // them at once.
    let drain = Drain::default();
    {
        let drain = drain.clone();
        tokio::spawn(async move {
            codewire_server_core::shutdown_signal().await;
            tracing::info!(window = ?DRAIN_WINDOW, "draining: releasing leadership, Temporal tasks and re-attachable streams");
            drain.begin(DRAIN_WINDOW);
        });
    }

    // Leader-gated background loops: the orchestration replicas elect a
    // leader to run the default Rust-owned loops. WORKER_LOOPS remains an
    // explicit override for focused local diagnostics.
    let (leadership, leader_handle) = if !loops.is_empty() {
        match worker::loops::start_loops(
            ctx.clone(),
            cfg.database_url.clone(),
            &loops,
            drain.begun(),
        ) {
            Some(started) => (Some(started.leadership), Some(started.leader_handle)),
            None => (None, None),
        }
    } else {
        (None, None)
    };
    // Leader-gated R2 orphan-blob GC: only the elected leader sweeps expired or
    // deleting RAM blobs so concurrent replicas never race R2 deletes or DB
    // rows, and draining waits for any active pass via `LeaderPass`.
    if let (Some(store), Some(leadership)) = (ctx.ram_blob_store.clone(), leadership.clone()) {
        let pool = ctx.pool.clone();
        let drain_token = drain.begun();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(300));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = drain_token.cancelled() => break,
                    _ = interval.tick() => {
                        let Some(_pass) = leadership.pass() else {
                            continue;
                        };
                        match store.sweep_orphans(&pool, 50).await {
                            Ok(summary) if summary.inspected > 0 => {
                                tracing::info!(
                                    inspected = summary.inspected,
                                    deleted = summary.deleted,
                                    failed = summary.failed,
                                    "ram_blob orphan-blob GC sweep completed"
                                );
                            }
                            Ok(_) => {}
                            Err(error) => {
                                tracing::warn!(%error, "ram_blob orphan-blob GC sweep failed");
                            }
                        }
                    }
                }
            }
        });
    }
    // Temporal worker (#36): runs legacy workflows when Temporal is enabled.
    let temporal_handle = temporal.map(|settings| {
        codewire_orchestration::temporal::spawn_temporal_worker(
            ctx.clone(),
            settings.host_port,
            settings.namespace,
            settings.task_queue,
            drain.begun(),
        )
    });
    // Durable NVMe Postgres orchestration_jobs worker (D3B, #8840): claims
    // jobs via FOR UPDATE SKIP LOCKED + pg_notify and drains cleanly on SIGTERM.
    let jobs_worker_owner = match lease_owner.key() {
        Some(key) => format!("orchestration-jobs-incarnation-{key}"),
        None => format!("orchestration-jobs-{}", uuid::Uuid::new_v4().simple()),
    };
    let jobs_worker_handle = worker::jobs::runner::spawn_orchestration_job_worker(
        ctx.clone(),
        jobs_worker_owner,
        drain.begun(),
    );

    // Environments surface (#38): reads (slice 1) + lifecycle intents
    // (slice 2), served behind the same auth stack as billing; edge
    // stays on Go until the remaining write methods port (path-shared
    // routing).
    let auth = codewire_server_core::auth::AuthState { pool: pool.clone() };
    let environment_daemon_endpoints =
        codewire_orchestration::api::environment_daemon::EnvironmentDaemonEndpointOverrides::from_testing_config(
            codewire_server_core::connect_testing::enabled(),
            std::env::var(
                codewire_orchestration::api::environment_daemon::TEST_DAEMON_ENDPOINTS_ENV,
            )
            .ok()
            .as_deref(),
        )?;
    // One LISTEN connection serves every host session in this process.
    let host_operation_signals =
        codewire_orchestration::api::host_operation_signals::HostOperationSignals::new();
    codewire_orchestration::api::host_operation_signals::spawn_host_operation_listener(
        pool.clone(),
        host_operation_signals.clone(),
    );
    // The coordinator's wakes of suspended Sandboxes (#5529).
    codewire_orchestration::api::environment_wakes::spawn_environment_wake_listener(pool.clone());
    // One LISTEN connection serves every fenced stream in this process.
    let revocation = codewire_server_core::revocation::Fence::new();
    revocation.spawn_listener(pool.clone());
    let preview_base_domain = std::env::var("PREVIEW_BASE_DOMAIN").unwrap_or_default();
    let regions =
        codewire_orchestration::api::regions::RegionRegistry::from_env(&preview_base_domain)?;
    let cell_control_listener = match cell_config.cell_control_server.as_ref() {
        Some(cc_cfg) => Some(
            codewire_orchestration::api::cell_server::BoundCellControlListener::bind(
                cfg.bind_addr,
                cc_cfg,
                pool.clone(),
            )
            .await?,
        ),
        None => None,
    };
    let mesh_network_admission =
        codewire_orchestration::api::create::mesh_admission::MeshNetworkAdmissionClient::from_env()
            .context("configure Mesh network admission client")?;
    let artifact_store: Option<
        std::sync::Arc<dyn codewire_orchestration::api::artifacts::storage::ArtifactStore>,
    > = match codewire_orchestration::api::artifacts::storage::ArtifactS3Config::from_env()
        .context("configure Artifacts S3/R2 object store")?
    {
        Some(cfg) => Some(std::sync::Arc::new(
            codewire_orchestration::api::artifacts::storage::S3ArtifactStore::new(cfg)
                .context("init Artifacts S3/R2 object store")?,
        )),
        None => None,
    };
    // Start the async batched audit writer before serving traffic so create/delete
    // hot paths never block on synchronous `sandbox_audit_events` commits (#8613).
    let audit_batch_writer = codewire_orchestration::audit::AuditBatchWriter::start(pool.clone());
    codewire_orchestration::audit::install_global_batch_writer(Arc::clone(&audit_batch_writer));

    let api_state = codewire_orchestration::api::ApiState {
        credit_enforcement,
        idle_stop,
        pool: pool.clone(),
        preview_base_domain,
        regions,
        local_cell_id: cell_config.cell_id.clone(),
        cell_dispatcher,
        frontend_url: std::env::var("FRONTEND_URL")
            .unwrap_or_else(|_| "http://127.0.0.1:5173".into()),
        http_client: codewire_orchestration::api::preview::http_client()?,
        preview_upstream: codewire_orchestration::api::preview::PreviewUpstream::new(
            pool.clone(),
            ctx.runtime.clone(),
            cfg.session_secret.clone(),
            environment_daemon_endpoints.clone(),
        ),
        temporal_trigger,
        secrets: secrets.clone(),
        auth: auth.clone(),
        // Ambient kube client for the exec proxy; unavailable mirrors
        // Go's nil sandbox client (the route then 503s). Share the worker's
        // driver so warm-pool and node transport-zone caches are shared.
        runtime: ctx.runtime.clone(),
        kube,
        environment_daemon_endpoints,
        // Shared session secret for daemon tokens and preview authorization.
        session_secret: cfg.session_secret.clone(),
        terminal_ticket_replays: std::sync::Arc::new(
            codewire_orchestration::api::terminal::TerminalTicketReplayCache::default(),
        ),
        org_slugs: std::sync::Arc::new(codewire_orchestration::api::preview::OrgSlugCache::new(
            std::time::Duration::from_secs(5),
        )),
        sandbox_cfg: ctx.sandbox_cfg.clone(),
        confidential_storage_flags,
        network_policy_flags,
        // One LISTEN connection each serves every StreamLogs follower and
        // every live page watch in this process.
        environment_logs: codewire_orchestration::api::log_notifications::start(pool.clone()),
        live: codewire_orchestration::api::live::start(pool.clone()),
        host_tunnels: codewire_orchestration::api::host_tunnels::HostTunnels::new(),
        local_mesh_peers: std::sync::Arc::new(
            codewire_orchestration::api::mesh_peer::LocalMeshPeerHub::new(),
        ),
        drain: drain.clone(),
        lease_owner: lease_owner.clone(),
        cw_runtime_staging,
        revocation,
        inline_worker: Some(ctx.clone()),
        agent_mesh_enabled: codewire_server_core::sandbox_api_token::agent_mesh_enabled_from_env(),
        mesh_network_admission,
        artifact_store: artifact_store.clone(),
        artifact_completion_limiter: Arc::new(
            codewire_orchestration::api::artifacts::ArtifactCompletionMemoryLimiter::default(),
        ),
        org_otel_test_rate_limiter: Arc::new(
            codewire_orchestration::api::org_otel::OrgOtelTestRateLimiter::default(),
        ),
        storage_replica_sync_configured: ctx.storage_replica_sync.is_some(),
    };

    api_state
        .preview_upstream
        .spawn_target_cache_invalidation(&api_state.live);

    // Leader-gated artifacts stale-upload GC: only the elected leader sweeps
    // incomplete uploads so concurrent replicas never race R2 deletes or DB
    // state transitions, and draining waits for any active pass via `LeaderPass`.
    if let (Some(store), Some(leadership)) = (artifact_store, leadership.clone()) {
        let sweep_pool = pool.clone();
        let drain_token = drain.begun();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(600));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = drain_token.cancelled() => break,
                    _ = interval.tick() => {
                        match codewire_orchestration::api::artifacts::cleanup_stale_uploads_if_leader(
                            &sweep_pool,
                            &store,
                            &leadership,
                            3600,
                        )
                        .await
                        {
                            Ok(None) | Ok(Some(0)) => {}
                            Ok(Some(cleaned)) => {
                                tracing::info!(cleaned, "artifacts: cleaned stale incomplete uploads");
                            }
                            Err(error) => {
                                tracing::warn!(error = ?error, "artifacts: stale upload sweep failed");
                            }
                        }
                    }
                }
            }
        });
    }

    if let Some(leadership) = leadership {
        if let Some(runtime) = ctx.runtime.clone() {
            codewire_orchestration::api::org_otel::metal_telemetry_loop::spawn_metal_telemetry_loop(
                runtime,
                pool.clone(),
                secrets.clone(),
                leadership.clone(),
                drain.begun(),
            );
        }
        if loops.iter().any(|name| name == "abandoned-leases") {
            let abandoned_pool = pool.clone();
            let abandoned_leadership = leadership.clone();
            tokio::spawn(async move {
                codewire_orchestration::api::abandoned_leases::abandoned_leases_loop(
                    abandoned_pool,
                    abandoned_leadership,
                )
                .await;
            });
        }
        if loops.iter().any(|name| name == "automations") {
            let automations_state = api_state.clone();
            tokio::spawn(async move {
                codewire_orchestration::api::automations::scheduler::automations_loop(
                    automations_state,
                    leadership,
                )
                .await;
            });
        }
    }

    let sandbox_api_auth_enabled = codewire_server_core::sandbox_api_token::enabled_from_env();
    let mut connect_auth =
        codewire_server_core::connect::ConnectAuthLayer::authenticated(auth.clone())
            .allow_public(PUBLIC_CONNECT_METHODS)
            .synthetic_user_ids(synthetic_user_ids.iter().cloned());
    if sandbox_api_auth_enabled {
        connect_auth = connect_auth.with_sandbox_api_secret(&cfg.session_secret);
    }
    let mut connect_admin = codewire_server_core::connect::ConnectAuthLayer::admin(auth.clone());
    if let Some(verifier) = node_maintenance_verifier_from_env(api_state.kube.clone())? {
        connect_admin = connect_admin.allow_service_account_methods(
            codewire_orchestration::connect::admin::NODE_MAINTENANCE_METHODS
                .iter()
                .copied(),
            verifier,
        );
    }
    let feedback_address_key =
        codewire_orchestration::api::feedback::ClientAddressKey::derive(&cfg.session_secret)?;
    let mesh_authorization = codewire_server_core::connect::MeshAuthorizationLayer::new(
        auth.clone(),
        cfg.session_secret.clone(),
        codewire_orchestration::connect::mesh_authorization::MESH_AUTHORIZATION_CALLER,
        codewire_orchestration::connect::mesh_authorization::MESH_AUTHORIZATION_METHOD,
    )
    .with_revocation_fence(api_state.revocation.clone());

    // The workspace-binding listener is reachable from every tenant workload,
    // so it serves only WorkspaceBindingService under its own connection,
    // request and database limits. No health, metrics, REST or mesh
    // route shares port 8087, and this service is mounted nowhere else.
    // Its daemons get the public coordinator and relay endpoints; the relay
    // allocator and its client certificate stay here.
    // Share one bounded PgBindingStore pool across WorkspaceBindingService
    // (8087) and EgressService (8088) so each orchestration Pod holds one
    // binding pool instead of two duplicate pools.
    let binding_store = Arc::new(
        codewire_orchestration::workspace_binding::PgBindingStore::connect_lazy(&cfg.database_url)?,
    );
    let workspace_binding_state = Arc::new(
        codewire_orchestration::workspace_binding::WorkspaceBindingState::new(
            api_state.runtime.clone(),
            binding_store.clone(),
            workspace_binding_notifications,
            &api_state.sandbox_cfg.sandbox_namespace,
            &cfg.session_secret,
        )
        .with_access(
            codewire_orchestration::workspace_binding::AccessSettings {
                coordinator_url: codewire_orchestration::workspace_binding::public_coordinator_url(
                    &api_state.sandbox_cfg.api_base_url,
                ),
                mesh_url: api_state.sandbox_cfg.mesh_public_url.clone(),
            },
            Arc::new(relay_allocator(|name| std::env::var(name).ok())?),
        )
        .with_disco_admission(disco_admission()?)
        .with_host_key_notifications(host_key_notifications)
        .with_interception_notifications(interception_notifications.clone())
        .with_egress(egress_settings)
        .with_reserved_hosts(secrets.reserved_hosts().clone())
        .with_server_url(&api_state.frontend_url)
        .with_identity(identity_minting.clone())
        .with_sandbox_api_auth(sandbox_api_auth_enabled)
        .with_agent_mesh(api_state.agent_mesh_enabled)
        .with_mesh_reply_notifier(Arc::new(
            codewire_orchestration::api::mesh_peer::OrchestrationMeshReplyNotifier::new(
                api_state.clone(),
            ),
        ))
        .with_confidential_attestation(
            codewire_orchestration_core::confidential_attestation::TrusteeTokenVerifier::from_env_optional()?
                .map(Arc::new),
            {
                let mut prov =
                    codewire_orchestration_core::confidential_attestation::ConfidentialProvenanceSnapshot {
                        cw_runtime_catalog_sha256: api_state
                            .sandbox_cfg
                            .confidential_cw_runtime_catalog_sha256
                            .clone(),
                        ..Default::default()
                    };
                if let Some(std_rt) = api_state.sandbox_cfg.standard_runtime.as_ref() {
                    prov.runtime_image = Some(std_rt.runtime_image().to_owned());
                    let disk = std_rt.primary_disk();
                    prov.workspace_image = Some(disk.workspace_image().to_owned());
                    prov.workspace_disk_image = Some(disk.disk_image().to_owned());
                    prov.dm_verity_root_hash = disk.dm_verity_root_hash().map(str::to_owned);
                }
                prov
            },
        ),
    );
    // There is no plaintext form: inside a cluster it serves TLS with the
    // internal identity, and outside one no workspace exists to call it, so
    // it is not served.
    let workspace_binding_tls = internal_tls
        .clone()
        .map(codewire_orchestration::workspace_binding::WorkspaceBindingTls);
    let workspace_binding_app = codewire_orchestration::workspace_binding::app(
        codewire_orchestration::workspace_binding::workspace_binding_router(
            workspace_binding_state,
        ),
    );

    // The internal listener is intentionally a minimal cluster-local surface:
    // no health, REST, public Connect, or edge-routed routes share its TLS
    // port 8088.
    let internal_app = AppBuilder::new("codewire-orchestration-internal")
        .with_unary_connect_routes_mesh_authorization(
            codewire_orchestration::connect::mesh_authorization::router(pool.clone()),
            mesh_authorization,
        )
        // Hosted Mesh's live credential revocation relay (#3586), behind a
        // service-only credential signed with this hop's own derived key.
        .with_connect_routes_internal_service(
            codewire_orchestration::connect::mesh_revocation::router(
                pool.clone(),
                api_state.revocation.clone(),
            ),
            codewire_orchestration::connect::mesh_revocation::internal_service_layer(
                &cfg.session_secret,
            )?,
        )
        // Hosted Mesh's questions about environment members (#3350), behind
        // a service-only credential signed with this hop's own derived key.
        .with_unary_connect_routes_internal_service(
            codewire_orchestration::environment_mesh::environment_mesh_router(pool.clone()),
            codewire_orchestration::environment_mesh::internal_service_layer(&cfg.session_secret)?,
        )
        // Internal Rex gateway discovery and tsnet-proxied WebSocket routes
        // must never be exposed on the public 8084 listener.
        .with_routes(codewire_orchestration::api::rex_gateway::router(
            api_state.clone(),
        ));
    let internal_app = egress::mount(
        codewire_orchestration::audit_reports::mount(
            internal_app,
            &api_state,
            identity_minting.clone(),
        ),
        egress::EgressMountContext {
            broker_enabled: api_state.sandbox_cfg.hosted_egress.broker.is_some(),
            runtime: api_state.runtime.clone(),
            pool: api_state.pool.clone(),
            pod_namespace: &api_state.sandbox_cfg.pod_namespace,
            sandbox_namespace: &api_state.sandbox_cfg.sandbox_namespace,
            network_policies: api_state.network_policy_flags.enabled,
            credential_broker: api_state
                .sandbox_cfg
                .credential_runtime
                .as_ref()
                .map(|runtime| runtime.broker_https_origin()),
            draining: api_state.drain.begun(),
            kube: api_state.kube.clone(),
            bindings: Some(binding_store),
            interception_cas,
        },
        &cfg.database_url,
        egress_settings,
        front_doors,
        policies_reapplied.clone(),
        Some(interception_notifications),
    )?;

    // The Transit canary costs OpenBao round trips, so a background loop
    // verifies it continuously. `/readyz` waits for the initial startup
    // verification so misconfigured replicas never receive traffic, then stays
    // up across transient OpenBao blips while tenant-secret operations remain
    // fail-closed and Prometheus metrics/warnings alert immediately.
    let secret_readiness = worker::secret_readiness::SecretReadiness::spawn(
        worker::secret_readiness::SecretReadinessPolicy::default(),
        move || {
            let secrets = secrets.clone();
            async move { secrets.verify_readiness().await }
        },
    );
    let identity_enabled = identity_minting.is_some();
    let cache_index_pool =
        codewire_orchestration::api::cache::connect_cache_index_pool_from_env().await?;
    let app = AppBuilder::new("codewire-orchestration")
        .with_unary_connect_routes_auth(
            sandbox_identity_router(&api_state, identity.as_ref(), identity_minting),
            connect_auth.clone(),
        )
        .with_unary_connect_routes_auth(
            codewire_orchestration::connect::cache::router(pool.clone(), cache_index_pool),
            connect_auth.clone(),
        )
        .with_unary_connect_routes_auth(
            tailscale_connections_router(&api_state, identity.as_ref(), identity_enabled),
            connect_auth.clone(),
        )
        .with_unary_connect_routes_auth(
            codewire_orchestration::connect::mesh_rex::router(api_state.clone()),
            connect_auth.clone(),
        )
        .with_health_and_db_probe(pool.clone(), move || {
            let ready = is_orchestration_ready(
                secret_readiness.is_service_ready(),
                policies_reapplied.is_finished(),
            );
            async move { ready }
        })
        .with_unary_connect_routes_auth(
            codewire_orchestration::connect::api_keys::router(pool.clone()),
            connect_auth.clone(),
        )
        .with_unary_connect_routes_auth(
            codewire_orchestration::connect::account::router(api_state.clone()),
            connect_auth.clone(),
        )
        .with_unary_connect_routes_auth(
            codewire_orchestration::connect::admin::router(api_state.clone()),
            connect_admin,
        )
        // `cw feedback` (#4061): anyone may send it; a presented credential
        // still authenticates and is recorded.
        .with_unary_connect_routes_auth(
            codewire_orchestration::connect::feedback::router(pool.clone(), feedback_address_key),
            codewire_orchestration::connect::feedback::connect_auth_layer(auth.clone()),
        )
        .with_unary_connect_routes_auth(
            codewire_orchestration::connect::environment_setup::router(api_state.clone()),
            connect_auth.clone(),
        )
        .with_live_watch(
            codewire_orchestration::connect::live::router(api_state.clone()),
            connect_auth.clone(),
        )
        .with_unary_connect_routes_auth(
            codewire_orchestration::connect::presets::router(api_state.clone()),
            connect_auth.clone(),
        )
        .with_unary_connect_routes_auth(
            codewire_orchestration::connect::automations::router(api_state.clone()),
            connect_auth.clone(),
        )
        .with_unary_connect_routes_auth(
            codewire_orchestration::connect::assistant_channels::router(api_state.clone()),
            connect_auth.clone(),
        )
        .with_unary_connect_routes_auth(
            codewire_orchestration::connect::org_otel::router(api_state.clone()),
            connect_auth.clone(),
        )
        .with_unary_connect_routes_auth(
            codewire_orchestration::connect::secrets::router(api_state.clone()),
            connect_auth.clone(),
        )
        .with_unary_connect_routes_auth(
            codewire_orchestration::connect::snapshots::router(api_state.clone()),
            connect_auth.clone(),
        )
        .with_unary_connect_routes_auth(
            codewire_orchestration::connect::operations::router(api_state.clone()),
            connect_auth.clone(),
        )
        .with_unary_connect_routes_auth(
            codewire_orchestration::connect::volumes::router(api_state.clone()),
            connect_auth.clone(),
        )
        .with_unary_connect_routes_auth(
            codewire_orchestration::connect::environment_import::router(api_state.clone()),
            connect_auth.clone(),
        )
        .with_unary_connect_routes_auth(
            codewire_orchestration::connect::checkpoints::router(api_state.clone()),
            connect_auth.clone(),
        )
        // Hosts that provide VMs (#3609).
        .with_unary_connect_routes_auth(
            codewire_orchestration::connect::hosts::router(api_state.pool.clone()),
            connect_auth.clone(),
        );
    let app = with_policy_routes(app, &api_state.pool, network_policy_flags, &connect_auth)
        .with_unary_connect_routes_auth(
            codewire_orchestration::connect::credentials::router(api_state.pool.clone()),
            connect_auth.clone(),
        )
        .with_unary_connect_routes_auth(
            codewire_orchestration::connect::ports::router(api_state.clone()),
            connect_auth.clone(),
        )
        .with_unary_connect_routes_auth(
            codewire_orchestration::connect::organizations::router(api_state.clone()),
            connect_auth.clone(),
        )
        .with_unary_connect_routes_auth(
            codewire_orchestration::connect::environment::router(api_state.clone()),
            connect_auth.clone(),
        )
        .with_unary_connect_routes_auth(
            codewire_orchestration::connect::mesh_peer::router(api_state.clone()),
            connect_auth.clone(),
        )
        .with_connect_routes_auth(
            codewire_orchestration::connect::environment_cw_runtime::router(api_state.clone()),
            connect_auth.clone(),
        )
        .with_unary_connect_routes_auth(
            codewire_orchestration::connect::environment_agent::router(api_state.clone()),
            connect_auth.clone(),
        )
        .with_unary_connect_routes_auth(
            codewire_orchestration::connect::environment_desktop::router(api_state.clone()),
            connect_auth.clone(),
        )
        .with_unary_connect_routes_auth(
            codewire_orchestration::connect::environment_browser::router(api_state.clone()),
            connect_auth.clone(),
        )
        .with_unary_connect_routes_auth(
            codewire_orchestration::connect::browser_session::router(api_state.clone()),
            connect_auth.clone(),
        )
        .with_connect_routes_auth(
            codewire_orchestration::connect::exec::router(api_state.clone()),
            connect_auth.clone(),
        )
        .with_connect_routes_auth(
            codewire_orchestration::connect::artifacts::router(api_state.clone()),
            connect_auth.clone(),
        )
        .with_connect_routes_auth_and_protocol_policy(
            codewire_orchestration::connect::environment_session::router(api_state.clone()),
            connect_auth.clone(),
            codewire_server_core::connect::ProtocolPolicy::ConnectAndGrpc,
        )
        .with_connect_routes_auth_and_inner(
            codewire_orchestration::connect::file::router(api_state.clone()),
            connect_auth,
            codewire_orchestration::connect::file::admission,
        )
        // The host session (#3609) authenticates the host by its key inside
        // the stream, so it takes no user credential at the HTTP layer. Its
        // public CLI edge is native gRPC, like EnvironmentSessionService.
        .with_connect_routes_and_protocol_policy(
            codewire_orchestration::connect::host_agent::router(&api_state, host_operation_signals),
            codewire_server_core::connect::ProtocolPolicy::ConnectAndGrpc,
        )
        // Connect conformance probe (doc 03 D8) — no-op unless
        // CONNECT_TESTING_SURFACE=1 (dev-stack/CI/kind only).
        .with_connect_testing_surface(auth.clone())
        .with_routes(codewire_orchestration::api::router(api_state.clone(), auth))
        .with_routes(codewire_mcp::router(codewire_mcp::McpConfig {
            public_origin: std::env::var("PUBLIC_OIDC_ISSUER_URL")
                .ok()
                .filter(|v| !v.trim().is_empty())
                .unwrap_or_else(|| api_state.frontend_url.clone()),
            upstream_api_url: format!(
                "http://127.0.0.1:{}",
                listeners
                    .public
                    .local_addr()
                    .context("read public listener addr for MCP upstream")?
                    .port()
            ),
        }))
        .into_router()
        .fallback(codewire_orchestration::api::api_not_found);
    let app = codewire_orchestration::api::preview::mount_outside(app, api_state);

    let internal_tls = match (listeners.internal, internal_tls) {
        (Some(listener), Some(files)) => Some((
            TlsListener::new(listener, files).context("internal TLS listener")?,
            internal_app,
        )),
        _ => None,
    };
    let served = tokio::try_join!(
        codewire_server_core::serve_with_listener(app, listeners.public),
        async {
            let Some((listener, app)) = internal_tls else {
                return Ok(());
            };
            codewire_server_core::serve_with_axum_listener(app, listener).await
        },
        async {
            match workspace_binding_tls {
                Some(tls) => {
                    codewire_server_core::bounded_http1::serve_bounded_http1_upgraded(
                        workspace_binding_app,
                        listeners.workspace_binding,
                        codewire_orchestration::workspace_binding::LISTENER_LIMITS,
                        tls,
                    )
                    .await
                }
                None => Ok(()),
            }
        },
        codewire_orchestration::identity::serve(identity_app, listeners.identity),
        codewire_orchestration::api::cell_server::serve_optional_cell_control(
            cell_control_listener
        ),
    );
    // Ensure background workers observe cancellation even if a listener exited
    // early with an error, then drain both the Temporal worker thread and
    // leader_loop within a bounded grace period before exiting.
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
        tracing::warn!("orchestration_jobs worker did not finish within shutdown grace");
    }
    // Drain buffered audit events before exiting so graceful shutdown never drops
    // queued lifecycle audit rows (#8613).
    audit_batch_writer.shutdown().await;
    // Flush queued spans before the process exits.
    tracing_guard.shutdown().await;
    served?;
    Ok(())
}

fn node_maintenance_verifier_from_env(
    kube: Option<kube::Client>,
) -> anyhow::Result<Option<Arc<codewire_server_core::pod_identity::KubernetesServiceAccountVerifier>>>
{
    node_maintenance_verifier_from_value(std::env::var("CODEWIRE_NODE_MAINTENANCE_SA").ok(), kube)
}

fn node_maintenance_verifier_from_value(
    raw: Option<String>,
    kube: Option<kube::Client>,
) -> anyhow::Result<Option<Arc<codewire_server_core::pod_identity::KubernetesServiceAccountVerifier>>>
{
    let Some(raw) = raw else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let verifier = codewire_server_core::pod_identity::KubernetesServiceAccountVerifier::new(
        kube,
        trimmed.to_owned(),
        codewire_server_core::pod_identity::NODE_MAINTENANCE_TOKEN_AUDIENCE,
    )
    .context("invalid CODEWIRE_NODE_MAINTENANCE_SA")?;
    tracing::info!(
        service_account = verifier.expected_username(),
        audience = verifier.audience(),
        "Kubernetes TokenReview node-maintenance auth enabled"
    );
    Ok(Some(Arc::new(verifier)))
}

/// Readiness requires both the initial OpenBao Transit canary verification
/// and the startup egress NetworkPolicy re-apply sweep so a new or
/// misconfigured replica does not receive traffic. After startup verification
/// succeeds, transient OpenBao blips degrade tenant-secret operations (which
/// remain strictly fail-closed) without withdrawing the Pod from `/readyz`.
fn is_orchestration_ready(secret_service_ready: bool, policies_reapplied: bool) -> bool {
    secret_service_ready && policies_reapplied
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "run by services-runtime integration verification as the test-provider orchestration server"]
    async fn serve_for_integration_test() -> anyhow::Result<()> {
        serve_orchestration().await
    }

    #[test]
    fn workspace_binding_listener_defaults_to_8087_on_the_public_bind_ip() {
        let public = SocketAddr::from(([127, 0, 0, 1], 8084));
        assert_eq!(
            workspace_binding_bind_addr(public, None).unwrap(),
            SocketAddr::from(([127, 0, 0, 1], 8087))
        );
        assert_eq!(
            workspace_binding_bind_addr(public, Some(" 18087 ")).unwrap(),
            SocketAddr::from(([127, 0, 0, 1], 18087))
        );
        assert!(workspace_binding_bind_addr(public, Some("binding")).is_err());
    }

    #[test]
    fn the_relay_allocator_takes_all_of_its_tls_files_or_none() {
        let env = |set: &'static [&'static str]| {
            move |name: &str| set.contains(&name).then(|| format!("/run/{name}"))
        };
        // A relative path would fail every allocation, so it fails startup.
        assert!(relay_allocator(|name| Some(format!("run/{name}"))).is_err());
        assert!(relay_allocator(|_| Some("/run/one-file".into())).is_err());
        assert!(relay_allocator(env(&[])).is_ok());
        assert!(
            relay_allocator(env(&[
                UDP_RELAY_ALLOCATOR_ROOTS_FILE_ENV,
                UDP_RELAY_ALLOCATOR_CLIENT_CERT_FILE_ENV,
                UDP_RELAY_ALLOCATOR_CLIENT_KEY_FILE_ENV,
            ]))
            .is_ok()
        );
        for partial in [
            &[UDP_RELAY_ALLOCATOR_ROOTS_FILE_ENV][..],
            &[
                UDP_RELAY_ALLOCATOR_CLIENT_CERT_FILE_ENV,
                UDP_RELAY_ALLOCATOR_CLIENT_KEY_FILE_ENV,
            ],
        ] {
            let partial: &'static [&'static str] = partial;
            assert!(relay_allocator(env(partial)).is_err());
        }
    }

    /// Distinct free addresses: every probe is held until all are chosen, so
    /// the kernel cannot hand one port out twice.
    async fn free_addrs<const N: usize>() -> [SocketAddr; N] {
        let mut probes = Vec::with_capacity(N);
        for _ in 0..N {
            probes.push(TcpListener::bind("127.0.0.1:0").await.unwrap());
        }
        std::array::from_fn(|index| probes[index].local_addr().unwrap())
    }

    /// Every listener but `busy` binds; startup must fail and release them.
    async fn assert_listener_setup_fails_closed(busy: usize) {
        let blocker = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut addrs = free_addrs::<4>().await;
        addrs[busy] = blocker.local_addr().unwrap();
        assert!(
            bind_listeners(addrs[0], Some(addrs[1]), addrs[2], Some(addrs[3]))
                .await
                .is_err()
        );
        for (index, addr) in addrs.iter().enumerate() {
            if index != busy {
                assert!(
                    TcpListener::bind(addr).await.is_ok(),
                    "listener {index} leaked"
                );
            }
        }
    }

    #[tokio::test]
    async fn listener_setup_fails_when_public_port_is_busy() {
        assert_listener_setup_fails_closed(0).await;
    }

    #[tokio::test]
    async fn listener_setup_fails_closed_when_internal_port_is_busy() {
        assert_listener_setup_fails_closed(1).await;
    }

    #[tokio::test]
    async fn listener_setup_fails_closed_when_workspace_binding_port_is_busy() {
        assert_listener_setup_fails_closed(2).await;
    }

    #[tokio::test]
    async fn listener_setup_fails_closed_when_identity_port_is_busy() {
        assert_listener_setup_fails_closed(3).await;
    }

    #[tokio::test]
    async fn without_an_internal_identity_no_internal_listener_binds() {
        let [public, binding] = free_addrs::<2>().await;
        let listeners = bind_listeners(public, None, binding, None).await.unwrap();
        assert!(listeners.internal.is_none());
        assert!(
            listeners.identity.is_none(),
            "identity is off unless enabled"
        );
    }

    #[test]
    fn inside_a_cluster_the_internal_api_requires_its_tls_identity() {
        internal_tls_required(true, true).unwrap();
        internal_tls_required(false, true).unwrap();
        internal_tls_required(false, false).unwrap();
        let error = internal_tls_required(true, false).unwrap_err().to_string();
        assert!(error.contains("only over TLS"), "{error}");
    }

    #[test]
    fn internal_tls_listener_defaults_to_8088_and_needs_both_identity_files() {
        let public = SocketAddr::from(([127, 0, 0, 1], 8084));
        assert_eq!(
            internal_tls_bind_addr(public, None).unwrap(),
            SocketAddr::from(([127, 0, 0, 1], 8088))
        );
        assert!(internal_tls_files(None, None).unwrap().is_none());
        assert!(internal_tls_files(Some(" "), Some("")).unwrap().is_none());
        assert!(
            internal_tls_files(Some("/run/tls/tls.crt"), Some("/run/tls/tls.key"))
                .unwrap()
                .is_some()
        );
        for (cert, key) in [
            (Some("/run/tls/tls.crt"), None),
            (None, Some("/run/tls/tls.key")),
            (Some("tls.crt"), Some("/run/tls/tls.key")),
            (Some("/run/tls/tls.crt"), Some("/run/tls/tls.crt")),
        ] {
            assert!(internal_tls_files(cert, key).is_err(), "{cert:?} {key:?}");
        }
    }

    #[test]
    fn worker_loops_default_to_rust_owned_set() {
        assert_eq!(
            env_list_from(None),
            vec![
                "env-reconciler",
                "sandbox-liveness",
                "billing-session",
                "image-cache",
                "warm-pool",
                "credential-relay",
                "abandoned-leases",
                "audit-log",
                "automations",
            ]
        );
    }

    #[test]
    fn worker_loops_empty_override_disables_loops() {
        assert!(env_list_from(Some("")).is_empty());
    }

    #[test]
    fn worker_loops_parse_trimmed_override() {
        assert_eq!(
            env_list_from(Some(" env-reconciler, sandbox-liveness ,, ")),
            vec!["env-reconciler", "sandbox-liveness"]
        );
    }

    #[test]
    fn synthetic_user_ids_default_empty_and_parse_exact_values() {
        assert!(parse_synthetic_user_ids(None).unwrap().is_empty());
        assert!(parse_synthetic_user_ids(Some("")).unwrap().is_empty());
        assert_eq!(
            parse_synthetic_user_ids(Some("user-a,user-b")).unwrap(),
            BTreeSet::from(["user-a".to_owned(), "user-b".to_owned()])
        );
    }

    #[test]
    fn synthetic_user_ids_reject_malformed_or_ambiguous_values() {
        for value in [
            ",",
            "user-a,",
            ",user-a",
            "user-a,,user-b",
            " user-a",
            "user-a ",
            "user-a, user-b",
            "user-a,user-a",
            "user-a\n",
        ] {
            assert!(
                parse_synthetic_user_ids(Some(value)).is_err(),
                "value must reject: {value:?}"
            );
        }
    }

    #[test]
    fn public_connect_allowlist_contains_only_invitation_lookup() {
        assert_eq!(
            PUBLIC_CONNECT_METHODS,
            ["/codewire.v1.OrganizationService/GetInvitationByToken"]
        );
    }

    #[test]
    fn node_maintenance_verifier_defaults_off_and_validates_sa() {
        assert!(
            node_maintenance_verifier_from_value(None, None)
                .unwrap()
                .is_none()
        );
        assert!(
            node_maintenance_verifier_from_value(Some("  ".into()), None)
                .unwrap()
                .is_none()
        );
        let configured = node_maintenance_verifier_from_value(
            Some("system:serviceaccount:prod:codewire-node-maintenance".into()),
            None,
        )
        .unwrap()
        .expect("configured verifier");
        assert_eq!(
            configured.expected_username(),
            "system:serviceaccount:prod:codewire-node-maintenance"
        );
        assert_eq!(
            configured.audience(),
            codewire_server_core::pod_identity::NODE_MAINTENANCE_TOKEN_AUDIENCE
        );
        for invalid in [
            "codewire-node-maintenance",
            "system:serviceaccount:prod",
            "system:serviceaccount:prod:a:b",
        ] {
            assert!(
                node_maintenance_verifier_from_value(Some(invalid.into()), None).is_err(),
                "invalid SA must fail startup: {invalid}"
            );
        }
    }

    #[test]
    fn node_maintenance_methods_match_only_the_three_maintenance_rpcs() {
        assert_eq!(
            codewire_orchestration::connect::admin::NODE_MAINTENANCE_METHODS,
            [
                "/codewire.admin.v1.AdminService/PrepareNodeMaintenance",
                "/codewire.admin.v1.AdminService/GetNodeMaintenanceStatus",
                "/codewire.admin.v1.AdminService/CompleteNodeMaintenance",
            ]
        );
    }

    #[test]
    fn orchestration_readiness_requires_both_secret_and_policy_reapply() {
        assert!(!is_orchestration_ready(false, false));
        assert!(!is_orchestration_ready(true, false));
        assert!(!is_orchestration_ready(false, true));
        assert!(is_orchestration_ready(true, true));
    }

    #[test]
    fn temporal_settings_honors_disabled_flag_and_requires_host_when_enabled() {
        assert_eq!(
            TemporalSettings::from_values(true, None, None, None).unwrap(),
            None
        );
        assert_eq!(
            TemporalSettings::from_values(
                true,
                Some("temporal:7233".into()),
                Some("custom".into()),
                Some("custom-q".into()),
            )
            .unwrap(),
            None
        );
        assert!(TemporalSettings::from_values(false, None, None, None).is_err());
        assert!(TemporalSettings::from_values(false, Some("   ".into()), None, None).is_err());

        let enabled = TemporalSettings::from_values(
            false,
            Some(" temporal:7233 ".into()),
            Some("  ".into()),
            None,
        )
        .unwrap()
        .expect("enabled temporal settings");
        assert_eq!(enabled.host_port, "temporal:7233");
        assert_eq!(enabled.namespace, "default");
        assert_eq!(
            enabled.task_queue,
            codewire_orchestration::temporal::DEFAULT_TASK_QUEUE
        );
    }

    #[test]
    fn orchestration_runtime_uses_explicit_8_mib_worker_stack() {
        assert_eq!(ORCHESTRATION_WORKER_STACK_BYTES, 8 * 1024 * 1024);
        let rt = build_orchestration_runtime().expect("build orchestration runtime");
        let ok = rt.block_on(async { tokio::spawn(async { true }).await.expect("join") });
        assert!(ok);
    }
}
