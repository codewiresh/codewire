//! Shared worker sandbox and warm-pool configuration read at startup and
//! consumed by `sandbox`, `runtime`, `egress`, and `worker`.

use std::sync::OnceLock;

use prometheus::{IntGauge, register_int_gauge};

use crate::runtime::kubernetes::rendering::KubernetesRenderConfig;
use crate::runtime::{Placement, WantedPool, WantedPools};
use crate::sandbox::runtime_config::DEFAULT_WARM_POOL_MAX_NODE_PERCENT;
use crate::sandbox::template::{RUNTIME_PROFILE_CONFIDENTIAL, RUNTIME_PROFILE_GVISOR};
use crate::sandbox::warm_pool::{WarmPoolObjects, WorkspaceShape, render_warm_pool};

// ── Confidential activation slot config (#4281) ────────────────────────

/// How many confidential activations may run at once on one host
/// (`CONFIDENTIAL_ACTIVATIONS_PER_HOST`).
pub const ACTIVATIONS_PER_HOST_ENV: &str = "CONFIDENTIAL_ACTIVATIONS_PER_HOST";
/// Until measured otherwise, one at a time per host.
pub const DEFAULT_ACTIVATIONS_PER_HOST: u32 = 1;
const MAX_ACTIVATIONS_PER_HOST: u32 = 16;

/// [`ACTIVATIONS_PER_HOST_ENV`] as configured: unset is the default, and
/// anything but 1 to 16 stops orchestration rather than guessing.
pub fn activations_per_host(value: Option<&str>) -> u32 {
    let Some(value) = value.map(str::trim).filter(|value| !value.is_empty()) else {
        return DEFAULT_ACTIVATIONS_PER_HOST;
    };
    match value.parse::<u32>() {
        Ok(per_host) if (1..=MAX_ACTIVATIONS_PER_HOST).contains(&per_host) => per_host,
        _ => panic!("{ACTIVATIONS_PER_HOST_ENV} must be 1 to {MAX_ACTIVATIONS_PER_HOST}"),
    }
}

// ── Warm-pool startup config (#2238 C2) ────────────────────────────────

pub const MAX_NODE_PERCENT_ENV: &str = "SANDBOX_WARM_POOL_MAX_NODE_PERCENT";
const DEFAULT_MAX_NODE_PERCENT: u8 = DEFAULT_WARM_POOL_MAX_NODE_PERCENT;

static CONFIG_VALID: OnceLock<IntGauge> = OnceLock::new();

pub fn warm_pool_config_valid_metric() -> &'static IntGauge {
    CONFIG_VALID.get_or_init(|| {
        register_int_gauge!(
            "codewire_warm_pool_config_valid",
            "0 when warm-pool configuration is invalid and every existing pool drains."
        )
        .expect("warm pool config metric registration must be unique")
    })
}

pub fn parse_max_node_percent(value: &str) -> anyhow::Result<u8> {
    if value.is_empty() {
        return Ok(DEFAULT_MAX_NODE_PERCENT);
    }
    let percent = value.parse::<u8>().ok();
    anyhow::ensure!(
        value.bytes().all(|byte| byte.is_ascii_digit())
            && percent.is_some_and(|percent| (1..=100).contains(&percent)),
        "{MAX_NODE_PERCENT_ENV} must be a whole number from 1 to 100"
    );
    Ok(percent.expect("the percentage was validated"))
}

/// What this replica reconciles toward, and where.
#[derive(Clone, Debug)]
pub struct WarmPoolConfig {
    pub placement: Placement,
    pub wanted: WantedPools,
}

/// What the loop does at startup.
#[derive(Debug)]
pub enum Startup {
    /// No shape configured: no Kubernetes access at all.
    Inert,
    Reconcile(WarmPoolConfig),
}

/// Decide startup. No shape configured is inert. A configured value that is
/// invalid, or that any renderer refusal rejects, never leaves existing pools
/// unmanaged: the reconciler runs with no desired pool, so each existing one
/// is drained and removed once unreferenced (review L7), still only on a
/// capable controller.
pub fn startup(cfg: &SandboxWorkerCfg, image_cache: anyhow::Result<Option<String>>) -> Startup {
    if !cfg.has_warm_pools_configured() {
        return Startup::Inert;
    }
    match image_cache.and_then(|namespace| WarmPoolConfig::from_cfg(cfg, namespace)) {
        Ok(Some(config)) => Startup::Reconcile(config),
        Ok(None) => Startup::Inert,
        Err(error) => {
            warm_pool_config_valid_metric().set(0);
            tracing::error!(error = %format!("{error:#}"), "warm pools: invalid configuration; draining every existing pool");
            let namespace = cfg.sandbox_namespace.trim();
            if namespace.is_empty() {
                return Startup::Inert;
            }
            Startup::Reconcile(WarmPoolConfig {
                placement: Placement::new(namespace),
                wanted: WantedPools {
                    pools: Vec::new(),
                    max_host_percent: DEFAULT_MAX_NODE_PERCENT,
                    image_cache_namespace: None,
                    draining: true,
                },
            })
        }
    }
}

impl WarmPoolConfig {
    /// `Ok(None)` when no shape is configured. Every configured shape renders
    /// through C1's identity-free renderer, so a missing binding listener, a
    /// confidential or unmanaged runtime, or an unpinned image outside a
    /// diagnostic cluster refuses the whole configuration.
    pub fn from_cfg(
        cfg: &SandboxWorkerCfg,
        image_cache_namespace: Option<String>,
    ) -> anyhow::Result<Option<Self>> {
        let Some(resolved) = cfg.configured_warm_pools()? else {
            return Ok(None);
        };
        let max_node_percent = resolved.max_node_percent;
        let namespace = cfg.sandbox_namespace.trim();
        anyhow::ensure!(!namespace.is_empty(), "sandbox namespace is not configured");
        let pools = resolved
            .pools
            .into_iter()
            .map(|entry| {
                // Rendered once here only to refuse a configuration that
                // cannot render; the driver renders what it keeps.
                render_configured_warm_pool_for_profile_and_preload(
                    cfg,
                    entry.configured.shape,
                    entry.configured.members,
                    entry.profile.as_deref(),
                    entry.prewarm_browser,
                )?;
                Ok(WantedPool {
                    configured: entry.configured,
                    profile: entry.profile,
                    prewarm_browser: entry.prewarm_browser,
                    allow_unpinned_images: cfg.allow_diagnostic_runtime,
                })
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        Ok(Some(Self {
            placement: Placement::new(namespace),
            wanted: WantedPools {
                pools,
                max_host_percent: max_node_percent,
                image_cache_namespace,
                draining: false,
            },
        }))
    }
}

// ── Worker sandbox config (the cfg slice the create path reads) ────────

impl SandboxWorkerCfg {
    /// The support image this worker renders, which every resume and Pod
    /// replacement re-pins a Sandbox's daemon to.
    pub fn support_image(&self) -> &str {
        &self.daemon_image
    }

    /// Review L2: every workspace binds through the binding Service in the
    /// orchestration namespace (`POD_NAMESPACE`), and its access grant names
    /// the coordinator or API URL. Without them there is no listener to
    /// render a workspace against, so a worker with a sandbox backend refuses
    /// to start instead.
    pub fn require_workspace_binding_config(&self) -> Result<(), String> {
        let mut missing = Vec::new();
        if self.pod_namespace.trim().is_empty() {
            missing.push("POD_NAMESPACE");
        }
        if self.coordinator_url.trim().is_empty() && self.api_base_url.trim().is_empty() {
            missing.push("CODEWIRE_COORDINATOR_URL or CODEWIRE_API_URL");
        }
        if missing.is_empty() {
            Ok(())
        } else {
            Err(format!(
                "commodity workspace binding requires {}",
                missing.join(" and ")
            ))
        }
    }
}

/// The dedicated orchestration Service that serves only
/// `WorkspaceBindingService` (design §3.5).
pub const WORKSPACE_BINDING_SERVICE_NAME: &str = "codewire-orchestration-workspace-binding";

/// The DNS name of the workspace-binding listener in `server_namespace`: the
/// name workspace daemons verify and orchestration's internal leaf carries.
pub fn workspace_binding_tls_host(server_namespace: &str) -> String {
    format!("{WORKSPACE_BINDING_SERVICE_NAME}.{server_namespace}.svc.cluster.local")
}

/// The in-cluster URL a workspace daemon long-polls for its binding, over
/// TLS verified with the mounted internal roots.
pub fn workspace_binding_url(server_namespace: &str) -> String {
    format!(
        "https://{}:{}",
        workspace_binding_tls_host(server_namespace),
        codewire_daemon_proto::WORKSPACE_BINDING_PORT
    )
}

/// Runtime configuration consumed by the environment-create handler.
#[derive(Debug, Clone, Default)]
pub struct SandboxWorkerCfg {
    pub session_secret: String,
    pub sandbox_namespace: String,
    pub credential_runtime: Option<crate::sandbox::template::CredentialRuntimeTemplateConfig>,
    pub daemon_image: String,
    pub dind_image: String,
    pub runtime_profile: String,
    pub docker_mode: String,
    pub allow_diagnostic_runtime: bool,
    pub workspace_storage_class: String,
    /// The VolumeSnapshotClass of hosted disk snapshots. Empty refuses them
    /// (`SANDBOX_VOLUME_SNAPSHOT_CLASS`, #3046).
    pub volume_snapshot_class: String,
    /// The class a confidential environment's raw Block claim uses
    /// (`SANDBOX_CONFIDENTIAL_WORKSPACE_STORAGE_CLASS`). Empty refuses
    /// confidential templates.
    pub confidential_workspace_storage_class: String,
    /// The class a `standard` raw Block workspace claim uses
    /// (`SANDBOX_STANDARD_BLOCK_STORAGE_CLASS`; #8023). Empty disables raw
    /// Block `standard` Sandboxes.
    pub standard_block_storage_class: String,
    /// Default workspace PVC storage layout for newly created `standard`
    /// Sandboxes and warm-pool members (`SANDBOX_STANDARD_STORAGE_LAYOUT`;
    /// defaults to `Filesystem`; #8023).
    pub standard_storage_layout: crate::sandbox::template::StandardStorageLayout,
    pub network_policy_management: String,
    pub dind_enabled: bool,
    pub kata_agent_policy_enabled: bool,
    pub kata_coco_init_data_enabled: bool,
    pub kata_coco_kbs_url: String,
    pub kata_coco_kbs_ca_pem: String,
    pub kata_coco_kbs_peer: Option<crate::sandbox::template::KbsPeer>,
    pub kata_coco_image_registry_auth_uri: String,
    pub kata_coco_test_resource_uri: String,
    pub kata_coco_test_resource_path: String,
    pub api_base_url: String,
    pub coordinator_url: String,
    pub derp_host: String,
    /// The hosted egress switch and the broker settings, read at startup
    /// (#4000, #6070).
    pub hosted_egress: crate::egress::own_mode::HostedEgress,
    /// What a `standard` workspace runs, read at startup; `None` where none
    /// is configured (#5602).
    pub standard_runtime: Option<crate::sandbox::template::StandardRuntime>,
    /// Measured `CWRUNTM1` catalog SHA-256 enabling confidential SEV-SNP
    /// `pod-runtime` sandboxes (`For #76`); `None` keeps legacy Kata CoCo.
    pub confidential_cw_runtime_catalog_sha256: Option<String>,
    pub derp_port: String,
    pub stun_host: String,
    pub stun_port: String,
    pub stun_servers: String,
    pub direct_udp_lb_enabled: bool,
    pub direct_udp_lb_ip: String,
    pub direct_udp_lb_port_start: String,
    pub direct_udp_lb_port_end: String,
    pub direct_udp_lb_class: String,
    pub direct_udp_lb_sharing_key: String,
    pub direct_udp_transport_zone: String,
    pub udp_relay_allocator_url: String,
    pub udp_relay_bind_addrs: String,
    pub runtime_transport_zones_json: String,
    pub pod_namespace: String,
    pub debug_tailnet: bool,
    /// `SANDBOX_WARM_POOL_SHAPES` as configured (Program #2238 C2). Empty
    /// configures no warm pool; parsed by
    /// [`crate::sandbox::warm_pool::parse_warm_pool_shapes`].
    pub warm_pool_shapes: String,
    /// Percentage of the smallest runtime node the shared pools may reserve.
    /// Empty keeps the default; validated by the warm-pool reconciler.
    pub warm_pool_max_node_percent: String,
    /// Optional runtime profile override for shared warm pools.
    pub warm_pool_runtime_profile: String,
    /// Typed sandbox runtime configuration parsed from
    /// `SANDBOX_RUNTIME_CONFIG_JSON` or `SANDBOX_RUNTIME_CONFIG_FILE` (#6735).
    /// When `Some`, supersedes `runtime_profile`, `standard_runtime`, and the
    /// legacy `warm_pool_*` string fields.
    pub runtime_config: Option<crate::sandbox::runtime_config::SandboxRuntimeConfig>,
    /// `SANDBOX_COORDINATOR_EXTRA_ROOTS=true` mounts the public
    /// `codewire-coordinator-extra-roots` bundle into identity-free workspaces
    /// so the daemon can verify a local cluster's coordinator. Dev and
    /// Production leave it off: their coordinator has a WebPKI certificate.
    pub coordinator_extra_roots: bool,
    /// The in-cluster ingress controller workspaces may reach on 80/443
    /// (`SANDBOX_INGRESS_NAMESPACE`, `SANDBOX_INGRESS_POD_NAME`). Empty keeps
    /// the RKE2 controller in `kube-system`.
    pub ingress_namespace: String,
    pub ingress_pod_name: String,
    /// Every workspace Pod's egress rate cap
    /// ([`crate::sandbox::template::EGRESS_BANDWIDTH_ENV`]).
    pub egress_bandwidth: String,
    /// CPU sharing of standard-tier workspaces
    /// ([`crate::sandbox::template::CPU_SHARING_RATIO_ENV`]).
    pub cpu_sharing_ratio: crate::sandbox::template::CpuSharingRatio,
    /// Memory sharing of non-confidential `standard` workspaces
    /// ([`crate::sandbox::template::MEMORY_SHARING_RATIO_ENV`], #8073).
    pub memory_sharing_ratio: crate::sandbox::template::MemorySharingRatio,
    /// How often an environment's workspace daemon checks its delivered Codex
    /// login. Only the Kind test deployment sets it
    /// ([`KIND_CODEX_LOGIN_CHECK_PERIOD_ENV`], read only when built with
    /// `kind-e2e`); `None` keeps the daemon's production period.
    pub codex_login_check_period_seconds: Option<u64>,
    /// Public https origin of the hosted Mesh service environments may join
    /// networks on ([`SANDBOX_PUBLIC_MESH_URL_ENV`]). Empty: this platform
    /// offers none, and a create that names a network is refused.
    pub mesh_public_url: String,
    /// The cluster Prometheus the admin capacity view reads
    /// ([`CAPACITY_PROMETHEUS_URL_ENV`]). Empty: reservations and usage are
    /// not available there.
    pub capacity_prometheus_url: String,
    /// The binding listener's public roots (PEM) that confidential
    /// workspaces measure (B2c): the issuing CA cert-manager publishes beside
    /// orchestration's own internal leaf, loaded and checked against that
    /// leaf at startup. Empty when unavailable, and then no confidential
    /// workspace renders.
    pub confidential_binding_roots_pem: String,
    /// How many confidential activations may run at once on one host
    /// ([`ACTIVATIONS_PER_HOST_ENV`], #4281).
    pub confidential_activations_per_host: u32,
}

/// The hosted Mesh origin handed to workspace daemons, without a trailing
/// slash. It must be an `https` origin with no path, query or credentials.
pub const SANDBOX_PUBLIC_MESH_URL_ENV: &str = "CODEWIRE_SANDBOX_PUBLIC_MESH_URL";

/// [`SANDBOX_PUBLIC_MESH_URL_ENV`] as configured: empty, or an exact https
/// origin. Anything else stops orchestration rather than handing daemons a
/// Mesh they cannot verify.
pub fn sandbox_public_mesh_url(value: Option<&str>) -> String {
    let value = value.map(str::trim).unwrap_or_default();
    if value.is_empty() {
        return String::new();
    }
    let url = url::Url::parse(value)
        .unwrap_or_else(|_| panic!("{SANDBOX_PUBLIC_MESH_URL_ENV} must be an https origin"));
    assert!(
        url.scheme() == "https"
            && url.host_str().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.path() == "/"
            && url.query().is_none()
            && url.fragment().is_none(),
        "{SANDBOX_PUBLIC_MESH_URL_ENV} must be an https origin"
    );
    value.trim_end_matches('/').to_owned()
}

/// The Prometheus that scrapes this cluster, without a trailing slash.
pub const CAPACITY_PROMETHEUS_URL_ENV: &str = "CODEWIRE_CAPACITY_PROMETHEUS_URL";

/// [`CAPACITY_PROMETHEUS_URL_ENV`] as configured: empty, or an http(s) URL with
/// no credentials, query or fragment. Anything else stops orchestration.
pub fn capacity_prometheus_url(value: Option<&str>) -> String {
    let value = value.map(str::trim).unwrap_or_default();
    if value.is_empty() {
        return String::new();
    }
    let url = url::Url::parse(value)
        .unwrap_or_else(|_| panic!("{CAPACITY_PROMETHEUS_URL_ENV} must be an http(s) URL"));
    assert!(
        matches!(url.scheme(), "http" | "https")
            && url.host_str().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none(),
        "{CAPACITY_PROMETHEUS_URL_ENV} must be an http(s) URL with no credentials, query or fragment"
    );
    value.trim_end_matches('/').to_owned()
}

/// Kind's test deployment only: the workspace daemon's Codex login check
/// period, in whole seconds from 10 to 120 (the daemon's own bounds).
pub const KIND_CODEX_LOGIN_CHECK_PERIOD_ENV: &str = "SANDBOX_CODEX_LOGIN_CHECK_PERIOD_SECONDS";

/// [`KIND_CODEX_LOGIN_CHECK_PERIOD_ENV`], checked exactly as the daemon will
/// check it; anything the daemon would refuse stops orchestration instead.
/// Builds without `kind-e2e` never read it.
pub fn kind_codex_login_check_period_seconds(value: Option<std::ffi::OsString>) -> Option<u64> {
    if !cfg!(feature = "kind-e2e") {
        return None;
    }
    let period = codewire_daemon::codex_login_check_period(Some(value?.as_os_str()))
        .unwrap_or_else(|error| panic!("{KIND_CODEX_LOGIN_CHECK_PERIOD_ENV}: {error}"));
    Some(period.as_secs())
}

impl SandboxWorkerCfg {
    pub fn from_env() -> Self {
        Self::from_env_for_cluster(true)
    }

    /// Reads runtime configuration from the process environment. When
    /// `has_kube` is false (for example, a self-hosted Compose control plane
    /// with no Kubernetes cluster), Kubernetes-only storage-class settings
    /// are not required at startup; any value that is set is still validated.
    pub fn from_env_for_cluster(has_kube: bool) -> Self {
        let env = std::env::var("ENVIRONMENT").unwrap_or_else(|_| "dev".to_string());
        let env_prefix = match env.as_str() {
            "local" | "development" => "dev",
            "production" => "prod",
            other => other,
        };
        let getenv = |k: &str, d: &str| {
            std::env::var(k)
                .ok()
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| d.to_string())
        };
        let kbs = crate::sandbox::template::KbsSettings::from_env(&getenv);
        let sandbox_namespace = getenv("SANDBOX_NAMESPACE", &format!("{env_prefix}-sandboxes"));
        let credential_runtime =
            crate::sandbox::template::CredentialRuntimeTemplateConfig::from_env(&sandbox_namespace)
                .expect("platform credential runtime configuration must be complete and canonical");
        let runtime_config = crate::sandbox::runtime_config::SandboxRuntimeConfig::from_env()
            .unwrap_or_else(|error| panic!("{error}"));
        let runtime_profile = match &runtime_config {
            Some(config) => config.default_profile.clone(),
            None => {
                let raw = std::env::var("SANDBOX_RUNTIME_PROFILE").unwrap_or_default();
                assert!(
                    raw.trim() != crate::sandbox::template::RUNTIME_PROFILE_COMMODITY,
                    "SANDBOX_RUNTIME_PROFILE=commodity is retired (#7506); supported profiles are \
                     standard, gvisor, and confidential"
                );
                raw
            }
        };
        let standard_runtime = match &runtime_config {
            Some(config) => config
                .standard_runtime(crate::sandbox::runtime_images::configured())
                .unwrap_or_else(|error| panic!("{error}")),
            None => None,
        };
        let confidential_cw_runtime_catalog_sha256 = runtime_config
            .as_ref()
            .and_then(|config| config.confidential_cw_runtime_catalog_sha256())
            .map(str::to_owned);
        let (warm_pool_shapes, warm_pool_max_node_percent, warm_pool_runtime_profile) =
            if runtime_config.is_some() {
                (String::new(), String::new(), String::new())
            } else {
                (
                    std::env::var(crate::sandbox::warm_pool::WARM_POOL_SHAPES_ENV)
                        .unwrap_or_default(),
                    std::env::var(MAX_NODE_PERCENT_ENV).unwrap_or_default(),
                    std::env::var(crate::sandbox::warm_pool::WARM_POOL_RUNTIME_PROFILE_ENV)
                        .unwrap_or_default(),
                )
            };
        let raw_storage_class =
            std::env::var(crate::sandbox::template::WORKSPACE_STORAGE_CLASS_ENV)
                .unwrap_or_default();
        let workspace_storage_class = if has_kube || !raw_storage_class.trim().is_empty() {
            crate::sandbox::template::required_workspace_storage_class(
                &runtime_profile,
                &raw_storage_class,
            )
            .unwrap_or_else(|error| panic!("{error}"))
        } else {
            String::new()
        };
        let confidential_workspace_storage_class =
            crate::sandbox::template::confidential_workspace_storage_class(
                &std::env::var(crate::sandbox::template::CONFIDENTIAL_WORKSPACE_STORAGE_CLASS_ENV)
                    .unwrap_or_default(),
            )
            .unwrap_or_else(|error| panic!("{error}"));
        let standard_block_storage_class = crate::sandbox::template::standard_block_storage_class(
            &std::env::var(crate::sandbox::template::STANDARD_BLOCK_STORAGE_CLASS_ENV)
                .unwrap_or_default(),
        )
        .unwrap_or_else(|error| panic!("{error}"));
        let standard_storage_layout = crate::sandbox::template::configured_standard_storage_layout(
            std::env::var(crate::sandbox::template::STANDARD_STORAGE_LAYOUT_ENV)
                .ok()
                .as_deref(),
            &standard_block_storage_class,
        )
        .unwrap_or_else(|error| panic!("{error}"));
        let egress_bandwidth = crate::sandbox::template::sandbox_egress_bandwidth(
            std::env::var(crate::sandbox::template::EGRESS_BANDWIDTH_ENV)
                .ok()
                .as_deref(),
        )
        .unwrap_or_else(|error| panic!("{error}"));
        let cpu_sharing_ratio = crate::sandbox::template::CpuSharingRatio::parse(
            std::env::var(crate::sandbox::template::CPU_SHARING_RATIO_ENV)
                .ok()
                .as_deref(),
        )
        .unwrap_or_else(|error| panic!("{error}"));
        let memory_sharing_ratio = crate::sandbox::template::MemorySharingRatio::parse(
            std::env::var(crate::sandbox::template::MEMORY_SHARING_RATIO_ENV)
                .ok()
                .as_deref(),
        )
        .unwrap_or_else(|error| panic!("{error}"));
        Self {
            session_secret: getenv("SESSION_SECRET", ""),
            sandbox_namespace,
            credential_runtime,
            daemon_image: getenv(crate::sandbox::runtime_images::DAEMON_IMAGE_ENV, ""),
            dind_image: getenv("SANDBOX_DIND_IMAGE", ""),
            runtime_profile,
            docker_mode: getenv("SANDBOX_DOCKER_MODE", "profile-default"),
            allow_diagnostic_runtime: getenv("SANDBOX_ALLOW_DIAGNOSTIC_RUNTIME", "false") == "true",
            workspace_storage_class,
            volume_snapshot_class: getenv("SANDBOX_VOLUME_SNAPSHOT_CLASS", ""),
            confidential_workspace_storage_class,
            standard_block_storage_class,
            standard_storage_layout,
            network_policy_management: getenv("SANDBOX_NETWORK_POLICY_MANAGEMENT", "Managed"),
            dind_enabled: getenv("SANDBOX_DIND_ENABLED", "false") == "true",
            kata_agent_policy_enabled: getenv("SANDBOX_KATA_AGENT_POLICY_ENABLED", "false")
                == "true",
            kata_coco_init_data_enabled: getenv("SANDBOX_KATA_COCO_INIT_DATA_ENABLED", "false")
                == "true",
            kata_coco_kbs_url: kbs.url,
            kata_coco_kbs_ca_pem: kbs.ca_pem,
            kata_coco_kbs_peer: kbs.peer,
            kata_coco_image_registry_auth_uri: getenv(
                "SANDBOX_KATA_COCO_IMAGE_REGISTRY_AUTH_URI",
                "",
            ),
            kata_coco_test_resource_uri: getenv("SANDBOX_KATA_COCO_TEST_RESOURCE_URI", ""),
            kata_coco_test_resource_path: getenv("SANDBOX_KATA_COCO_TEST_RESOURCE_PATH", ""),
            api_base_url: getenv("CODEWIRE_API_URL", ""),
            coordinator_url: getenv("CODEWIRE_COORDINATOR_URL", ""),
            derp_host: getenv("DERP_HOST", ""),
            // Read by main, which can fail startup on a malformed value.
            hosted_egress: Default::default(),
            standard_runtime,
            confidential_cw_runtime_catalog_sha256,
            derp_port: getenv("DERP_PORT", ""),
            stun_host: getenv("STUN_HOST", ""),
            stun_port: getenv("STUN_PORT", "3478"),
            stun_servers: getenv("STUN_SERVERS", ""),
            direct_udp_lb_enabled: getenv("CODEWIRE_DIRECT_UDP_LB_ENABLED", "false") == "true",
            direct_udp_lb_ip: {
                let explicit = getenv("CODEWIRE_DIRECT_UDP_LB_IP", "");
                if !explicit.trim().is_empty() {
                    explicit
                } else {
                    let zones_json = getenv("CODEWIRE_RUNTIME_TRANSPORT_ZONES_JSON", "");
                    let zone_name = getenv("CODEWIRE_DIRECT_UDP_TRANSPORT_ZONE", "");
                    let cell_id = std::env::var("CODEWIRE_CELL_ID").ok();
                    resolve_zone_direct_udp_defaults(&zones_json, &zone_name, cell_id.as_deref())
                        .map(|(vip, _, _)| vip)
                        .unwrap_or_default()
                }
            },
            direct_udp_lb_port_start: {
                let explicit = getenv("CODEWIRE_DIRECT_UDP_LB_PORT_START", "");
                if !explicit.trim().is_empty() {
                    explicit
                } else {
                    let zones_json = getenv("CODEWIRE_RUNTIME_TRANSPORT_ZONES_JSON", "");
                    let zone_name = getenv("CODEWIRE_DIRECT_UDP_TRANSPORT_ZONE", "");
                    let cell_id = std::env::var("CODEWIRE_CELL_ID").ok();
                    resolve_zone_direct_udp_defaults(&zones_json, &zone_name, cell_id.as_deref())
                        .and_then(|(_, start, _)| start.map(|p| p.to_string()))
                        .unwrap_or_else(|| "32000".to_owned())
                }
            },
            direct_udp_lb_port_end: {
                let explicit = getenv("CODEWIRE_DIRECT_UDP_LB_PORT_END", "");
                if !explicit.trim().is_empty() {
                    explicit
                } else {
                    let zones_json = getenv("CODEWIRE_RUNTIME_TRANSPORT_ZONES_JSON", "");
                    let zone_name = getenv("CODEWIRE_DIRECT_UDP_TRANSPORT_ZONE", "");
                    let cell_id = std::env::var("CODEWIRE_CELL_ID").ok();
                    resolve_zone_direct_udp_defaults(&zones_json, &zone_name, cell_id.as_deref())
                        .and_then(|(_, _, end)| end.map(|p| p.to_string()))
                        .unwrap_or_else(|| "60999".to_owned())
                }
            },
            direct_udp_lb_class: getenv("CODEWIRE_DIRECT_UDP_LB_CLASS", "io.cilium/l2-announcer"),
            direct_udp_lb_sharing_key: getenv(
                "CODEWIRE_DIRECT_UDP_LB_SHARING_KEY",
                "codewire-direct-udp",
            ),
            direct_udp_transport_zone: getenv("CODEWIRE_DIRECT_UDP_TRANSPORT_ZONE", ""),
            udp_relay_allocator_url: getenv("CODEWIRE_UDP_RELAY_ALLOCATOR_URL", ""),
            udp_relay_bind_addrs: getenv("CODEWIRE_UDP_RELAY_BIND_ADDRS", ""),
            runtime_transport_zones_json: getenv("CODEWIRE_RUNTIME_TRANSPORT_ZONES_JSON", ""),
            pod_namespace: std::env::var("POD_NAMESPACE").unwrap_or_default(),
            debug_tailnet: !std::env::var("CODEWIRE_DEBUG_TAILNET")
                .unwrap_or_default()
                .is_empty(),
            warm_pool_shapes,
            warm_pool_max_node_percent,
            warm_pool_runtime_profile,
            runtime_config,
            coordinator_extra_roots: getenv("SANDBOX_COORDINATOR_EXTRA_ROOTS", "false") == "true",
            ingress_namespace: getenv("SANDBOX_INGRESS_NAMESPACE", ""),
            ingress_pod_name: getenv("SANDBOX_INGRESS_POD_NAME", ""),
            egress_bandwidth,
            cpu_sharing_ratio,
            memory_sharing_ratio,
            codex_login_check_period_seconds: kind_codex_login_check_period_seconds(
                std::env::var_os(KIND_CODEX_LOGIN_CHECK_PERIOD_ENV),
            ),
            mesh_public_url: sandbox_public_mesh_url(
                std::env::var(SANDBOX_PUBLIC_MESH_URL_ENV).ok().as_deref(),
            ),
            capacity_prometheus_url: capacity_prometheus_url(
                std::env::var(CAPACITY_PROMETHEUS_URL_ENV).ok().as_deref(),
            ),
            // Loaded and verified by the process entrypoint, which holds the
            // internal TLS identity.
            confidential_binding_roots_pem: String::new(),
            confidential_activations_per_host: activations_per_host(
                std::env::var(ACTIVATIONS_PER_HOST_ENV).ok().as_deref(),
            ),
        }
    }

    /// Validate and apply a [`SandboxRuntimeConfig`] to this configuration,
    /// overriding `runtime_profile`, `standard_runtime`, and warm-pool
    /// settings.
    pub fn apply_runtime_config(
        &mut self,
        config: crate::sandbox::runtime_config::SandboxRuntimeConfig,
        images: &crate::sandbox::runtime_images::RuntimeImages,
    ) -> Result<(), crate::sandbox::runtime_config::RuntimeConfigError> {
        config.validate()?;
        let standard_runtime = config.standard_runtime(images)?;
        let confidential_cw_runtime_catalog_sha256 = config
            .confidential_cw_runtime_catalog_sha256()
            .map(str::to_owned);
        self.runtime_profile = config.default_profile.clone();
        self.standard_runtime = standard_runtime;
        self.confidential_cw_runtime_catalog_sha256 = confidential_cw_runtime_catalog_sha256;
        self.warm_pool_shapes.clear();
        self.warm_pool_max_node_percent.clear();
        self.warm_pool_runtime_profile.clear();
        self.runtime_config = Some(config);
        Ok(())
    }

    /// Whether warm pools are configured via either `SANDBOX_RUNTIME_CONFIG_JSON`
    /// or the legacy `SANDBOX_WARM_POOL_SHAPES` variable.
    pub fn has_warm_pools_configured(&self) -> bool {
        match &self.runtime_config {
            Some(config) => config.has_warm_pools(),
            None => !self.warm_pool_shapes.trim().is_empty(),
        }
    }

    /// Resolve configured warm pools from `SANDBOX_RUNTIME_CONFIG_JSON` when
    /// present, or fall back to the legacy `SANDBOX_WARM_POOL_*` strings.
    pub fn configured_warm_pools(
        &self,
    ) -> anyhow::Result<Option<crate::sandbox::runtime_config::ResolvedWarmPools>> {
        if let Some(config) = &self.runtime_config {
            return Ok(config.resolved_warm_pools());
        }
        let configured = crate::sandbox::warm_pool::parse_warm_pool_shapes(&self.warm_pool_shapes)?;
        if configured.is_empty() {
            return Ok(None);
        }
        let max_node_percent = parse_max_node_percent(&self.warm_pool_max_node_percent)?;
        let legacy_profile = (!self.warm_pool_runtime_profile.trim().is_empty())
            .then(|| self.warm_pool_runtime_profile.trim().to_owned());
        let pools = configured
            .into_iter()
            .map(
                |configured| crate::sandbox::runtime_config::ResolvedWarmPool {
                    configured,
                    profile: legacy_profile.clone(),
                    prewarm_browser: false,
                },
            )
            .collect();
        Ok(Some(crate::sandbox::runtime_config::ResolvedWarmPools {
            max_node_percent,
            pools,
        }))
    }

    /// Effective workspace `StorageClass` for newly provisioned `standard`
    /// pools, OCI cache builders, and blank PVCs: uses
    /// `standard_block_storage_class` when `standard_storage_layout == Block`,
    /// otherwise `workspace_storage_class`.
    pub fn effective_standard_storage_class(&self) -> &str {
        if self.standard_storage_layout == crate::sandbox::template::StandardStorageLayout::Block
            && !self.standard_block_storage_class.trim().is_empty()
        {
            self.standard_block_storage_class.trim()
        } else {
            self.workspace_storage_class.trim()
        }
    }
}

/// Mirrors `parseDERPPort`.
pub fn parse_derp_port(s: &str) -> i64 {
    if s.is_empty() {
        return 443;
    }
    match s.parse::<i64>() {
        Ok(0) | Err(_) => 443,
        Ok(p) => p,
    }
}

/// Mirrors `parseSTUNPort`.
pub fn parse_stun_port(s: &str) -> i64 {
    if s.is_empty() || s == "-1" {
        return 3478;
    }
    match s.parse::<i64>() {
        Ok(0) | Err(_) => 3478,
        Ok(p) => p,
    }
}

pub fn parse_udp_lb_port_bound(s: &str) -> i64 {
    match s.parse::<i64>() {
        Ok(port) if port > 0 && port <= 65535 => port,
        _ => 0,
    }
}

/// Whether this deployment binds identity-free workspaces: a Pod reaches the
/// binding listener only with the orchestration namespace and a coordinator
/// known, which a worker with a sandbox backend requires at startup
/// (`require_workspace_binding_config`).
pub fn workspace_binding_configured(cfg: &SandboxWorkerCfg) -> bool {
    let has_coordinator =
        !(cfg.coordinator_url.trim().is_empty() && cfg.api_base_url.trim().is_empty());
    !cfg.pod_namespace.trim().is_empty() && has_coordinator
}

/// Render one configured warm pool in the sandbox namespace. Only diagnostic
/// clusters may pool images that are not digest-pinned.
pub fn render_configured_warm_pool(
    cfg: &SandboxWorkerCfg,
    shape: WorkspaceShape,
    replicas: i32,
) -> anyhow::Result<WarmPoolObjects> {
    render_configured_warm_pool_for_profile(cfg, shape, replicas, None)
}

/// [`render_configured_warm_pool`] with an optional per-pool runtime profile
/// override (`SANDBOX_RUNTIME_CONFIG_JSON`'s `warm_pool.pools[].profile`).
pub fn render_configured_warm_pool_for_profile(
    cfg: &SandboxWorkerCfg,
    shape: WorkspaceShape,
    replicas: i32,
    profile_override: Option<&str>,
) -> anyhow::Result<WarmPoolObjects> {
    render_configured_warm_pool_for_profile_and_preload(
        cfg,
        shape,
        replicas,
        profile_override,
        false,
    )
}

pub fn render_configured_warm_pool_for_profile_and_preload(
    cfg: &SandboxWorkerCfg,
    shape: WorkspaceShape,
    replicas: i32,
    profile_override: Option<&str>,
    prewarm_browser: bool,
) -> anyhow::Result<WarmPoolObjects> {
    let opts = KubernetesRenderConfig::from(cfg).pool_for_profile_and_preload(
        shape,
        profile_override,
        prewarm_browser,
    )?;
    render_warm_pool(
        &cfg.sandbox_namespace,
        &opts,
        replicas,
        cfg.allow_diagnostic_runtime,
    )
}

/// Resolves per-zone direct-UDP VIP and port bounds from
/// `CODEWIRE_RUNTIME_TRANSPORT_ZONES_JSON` when the legacy global
/// `CODEWIRE_DIRECT_UDP_LB_IP` env var is unset (#7669).
pub fn resolve_zone_direct_udp_defaults(
    runtime_transport_zones_json: &str,
    transport_zone: &str,
    cell_id: Option<&str>,
) -> Option<(String, Option<i32>, Option<i32>)> {
    let raw = runtime_transport_zones_json.trim();
    if raw.is_empty() {
        return None;
    }
    let catalog = crate::runtime_transport::parse_catalog(raw).ok()?;
    let zone_name = transport_zone.trim();
    let cell_id = cell_id.map(str::trim).filter(|c| !c.is_empty());

    let selected = if !zone_name.is_empty() {
        catalog
            .zones
            .iter()
            .find(|z| z.enabled && z.name.trim() == zone_name)
    } else if let Some(cell) = cell_id {
        catalog.zones.iter().find(|z| {
            z.enabled
                && z.cell_id.as_deref().map(str::trim) == Some(cell)
                && z.direct_udp
                    .as_ref()
                    .and_then(|d| d.vip.as_deref())
                    .is_some_and(|v| !v.trim().is_empty())
        })
    } else {
        None
    }?;

    let direct_udp = selected.direct_udp.as_ref()?;
    let vip = direct_udp
        .vip
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())?
        .to_owned();
    Some((vip, direct_udp.port_start, direct_udp.port_end))
}

/// Product tiers deliberately select the existing approved runtime profiles.
/// The Environment row, not a mutable process-wide runtime setting, is the
/// source of truth for a created environment's isolation.
pub fn runtime_profile_for_isolation_tier(tier: &str) -> anyhow::Result<Option<&'static str>> {
    match tier {
        "standard" => Ok(None),
        "confidential" => Ok(Some(RUNTIME_PROFILE_CONFIDENTIAL)),
        "gvisor" => Ok(Some(RUNTIME_PROFILE_GVISOR)),
        other => anyhow::bail!("unsupported environment isolation tier {other:?}"),
    }
}

/// The deployment-wide half of every workspace rendering, which the driver
/// holds (#3628 PR 8b).
impl From<&SandboxWorkerCfg> for KubernetesRenderConfig {
    fn from(cfg: &SandboxWorkerCfg) -> Self {
        Self {
            credential_runtime: cfg.credential_runtime.clone(),
            daemon_image: cfg.daemon_image.clone(),
            dind_image: cfg.dind_image.clone(),
            runtime_profile: cfg.runtime_profile.clone(),
            warm_pool_runtime_profile: cfg.warm_pool_runtime_profile.clone(),
            docker_mode: cfg.docker_mode.clone(),
            dind_enabled: cfg.dind_enabled,
            allow_diagnostic_runtime: cfg.allow_diagnostic_runtime,
            workspace_storage_class: cfg.workspace_storage_class.clone(),
            confidential_workspace_storage_class: cfg.confidential_workspace_storage_class.clone(),
            standard_block_storage_class: cfg.standard_block_storage_class.clone(),
            standard_storage_layout: cfg.standard_storage_layout,
            confidential_binding_roots_pem: cfg.confidential_binding_roots_pem.clone(),
            workspace_binding_url: if workspace_binding_configured(cfg) {
                workspace_binding_url(cfg.pod_namespace.trim())
            } else {
                String::new()
            },
            api_base_url: cfg.api_base_url.clone(),
            coordinator_url: cfg.coordinator_url.clone(),
            server_namespace: cfg.pod_namespace.clone(),
            coordinator_extra_roots: cfg.coordinator_extra_roots,
            codex_login_check_period_seconds: cfg.codex_login_check_period_seconds,
            ingress_namespace: cfg.ingress_namespace.clone(),
            ingress_pod_name: cfg.ingress_pod_name.clone(),
            egress_bandwidth: cfg.egress_bandwidth.clone(),
            derp_host: cfg.derp_host.clone(),
            hosted_egress: cfg.hosted_egress.clone(),
            standard_runtime: cfg.standard_runtime.clone(),
            confidential_cw_runtime_catalog_sha256: cfg
                .confidential_cw_runtime_catalog_sha256
                .clone(),
            derp_port: parse_derp_port(&cfg.derp_port),
            stun_host: cfg.stun_host.clone(),
            stun_port: parse_stun_port(&cfg.stun_port),
            stun_servers: cfg.stun_servers.clone(),
            direct_udp_lb_enabled: cfg.direct_udp_lb_enabled,
            direct_udp_lb_ip: cfg.direct_udp_lb_ip.clone(),
            direct_udp_lb_port_start: parse_udp_lb_port_bound(&cfg.direct_udp_lb_port_start),
            direct_udp_lb_port_end: parse_udp_lb_port_bound(&cfg.direct_udp_lb_port_end),
            direct_udp_lb_class: cfg.direct_udp_lb_class.clone(),
            direct_udp_lb_sharing_key: cfg.direct_udp_lb_sharing_key.clone(),
            direct_udp_transport_zone: cfg.direct_udp_transport_zone.clone(),
            udp_relay_allocator_url: cfg.udp_relay_allocator_url.clone(),
            udp_relay_bind_addrs: cfg.udp_relay_bind_addrs.clone(),
            uses_runtime_transport_registry: !cfg.runtime_transport_zones_json.trim().is_empty(),
            cpu_sharing_ratio: cfg.cpu_sharing_ratio,
            memory_sharing_ratio: cfg.memory_sharing_ratio,
            network_policy_management: cfg.network_policy_management.clone(),
            kata_agent_policy_enabled: cfg.kata_agent_policy_enabled,
            kata_coco_init_data_enabled: cfg.kata_coco_init_data_enabled,
            kata_coco_kbs_url: cfg.kata_coco_kbs_url.clone(),
            kata_coco_kbs_ca_pem: cfg.kata_coco_kbs_ca_pem.clone(),
            kata_coco_kbs_peer: cfg.kata_coco_kbs_peer.clone(),
            kata_coco_image_registry_auth_uri: cfg.kata_coco_image_registry_auth_uri.clone(),
            kata_coco_test_resource_uri: cfg.kata_coco_test_resource_uri.clone(),
            kata_coco_test_resource_path: cfg.kata_coco_test_resource_path.clone(),
            debug_tailnet: cfg.debug_tailnet,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::resolve_zone_direct_udp_defaults;

    #[test]
    fn resolve_zone_direct_udp_defaults_selects_by_zone_and_cell_id() {
        let catalog = r#"{
            "version": 1,
            "zones": [
                {
                    "name": "eu-nbg",
                    "runtime_region": "prod-eu",
                    "cell_id": "eu-1",
                    "direct_udp": {"vip": "198.51.100.10", "port_start": 32000, "port_end": 40000}
                },
                {
                    "name": "us-ewr",
                    "runtime_region": "prod-us",
                    "cell_id": "us-1",
                    "direct_udp": {"vip": "203.0.113.20", "port_start": 33000, "port_end": 60000}
                },
                {
                    "name": "us-disabled",
                    "runtime_region": "prod-us",
                    "cell_id": "us-2",
                    "enabled": false,
                    "direct_udp": {"vip": "203.0.113.99", "port_start": 33000, "port_end": 60000}
                }
            ]
        }"#;

        // Cell-scoped lookup selects US zone VIP + ports without global CODEWIRE_DIRECT_UDP_LB_IP.
        assert_eq!(
            resolve_zone_direct_udp_defaults(catalog, "", Some("us-1")),
            Some(("203.0.113.20".to_owned(), Some(33000), Some(60000)))
        );
        // Explicit zone lookup selects matching zone.
        assert_eq!(
            resolve_zone_direct_udp_defaults(catalog, "eu-nbg", Some("us-1")),
            Some(("198.51.100.10".to_owned(), Some(32000), Some(40000)))
        );
        // Disabled zones are ignored.
        assert_eq!(
            resolve_zone_direct_udp_defaults(catalog, "", Some("us-2")),
            None
        );
    }
}
