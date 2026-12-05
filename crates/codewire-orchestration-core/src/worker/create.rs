//! The `environment.create` job — port of `runEnvironmentCreate`
//! (handler_environment.go), `environmentlifecycle/create.go`'s
//! NextCreateAction policy, and the template/claim opts builders.

use std::time::Duration;

use sha2::{Digest as _, Sha256};
use sqlx::PgPool;

use super::activity_authority::{ActivityAuthority, AuthorityLost, await_external_mutation};
use super::env_data::{
    BackendRow, EnvironmentRow, load_backend_row, load_environment, load_environment_in,
};
use super::env_log::emit_authoritative_environment_log_for_states;
use super::start_timing::{
    POD_STAGE_PHASES, bind_stage_path, create_milestone_path, duration_ms, pod_stage_timings,
    record_create_milestone, since_accepted, start_profile, with_since_accepted,
};
use super::workspace_binding::{
    EarlyBind, FastBindContext, bind_before_ready_with, bind_workspace_runtime, claim_of,
    definitive_refusal, live_environment_binding, sandbox_bound_by_any,
    workspace_bootstrap_current,
};
use super::{JobPayload, WorkerContext};
use crate::lifecycle::{PgLifecycleStore, Service};
use crate::runtime::kubernetes::rendering::KubernetesRenderConfig;
use crate::runtime::{
    ClaimRef, Isolation, Pick, Placement, RenderingIdentity, RenderingIntent, RuntimeDriver,
    RuntimeProbe,
};
pub use crate::sandbox::CANONICAL_WORKSPACE_RUNTIME_TEMPLATE_NAME;
use crate::sandbox::client::{
    ContainerStartFailed, NoCapacity, WorkspacePodIdentity, WorkspaceSandboxIdentity,
};
use crate::sandbox::host_keys::RecordedHostKeys;
#[cfg(test)]
use crate::sandbox::template::TemplateOpts;
use crate::sandbox::template::{
    CONFIDENTIAL_WORKSPACE_READY_TIMEOUT, OCI_PULL_WORKSPACE_READY_TIMEOUT,
    RUNTIME_PROFILE_CONFIDENTIAL, RUNTIME_PROFILE_GVISOR, RUNTIME_PROFILE_STANDARD,
    WORKSPACE_READY_TIMEOUT,
};
use crate::sandbox::warm_pool::{WarmPoolObjects, WorkspaceShape, render_warm_pool};
use crate::sandbox::{
    ClaimOpts, claim_name, environment_template_name, is_canonical_workspace_runtime_image,
    shadow_warm_pool_name,
};
use crate::start_metrics::{self, CreateMilestone, StartPath, StartProfile, StartStage};

pub mod direct_warm;
pub(super) mod front_door_hosts;
pub mod inline_warm;
pub mod pool_route;
mod readiness;
pub(crate) use readiness::ReadinessWaitFailed;
use readiness::readiness_wait;
pub(super) use readiness::{
    container_start_failure, end_failed_create, no_capacity_refusal, scheduling_refusal_outcome,
    wait_failure_log,
};
mod render_config;
mod rendering_intent;
pub use rendering_intent::environment_rendering_intent;
mod start_failure_text;
mod template_config;
pub use template_config::{
    image_template_config, load_environment_template_config, normalize_image_ref,
    sanitize_image_name,
};
mod warm_bridge;
mod warm_finish;

#[cfg(test)]
mod projection_tests;

#[cfg(test)]
mod no_capacity_database_tests;

#[cfg(test)]
mod pod_marks_database_tests;

#[cfg(test)]
mod projection_database_tests;

#[cfg(test)]
mod replacement_database_tests;

#[cfg(test)]
mod running_row_database_tests;

#[cfg(test)]
mod warm_pool_tests;

#[cfg(test)]
mod rendering_equivalence_tests;

/// Only an exactly owned Pod with stale immutable bootstrap may be restarted.
/// Missing/replaced identities and storage errors must never select recovery.
#[derive(Debug, thiserror::Error)]
#[error("workspace Pod bootstrap does not match the current environment operation")]
pub(super) struct WorkspaceBootstrapMismatch;

// ── Create action policy (port of environmentlifecycle/create.go) ──────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CreateAction {
    Done,
    WaitForReady,
    ResumeWorkspace,
    EnsureNamespace,
    CreateClaim,
    StoreBackend,
    MarkRunning,
    PublishSetup,
}

impl std::fmt::Display for CreateAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            CreateAction::Done => "done",
            CreateAction::WaitForReady => "wait_for_ready",
            CreateAction::ResumeWorkspace => "resume_workspace",
            CreateAction::EnsureNamespace => "ensure_namespace",
            CreateAction::CreateClaim => "create_claim",
            CreateAction::StoreBackend => "store_backend",
            CreateAction::MarkRunning => "mark_running",
            CreateAction::PublishSetup => "publish_setup",
        };
        f.write_str(s)
    }
}

/// Mirrors `NextCreateAction` — pure decision function.
pub fn next_create_action(
    state: &str,
    backend: Option<&BackendRow>,
    setup_complete: bool,
    probe: &RuntimeProbe,
) -> CreateAction {
    let Some(backend) = backend else {
        return CreateAction::EnsureNamespace;
    };
    if backend.namespace.is_empty() {
        return CreateAction::EnsureNamespace;
    }
    if !probe.claim_exists {
        return CreateAction::CreateClaim;
    }
    if backend.claim_name.is_empty() {
        return CreateAction::CreateClaim;
    }
    if !probe.claim_ready {
        if create_retry_recovery_required(state) && suspended_workspace_blocks_readiness(probe) {
            return CreateAction::ResumeWorkspace;
        }
        return CreateAction::WaitForReady;
    }
    if !probe.pod_exists
        || probe.pod_phase != "Running"
        || probe.pod_name.is_empty()
        || probe.pod_uid.is_empty()
        || probe.pod_ip.is_empty()
    {
        return CreateAction::WaitForReady;
    }
    if backend.pod_ip != probe.pod_ip || backend.pod_name != probe.pod_name {
        return CreateAction::StoreBackend;
    }
    if state != "running" {
        return CreateAction::MarkRunning;
    }
    if !setup_complete {
        return CreateAction::PublishSetup;
    }
    CreateAction::Done
}

pub(super) fn create_command_cancelled(state: &str, desired_state: &str) -> bool {
    desired_state == "destroyed" || matches!(state, "destroying" | "destroyed")
}

fn create_retry_recovery_required(state: &str) -> bool {
    state == "pending"
}

/// A Claim never reports Ready while its bound Sandbox stays suspended, for
/// example after setup's no-Pod fence lost its `started` intent (#2328).
/// Waiting for readiness alone would never converge.
fn suspended_workspace_blocks_readiness(probe: &RuntimeProbe) -> bool {
    probe.claim_exists && !probe.claim_ready && probe.sandbox_suspended
}

fn create_action_requires_runtime_identity(action: CreateAction) -> bool {
    matches!(
        action,
        CreateAction::StoreBackend
            | CreateAction::MarkRunning
            | CreateAction::PublishSetup
            | CreateAction::Done
    )
}

pub(super) fn requires_running_runtime_identity(state: &str, desired_state: &str) -> bool {
    state == "running" && desired_state == "started"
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
    /// ([`super::confidential_slots::ACTIVATIONS_PER_HOST_ENV`], #4281).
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
fn kind_codex_login_check_period_seconds(value: Option<std::ffi::OsString>) -> Option<u64> {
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
            None => std::env::var("SANDBOX_RUNTIME_PROFILE").unwrap_or_default(),
        };
        let standard_runtime = match &runtime_config {
            Some(config) => config
                .standard_runtime(crate::sandbox::runtime_images::configured())
                .unwrap_or_else(|error| panic!("{error}")),
            None => None,
        };
        let (warm_pool_shapes, warm_pool_max_node_percent, warm_pool_runtime_profile) =
            if runtime_config.is_some() {
                (String::new(), String::new(), String::new())
            } else {
                (
                    std::env::var(crate::sandbox::warm_pool::WARM_POOL_SHAPES_ENV)
                        .unwrap_or_default(),
                    std::env::var(crate::worker::warm_pool::MAX_NODE_PERCENT_ENV)
                        .unwrap_or_default(),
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
            derp_port: getenv("DERP_PORT", ""),
            stun_host: getenv("STUN_HOST", ""),
            stun_port: getenv("STUN_PORT", "3478"),
            stun_servers: getenv("STUN_SERVERS", ""),
            direct_udp_lb_enabled: getenv("CODEWIRE_DIRECT_UDP_LB_ENABLED", "false") == "true",
            direct_udp_lb_ip: getenv("CODEWIRE_DIRECT_UDP_LB_IP", ""),
            direct_udp_lb_port_start: getenv("CODEWIRE_DIRECT_UDP_LB_PORT_START", "32000"),
            direct_udp_lb_port_end: getenv("CODEWIRE_DIRECT_UDP_LB_PORT_END", "60999"),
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
            confidential_activations_per_host: super::confidential_slots::activations_per_host(
                std::env::var(super::confidential_slots::ACTIVATIONS_PER_HOST_ENV)
                    .ok()
                    .as_deref(),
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
        self.runtime_profile = config.default_profile.clone();
        self.standard_runtime = standard_runtime;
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
        let max_node_percent =
            crate::worker::warm_pool::parse_max_node_percent(&self.warm_pool_max_node_percent)?;
        let legacy_profile = (!self.warm_pool_runtime_profile.trim().is_empty())
            .then(|| self.warm_pool_runtime_profile.trim().to_owned());
        let pools = configured
            .into_iter()
            .map(
                |configured| crate::sandbox::runtime_config::ResolvedWarmPool {
                    configured,
                    profile: legacy_profile.clone(),
                },
            )
            .collect();
        Ok(Some(crate::sandbox::runtime_config::ResolvedWarmPools {
            max_node_percent,
            pools,
        }))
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

fn parse_udp_lb_port_bound(s: &str) -> i64 {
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

/// An environment's options as the driver renders them, for tests.
#[cfg(test)]
pub(crate) fn environment_template_opts(
    cfg: &SandboxWorkerCfg,
    image_ref: &str,
    template_base: &str,
    env: &EnvironmentRow,
    operation_generation: i64,
) -> anyhow::Result<TemplateOpts> {
    let intent = environment_rendering_intent(image_ref, template_base, env, operation_generation)?;
    KubernetesRenderConfig::from(cfg).environment(&intent)
}

/// A warm pool's options as the driver renders them, for tests.
#[cfg(test)]
pub(crate) fn warm_pool_template_opts(
    cfg: &SandboxWorkerCfg,
    shape: WorkspaceShape,
) -> anyhow::Result<TemplateOpts> {
    KubernetesRenderConfig::from(cfg).pool(shape)
}

/// The cluster and shape options of a rendering, for tests.
#[cfg(test)]
pub(crate) fn shape_template_opts(
    cfg: &SandboxWorkerCfg,
    image_ref: &str,
    runtime_spec: &crate::sandbox::template::RuntimeProfileSpec,
    shape: WorkspaceShape,
) -> TemplateOpts {
    KubernetesRenderConfig::from(cfg).shape(image_ref, runtime_spec, shape)
}

/// The runtime of a standard-tier environment, for tests.
#[cfg(test)]
pub(crate) fn standard_runtime_profile_spec(
    cfg: &SandboxWorkerCfg,
) -> crate::sandbox::template::RuntimeProfileSpec {
    KubernetesRenderConfig::from(cfg).runtime_spec(Isolation::Standard)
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
    let opts = KubernetesRenderConfig::from(cfg).pool_for_profile(shape, profile_override)?;
    render_warm_pool(
        &cfg.sandbox_namespace,
        &opts,
        replicas,
        cfg.allow_diagnostic_runtime,
    )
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

/// Build the claim contract for one environment-specific template.
pub fn environment_claim_opts(
    image_ref: &str,
    template_base: &str,
    env: &EnvironmentRow,
    operation_generation: i64,
) -> ClaimOpts {
    let env_id = env.id.as_str();
    assert!(
        operation_generation > 0,
        "operation authority must be captured"
    );
    let template_base = if is_canonical_workspace_runtime_image(image_ref) {
        CANONICAL_WORKSPACE_RUNTIME_TEMPLATE_NAME
    } else {
        template_base
    };
    let template_ref = environment_template_name(template_base, env_id);
    ClaimOpts {
        environment_id: env_id.to_string(),
        org_id: env.org_id.clone(),
        operation_generation,
        warm_pool_ref: shadow_warm_pool_name(&template_ref),
        template_ref,
        additional_pod_labels: crate::sandbox::runtime_identity_labels(
            env_id,
            &env.org_id,
            operation_generation,
            "workspace",
        ),
        ..Default::default()
    }
}

pub fn environment_per_env_template_name(
    image_ref: &str,
    template_base: &str,
    env_id: &str,
) -> String {
    let template_base = if is_canonical_workspace_runtime_image(image_ref) {
        CANONICAL_WORKSPACE_RUNTIME_TEMPLATE_NAME
    } else {
        template_base
    };
    environment_template_name(template_base, env_id)
}

// ── Backend row mutators (port of environment_data.go) ─────────────────

pub async fn upsert_backend_namespace(
    authority: &ActivityAuthority,
    namespace: &str,
) -> anyhow::Result<()> {
    authority
        .execute_for_states(
            CREATE_MUTATION_STATES,
            sqlx::query(
                r#"INSERT INTO sandbox_environment_backend (environment_id, namespace)
           VALUES ($1, $2)
           ON CONFLICT (environment_id) DO UPDATE SET namespace = $2"#,
            )
            .bind(authority.environment_id())
            .bind(namespace),
        )
        .await?;
    Ok(())
}

pub async fn update_backend_claim(
    authority: &ActivityAuthority,
    claim_name: &str,
    claim_uid: &str,
) -> anyhow::Result<()> {
    authority.execute_for_states(CREATE_MUTATION_STATES, sqlx::query(
        "UPDATE sandbox_environment_backend SET sandbox_claim_name = $1, sandbox_claim_uid = $2 WHERE environment_id = $3",
    )
    .bind(claim_name)
    .bind(claim_uid)
    .bind(authority.environment_id())
    ).await?;
    Ok(())
}

pub async fn update_backend_pod_info(
    authority: &ActivityAuthority,
    pod_ip: &str,
    pod_name: &str,
) -> anyhow::Result<()> {
    authority.execute_for_states(CREATE_MUTATION_STATES, sqlx::query(
        "UPDATE sandbox_environment_backend SET pod_ip = $1, pod_name = $2 WHERE environment_id = $3",
    )
    .bind(pod_ip)
    .bind(pod_name)
    .bind(authority.environment_id())
    ).await?;
    Ok(())
}

// ── Handler (port of runEnvironmentCreate) ─────────────────────────────

const RUNTIME_METADATA_PROPAGATION_TIMEOUT: Duration = Duration::from_secs(30);
const CREATE_MUTATION_STATES: &[&str] = &["pending", "creating", "starting"];

pub(super) fn ready_timeout_for_isolation(isolation_tier: &str) -> Duration {
    if isolation_tier == "confidential" {
        CONFIDENTIAL_WORKSPACE_READY_TIMEOUT
    } else {
        WORKSPACE_READY_TIMEOUT
    }
}

/// Ready timeout for one environment create/start: confidential uses 30 min,
/// `standard` `oci-pull` uses 12 min (10 min Phase 1 pull + 2 min Phase 2 VM
/// boot headroom), and everything else uses 10 min.
pub(super) fn ready_timeout_for_environment(
    cfg: &SandboxWorkerCfg,
    env: &EnvironmentRow,
) -> Duration {
    if env.isolation_tier == "confidential" {
        return CONFIDENTIAL_WORKSPACE_READY_TIMEOUT;
    }
    if env.runtime_profile.trim() == RUNTIME_PROFILE_STANDARD
        && cfg
            .standard_runtime
            .as_ref()
            .is_some_and(|runtime| runtime.uses_oci_pull(&env.project_spec.image))
    {
        return OCI_PULL_WORKSPACE_READY_TIMEOUT;
    }
    ready_timeout_for_isolation(&env.isolation_tier)
}

fn validate_template_metadata(
    env: &EnvironmentRow,
    intent: &RenderingIntent,
) -> anyhow::Result<()> {
    let digest = env
        .projection_selection
        .as_ref()
        .map_err(|_| AuthorityLost)?
        .as_ref()
        .map(|selection| selection.sha256())
        .transpose()
        .map_err(|_| AuthorityLost)?;
    let clients = *env
        .managed_credential_clients
        .as_ref()
        .map_err(|_| AuthorityLost)?;
    clients
        .check_collisions(env.project_spec.environment.keys().map(String::as_str))
        .map_err(|_| AuthorityLost)?;
    let identity = &intent.identity;
    if env.id != identity.environment_id
        || env.org_id != identity.organization_id
        || env.operation_generation <= 0
        || env.operation_generation != identity.operation_generation
        || digest != identity.projection_selection_sha256
        || clients != identity.managed_credential_clients
    {
        return Err(AuthorityLost.into());
    }
    Ok(())
}

/// Publish only the selection captured for this same lifecycle operation.
/// Source replacement and publication serialize on the existing environment
/// row; immutable profile revisions need no separate lifecycle generation.
pub(super) async fn run_template_mutation<F, T>(
    authority: &ActivityAuthority,
    intent: &RenderingIntent,
    states: &[&str],
    mutation: F,
) -> anyhow::Result<T>
where
    F: std::future::Future<Output = anyhow::Result<T>>,
{
    if intent.identity.environment_id != authority.environment_id()
        || intent.identity.operation_generation != authority.operation_generation()
    {
        return Err(AuthorityLost.into());
    }
    let (guard, current) = authority.begin_external_mutation_with_env(states).await?;
    let result = await_external_mutation(async {
        validate_template_metadata(&current, intent)?;
        mutation.await
    })
    .await?;
    guard.commit().await?;
    Ok(result)
}

/// A measured runtime as confidential storage authorized it: the intent the
/// driver renders it from, and the SHA-256 of the init data authorized for
/// that intent (B2c). The driver refuses to write it if its own init data
/// for the intent hashes differently.
pub(super) struct MeasuredRuntime {
    pub(super) intent: RenderingIntent,
    pub(super) authorized: [u8; 32],
}

/// An environment's runtime, ready to be written: its intent, and when the
/// runtime is measured, the SHA-256 of the init data confidential storage
/// authorized for that intent. Only [`authorize_confidential_runtime`] makes
/// one, so a bootstrap can't be written without the authorization it needs.
pub(super) struct AuthorizedRuntime {
    pub(super) intent: RenderingIntent,
    pub(super) authorized: Option<[u8; 32]>,
}

/// The init data the driver measures `intent`'s runtime with, and its
/// SHA-256; `None` when that runtime isn't measured.
fn measured_authorization(
    runtime: &dyn RuntimeDriver,
    intent: &RenderingIntent,
) -> anyhow::Result<Option<(String, [u8; 32])>> {
    Ok(runtime.measured_init_data(intent)?.map(|init_data| {
        let digest = Sha256::digest(init_data.as_bytes()).into();
        (init_data, digest)
    }))
}

/// Have confidential storage authorize the init data of `intent`'s runtime, when it is measured.
pub(super) async fn authorize_confidential_runtime(
    ctx: &WorkerContext,
    intent: RenderingIntent,
    authority: &ActivityAuthority,
    authoritative_states: &[&str],
) -> anyhow::Result<AuthorizedRuntime> {
    crate::egress::confidential_hold::check(&ctx.sandbox_cfg, intent.isolation)?;
    let Some((init_data, authorized)) = measured_authorization(ctx.require_runtime()?, &intent)?
    else {
        return Ok(AuthorizedRuntime {
            intent,
            authorized: None,
        });
    };
    let storage = ctx
        .confidential_storage
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("confidential storage providers are not configured"))?;
    run_template_mutation(
        authority,
        &intent,
        authoritative_states,
        storage.authorize_init_data(
            &intent.identity.environment_id,
            &intent.identity.confidential_storage_manifest_uri,
            init_data.as_bytes(),
        ),
    )
    .await?;
    Ok(AuthorizedRuntime {
        intent,
        authorized: Some(authorized),
    })
}

/// The environment's rendering intent from its preset, checked by the driver
/// as it was when orchestration rendered it.
pub(super) async fn load_environment_rendering_intent(
    ctx: &WorkerContext,
    env: &EnvironmentRow,
    operation_generation: i64,
) -> anyhow::Result<RenderingIntent> {
    let (image, base) = load_environment_template_config(&ctx.pool, env).await?;
    let intent = environment_rendering_intent(&image, &base, env, operation_generation)?;
    ctx.require_runtime()?.check_rendering(&intent)?;
    Ok(intent)
}

/// The allocated Sandbox, not only its template, owns the next Pod's immutable
/// bootstrap. The caller first observes completed suspension and Pod absence.
pub(super) async fn refresh_workspace_bootstrap(
    runtime: &dyn RuntimeDriver,
    env: &EnvironmentRow,
    backend: &BackendRow,
    rendering: &AuthorizedRuntime,
    suspended: &WorkspaceSandboxIdentity,
    authority: &ActivityAuthority,
    states: &[&str],
) -> anyhow::Result<()> {
    anyhow::ensure!(
        env.id == authority.environment_id(),
        "bootstrap authority mismatch"
    );
    let intent = &rendering.intent;
    let mut guard = authority.begin_external_mutation(states).await?;
    await_external_mutation(async {
        let current = load_environment_in(guard.transaction(), &env.id).await?;
        validate_template_metadata(&current, intent)?;
        let (namespace, claim_name, claim_uid): (String, String, String) = sqlx::query_as(
            "SELECT namespace, sandbox_claim_name, sandbox_claim_uid
             FROM sandbox_environment_backend WHERE environment_id=$1",
        )
        .bind(&env.id)
        .fetch_one(&mut **guard.transaction())
        .await?;
        anyhow::ensure!(
            namespace == backend.namespace
                && claim_name == backend.claim_name
                && claim_uid == backend.claim_uid
                && !claim_uid.is_empty(),
            "bootstrap backend association changed"
        );
        let claim = ClaimRef {
            placement: Placement::new(&namespace),
            environment_id: env.id.clone(),
            organization_id: env.org_id.clone(),
            operation_generation: authority.operation_generation(),
            name: claim_name,
            uid: claim_uid,
        };
        runtime
            .refresh_bootstrap(&claim, intent, suspended, rendering.authorized.as_ref())
            .await
    })
    .await?;
    guard.commit().await
}

/// A confidential environment's rendering intent, with its storage manifest,
/// checked by the driver including its managed runtime.
pub(super) async fn confidential_rendering_intent(
    ctx: &WorkerContext,
    env: &EnvironmentRow,
    confidential_storage_manifest_uri: &str,
    operation_generation: i64,
) -> anyhow::Result<RenderingIntent> {
    anyhow::ensure!(
        env.isolation_tier == "confidential",
        "environment is not confidential"
    );
    let (image_ref, template_base) = load_environment_template_config(&ctx.pool, env).await?;
    let mut intent =
        environment_rendering_intent(&image_ref, &template_base, env, operation_generation)?;
    intent.identity.confidential_storage_manifest_uri =
        confidential_storage_manifest_uri.to_owned();
    let runtime = ctx.require_runtime()?;
    runtime.check_rendering(&intent)?;
    runtime
        .check_runtime_profile(&intent)
        .map_err(|error| anyhow::anyhow!("runtime profile: {error}"))?;
    Ok(intent)
}

/// A confidential environment's measured runtime for the incarnation that
/// replaces a terminal one, authorized; `None` for any other environment.
pub(super) async fn authorize_confidential_runtime_before_replacement(
    ctx: &WorkerContext,
    env: &EnvironmentRow,
    confidential_storage_manifest_uri: &str,
    authority: &ActivityAuthority,
    authoritative_states: &[&str],
) -> anyhow::Result<Option<MeasuredRuntime>> {
    if env.isolation_tier != "confidential" {
        return Ok(None);
    }
    let intent = confidential_rendering_intent(
        ctx,
        env,
        confidential_storage_manifest_uri,
        authority.operation_generation(),
    )
    .await?;
    let authorized =
        authorize_confidential_runtime(ctx, intent, authority, authoritative_states).await?;
    Ok(authorized.authorized.map(|digest| MeasuredRuntime {
        intent: authorized.intent,
        authorized: digest,
    }))
}

/// What replacing one terminal incarnation needs.
pub(super) struct StaleReplacement<'a> {
    pub(super) placement: &'a Placement,
    pub(super) stale: &'a WorkspacePodIdentity,
    /// The environment is confidential, so it must have `measured`.
    pub(super) confidential: bool,
    /// The authorized measured runtime of a confidential environment.
    pub(super) measured: Option<&'a MeasuredRuntime>,
    pub(super) support_image: &'a str,
    pub(super) ready_timeout: Duration,
}

/// Replace exactly the terminal incarnation `replacement` names, and wait for
/// its replacement. A confidential environment's measured runtime is first
/// published and seen on that same incarnation, so the controller recreates
/// only the authorized rendering (B2c). A confidential replacement without a
/// measured runtime is refused before anything is written.
pub(super) async fn replace_stale_member(
    runtime: &dyn RuntimeDriver,
    authority: &ActivityAuthority,
    states: &[&str],
    replacement: &StaleReplacement<'_>,
) -> anyhow::Result<()> {
    let StaleReplacement {
        placement,
        stale,
        confidential,
        measured,
        support_image,
        ready_timeout,
    } = *replacement;
    anyhow::ensure!(
        !confidential || measured.is_some(),
        "a confidential replacement has no measured runtime"
    );
    let env_id = authority.environment_id();
    if let Some(measured) = measured {
        let init_data = run_template_mutation(
            authority,
            &measured.intent,
            states,
            runtime.publish_measured_runtime(
                placement,
                env_id,
                &stale.name,
                &measured.intent,
                &measured.authorized,
            ),
        )
        .await?;
        authority
            .run_while_authoritative_for_states(
                states,
                runtime.wait_measured_runtime(
                    placement,
                    stale,
                    &init_data,
                    RUNTIME_METADATA_PROPAGATION_TIMEOUT,
                ),
            )
            .await?;
    }
    authority
        .run_external_mutation(
            states,
            runtime.replace_member(placement, env_id, stale, support_image),
        )
        .await?;
    authority
        .run_while_authoritative_for_states(
            states,
            runtime.wait_replacement(placement, stale, ready_timeout),
        )
        .await?;
    Ok(())
}

/// Mirrors `RunEnvironmentCreateWithoutSetupPublish` — the create
/// activity never publishes the setup job: the Temporal workflow chains
/// the Setup activity explicitly (D3 retired the env-setup NATS path).
///
/// When it ends by handing over to setup (`publish_setup`), it returns the
/// runtime this attempt reconciled for that last ready action, so a setup in
/// the same activity can tell whether anything changed since (#3684).
pub async fn handle_environment_create_without_setup_publish(
    ctx: &WorkerContext,
    payload: &JobPayload,
    authority: &ActivityAuthority,
) -> anyhow::Result<Option<CreateHandover>> {
    let handover = run_environment_create(ctx, payload, authority, Routes::Any, None).await?;
    if let Some(handover) = &handover {
        handover.record_pod_start_marks(ctx, authority).await;
    }
    Ok(handover)
}

/// [`handle_environment_create_without_setup_publish`] for a caller that runs
/// setup next through
/// [`handle_environment_setup_after_create`](super::setup::handle_environment_setup_after_create),
/// which writes the start marks this create left for after "ready" (#3684).
pub async fn handle_environment_create_before_setup(
    ctx: &WorkerContext,
    payload: &JobPayload,
    authority: &ActivityAuthority,
) -> anyhow::Result<Option<CreateHandover>> {
    run_environment_create(ctx, payload, authority, Routes::Any, None).await
}

pub(crate) use inline_warm::InlineWarmSeed;

/// [`handle_environment_create_before_setup`] in the create request itself:
/// it claims only from a warm pool and ends with `None` before any cold claim,
/// which the environment's workflow then makes.
pub async fn handle_environment_create_before_setup_inline(
    ctx: &WorkerContext,
    payload: &JobPayload,
    authority: &ActivityAuthority,
    seed: InlineWarmSeed,
) -> anyhow::Result<Option<CreateHandover>> {
    run_environment_create(ctx, payload, authority, Routes::WarmOnly, Some(seed)).await
}

/// Where a create may claim from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Routes {
    Any,
    /// A warm pool only; a cold route hands the create back to Temporal.
    WarmOnly,
}

#[tracing::instrument(level = "debug", skip_all, fields(environment_id = %payload.environment_id))]
async fn run_environment_create(
    ctx: &WorkerContext,
    payload: &JobPayload,
    authority: &ActivityAuthority,
    routes: Routes,
    mut inline_seed: Option<InlineWarmSeed>,
) -> anyhow::Result<Option<CreateHandover>> {
    let env_id = &payload.environment_id;
    tracing::info!(environment_id = env_id, "environment.create received");
    let svc = Service::<PgLifecycleStore>::for_activity(ctx.pool.clone(), authority.clone());
    let cfg = &ctx.sandbox_cfg;
    let mut bootstrap_recovered = false;
    let mut workspace_resumed = false;
    let mut reconciled_runtime: Option<ReconciledRuntime> = None;
    // #3627: the warm member this attempt's `create_claim` pass just bound
    // and reached, until the first ready action observes it.
    let mut fresh_warm_bind: Option<FreshWarmBind> = None;
    // #3684: the Pod whose recorded SSH host key this attempt's `access_ready`
    // proved, and the daemon status read beside create's tail since.
    let mut proven_pod_uid: Option<String> = None;
    let mut daemon_read: Option<DaemonRead> = None;
    // #3684: a warm member's start marks, written after "ready".
    let mut deferred_pod_marks: Option<DeferredPodMarks> = None;
    let mut defaults_generation: Option<i64> = None;
    let mut daemon_ready = false;
    // Program #2238 C3: after a pool-born Claim failed its first bind and
    // was re-claimed, this attempt claims cold.
    let mut reclaimed_cold = false;
    // #6790: on an inline warm create, the brand-new environment has no Claim
    // immediately after EnsureNamespace, so skip one guaranteed-404 probe.
    let mut skip_next_probe = false;

    loop {
        let mut active_inline_seed = inline_seed.take();
        let mut inline_claim_started = false;
        let (env, backend, probe) = if let Some(seed) = active_inline_seed.as_ref()
            && matches!(seed.env.state.as_str(), "pending" | "creating")
            && !create_command_cancelled(&seed.env.state, &seed.env.desired_state)
        {
            if seed.env.state == "creating" {
                // `claim_inline_creating` already recorded namespace, logs, and creating state.
                inline_claim_started = true;
            } else {
                if let Some(runtime) = &ctx.runtime {
                    authority
                        .run_external_mutation(
                            CREATE_MUTATION_STATES,
                            runtime.ensure_placement(&Placement::new(&cfg.sandbox_namespace)),
                        )
                        .await?;
                }
                upsert_backend_namespace(authority, &cfg.sandbox_namespace).await?;
                emit_create_log(authority, "ensure_namespace", "completed", "", None).await?;
            }
            let backend = seed.initial_backend(&cfg.sandbox_namespace);
            (seed.env.clone(), Some(backend), RuntimeProbe::default())
        } else {
            active_inline_seed = None;
            authority.ensure().await?;
            let env = load_environment(&ctx.pool, env_id).await?;
            if create_command_cancelled(&env.state, &env.desired_state) {
                tracing::info!(
                    env = env_id,
                    state = env.state,
                    desired = env.desired_state,
                    "create cancelled: desired state changed"
                );
                return Ok(None);
            }
            // No backend row yet is fine — first iteration.
            let backend = load_backend_row(&ctx.pool, env_id).await.ok();
            let mut probe = RuntimeProbe::default();
            let skip_probe = std::mem::take(&mut skip_next_probe)
                && backend
                    .as_ref()
                    .is_none_or(|b| b.claim_name.is_empty() && b.claim_uid.is_empty());
            if !skip_probe
                && let Some(b) = &backend
                && !b.namespace.is_empty()
            {
                if let Some(runtime) = &ctx.runtime {
                    match runtime.probe(&Placement::new(&b.namespace), env_id).await {
                        Ok(p) => probe = p,
                        Err(e) => {
                            tracing::warn!(env = env_id, error = %e, "probe failed, assuming empty");
                        }
                    }
                } else {
                    tracing::warn!(
                        env = env_id,
                        "probe failed, assuming empty (no sandbox backend)"
                    );
                }
            }
            (env, backend, probe)
        };
        let profile = start_profile(cfg, &env);

        let setup_complete = backend.as_ref().is_some_and(|b| b.setup_complete);
        let start_path = StartPath::for_state(
            &env.state,
            StartPath::from_launch_type(Some(probe.launch_type.as_str())),
        );
        let mut action = next_create_action(&env.state, backend.as_ref(), setup_complete, &probe);
        if env.state == "creating"
            && backend.as_ref().is_some_and(|b| {
                crate::sandbox::direct_pool::is_direct_claim_name(&b.claim_name)
                    && b.pod_uid.is_none()
            })
        {
            // A direct warm-Pod create whose TX1 leased a slot (and possibly
            // patched Pod identity labels) but has not yet committed TX2's
            // workspace binding must resume through `try_direct_warm_create`,
            // never jump to `MarkRunning` unbound.
            action = CreateAction::CreateClaim;
        }
        if action == CreateAction::ResumeWorkspace && workspace_resumed {
            // One resume per attempt. A Sandbox suspended again meanwhile must
            // not loop here; the bounded readiness wait records the failure.
            action = CreateAction::WaitForReady;
        }
        tracing::info!(env = env_id, state = env.state, action = %action, "create loop");

        if create_action_requires_runtime_identity(action) {
            let backend = backend.as_ref().expect("ready runtime requires backend");
            let observed = ReconciledRuntime::observe(&env, backend, &probe);
            let step = runtime_identity_step(
                reconciled_runtime.as_ref(),
                fresh_warm_bind.take(),
                &observed,
                backend,
            );
            if step != RuntimeIdentityStep::Reuse {
                reconciled_runtime = None;
                let states = [env.state.as_str()];
                let result = match &step {
                    RuntimeIdentityStep::Confirm(fresh) => confirm_fresh_warm_bind(
                        ctx, &env, backend, authority, &states, &probe, fresh,
                    )
                    .await
                    .map(|()| false),
                    _ => {
                        reconcile_or_refresh_runtime_identity(
                            ctx,
                            &env,
                            backend,
                            authority,
                            &states,
                            &probe,
                            !bootstrap_recovered,
                        )
                        .await
                    }
                };
                match result {
                    Ok(true) => {
                        bootstrap_recovered = true;
                        // The old probe must not overwrite the replacement's backend
                        // association or let setup act on the retired incarnation.
                        continue;
                    }
                    Ok(false) => {}
                    Err(error) => {
                        if reclaim_cold(ctx, &env, authority, &error).await {
                            reclaimed_cold = true;
                            continue;
                        }
                        if env.never_ran
                            && end_failed_create(ctx, &svc, authority, env_id, &error).await?
                        {
                            return Ok(None);
                        }
                        return Err(error);
                    }
                }
                reconciled_runtime = Some(observed);
            }
        } else {
            reconciled_runtime = None;
            if !keeps_fresh_warm_bind(action) {
                fresh_warm_bind = None;
            }
        }

        match action {
            CreateAction::Done => {
                // Setup completed earlier, so nothing else comes after this.
                if let Some(marks) = &deferred_pod_marks {
                    marks.record_in(ctx, authority).await;
                }
                return Ok(None);
            }

            CreateAction::ResumeWorkspace => {
                let backend = backend.as_ref().expect("resume_workspace requires backend");
                if let Err(e) = resume_suspended_workspace(ctx, &env, backend, authority).await {
                    record_error(
                        &svc,
                        authority,
                        env_id,
                        &format!("resume suspended workspace: {e:#}"),
                    )
                    .await?;
                    return Err(e);
                }
                workspace_resumed = true;
                // The next probe observes the resumed Sandbox and waits for
                // its Claim through the ordinary readiness path.
            }

            CreateAction::WaitForReady => {
                let started = std::time::Instant::now();
                emit_authoritative_environment_log_for_states(
                    authority,
                    CREATE_MUTATION_STATES,
                    "wait_for_ready",
                    "started",
                    "",
                    None,
                )
                .await?;
                tracing::info!(env = env_id, "waiting for claim ready");
                let backend = backend.as_ref().expect("wait_for_ready requires backend");
                let runtime = match ctx.require_runtime() {
                    Ok(runtime) => runtime,
                    Err(e) => {
                        emit_authoritative_environment_log_for_states(
                            authority,
                            CREATE_MUTATION_STATES,
                            "wait_for_ready",
                            "failed",
                            &format!("{e:#}"),
                            duration_meta(started),
                        )
                        .await?;
                        record_error(
                            &svc,
                            authority,
                            env_id,
                            &format!("wait for sandbox ready: {e:#}"),
                        )
                        .await?;
                        return Err(e);
                    }
                };
                let placement = Placement::new(&backend.namespace);
                if create_retry_recovery_required(&env.state)
                    && let Err(e) = replace_terminal_workspace_pod(
                        ctx,
                        &env,
                        authority,
                        env_id,
                        &env.isolation_tier,
                        runtime,
                        &placement,
                    )
                    .await
                {
                    emit_authoritative_environment_log_for_states(
                        authority,
                        CREATE_MUTATION_STATES,
                        "wait_for_ready",
                        "failed",
                        &format!("{e:#}"),
                        duration_meta(started),
                    )
                    .await?;
                    record_error(
                        &svc,
                        authority,
                        env_id,
                        &format!("replace terminal workspace Pod: {e:#}"),
                    )
                    .await?;
                    return Err(e);
                }
                if let Err(e) = wait_with_early_bind(
                    ctx,
                    &env,
                    authority,
                    CREATE_MUTATION_STATES,
                    authority.run_while_authoritative_for_states(
                        CREATE_MUTATION_STATES,
                        readiness_wait(front_door_hosts::wait_ready(
                            ctx,
                            &placement,
                            env_id,
                            ready_timeout_for_environment(&ctx.sandbox_cfg, &env),
                        )),
                    ),
                )
                .await
                {
                    emit_authoritative_environment_log_for_states(
                        authority,
                        CREATE_MUTATION_STATES,
                        "wait_for_ready",
                        "failed",
                        &wait_failure_log(&e, env.never_ran),
                        start_failure_text::log_meta(&e, duration_meta(started)),
                    )
                    .await?;
                    if let Some(refusal) = no_capacity_refusal(&e) {
                        refuse_for_no_capacity(
                            ctx,
                            &svc,
                            authority,
                            env_id,
                            scheduling_refusal_outcome(env.never_ran, refusal),
                            CREATE_MUTATION_STATES,
                            refusal,
                        )
                        .await?;
                        return Ok(None);
                    }
                    if reclaim_cold(ctx, &env, authority, &e).await {
                        reclaimed_cold = true;
                        continue;
                    }
                    if env.never_ran && end_failed_create(ctx, &svc, authority, env_id, &e).await? {
                        return Ok(None);
                    }
                    record_error(
                        &svc,
                        authority,
                        env_id,
                        &format!("wait for sandbox ready: {e:#}"),
                    )
                    .await?;
                    return Err(e);
                }
                let elapsed = started.elapsed();
                emit_authoritative_environment_log_for_states(
                    authority,
                    CREATE_MUTATION_STATES,
                    "wait_for_ready",
                    "completed",
                    "",
                    elapsed_meta(elapsed),
                )
                .await?;
                observe_create_stage(StartStage::WaitForReady, start_path, profile, elapsed);
            }

            CreateAction::EnsureNamespace => {
                emit_create_log(authority, "ensure_namespace", "started", "", None).await?;
                if let Some(runtime) = &ctx.runtime {
                    authority
                        .run_external_mutation(
                            CREATE_MUTATION_STATES,
                            runtime.ensure_placement(&Placement::new(&cfg.sandbox_namespace)),
                        )
                        .await?;
                }
                upsert_backend_namespace(authority, &cfg.sandbox_namespace).await?;
                emit_create_log(authority, "ensure_namespace", "completed", "", None).await?;
                if routes == Routes::WarmOnly {
                    skip_next_probe = true;
                }
            }

            // `create_claim` measures creating the environment-scoped
            // template, shadow pool, claim and gateway objects. The readiness
            // wait that follows is its own `access_ready` stage; earlier
            // `create_claim` samples included that wait.
            CreateAction::CreateClaim => {
                let started = std::time::Instant::now();
                if !inline_claim_started {
                    emit_create_log(authority, "create_claim", "started", "", None).await?;
                }
                if env.state == "pending"
                    && let Err(e) = svc.transition(env_id, "pending", "creating").await
                {
                    authority.ensure().await?;
                    tracing::warn!(error = %e, "CAS to creating failed");
                }
                let mut confidential_storage_manifest_uri = None;
                if env.isolation_tier == "confidential" {
                    let Some(storage) = ctx.confidential_storage.as_ref() else {
                        let error =
                            anyhow::anyhow!("confidential storage providers are not configured");
                        emit_create_log(
                            authority,
                            "create_claim",
                            "failed",
                            &format!("{error:#}"),
                            duration_meta(started),
                        )
                        .await?;
                        record_error(
                            &svc,
                            authority,
                            env_id,
                            &format!("key provisioning: {error:#}"),
                        )
                        .await?;
                        return Err(error);
                    };
                    // #4281: at most a bounded number of confidential
                    // activations run at once; this one waits for a slot.
                    let namespace = backend
                        .as_ref()
                        .map(|b| b.namespace.as_str())
                        .filter(|namespace| !namespace.is_empty())
                        .unwrap_or(cfg.sandbox_namespace.as_str());
                    if let Err(error) = super::confidential_slots::acquire(
                        ctx,
                        namespace,
                        authority,
                        CREATE_MUTATION_STATES,
                        env_id,
                    )
                    .await
                    {
                        emit_create_log(
                            authority,
                            "create_claim",
                            "failed",
                            &format!("{error:#}"),
                            duration_meta(started),
                        )
                        .await?;
                        record_error(
                            &svc,
                            authority,
                            env_id,
                            &format!("confidential capacity: {error:#}"),
                        )
                        .await?;
                        return Err(error);
                    }
                    match authority
                        .run_external_mutation(
                            CREATE_MUTATION_STATES,
                            storage.ensure_ready(env_id, env.disk_gb),
                        )
                        .await
                    {
                        Ok(uri) => confidential_storage_manifest_uri = Some(uri),
                        Err(error) => {
                            emit_create_log(
                                authority,
                                "create_claim",
                                "failed",
                                &format!("{error:#}"),
                                duration_meta(started),
                            )
                            .await?;
                            record_error(
                                &svc,
                                authority,
                                env_id,
                                &format!("key provisioning: {error:#}"),
                            )
                            .await?;
                            return Err(error);
                        }
                    }
                }
                let (image_ref, template_base, mut intent, seeded_pool) =
                    if let Some(seed) = active_inline_seed.take() {
                        (
                            seed.image_ref,
                            seed.template_base,
                            seed.intent,
                            Some(seed.pool_name),
                        )
                    } else {
                        let (image_ref, template_base) =
                            match load_environment_template_config(&ctx.pool, &env).await {
                                Ok(v) => v,
                                Err(e) => {
                                    emit_create_log(
                                        authority,
                                        "create_claim",
                                        "failed",
                                        &format!("{e:#}"),
                                        None,
                                    )
                                    .await?;
                                    record_error(
                                        &svc,
                                        authority,
                                        env_id,
                                        &format!("template config: {e:#}"),
                                    )
                                    .await?;
                                    return Err(e);
                                }
                            };
                        let intent = environment_rendering_intent(
                            &image_ref,
                            &template_base,
                            &env,
                            authority.operation_generation(),
                        )?;
                        (image_ref, template_base, intent, None)
                    };
                intent.identity.confidential_storage_manifest_uri =
                    confidential_storage_manifest_uri.unwrap_or_default();
                ctx.require_runtime()?.check_rendering(&intent)?;
                if let Err(e) = ctx.require_runtime()?.check_runtime_profile(&intent) {
                    emit_create_log(
                        authority,
                        "create_claim",
                        "failed",
                        &e,
                        duration_meta(started),
                    )
                    .await?;
                    record_error(&svc, authority, env_id, &format!("runtime profile: {e}")).await?;
                    anyhow::bail!(e);
                }
                let authorized = match authorize_confidential_runtime(
                    ctx,
                    intent.clone(),
                    authority,
                    CREATE_MUTATION_STATES,
                )
                .await
                {
                    Ok(authorized) => authorized.authorized,
                    Err(e) => {
                        emit_create_log(
                            authority,
                            "create_claim",
                            "failed",
                            &format!("{e:#}"),
                            duration_meta(started),
                        )
                        .await?;
                        record_error(
                            &svc,
                            authority,
                            env_id,
                            &format!("init-data authorization: {e:#}"),
                        )
                        .await?;
                        return Err(e);
                    }
                };
                let claim_opts = environment_claim_opts(
                    &image_ref,
                    &template_base,
                    &env,
                    authority.operation_generation(),
                );

                let backend = backend
                    .as_ref()
                    .expect("create_claim requires backend namespace");
                let runtime = match ctx.require_runtime() {
                    Ok(runtime) => runtime,
                    Err(e) => {
                        emit_create_log(
                            authority,
                            "create_claim",
                            "failed",
                            &format!("{e:#}"),
                            duration_meta(started),
                        )
                        .await?;
                        record_error(&svc, authority, env_id, &format!("claim: {e:#}")).await?;
                        return Err(e);
                    }
                };
                let placement = Placement::new(&backend.namespace);

                // #7060: if a prior attempt already leased a direct warm-Pod slot for
                // this environment, resume it idempotently and never fall through to a
                // cold SandboxClaim (which would overwrite the backend row and leak the
                // leased direct Pod + PVC). Otherwise, when CODEWIRE_DIRECT_WARM_POOL=true,
                // lease a pre-attested direct warm-Pod slot before falling back to cold.
                let already_direct =
                    crate::sandbox::direct_pool::is_direct_claim_name(&backend.claim_name);
                let direct_target = if already_direct {
                    None
                } else if !reclaimed_cold {
                    direct_warm::match_direct_warm_pool(cfg, &env, &image_ref, &intent)
                } else {
                    None
                };
                if already_direct || direct_target.is_some() {
                    match direct_warm::try_direct_warm_create(
                        ctx,
                        authority,
                        &env,
                        &intent,
                        direct_target.as_ref(),
                    )
                    .await
                    {
                        Ok(Some(handover)) => return Ok(Some(handover)),
                        Ok(None) if already_direct => {
                            anyhow::bail!(
                                "leased direct warm-Pod slot missing for environment {env_id}"
                            );
                        }
                        Ok(None) => {
                            if routes == Routes::WarmOnly {
                                emit_create_log(authority, "create_claim", "deferred", "", None)
                                    .await?;
                                return Ok(None);
                            }
                        }
                        Err(e) => {
                            if direct_warm::direct_create_authority_lost(&e) {
                                return Err(e);
                            }
                            emit_create_log(
                                authority,
                                "access_ready",
                                "failed",
                                &wait_failure_log(&e, env.never_ran),
                                start_failure_text::log_meta(&e, None),
                            )
                            .await?;
                            if env.never_ran
                                && end_failed_create(ctx, &svc, authority, env_id, &e).await?
                            {
                                return Ok(None);
                            }
                            record_error(
                                &svc,
                                authority,
                                env_id,
                                &format!("direct warm create: {e:#}"),
                            )
                            .await?;
                            return Err(e);
                        }
                    }
                }

                // Program #2238 C3: claim from a shared warm pool only when
                // every routing condition holds; otherwise cold, unchanged.
                // The shared rendering is never written for one environment.
                let (pick, claim_path) = if let Some(pool_name) = seeded_pool
                    && !reclaimed_cold
                {
                    pool_route::record_pool_route();
                    tracing::info!(env = env_id, pool = %pool_name, "create: claiming from a warm pool");
                    (Pick::Pool(pool_name), StartPath::Warm)
                } else {
                    let route = pool_route::route(
                        cfg,
                        &env,
                        &image_ref,
                        &intent,
                        runtime,
                        &placement,
                        reclaimed_cold,
                    )
                    .await;
                    match &route {
                        pool_route::Route::Pool { name } => {
                            tracing::info!(env = env_id, pool = %name, "create: claiming from a warm pool");
                            (Pick::Pool(name.clone()), StartPath::Warm)
                        }
                        pool_route::Route::Cold(_) => (Pick::Cold, StartPath::Cold),
                    }
                };
                if claim_path == StartPath::Cold && routes == Routes::WarmOnly {
                    emit_create_log(authority, "create_claim", "deferred", "", None).await?;
                    return Ok(None);
                }
                if claim_path == StartPath::Cold {
                    // Its error names the step: "template" or "shadow pool".
                    // The driver first refuses a claim whose template isn't
                    // the environment's own.
                    if let Err(e) = run_template_mutation(
                        authority,
                        &intent,
                        CREATE_MUTATION_STATES,
                        runtime.prepare_cold_claim(
                            &placement,
                            &intent,
                            &claim_opts,
                            authorized.as_ref(),
                        ),
                    )
                    .await
                    {
                        emit_create_log(
                            authority,
                            "create_claim",
                            "failed",
                            &format!("{e:#}"),
                            duration_meta(started),
                        )
                        .await?;
                        record_error(&svc, authority, env_id, &format!("{e:#}")).await?;
                        return Err(e);
                    }
                }
                let mut claim_revision = None;
                let mut claim_freshly_created = false;
                let claim_result = async {
                    let (mut guard, current) = authority
                        .begin_external_mutation_with_env(CREATE_MUTATION_STATES)
                        .await?;
                    validate_template_metadata(&current, &intent)?;
                    let created = await_external_mutation(runtime.claim_with_details(
                        &placement,
                        &claim_opts,
                        &pick,
                    ))
                    .await?;
                    let claim = created.claim;
                    claim_freshly_created = created.freshly_created;
                    if !created.freshly_created {
                        await_external_mutation(runtime.reconcile_identity(&claim)).await?;
                    }
                    claim_revision = created.resource_version;
                    let (created_claim_name, claim_uid) = (claim.name, claim.uid);
                    #[cfg(feature = "kind-e2e")]
                    super::fencing_evidence::hold_claim_row_lock(
                        env_id,
                        &created_claim_name,
                        &claim_uid,
                    )
                    .await?;
                    let claim_elapsed = started.elapsed();
                    if claim_path == StartPath::Warm {
                        inline_warm::record_warm_claim_bookkeeping(
                            guard.transaction(),
                            env_id,
                            &created_claim_name,
                            &claim_uid,
                            elapsed_meta(claim_elapsed),
                            ACCESS_READY_STARTED_MESSAGE,
                        )
                        .await?;
                    } else {
                        let result = sqlx::query(
                            "UPDATE sandbox_environment_backend
                                SET sandbox_claim_name = $1, sandbox_claim_uid = $2
                              WHERE environment_id = $3",
                        )
                        .bind(&created_claim_name)
                        .bind(&claim_uid)
                        .bind(env_id)
                        .execute(&mut **guard.transaction())
                        .await?;
                        if result.rows_affected() != 1 {
                            anyhow::bail!("sandbox backend row missing during claim bookkeeping");
                        }
                    }
                    guard.commit().await?;
                    Ok::<_, anyhow::Error>((created_claim_name, claim_uid, claim_elapsed))
                }
                .await;
                let (created_claim_name, claim_uid, warm_claim_elapsed) = match claim_result {
                    Ok(v) => v,
                    Err(e) => {
                        // The Kubernetes create may already have succeeded even when
                        // bookkeeping fails. Keep its environment-scoped dependencies so
                        // an idempotent retry can adopt the claim; destroy owns their final
                        // removal if the environment is abandoned.
                        emit_create_log(
                            authority,
                            "create_claim",
                            "failed",
                            &format!("{e:#}"),
                            duration_meta(started),
                        )
                        .await?;
                        record_error(&svc, authority, env_id, &format!("claim: {e:#}")).await?;
                        return Err(e);
                    }
                };
                // Overlap `ensure_access` (including the direct-UDP Service)
                // with warm-pool `SandboxClaim` adoption while gating
                // `write_binding` on `pre_bind_access` (#6836, #6790).
                let (pre_bind_access, post_bind_tx, mut concurrent_bridge) =
                    match warm_bridge::start_create_access_and_bridge(
                        ctx,
                        authority,
                        &intent,
                        &placement,
                        CREATE_MUTATION_STATES,
                        claim_path,
                        claim_freshly_created,
                    )
                    .await
                    {
                        Ok(wired) => (
                            wired.pre_bind_access,
                            wired.post_bind_tx,
                            wired.task.map(AbortOnDrop),
                        ),
                        Err(e) => {
                            emit_create_log(
                                authority,
                                "create_claim",
                                "failed",
                                &format!("{e:#}"),
                                duration_meta(started),
                            )
                            .await?;
                            record_error(&svc, authority, env_id, &format!("gateway stack: {e:#}"))
                                .await?;
                            return Err(e);
                        }
                    };
                let claim_elapsed = if claim_path == StartPath::Warm {
                    warm_claim_elapsed
                } else {
                    let elapsed = started.elapsed();
                    emit_create_log(
                        authority,
                        "create_claim",
                        "completed",
                        "",
                        elapsed_meta(elapsed),
                    )
                    .await?;
                    elapsed
                };
                observe_create_stage(StartStage::CreateClaim, claim_path, profile, claim_elapsed);

                // The gateway serves readiness only after it reaches the
                // workspace daemon, so this wait covers the workspace cold
                // start up to the daemon listening. An identity-free daemon
                // listens once bound, and `bind_before_ready` records that
                // binding beside this wait as soon as the Pod's containers
                // have started (design §10, amended), so the daemon is
                // reachable before Docker is ready and the next pass may still
                // wait for the claim (`wait_for_ready`). Same metadata shape as
                // the restart path, less the Pod IP, which the backend row
                // records once a probe sees it.
                let gateway_started = std::time::Instant::now();
                let mut early_bind_path = None;
                if claim_path != StartPath::Warm {
                    emit_create_log(
                        authority,
                        "access_ready",
                        "started",
                        ACCESS_READY_STARTED_MESSAGE,
                        None,
                    )
                    .await?;
                }
                // #6790: the early bind watches the new Claim's adoption from
                // its creation revision and tells the access probe the bound
                // Pod's address, so neither waits on a poll.
                let (bound_pod_tx, bound_pod_rx) = tokio::sync::watch::channel(None);
                let mut seed_env = env.clone();
                if seed_env.state == "pending" {
                    seed_env.state = "creating".to_owned();
                }
                let mut seed_backend = backend.clone();
                seed_backend.claim_name = created_claim_name;
                seed_backend.claim_uid = claim_uid;
                let mut pending_identity = None;
                let gateway_result = wait_with_fast_early_bind_recording(
                    ctx,
                    &env,
                    authority,
                    CREATE_MUTATION_STATES,
                    FastBindContext {
                        initial_claim_rv: claim_revision.clone(),
                        binding_notifications: ctx.binding_notifications.clone(),
                        bound_pod_tx: Some(bound_pod_tx),
                        pre_bind_access,
                        seed_env: Some(seed_env),
                        seed_backend: Some(seed_backend),
                    },
                    post_bind_tx.map(|tx| (tx, routes == Routes::WarmOnly)),
                    authority.run_while_authoritative_for_states(
                        CREATE_MUTATION_STATES,
                        readiness_wait(front_door_hosts::prove_access_fast(
                            ctx,
                            &placement,
                            env_id,
                            ready_timeout_for_environment(&ctx.sandbox_cfg, &env),
                            &RecordedHostKeys(&ctx.pool),
                            Some(bound_pod_rx),
                        )),
                    ),
                )
                .await
                .map(|(pod_uid, early, pending)| {
                    // #3627: this wait bound the warm member and then reached
                    // its bound daemon, so the next ready action need not
                    // bind, apply the access stack or probe it again.
                    early_bind_path = early.as_ref().map(|early| early.recorded.path);
                    fresh_warm_bind = early.and_then(FreshWarmBind::from_early_bind);
                    pending_identity = pending;
                    pod_uid
                });
                let gateway_elapsed = gateway_started.elapsed();
                let gateway_meta = Some(serde_json::json!({
                    "duration_ms": duration_ms(gateway_elapsed),
                    "namespace": backend.namespace,
                }));
                let proven = match gateway_result {
                    Ok(pod_uid) => pod_uid,
                    Err(e) => {
                        drop(concurrent_bridge.take());
                        emit_create_log(
                            authority,
                            "access_ready",
                            "failed",
                            &wait_failure_log(&e, env.never_ran),
                            start_failure_text::log_meta(&e, gateway_meta),
                        )
                        .await?;
                        if let Some(refusal) = no_capacity_refusal(&e) {
                            refuse_for_no_capacity(
                                ctx,
                                &svc,
                                authority,
                                env_id,
                                scheduling_refusal_outcome(env.never_ran, refusal),
                                CREATE_MUTATION_STATES,
                                refusal,
                            )
                            .await?;
                            return Ok(None);
                        }
                        if reclaim_cold(ctx, &env, authority, &e).await {
                            reclaimed_cold = true;
                            continue;
                        }
                        if env.never_ran
                            && end_failed_create(ctx, &svc, authority, env_id, &e).await?
                        {
                            return Ok(None);
                        }
                        record_error(&svc, authority, env_id, &format!("gateway stack: {e:#}"))
                            .await?;
                        return Err(e);
                    }
                };
                // #3684: start the daemon readiness read immediately so it
                // overlaps with `since_accepted`, `concurrent_bridge`, and the
                // `access_ready` log write (#6790).
                daemon_read = Some(DaemonRead::spawn_at(
                    ctx,
                    &backend.namespace,
                    env_id,
                    fresh_warm_bind
                        .as_ref()
                        .filter(|fresh| fresh.runtime.pod_uid == proven)
                        .map(|fresh| fresh.runtime.pod_ip.as_str())
                        .filter(|ip| !ip.is_empty()),
                ));
                let accepted = match create_milestone_path(&env.state, claim_path) {
                    Some(_) => since_accepted(&ctx.pool, env_id).await,
                    None => None,
                };
                if let Some(handle) = concurrent_bridge.take() {
                    let bridge_result = handle
                        .join()
                        .await
                        .map_err(|e| anyhow::anyhow!("concurrent warm-bridge task failed: {e}"))
                        .and_then(|res| res);
                    if let Err(e) = bridge_result {
                        record_error(&svc, authority, env_id, &format!("gateway stack: {e:#}"))
                            .await?;
                        return Err(e);
                    }
                }
                proven_pod_uid = Some(proven);
                emit_create_log(
                    authority,
                    "access_ready",
                    "completed",
                    "",
                    with_since_accepted(gateway_meta, accepted),
                )
                .await?;
                // A pool Claim's Sandbox is warm only when the controller
                // adopted a member; with none ready it was created cold.
                let gateway_path = match (claim_path, early_bind_path) {
                    // The bind this wait recorded already told an adopted
                    // member from a cold one.
                    (StartPath::Warm, Some(path)) => path,
                    (StartPath::Warm, None) => runtime
                        .probe(&placement, env_id)
                        .await
                        .map(|probe| StartPath::from_launch_type(Some(probe.launch_type.as_str())))
                        .unwrap_or(StartPath::Cold),
                    (path, _) => path,
                };
                observe_create_stage(
                    StartStage::AccessReady,
                    gateway_path,
                    profile,
                    gateway_elapsed,
                );
                if let Some(since) = accepted {
                    record_create_milestone(
                        env_id,
                        CreateMilestone::AccessReady,
                        gateway_path,
                        profile,
                        since,
                    );
                }
                if routes == Routes::WarmOnly
                    && let Some(fresh) = fresh_warm_bind.take()
                    && let Some(handover) = warm_finish::finish_fresh_warm_bind_inline(
                        runtime,
                        authority,
                        fresh,
                        proven_pod_uid.clone().unwrap_or_default(),
                        daemon_read.take(),
                        pending_identity.take(),
                    )
                    .await?
                {
                    return Ok(Some(handover));
                }
            }

            CreateAction::StoreBackend => {
                update_backend_pod_info(authority, &probe.pod_ip, &probe.pod_name).await?;
                emit_create_log(authority, "store_backend", "completed", "", None).await?;
            }

            CreateAction::MarkRunning => {
                // #4281: the member is ready, so its activation is over.
                if env.isolation_tier == "confidential" {
                    super::confidential_slots::release_after_ready(&ctx.pool, env_id).await;
                }
                let entered_running = match svc.transition(env_id, &env.state, "running").await {
                    Ok(()) => true,
                    Err(e) => {
                        authority.ensure().await?;
                        tracing::warn!(env = env_id, from = env.state, error = %e, "CAS to running failed");
                        false
                    }
                };
                if let Err(e) = svc.mark_started(env_id).await {
                    authority.ensure().await?;
                    tracing::warn!(env = env_id, error = %e, "mark started failed");
                }
                if entered_running {
                    if let Some(reconciled) = reconciled_runtime.as_mut() {
                        reconciled.entered_running();
                    }
                    if records_pod_start_marks(action) {
                        let namespace = backend.as_ref().map(|backend| backend.namespace.clone());
                        if defers_pod_start_marks(start_path) {
                            deferred_pod_marks = Some(DeferredPodMarks {
                                namespace,
                                probe: probe.clone(),
                                path: start_path,
                                profile,
                            });
                        } else {
                            let volumes = namespace.as_deref().and_then(|namespace| {
                                volume_reader(ctx.runtime.as_deref(), namespace)
                            });
                            record_pod_start_marks(
                                &ctx.pool,
                                authority,
                                volumes.as_ref(),
                                &probe,
                                start_path,
                                profile,
                            )
                            .await?;
                        }
                    }
                }
                emit_running_log(authority, "mark_running", "completed", "", None).await?;
            }

            CreateAction::PublishSetup => {
                // D3: the create handler never publishes setup. Its caller
                // runs it: the workflow's Setup activity, the claim-and-create
                // activity itself for an environment with no setup work
                // (#3684), or the reconcile recovery path. The log entry
                // marks the create handler complete.
                if let Some(daemon) = match daemon_read.take() {
                    Some(read) => read.finish().await,
                    None => None,
                } {
                    daemon_ready = daemon.state == "ready";
                    defaults_generation = daemon.defaults_generation;
                    let (message, metadata) = super::setup::daemon_ready_log(&daemon);
                    emit_running_log(
                        authority,
                        "daemon_ready",
                        "completed",
                        &message,
                        Some(metadata),
                    )
                    .await?;
                }
                emit_running_log(authority, "publish_setup", "completed", "", None).await?;
                let Some(runtime) = reconciled_runtime else {
                    if let Some(marks) = &deferred_pod_marks {
                        marks.record_in(ctx, authority).await;
                    }
                    return Ok(None);
                };
                return Ok(Some(CreateHandover {
                    runtime,
                    proven_pod_uid: proven_pod_uid.take(),
                    defaults_generation,
                    daemon_ready,
                    pod_marks: deferred_pod_marks,
                }));
            }
        }
    }
}

async fn emit_create_log(
    authority: &ActivityAuthority,
    phase: &str,
    status: &str,
    message: &str,
    metadata: Option<serde_json::Value>,
) -> anyhow::Result<()> {
    emit_authoritative_environment_log_for_states(
        authority,
        CREATE_MUTATION_STATES,
        phase,
        status,
        message,
        metadata,
    )
    .await
}

async fn emit_running_log(
    authority: &ActivityAuthority,
    phase: &str,
    status: &str,
    message: &str,
    metadata: Option<serde_json::Value>,
) -> anyhow::Result<()> {
    emit_authoritative_environment_log_for_states(
        authority,
        &["running"],
        phase,
        status,
        message,
        metadata,
    )
    .await
}

fn duration_meta(started: std::time::Instant) -> Option<serde_json::Value> {
    elapsed_meta(started.elapsed())
}

fn elapsed_meta(elapsed: Duration) -> Option<serde_json::Value> {
    Some(serde_json::json!({ "duration_ms": duration_ms(elapsed) }))
}

const ACCESS_READY_STARTED_MESSAGE: &str = "Waiting for SSH access";

/// What one runtime identity reconciliation in this create attempt checked:
/// the environment row it rendered from, the recorded Claim association, and
/// the exact Pod incarnation and address the probe observed.
///
/// Every ready action (`store_backend`, `mark_running`, `publish_setup`,
/// `done`) needs a reconciled runtime. A cold create reaches two or three of
/// them back to back on one Pod, and each repeat re-read the Claim, Sandbox,
/// Pod and bootstrap objects, re-applied the gateway stack and waited for
/// its readiness again: about 0.25 s on Dev, or 1.25 s when that readiness
/// poll missed once. A repeat now runs whenever any of these inputs changed.
/// The only change it allows is the `running` state this attempt's own
/// `mark_running` committed; every later write still checks authority for
/// its own states.
#[derive(Debug, Clone, PartialEq)]
pub struct ReconciledRuntime {
    environment: EnvironmentRow,
    namespace: String,
    claim_name: String,
    claim_uid: String,
    pod_name: String,
    pod_uid: String,
    pod_ip: String,
}

impl ReconciledRuntime {
    pub(super) fn observe(
        environment: &EnvironmentRow,
        backend: &BackendRow,
        probe: &RuntimeProbe,
    ) -> Self {
        Self {
            environment: environment.clone(),
            namespace: backend.namespace.clone(),
            claim_name: backend.claim_name.clone(),
            claim_uid: backend.claim_uid.clone(),
            pod_name: probe.pod_name.clone(),
            pod_uid: probe.pod_uid.clone(),
            pod_ip: probe.pod_ip.clone(),
        }
    }

    /// Record the state transition this attempt itself just committed.
    fn entered_running(&mut self) {
        self.environment.state = "running".to_string();
        self.environment.never_ran = false;
    }

    /// A later observation sees exactly this runtime, and the backend's
    /// bound-Pod pointer, which a release clears, still names its Pod: the
    /// same test as [`FreshWarmBind::matches`].
    pub(super) fn unchanged(
        &self,
        environment: &EnvironmentRow,
        backend: &BackendRow,
        probe: &RuntimeProbe,
    ) -> bool {
        *self == Self::observe(environment, backend, probe)
            && backend.pod_uid.as_deref() == Some(probe.pod_uid.as_str())
    }
}

/// What a create that handed over at `publish_setup` tells a setup in the
/// same activity (#3684): the runtime it reconciled for that last ready
/// action, and the Pod its `access_ready` fully proved, if any.
#[derive(Debug, Clone)]
pub struct CreateHandover {
    runtime: ReconciledRuntime,
    proven_pod_uid: Option<String>,
    /// The generation the proven daemon reports having written the saved
    /// project defaults and Git author for.
    defaults_generation: Option<i64>,
    /// Whether `DaemonRead` observed `DaemonState::Ready` on the proven Pod.
    daemon_ready: bool,
    /// A warm member's start marks, not yet written.
    pod_marks: Option<DeferredPodMarks>,
}

impl CreateHandover {
    /// Writes the start marks this create left for after "ready".
    pub(super) async fn record_pod_start_marks(
        &self,
        ctx: &WorkerContext,
        authority: &ActivityAuthority,
    ) {
        if let Some(marks) = &self.pod_marks {
            marks.record_in(ctx, authority).await;
        }
    }

    /// Writes the observational start marks in the background so inline create
    /// responses return as soon as setup commits.
    pub(super) fn spawn_pod_start_marks(&self, ctx: &WorkerContext, authority: &ActivityAuthority) {
        let Some(marks) = self.pod_marks.clone() else {
            return;
        };
        let pool = ctx.pool.clone();
        let runtime = ctx.runtime.clone();
        let authority = authority.clone();
        tokio::spawn(async move {
            let volumes = marks
                .namespace
                .as_deref()
                .and_then(|namespace| volume_reader(runtime.as_deref(), namespace));
            marks.record(&pool, volumes.as_ref(), &authority).await;
        });
    }

    pub(super) fn runtime(&self) -> &ReconciledRuntime {
        &self.runtime
    }

    /// The full access proof reached exactly the Pod of the runtime handed
    /// over, so setup's own health check would repeat it.
    pub(super) fn proved_its_runtime(&self) -> bool {
        self.proven_pod_uid
            .as_deref()
            .is_some_and(|proven| !proven.is_empty() && proven == self.runtime.pod_uid)
    }

    /// The proven daemon wrote the defaults for exactly the live binding
    /// `(pod_uid, operation_generation)` of the runtime handed over. The
    /// binding's generation, not the environment's: it is the one the daemon
    /// was bound with, and the environment's may move on after it.
    pub(super) fn daemon_wrote_defaults(&self, binding: Option<(&str, i64)>) -> bool {
        self.proved_its_runtime()
            && binding.is_some_and(|(pod_uid, generation)| {
                pod_uid == self.runtime.pod_uid && self.defaults_generation == Some(generation)
            })
    }

    /// Whether create's daemon read already observed `DaemonState::Ready` on
    /// the proven Pod, allowing inline no-op setup completion and letting
    /// clients treat the returned running+complete environment as ready.
    pub(super) fn daemon_is_ready(&self) -> bool {
        self.proved_its_runtime() && self.daemon_ready
    }
}

/// The daemon status read that runs beside create's tail after its full
/// access proof (#3684). Dropping it aborts the read.
struct AbortOnDrop<T>(tokio::task::JoinHandle<T>);

impl<T> AbortOnDrop<T> {
    async fn join(mut self) -> Result<T, tokio::task::JoinError> {
        (&mut self.0).await
    }
}

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct DaemonRead(tokio::task::JoinHandle<Option<super::setup::DaemonReadiness>>);

impl DaemonRead {
    fn spawn_at(ctx: &WorkerContext, namespace: &str, env_id: &str, pod_ip: Option<&str>) -> Self {
        Self(tokio::spawn(super::setup::read_daemon_readiness(
            ctx.pool.clone(),
            ctx.runtime.clone(),
            ctx.sandbox_cfg.session_secret.clone(),
            namespace.to_owned(),
            env_id.to_owned(),
            pod_ip.map(str::to_owned),
        )))
    }

    async fn finish(mut self) -> Option<super::setup::DaemonReadiness> {
        (&mut self.0).await.ok().flatten()
    }
}

impl Drop for DaemonRead {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub(super) use warm_finish::FreshWarmBind;
use warm_finish::PendingRuntimeIdentity;

/// What a ready create action does about runtime identity.
#[derive(Debug, PartialEq)]
pub(super) enum RuntimeIdentityStep {
    /// This attempt already reconciled exactly this runtime.
    Reuse,
    /// This attempt just bound and reached exactly this runtime.
    Confirm(Box<FreshWarmBind>),
    /// Anything else: the full reconcile, with bootstrap recovery.
    Reconcile,
}

pub(super) fn runtime_identity_step(
    reconciled: Option<&ReconciledRuntime>,
    fresh: Option<FreshWarmBind>,
    observed: &ReconciledRuntime,
    backend: &BackendRow,
) -> RuntimeIdentityStep {
    if reconciled == Some(observed) {
        return RuntimeIdentityStep::Reuse;
    }
    match fresh {
        Some(fresh) if fresh.matches(observed, backend) => {
            RuntimeIdentityStep::Confirm(Box::new(fresh))
        }
        _ => RuntimeIdentityStep::Reconcile,
    }
}

/// A fresh warm bind waits through a `wait_for_ready` pass for its Claim to
/// report Ready. Any other action that is not a ready action (a resume, a new
/// Claim) drops it, and the first ready action consumes it.
fn keeps_fresh_warm_bind(action: CreateAction) -> bool {
    action == CreateAction::WaitForReady
}

/// The create action whose committed transition records the workspace Pod's
/// own start marks: `mark_running`, the one action every create path takes.
/// `store_backend` cannot own this: the leader's sandbox liveness loop stores
/// `pod_name` and `pod_ip` for `creating` environments every few seconds, so
/// during the gateway readiness wait it usually stores the Pod first and
/// create goes straight from `create_claim` to `mark_running`.
fn records_pod_start_marks(action: CreateAction) -> bool {
    action == CreateAction::MarkRunning
}

/// A warm member's start marks wait until after "ready" (#3684): it booted
/// before this create claimed it, so they are not part of this create's time,
/// and the user should not wait on writing them. A cold or resumed Pod's marks
/// are this start's own breakdown, which the CLI shows before it returns.
fn defers_pod_start_marks(path: StartPath) -> bool {
    path == StartPath::Warm
}

/// What [`record_pod_start_marks`] needs later, read at `mark_running`.
#[derive(Debug, Clone)]
struct DeferredPodMarks {
    namespace: Option<String>,
    probe: RuntimeProbe,
    path: StartPath,
    profile: StartProfile,
}

impl DeferredPodMarks {
    async fn record_in(&self, ctx: &WorkerContext, authority: &ActivityAuthority) {
        let volumes = self
            .namespace
            .as_deref()
            .and_then(|namespace| volume_reader(ctx.runtime.as_deref(), namespace));
        self.record(&ctx.pool, volumes.as_ref(), authority).await;
    }

    /// Timing is observational: the environment is ready by now, so a failed
    /// write, or a crash before this, only leaves the rows missing.
    async fn record(
        &self,
        pool: &sqlx::PgPool,
        volumes: Option<&VolumeReader<'_>>,
        authority: &ActivityAuthority,
    ) {
        if let Err(error) = record_pod_start_marks(
            pool,
            authority,
            volumes,
            &self.probe,
            self.path,
            self.profile,
        )
        .await
        {
            tracing::warn!(
                environment_id = authority.environment_id(),
                error = %error,
                "create: skip Pod start marks after a failed write"
            );
        }
    }
}

/// Rows carry the Pod UID and are written once per Pod, even when an error
/// retry reaches `mark_running` again for the same Pod. They are not journal
/// checkpoints. Only an unrecorded Pod reads its workspace volume's creation
/// (`volumes`), so a Pod costs that read once.
pub(super) async fn record_pod_start_marks(
    pool: &sqlx::PgPool,
    authority: &ActivityAuthority,
    volumes: Option<&VolumeReader<'_>>,
    probe: &RuntimeProbe,
    path: StartPath,
    profile: StartProfile,
) -> anyhow::Result<()> {
    if probe.pod_uid.is_empty() {
        return Ok(());
    }
    let recorded = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (
           SELECT 1 FROM environment_logs
            WHERE environment_id = $1
              AND phase = ANY($2)
              AND metadata->>'pod_uid' = $3
         )",
    )
    .bind(authority.environment_id())
    .bind(&POD_STAGE_PHASES[..])
    .bind(&probe.pod_uid)
    .fetch_one(pool)
    .await;
    match recorded {
        Ok(false) => {}
        Ok(true) => return Ok(()),
        Err(error) => {
            // Timing is observational; a failed read must not fail create.
            tracing::warn!(
                environment_id = authority.environment_id(),
                error = %error,
                "create: skip Pod start marks after a failed recorded-marks read"
            );
            return Ok(());
        }
    }
    let mut timeline = probe.pod_timeline.clone();
    if let Some(volumes) = volumes
        && !probe.workspace_pvc_name.is_empty()
    {
        match volumes
            .runtime
            .volume_created_at(&volumes.placement, probe)
            .await
        {
            Ok(created_at) => timeline.volume_created_at = created_at,
            // Timing is observational; the volume stages are left out.
            Err(error) => tracing::warn!(
                environment_id = authority.environment_id(),
                error = %error,
                "create: skip workspace volume start marks after a failed read"
            ),
        }
    }
    for timing in pod_stage_timings(&timeline, path) {
        emit_running_log(
            authority,
            timing.stage.as_str(),
            "completed",
            "",
            Some(timing.metadata(&probe.pod_uid, path)),
        )
        .await?;
        observe_create_stage(timing.stage, path, profile, timing.duration);
    }
    Ok(())
}

/// Observe a completed create stage after its durable log row committed.
fn observe_create_stage(
    stage: StartStage,
    path: StartPath,
    profile: StartProfile,
    elapsed: Duration,
) {
    start_metrics::observe_stage(stage, path, profile, elapsed);
}

/// What the start marks read the workspace volume's creation through.
pub(super) struct VolumeReader<'a> {
    runtime: &'a dyn RuntimeDriver,
    placement: Placement,
}

/// The reader at `namespace`, or `None` without a sandbox backend.
pub(super) fn volume_reader<'a>(
    runtime: Option<&'a dyn RuntimeDriver>,
    namespace: &str,
) -> Option<VolumeReader<'a>> {
    runtime.map(|runtime| VolumeReader {
        runtime,
        placement: Placement::new(namespace),
    })
}

async fn replace_terminal_workspace_pod(
    ctx: &WorkerContext,
    env: &EnvironmentRow,
    authority: &ActivityAuthority,
    env_id: &str,
    _isolation_tier: &str,
    runtime: &dyn RuntimeDriver,
    placement: &Placement,
) -> anyhow::Result<()> {
    let Some(stale) = runtime.terminal_member(placement, env_id).await? else {
        return Ok(());
    };
    let confidential_storage_manifest_uri = if env.isolation_tier == "confidential" {
        let storage = ctx
            .confidential_storage
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("confidential storage providers are not configured"))?;
        // #4281: the replacement activates the volume again.
        super::confidential_slots::acquire(
            ctx,
            &placement.namespace,
            authority,
            CREATE_MUTATION_STATES,
            env_id,
        )
        .await?;
        authority
            .run_external_mutation(
                CREATE_MUTATION_STATES,
                storage.ensure_ready(env_id, env.disk_gb),
            )
            .await?
    } else {
        String::new()
    };
    let started = std::time::Instant::now();
    emit_create_log(authority, "replace_terminal_pod", "started", "", None).await?;
    let result = async {
        tracing::info!(
            env = env_id,
            pod = %stale.name,
            "replacing terminal workspace Pod before waiting for claim readiness"
        );
        let measured = authorize_confidential_runtime_before_replacement(
            ctx,
            env,
            &confidential_storage_manifest_uri,
            authority,
            CREATE_MUTATION_STATES,
        )
        .await?;
        replace_stale_member(
            runtime,
            authority,
            CREATE_MUTATION_STATES,
            &StaleReplacement {
                placement,
                stale: &stale,
                confidential: env.isolation_tier == "confidential",
                measured: measured.as_ref(),
                support_image: ctx.sandbox_cfg.support_image(),
                ready_timeout: ready_timeout_for_environment(&ctx.sandbox_cfg, env),
            },
        )
        .await
    }
    .await;

    match result {
        Ok(_) => {
            emit_create_log(
                authority,
                "replace_terminal_pod",
                "completed",
                "",
                duration_meta(started),
            )
            .await
        }
        Err(error) => {
            emit_create_log(
                authority,
                "replace_terminal_pod",
                "failed",
                &format!("{error:#}"),
                duration_meta(started),
            )
            .await?;
            Err(error)
        }
    }
}

/// Resume the exact Claim-owned Sandbox through the cold-bootstrap path Start
/// uses: request suspension again, observe the controller complete it with
/// every prior workspace Pod absent, refresh the bootstrap for this operation
/// generation, then resume only that observed incarnation. A resumed Pod runs
/// no setup command; a setup owner still re-fences its own Pod on takeover.
async fn resume_suspended_workspace(
    ctx: &WorkerContext,
    env: &EnvironmentRow,
    backend: &BackendRow,
    authority: &ActivityAuthority,
) -> anyhow::Result<()> {
    let started = std::time::Instant::now();
    emit_create_log(authority, "resume_workspace", "started", "", None).await?;
    tracing::info!(
        env = env.id,
        "resuming suspended workspace Sandbox before waiting for claim readiness"
    );
    let result = async {
        let mut intent =
            load_environment_rendering_intent(ctx, env, authority.operation_generation()).await?;
        if env.isolation_tier == "confidential" {
            let storage = ctx.confidential_storage.as_ref().ok_or_else(|| {
                anyhow::anyhow!("confidential storage providers are not configured")
            })?;
            // #4281: resuming activates the volume again.
            super::confidential_slots::acquire(
                ctx,
                &backend.namespace,
                authority,
                CREATE_MUTATION_STATES,
                &env.id,
            )
            .await?;
            intent.identity.confidential_storage_manifest_uri = authority
                .run_external_mutation(
                    CREATE_MUTATION_STATES,
                    storage.ensure_ready(&env.id, env.disk_gb),
                )
                .await?;
        }
        super::lifecycle::restart_workspace_bootstrap(
            ctx,
            env,
            backend,
            &intent,
            authority,
            CREATE_MUTATION_STATES,
        )
        .await
    }
    .await;
    match result {
        Ok(()) => {
            emit_create_log(
                authority,
                "resume_workspace",
                "completed",
                "",
                duration_meta(started),
            )
            .await
        }
        Err(error) => {
            emit_create_log(
                authority,
                "resume_workspace",
                "failed",
                &format!("{error:#}"),
                duration_meta(started),
            )
            .await?;
            Err(error)
        }
    }
}

#[tracing::instrument(level = "debug", skip_all, fields(environment_id = %env_id))]
async fn ensure_access_stack_for_environment(
    ctx: &WorkerContext,
    env: &EnvironmentRow,
    env_id: &str,
    namespace: &str,
    authority: &ActivityAuthority,
    states: &[&str],
) -> anyhow::Result<()> {
    let (image_ref, template_base) = load_environment_template_config(&ctx.pool, env).await?;
    let intent = environment_rendering_intent(
        &image_ref,
        &template_base,
        env,
        authority.operation_generation(),
    )?;
    let runtime = ctx.require_runtime()?;
    runtime.check_rendering(&intent)?;
    runtime
        .check_runtime_profile(&intent)
        .map_err(|e| anyhow::anyhow!("runtime profile: {e}"))?;
    let placement = Placement::new(namespace);
    run_template_mutation(
        authority,
        &intent,
        states,
        runtime.ensure_access(&placement, &intent),
    )
    .await?;
    authority
        .run_while_authoritative_for_states(
            states,
            front_door_hosts::wait_access_ready(
                ctx,
                &placement,
                env_id,
                ready_timeout_for_environment(&ctx.sandbox_cfg, env),
                &RecordedHostKeys(&ctx.pool),
            ),
        )
        .await
}

/// Recover one exactly owned, stale-bootstrap runtime through the same cold
/// start path. A second mismatch, any ownership error or authority loss fails
/// this attempt; no relabel-only fallback and no unbounded retry loop.
#[tracing::instrument(level = "debug", skip_all, fields(environment_id = %env.id))]
pub(super) async fn reconcile_or_refresh_runtime_identity(
    ctx: &WorkerContext,
    env: &EnvironmentRow,
    backend: &BackendRow,
    authority: &ActivityAuthority,
    states: &[&str],
    probe: &RuntimeProbe,
    allow_recovery: bool,
) -> anyhow::Result<bool> {
    let expected = WorkspacePodIdentity {
        name: probe.pod_name.clone(),
        uid: probe.pod_uid.clone(),
    };
    match reconcile_runtime_identity_for_pod(ctx, env, backend, authority, states, Some(&expected))
        .await
    {
        Ok(()) => {
            publish_backend_probe(authority, states, probe).await?;
            return Ok(false);
        }
        Err(error) if allow_recovery && error.is::<WorkspaceBootstrapMismatch>() => {}
        Err(error) => return Err(error),
    }
    let mut intent =
        load_environment_rendering_intent(ctx, env, authority.operation_generation()).await?;
    if env.isolation_tier == "confidential" {
        let storage = ctx
            .confidential_storage
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("confidential storage providers are not configured"))?;
        // #4281: the recovery activates the volume again.
        super::confidential_slots::acquire(ctx, &backend.namespace, authority, states, &env.id)
            .await?;
        intent.identity.confidential_storage_manifest_uri = authority
            .run_external_mutation(states, storage.ensure_ready(&env.id, env.disk_gb))
            .await?;
    }
    super::lifecycle::restart_workspace_bootstrap(ctx, env, backend, &intent, authority, states)
        .await?;
    let runtime = ctx.require_runtime()?;
    let placement = Placement::new(&backend.namespace);
    let deadline =
        tokio::time::Instant::now() + ready_timeout_for_environment(&ctx.sandbox_cfg, env);
    let probe = authority
        .run_while_authoritative_for_states(
            states,
            crate::runtime::within_workspace_deadline(deadline, async {
                loop {
                    let probe = runtime.probe(&placement, &env.id).await?;
                    if super::lifecycle::start_runtime_is_ready(&probe) {
                        return Ok(probe);
                    }
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
            }),
        )
        .await?;
    if env.isolation_tier == "confidential" {
        super::confidential_slots::release_after_ready(&ctx.pool, &env.id).await;
    }
    // Verify the actual replacement tuple before publishing its address. The
    // strict second call intentionally cannot start another recovery.
    let expected = WorkspacePodIdentity {
        name: probe.pod_name.clone(),
        uid: probe.pod_uid.clone(),
    };
    reconcile_runtime_identity_for_pod(ctx, env, backend, authority, states, Some(&expected))
        .await?;
    publish_backend_probe(authority, states, &probe).await?;
    Ok(true)
}

pub(super) async fn publish_backend_probe(
    authority: &ActivityAuthority,
    states: &[&str],
    probe: &RuntimeProbe,
) -> anyhow::Result<()> {
    authority
        .execute_for_states(
            states,
            sqlx::query(
                "UPDATE sandbox_environment_backend SET pod_ip=$1, pod_name=$2
                 WHERE environment_id=$3",
            )
            .bind(&probe.pod_ip)
            .bind(&probe.pod_name)
            .bind(authority.environment_id()),
        )
        .await?;
    Ok(())
}

/// The ready-action check for a [`FreshWarmBind`] (#3627): what its bind and
/// `access_ready` wait did not already prove. The bind requires labels
/// converged but not readiness, so this keeps the full reconcile's
/// [`RuntimeObservations::wait_runtime_identity`](crate::runtime::RuntimeObservations::wait_runtime_identity) on the bound
/// observation: the same exact chain, nothing terminating, labels converged,
/// Claim Ready, the Sandbox Ready at its current generation and the Pod
/// Running and Ready. It then publishes the probe's Pod address under the
/// activity's fence, as the reconcile does. Both run for the states the
/// reconcile would have used. No bind, access stack or access probe runs
/// again; normally this is one read of the chain and one fenced update.
#[tracing::instrument(level = "debug", skip_all, fields(environment_id = %env.id))]
async fn confirm_fresh_warm_bind(
    ctx: &WorkerContext,
    env: &EnvironmentRow,
    backend: &BackendRow,
    authority: &ActivityAuthority,
    states: &[&str],
    probe: &RuntimeProbe,
    fresh: &FreshWarmBind,
) -> anyhow::Result<()> {
    confirm_fresh_warm_bind_with(
        ctx.require_runtime()?,
        env,
        backend,
        authority,
        states,
        probe,
        fresh,
    )
    .await
}

pub(super) async fn confirm_fresh_warm_bind_with(
    runtime: &dyn RuntimeDriver,
    env: &EnvironmentRow,
    backend: &BackendRow,
    authority: &ActivityAuthority,
    states: &[&str],
    probe: &RuntimeProbe,
    fresh: &FreshWarmBind,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        env.id == authority.environment_id(),
        "runtime identity authority does not match environment"
    );
    let claim = claim_of(env, backend, authority.operation_generation());
    authority
        .run_while_authoritative_for_states(
            states,
            runtime.wait_runtime_identity(
                &claim,
                &fresh.chain,
                ready_timeout_for_isolation(&env.isolation_tier),
            ),
        )
        .await?;
    publish_backend_probe(authority, states, probe).await
}

/// Reconcile labels for an already-observed live runtime using only the
/// activity's existing generation. The Claim write and DB association read
/// share its row fence; controller convergence never holds that SQL lock.
pub(super) async fn reconcile_runtime_identity(
    ctx: &WorkerContext,
    env: &EnvironmentRow,
    backend: &BackendRow,
    authority: &ActivityAuthority,
    states: &[&str],
) -> anyhow::Result<()> {
    reconcile_runtime_identity_for_pod(ctx, env, backend, authority, states, None).await
}

/// Run `wait` (the gateway or Claim Ready wait of create and start) while
/// [`bind_before_ready`] records an identity-free Pod's binding as soon as its
/// chain is bind-ready (design §10, amended). The wait decides the outcome:
/// a recorded or skipped bind lets it continue, a refused bind fails it, and
/// the bind is dropped once the wait ends. The post-ready runtime-identity
/// reconcile still binds, idempotently, before MarkRunning and setup, except
/// right after create's own warm bind and access wait ([`FreshWarmBind`]). A
/// recorded warm bind gets its warm-member bridge (#2434) at once, after the
/// binding committed, so the gateway's connects need not wait for the
/// relabelled member's new Cilium identity.
#[tracing::instrument(level = "debug", skip_all, fields(environment_id = %env.id))]
pub(super) async fn wait_with_early_bind<T>(
    ctx: &WorkerContext,
    env: &EnvironmentRow,
    authority: &ActivityAuthority,
    states: &[&str],
    wait: impl std::future::Future<Output = anyhow::Result<T>>,
) -> anyhow::Result<T> {
    wait_with_early_bind_recording(ctx, env, authority, states, wait)
        .await
        .map(|(result, _)| result)
}

/// [`wait_with_early_bind`], also returning the binding the early bind
/// recorded while `wait` ran, when it recorded one and its bridge step
/// finished before `wait` succeeded.
async fn wait_with_early_bind_recording<T>(
    ctx: &WorkerContext,
    env: &EnvironmentRow,
    authority: &ActivityAuthority,
    states: &[&str],
    wait: impl std::future::Future<Output = anyhow::Result<T>>,
) -> anyhow::Result<(T, Option<EarlyBind>)> {
    wait_with_fast_early_bind_recording(
        ctx,
        env,
        authority,
        states,
        FastBindContext {
            binding_notifications: ctx.binding_notifications.clone(),
            ..FastBindContext::default()
        },
        None,
        wait,
    )
    .await
    .map(|(result, early, _pending)| (result, early))
}

async fn wait_with_fast_early_bind_recording<T>(
    ctx: &WorkerContext,
    env: &EnvironmentRow,
    authority: &ActivityAuthority,
    states: &[&str],
    fast: FastBindContext,
    mut post_bind: Option<(
        tokio::sync::oneshot::Sender<crate::worker::workspace_binding::RecordedBind>,
        bool,
    )>,
    wait: impl std::future::Future<Output = anyhow::Result<T>>,
) -> anyhow::Result<(T, Option<EarlyBind>, Option<PendingRuntimeIdentity>)> {
    let Some(runtime) = ctx.runtime.as_deref() else {
        return wait.await.map(|result| (result, None, None));
    };
    let mut access_failure = fast
        .pre_bind_access
        .as_ref()
        .map(crate::worker::workspace_binding::PreBindAccess::clone_handle);
    let bind = bind_before_ready_with(runtime, Some(&ctx.sandbox_cfg), authority, states, fast);
    tokio::pin!(wait);
    tokio::pin!(bind);
    let mut binding = true;
    let mut bound = None;
    let mut pending_identity = None;
    loop {
        tokio::select! {
            result = &mut wait => return result.map(|result| (result, bound, pending_identity)),
            err = async {
                match access_failure.as_mut() {
                    Some(access) => access.wait_failure().await,
                    None => std::future::pending().await,
                }
            }, if binding => return Err(err),
            result = &mut bind, if binding => {
                binding = false;
                if let Some(early) = result? {
                    let recorded = &early.recorded;
                    if let Some(path) = bind_stage_path(&env.state, recorded.path) {
                        observe_create_stage(
                            StartStage::WorkspaceBind,
                            path,
                            start_profile(&ctx.sandbox_cfg, env),
                            recorded.elapsed,
                        );
                    }
                    if let Some((tx, spawn_identity_check)) = post_bind.take() {
                        // The spawned warm post-bind task bridges the member
                        // in parallel with `prove_access_fast` so neither
                        // blocks the other.
                        let _ = tx.send(recorded.clone());
                        if spawn_identity_check {
                            pending_identity = ctx.runtime.as_ref().and_then(|rt| {
                                PendingRuntimeIdentity::spawn_for_early_bind(
                                    rt,
                                    &early,
                                    authority.operation_generation(),
                                )
                            });
                        }
                    } else {
                        warm_bridge::bridge_warm_member(ctx, env, authority, states, recorded)
                            .await?;
                    }
                    bound = Some(early);
                }
            }
        }
    }
}

pub(super) async fn reconcile_runtime_identity_for_pod(
    ctx: &WorkerContext,
    env: &EnvironmentRow,
    backend: &BackendRow,
    authority: &ActivityAuthority,
    states: &[&str],
    expected_pod: Option<&WorkspacePodIdentity>,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        env.id == authority.environment_id(),
        "runtime identity authority does not match environment"
    );
    let runtime = ctx.require_runtime()?;
    let intent =
        load_environment_rendering_intent(ctx, env, authority.operation_generation()).await?;
    let mut guard = authority.begin_external_mutation(states).await?;
    let (namespace, claim_name, claim_uid, organization): (String, String, String, String) =
        sqlx::query_as(
            "SELECT b.namespace, b.sandbox_claim_name, b.sandbox_claim_uid, e.org_id
           FROM sandbox_environment_backend b JOIN environments e ON e.id = b.environment_id
          WHERE b.environment_id = $1",
        )
        .bind(&env.id)
        .fetch_one(&mut **guard.transaction())
        .await?;
    anyhow::ensure!(
        organization == env.org_id
            && namespace == backend.namespace
            && claim_name == backend.claim_name
            && claim_uid == backend.claim_uid
            && !namespace.is_empty()
            && !claim_uid.is_empty(),
        "runtime identity backend association changed"
    );
    let claim = ClaimRef {
        placement: Placement::new(&namespace),
        environment_id: env.id.clone(),
        organization_id: env.org_id.clone(),
        operation_generation: authority.operation_generation(),
        name: claim_name,
        uid: claim_uid,
    };
    if crate::sandbox::direct_pool::is_direct_claim_name(&claim.name) {
        await_external_mutation(async {
            let current = load_environment_in(guard.transaction(), &env.id).await?;
            validate_template_metadata(&current, &intent)?;
            anyhow::ensure!(
                !backend.pod_name.is_empty(),
                "direct workspace backend missing pod_name"
            );
            let member = runtime
                .observe_member(&claim.placement, &backend.pod_name)
                .await?
                .ok_or_else(|| anyhow::anyhow!("direct workspace Pod not found"))?;
            let member_name = member
                .name
                .as_deref()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| anyhow::anyhow!("direct workspace Pod missing name"))?;
            let member_uid = member
                .uid
                .as_deref()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| anyhow::anyhow!("direct workspace Pod missing uid"))?;
            let member_identity = WorkspacePodIdentity {
                name: member_name.to_owned(),
                uid: member_uid.to_owned(),
            };
            anyhow::ensure!(
                member_uid == claim.uid
                    && member_name == backend.pod_name
                    && expected_pod.is_none_or(|expected| &member_identity == expected),
                "direct workspace Pod identity changed"
            );
            let binding = live_environment_binding(&mut **guard.transaction(), &env.id).await?;
            anyhow::ensure!(
                binding.as_ref().is_some_and(|b| b.pod_uid == member_uid),
                "direct workspace Pod missing live workspace binding"
            );
            if !workspace_bootstrap_current(
                runtime,
                &claim.placement,
                &intent,
                &member_identity,
                binding.as_ref(),
            )
            .await?
            {
                return Err(WorkspaceBootstrapMismatch.into());
            }
            Ok(())
        })
        .await?;
        guard.commit().await?;
        ensure_access_stack_for_environment(
            ctx,
            env,
            &env.id,
            &claim.placement.namespace,
            authority,
            states,
        )
        .await?;
        return authority.ensure_for_states(states).await;
    }
    let chain = await_external_mutation(async {
        let current = load_environment_in(guard.transaction(), &env.id).await?;
        validate_template_metadata(&current, &intent)?;
        let chain = runtime.observe(&claim).await?.chain;
        anyhow::ensure!(
            expected_pod.is_none_or(|expected| chain.member() == expected),
            "workspace Pod changed after the ready observation"
        );
        let binding = live_environment_binding(&mut **guard.transaction(), &env.id).await?;
        if !workspace_bootstrap_current(
            runtime,
            &claim.placement,
            &intent,
            chain.member(),
            binding.as_ref(),
        )
        .await?
        {
            return Err(WorkspaceBootstrapMismatch.into());
        }
        runtime.reconcile_identity(&claim).await?;
        Ok(chain)
    })
    .await?;
    guard.commit().await?;

    // Design §10: Claim Ready with converged labels, then the binding, then
    // the gateway. An identity-free daemon listens only once bound and the
    // gateway reaches it only after that, so the gateway wait comes last.
    // Under the amended trigger the binding usually happened during an
    // earlier wait; this wait binds early too, for a start whose Claim showed
    // a stale Ready and a replacement Pod that is still starting Docker.
    wait_with_early_bind(
        ctx,
        env,
        authority,
        states,
        authority.run_while_authoritative_for_states(
            states,
            runtime.wait_runtime_identity(
                &claim,
                &chain,
                ready_timeout_for_environment(&ctx.sandbox_cfg, env),
            ),
        ),
    )
    .await?;
    if let Some(recorded) = bind_workspace_runtime(
        runtime,
        Some(&ctx.sandbox_cfg),
        env,
        backend,
        authority,
        states,
        &chain,
    )
    .await?
    {
        if let Some(path) = bind_stage_path(&env.state, recorded.path) {
            observe_create_stage(
                StartStage::WorkspaceBind,
                path,
                start_profile(&ctx.sandbox_cfg, env),
                recorded.elapsed,
            );
        }
        // The early bind lost the race to the Claim Ready wait: bridge now,
        // still before the access wait below.
        warm_bridge::bridge_warm_member(ctx, env, authority, states, &recorded).await?;
    }

    // Create's `access_ready` stage (A0a) is the CreateClaim wait, which the
    // early bind lets finish while Docker starts; here SSH access is
    // normally ready already.
    ensure_access_stack_for_environment(
        ctx,
        env,
        &env.id,
        &claim.placement.namespace,
        authority,
        states,
    )
    .await?;
    authority.ensure_for_states(states).await
}

/// How long a cold re-claim waits for the pool-born Claim to be gone.
const RECLAIM_TIMEOUT: Duration = Duration::from_secs(60);

/// End a create or a start the cluster has no room for, in place of an error
/// that would retry: this activity finishes, and the reconcile it queues does
/// the normal destroy or stop (#3635). The count and the log line are per
/// refusal, so how often it happens is visible.
pub(super) async fn refuse_for_no_capacity(
    ctx: &WorkerContext,
    svc: &Service<PgLifecycleStore>,
    authority: &ActivityAuthority,
    env_id: &str,
    outcome: crate::lifecycle::NoCapacityRefusal,
    states: &[&str],
    refusal: &NoCapacity,
) -> anyhow::Result<()> {
    authority.ensure().await?;
    if !svc.refuse_for_no_capacity(env_id, outcome, states).await? {
        return Ok(());
    }
    if refusal.kind == crate::sandbox::client::SchedulingRefusalKind::NoCapacity {
        crate::start_metrics::record_no_capacity(outcome.desired_state);
    }
    tracing::warn!(
        environment_id = env_id,
        code = outcome.code,
        outcome = outcome.desired_state,
        refusal = %refusal.message,
        "workspace Pod scheduling refused"
    );
    ctx.temporal_trigger
        .trigger_environment(env_id, "reconcile")
        .await
}

/// Whether a create failure may re-claim cold: a definitive bind-check
/// refusal, or a readiness wait that failed (review M3) for a cause that is
/// neither lost authority nor a recorded first-bind refusal.
fn reclaim_eligible(error: &anyhow::Error) -> bool {
    definitive_refusal(error)
        || (error.downcast_ref::<ReadinessWaitFailed>().is_some()
            && !crate::worker::activity_authority::is_authority_lost(error)
            && front_door_hosts::front_door_hosts_unserved(error).is_none()
            && front_door_hosts::bound_secrets_refused(error).is_none())
}

/// Program #2238 C3: a definitive bind-check failure, or a readiness wait
/// that failed (review M3), on a pool-born Claim whose Sandbox nothing ever
/// bound deletes that Claim and its Sandbox, each by UID, so the create loop
/// claims cold. A Sandbox any environment ever bound may hold tenant data
/// and is never deleted here; a member is never handed back to its pool.
/// `false` leaves the original error to the caller's ordinary failure path:
/// a failure inside the re-claim is logged and counted, never returned in
/// its place (review L3).
async fn reclaim_cold(
    ctx: &WorkerContext,
    env: &EnvironmentRow,
    authority: &ActivityAuthority,
    error: &anyhow::Error,
) -> bool {
    if !reclaim_eligible(error) || !matches!(env.state.as_str(), "pending" | "creating") {
        return false;
    }
    match try_reclaim_cold(ctx, env, authority).await {
        Ok(reclaimed) => reclaimed,
        Err(reclaim_error) => {
            pool_route::record_reclaim("failed");
            tracing::warn!(
                env = %env.id,
                error = %format!("{reclaim_error:#}"),
                original = %format!("{error:#}"),
                "create: cold re-claim failed; keeping the original failure"
            );
            false
        }
    }
}

async fn try_reclaim_cold(
    ctx: &WorkerContext,
    env: &EnvironmentRow,
    authority: &ActivityAuthority,
) -> anyhow::Result<bool> {
    let Some(runtime) = ctx.runtime.as_deref() else {
        return Ok(false);
    };
    let backend = load_backend_row(&ctx.pool, &env.id).await?;
    if backend.namespace.is_empty() || backend.claim_uid.is_empty() {
        return Ok(false);
    }
    let placement = Placement::new(&backend.namespace);
    let Some(observed) = runtime
        .pool_born_claim(&placement, &env.id, &backend.claim_uid)
        .await?
    else {
        return Ok(false);
    };
    if let Some((_, sandbox_uid)) = &observed.sandbox
        && sandbox_bound_by_any(&ctx.pool, sandbox_uid).await?
    {
        pool_route::record_reclaim("refused_bound");
        return Ok(false);
    }
    let started = std::time::Instant::now();
    authority
        .run_external_mutation(
            CREATE_MUTATION_STATES,
            runtime.withdraw_pool_born_claim(&placement, &env.id, &observed, RECLAIM_TIMEOUT),
        )
        .await?;
    emit_create_log(
        authority,
        "reclaim_cold",
        "completed",
        "the pool-born Claim never bound; claiming cold",
        duration_meta(started),
    )
    .await?;
    pool_route::record_reclaim("reclaimed");
    tracing::warn!(env = %env.id, pool = %observed.pool, "create: re-claiming cold after a pool-born bind failure");
    Ok(true)
}

async fn record_error(
    svc: &Service<PgLifecycleStore>,
    authority: &ActivityAuthority,
    env_id: &str,
    reason: &str,
) -> anyhow::Result<()> {
    authority.ensure().await?;
    if let Err(e) = svc
        .mark_error_for_states(env_id, reason, CREATE_MUTATION_STATES)
        .await
    {
        authority.ensure().await?;
        tracing::error!(environment_id = env_id, reason, error = %e, "environment lifecycle: failed to mark error");
    }
    Ok(())
}

/// `claim_name` re-exported check (the create path never recomputes it
/// independently — CreateSandboxClaim derives it from the env ID).
#[allow(dead_code)]
fn _claim_name_used(env_id: &str) -> String {
    claim_name(env_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox::template::runtime_profile_spec;
    use crate::worker::environment_auth::WorkspaceCredentialScope;
    use crate::worker::workspace_binding::{EnvironmentBinding, binding_bootstrap_current};

    /// The init data a measured runtime is authorized with is the driver's
    /// own, hashed as published; a runtime that isn't measured has none.
    #[test]
    fn a_measured_runtime_is_authorized_with_the_drivers_own_init_data() {
        let intent = environment_rendering_intent(
            "registry.example.invalid/codewire/workspace@sha256:2222",
            "workspace",
            &EnvironmentRow {
                id: "env-1".into(),
                org_id: "org-1".into(),
                preset_id: None,
                env_type: "sandbox".into(),
                state: "creating".into(),
                desired_state: "started".into(),
                isolation_tier: "confidential".into(),
                dedicated_cpu: false,
                systemd_workspace: false,
                systemd_environments_enabled: false,
                runtime_profile: "commodity".into(),
                never_ran: false,
                external_cleanup_completed_at: None,
                cpu_millicores: 2000,
                memory_mb: 8192,
                disk_gb: 80,
                source_snapshot_id: None,
                ttl_seconds: None,
                project_spec: codewire_project::ProjectSpec::default(),
                operation_generation: 7,
                projection_selection: Ok(None),
                managed_credential_clients: Ok(Default::default()),
            },
            7,
        )
        .unwrap();
        let runtime = crate::runtime::fake::FakeRuntimeDriver::default();
        assert_eq!(measured_authorization(&runtime, &intent).unwrap(), None);
        *runtime.measured_init_data.lock().unwrap() = Some("init-data-a".into());
        assert_eq!(
            measured_authorization(&runtime, &intent).unwrap(),
            Some((
                "init-data-a".to_owned(),
                Sha256::digest(b"init-data-a").into()
            ))
        );
    }

    #[test]
    fn a_refusal_logs_the_users_message_not_the_schedulers() {
        let scheduler = "0/2 nodes are available: 2 Insufficient cpu.";
        for error in [
            anyhow::Error::from(NoCapacity::capacity(scheduler)),
            ReadinessWaitFailed(NoCapacity::capacity(scheduler).into()).into(),
        ] {
            assert_eq!(
                wait_failure_log(&error, true),
                crate::lifecycle::NoCapacityRefusal::CREATE.message
            );
            assert_eq!(
                wait_failure_log(&error, false),
                crate::lifecycle::NoCapacityRefusal::START.message
            );
        }
        let maint = anyhow::Error::from(NoCapacity::node_maintenance(
            "0/1 nodes are available: 1 node(s) were unschedulable.",
        ));
        assert_eq!(
            wait_failure_log(&maint, true),
            crate::lifecycle::NoCapacityRefusal::MAINTENANCE_CREATE.message
        );
        assert_eq!(
            wait_failure_log(&maint, false),
            crate::lifecycle::NoCapacityRefusal::MAINTENANCE_START.message
        );
        let other = anyhow::anyhow!("pod sandbox: ImagePullBackOff");
        assert_eq!(
            wait_failure_log(&other, true),
            "pod sandbox: ImagePullBackOff"
        );
    }

    #[test]
    fn a_container_start_failure_is_found_and_told_in_one_short_sentence() {
        let failed = || ContainerStartFailed {
            container: "workspace".into(),
            image: "example/missing:tag".into(),
            reason: "ImagePullBackOff".into(),
            message: "Back-off pulling image \"example/missing:tag\": not found".into(),
            exit_code: None,
        };
        let told = "The image `example/missing:tag` could not be pulled: not found. Check the image name and tag.";
        let timed = Some(serde_json::json!({"duration_ms": 7}));
        for error in [
            anyhow::Error::from(failed()),
            ReadinessWaitFailed(failed().into()).into(),
        ] {
            assert_eq!(container_start_failure(&error), Some(&failed()));
            // The environment's log line is the user's message, as its
            // `error_reason` is, and its metadata names what failed.
            assert_eq!(wait_failure_log(&error, true), told);
            assert_eq!(
                start_failure_text::log_meta(&error, timed.clone()),
                Some(serde_json::json!({"duration_ms": 7, "kind": "container_start_failed"}))
            );
            assert_eq!(
                start_failure_text::log_meta(&error, None),
                Some(serde_json::json!({"kind": "container_start_failed"}))
            );
        }
        let timeout = anyhow::anyhow!("timeout waiting");
        assert!(container_start_failure(&timeout).is_none());
        assert_eq!(start_failure_text::log_meta(&timeout, timed.clone()), timed);
        // A refusal for lack of room is not a container failure.
        assert!(container_start_failure(&NoCapacity::capacity("full").into()).is_none());
    }

    fn identity_mode_env() -> EnvironmentRow {
        EnvironmentRow {
            id: "550e8400-e29b-41d4-a716-446655440000".into(),
            org_id: "org-1".into(),
            preset_id: None,
            env_type: "sandbox".into(),
            state: "creating".into(),
            desired_state: "started".into(),
            isolation_tier: "standard".into(),
            dedicated_cpu: false,
            systemd_workspace: false,
            systemd_environments_enabled: false,
            runtime_profile: "commodity".into(),
            never_ran: false,
            external_cleanup_completed_at: None,
            cpu_millicores: 2000,
            memory_mb: 4096,
            disk_gb: 10,
            source_snapshot_id: None,
            ttl_seconds: None,
            project_spec: codewire_project::ProjectSpec::default(),
            operation_generation: 7,
            projection_selection: Ok(None),
            managed_credential_clients: Ok(Default::default()),
        }
    }

    /// Review L2: a worker with a sandbox backend refuses to start without
    /// the binding Service namespace or a coordinator/API URL, instead of
    /// silently rendering legacy Pods.
    #[test]
    fn missing_binding_configuration_fails_startup() {
        let complete = SandboxWorkerCfg {
            pod_namespace: "dev".into(),
            api_base_url: "https://codewire-dev.sh".into(),
            ..Default::default()
        };
        assert_eq!(complete.require_workspace_binding_config(), Ok(()));
        let coordinator_only = SandboxWorkerCfg {
            api_base_url: String::new(),
            coordinator_url: "http://codewire-coordinator.dev.svc.cluster.local:8090".into(),
            ..complete.clone()
        };
        assert_eq!(coordinator_only.require_workspace_binding_config(), Ok(()));
        for (cfg, missing) in [
            (
                SandboxWorkerCfg {
                    pod_namespace: " ".into(),
                    ..complete.clone()
                },
                "POD_NAMESPACE",
            ),
            (
                SandboxWorkerCfg {
                    api_base_url: String::new(),
                    ..complete.clone()
                },
                "CODEWIRE_COORDINATOR_URL or CODEWIRE_API_URL",
            ),
        ] {
            let error = cfg.require_workspace_binding_config().unwrap_err();
            assert!(error.contains(missing), "{error}");
        }
    }

    /// The Kind-only Codex login check period: read only by `kind-e2e`
    /// builds, refused outside the daemon's 10-120 second bounds, and given to
    /// an environment's rendering and its shape's warm pool alike (#3852).
    #[test]
    fn the_kind_codex_login_check_period_is_bounded_and_rendered_for_pools_too() {
        use std::ffi::OsString;
        assert_eq!(kind_codex_login_check_period_seconds(None), None);
        let thirty = kind_codex_login_check_period_seconds(Some(OsString::from("30")));
        if cfg!(feature = "kind-e2e") {
            assert_eq!(thirty, Some(30));
            for refused in ["9", "121", "", "030", "30s"] {
                let outcome = std::panic::catch_unwind(|| {
                    kind_codex_login_check_period_seconds(Some(OsString::from(refused)))
                });
                assert!(outcome.is_err(), "{refused:?}");
            }
        } else {
            assert_eq!(thirty, None);
            assert_eq!(
                kind_codex_login_check_period_seconds(Some(OsString::from("9"))),
                None
            );
        }

        let cfg = SandboxWorkerCfg {
            runtime_profile: "commodity".into(),
            pod_namespace: "dev".into(),
            api_base_url: "https://codewire-dev.sh".into(),
            codex_login_check_period_seconds: Some(30),
            ..Default::default()
        };
        let environment = environment_template_opts(
            &cfg,
            "ghcr.io/codewiresh/workspace:1",
            "base",
            &identity_mode_env(),
            7,
        )
        .unwrap();
        assert_eq!(environment.codex_login_check_period_seconds, Some(30));
        let shape = WorkspaceShape {
            cpu_millicores: 500,
            memory_mib: 1024,
            disk_gib: 5,
        };
        let pool = warm_pool_template_opts(&cfg, shape).unwrap();
        assert_eq!(pool.codex_login_check_period_seconds, Some(30));
    }

    #[test]
    fn environment_and_pool_templates_carry_the_configured_egress_bandwidth() {
        let cfg = SandboxWorkerCfg {
            runtime_profile: "commodity".into(),
            pod_namespace: "dev".into(),
            api_base_url: "https://codewire-dev.sh".into(),
            egress_bandwidth: "100M".into(),
            ..Default::default()
        };
        let environment = environment_template_opts(
            &cfg,
            "ghcr.io/codewiresh/workspace:1",
            "base",
            &identity_mode_env(),
            7,
        )
        .unwrap();
        assert_eq!(environment.egress_bandwidth, "100M");
        let shape = WorkspaceShape {
            cpu_millicores: 500,
            memory_mib: 1024,
            disk_gib: 5,
        };
        let pool = warm_pool_template_opts(&cfg, shape).unwrap();
        assert_eq!(pool.egress_bandwidth, "100M");
    }

    /// #3635: a pool member and an environment of its shape render the same
    /// ratio, so a create still claims from the pool, and a confidential
    /// environment stays 1:1.
    #[test]
    fn standard_templates_carry_the_cpu_sharing_ratio_and_confidential_ones_do_not() {
        let shared = crate::sandbox::template::CpuSharingRatio::parse(Some("2")).unwrap();
        let cfg = SandboxWorkerCfg {
            runtime_profile: "commodity".into(),
            pod_namespace: "dev".into(),
            api_base_url: "https://codewire-dev.sh".into(),
            cpu_sharing_ratio: shared,
            ..Default::default()
        };
        let shape = WorkspaceShape {
            cpu_millicores: 500,
            memory_mib: 1024,
            disk_gib: 5,
        };
        let standard = standard_runtime_profile_spec(&cfg);
        assert_eq!(
            shape_template_opts(&cfg, "ghcr.io/codewiresh/workspace:1", &standard, shape)
                .cpu_sharing,
            shared
        );
        assert_eq!(
            warm_pool_template_opts(&cfg, shape).unwrap().cpu_sharing,
            shared
        );
        let confidential = runtime_profile_spec(
            RUNTIME_PROFILE_CONFIDENTIAL,
            &cfg.docker_mode,
            cfg.dind_enabled,
        );
        assert_eq!(
            shape_template_opts(&cfg, "ghcr.io/codewiresh/workspace:1", &confidential, shape)
                .cpu_sharing,
            crate::sandbox::template::CpuSharingRatio::NONE
        );
    }

    /// Every workspace renders against its binding listener, confidential
    /// too (B2c); there is no environment-token rendering.
    #[test]
    fn every_workspace_renders_against_its_binding_listener() {
        let cfg = SandboxWorkerCfg {
            runtime_profile: "commodity".into(),
            pod_namespace: "dev".into(),
            api_base_url: "https://codewire-dev.sh".into(),
            confidential_workspace_storage_class: "linstor-confidential".into(),
            ..Default::default()
        };
        let render = |cfg: &SandboxWorkerCfg, env: &EnvironmentRow| {
            environment_template_opts(cfg, "ghcr.io/codewiresh/workspace:1", "base", env, 7)
                .unwrap()
                .workspace_binding_url
        };
        let env = identity_mode_env();
        assert_eq!(
            render(&cfg, &env),
            "https://codewire-orchestration-workspace-binding.dev.svc.cluster.local:8087"
        );
        // Without the binding Service's namespace or a coordinator there is no
        // listener to render against; a worker with a sandbox backend refuses
        // to start then (`require_workspace_binding_config`).
        let no_namespace = SandboxWorkerCfg {
            pod_namespace: String::new(),
            ..cfg.clone()
        };
        assert_eq!(render(&no_namespace, &env), "");
        let no_coordinator = SandboxWorkerCfg {
            api_base_url: String::new(),
            coordinator_url: String::new(),
            ..cfg.clone()
        };
        assert_eq!(render(&no_coordinator, &env), "");
        // A confidential workspace binds too (B2c), measuring orchestration's
        // own roots; without them it renders nothing at all.
        let confidential = EnvironmentRow {
            isolation_tier: "confidential".into(),
            dedicated_cpu: false,
            never_ran: false,
            ..identity_mode_env()
        };
        let measured_cfg = SandboxWorkerCfg {
            confidential_binding_roots_pem:
                "-----BEGIN CERTIFICATE-----\nMIIBsynthetic\n-----END CERTIFICATE-----\n".into(),
            ..cfg.clone()
        };
        assert_eq!(render(&measured_cfg, &confidential), render(&cfg, &env),);
        let measured = environment_template_opts(
            &measured_cfg,
            "ghcr.io/codewiresh/workspace:1",
            "base",
            &confidential,
            7,
        )
        .unwrap();
        assert_eq!(
            measured.measured_binding_roots,
            measured_cfg.confidential_binding_roots_pem
        );
        assert!(measured.measured_workspace_environment().is_some());
        // Standard renderings never carry them.
        assert!(
            environment_template_opts(
                &measured_cfg,
                "ghcr.io/codewiresh/workspace:1",
                "base",
                &env,
                7,
            )
            .unwrap()
            .measured_binding_roots
            .is_empty()
        );
        assert!(
            environment_template_opts(
                &cfg,
                "ghcr.io/codewiresh/workspace:1",
                "base",
                &confidential,
                7,
            )
            .is_err()
        );
    }

    #[test]
    fn isolation_tier_selects_only_the_product_runtime_profile() {
        assert_eq!(
            runtime_profile_for_isolation_tier("standard").unwrap(),
            None
        );
        assert_eq!(
            runtime_profile_for_isolation_tier("confidential").unwrap(),
            Some(RUNTIME_PROFILE_CONFIDENTIAL)
        );
        assert!(runtime_profile_for_isolation_tier("unknown").is_err());
    }

    fn backend(ns: &str, claim: &str, ip: &str, setup_complete: bool) -> BackendRow {
        BackendRow {
            namespace: ns.into(),
            claim_name: claim.into(),
            pod_name: if ip.is_empty() {
                String::new()
            } else {
                "sandbox-env".into()
            },
            pod_ip: ip.into(),
            setup_complete,
            ..Default::default()
        }
    }

    fn probe(exists: bool, ready: bool) -> RuntimeProbe {
        RuntimeProbe {
            claim_exists: exists,
            claim_ready: ready,
            pod_exists: ready,
            pod_phase: if ready { "Running" } else { "" }.into(),
            pod_name: if ready { "sandbox-env" } else { "" }.into(),
            pod_uid: if ready { "pod-uid" } else { "" }.into(),
            pod_ip: if ready { "10.0.0.5" } else { "" }.into(),
            ..Default::default()
        }
    }

    // Port of environmentlifecycle/create_test.go.
    #[test]
    fn next_create_action_mirrors_go() {
        // No backend row → ensure namespace.
        assert_eq!(
            next_create_action("pending", None, false, &probe(false, false)),
            CreateAction::EnsureNamespace
        );
        // Backend without namespace → ensure namespace.
        let b = backend("", "", "", false);
        assert_eq!(
            next_create_action("pending", Some(&b), false, &probe(false, false)),
            CreateAction::EnsureNamespace
        );
        // Namespace, no claim in cluster → create claim.
        let b = backend("ns", "", "", false);
        assert_eq!(
            next_create_action("pending", Some(&b), false, &probe(false, false)),
            CreateAction::CreateClaim
        );
        // Claim exists in cluster but not recorded → create claim (re-record).
        let b = backend("ns", "", "", false);
        assert_eq!(
            next_create_action("pending", Some(&b), false, &probe(true, false)),
            CreateAction::CreateClaim
        );
        // Claim recorded but not ready → wait.
        let b = backend("ns", "sandbox-env", "", false);
        assert_eq!(
            next_create_action("creating", Some(&b), false, &probe(true, false)),
            CreateAction::WaitForReady
        );
        // Ready but pod IP unknown → store backend.
        assert_eq!(
            next_create_action("creating", Some(&b), false, &probe(true, true)),
            CreateAction::StoreBackend
        );
        // Pod IP known, state not running → mark running.
        let b = backend("ns", "sandbox-env", "10.0.0.5", false);
        assert_eq!(
            next_create_action("creating", Some(&b), false, &probe(true, true)),
            CreateAction::MarkRunning
        );
        // Replacement identity must be stored before the new Pod is exposed.
        let mut replaced = probe(true, true);
        replaced.pod_name = "replacement".into();
        replaced.pod_uid = "replacement-uid".into();
        replaced.pod_ip = "10.0.0.6".into();
        assert_eq!(
            next_create_action("creating", Some(&b), false, &replaced),
            CreateAction::StoreBackend
        );
        // Running but setup incomplete → publish setup.
        assert_eq!(
            next_create_action("running", Some(&b), false, &probe(true, true)),
            CreateAction::PublishSetup
        );
        // Running + setup complete → done.
        let b = backend("ns", "sandbox-env", "10.0.0.5", true);
        assert_eq!(
            next_create_action("running", Some(&b), true, &probe(true, true)),
            CreateAction::Done
        );
    }

    /// A first-attempt create's row as the environment query reads it:
    /// `never_ran` follows the state, as its SQL derives it.
    fn environment(state: &str) -> EnvironmentRow {
        EnvironmentRow {
            id: "env-1".into(),
            org_id: "org-1".into(),
            preset_id: None,
            env_type: "sandbox".into(),
            state: state.into(),
            desired_state: "started".into(),
            isolation_tier: "standard".into(),
            dedicated_cpu: false,
            systemd_workspace: false,
            systemd_environments_enabled: false,
            runtime_profile: "commodity".into(),
            never_ran: matches!(state, "pending" | "creating"),
            external_cleanup_completed_at: None,
            cpu_millicores: 1000,
            memory_mb: 2048,
            disk_gb: 10,
            source_snapshot_id: None,
            ttl_seconds: None,
            project_spec: codewire_project::ProjectSpec::default(),
            operation_generation: 7,
            projection_selection: Ok(None),
            managed_credential_clients: Ok(Default::default()),
        }
    }

    /// Walk the create policy the way the activity loop does, applying each
    /// action's durable effect. Returns the actions taken and how many
    /// runtime identity reconciliations they needed.
    /// `liveness_stores_pod` reproduces Dev on 2026-09-30: the leader's
    /// sandbox liveness loop stored the Pod's name and IP during the gateway
    /// readiness wait, so create never took `store_backend`.
    fn walk_create(start_state: &str, liveness_stores_pod: bool) -> (Vec<CreateAction>, usize) {
        let ready = probe(true, true);
        let mut state = start_state.to_string();
        let mut stored: Option<BackendRow> = None;
        let mut claim_exists = false;
        let mut actions = Vec::new();
        let mut reconciled: Option<ReconciledRuntime> = None;
        let mut reconciliations = 0;
        loop {
            let observed = if claim_exists {
                ready.clone()
            } else {
                probe(false, false)
            };
            let action = next_create_action(&state, stored.as_ref(), false, &observed);
            actions.push(action);
            assert!(actions.len() <= 8, "create did not converge: {actions:?}");
            if create_action_requires_runtime_identity(action) {
                let runtime = ReconciledRuntime::observe(
                    &environment(&state),
                    stored.as_ref().unwrap(),
                    &observed,
                );
                if reconciled.as_ref() != Some(&runtime) {
                    reconciliations += 1;
                    reconciled = Some(runtime);
                }
            } else {
                reconciled = None;
            }
            match action {
                CreateAction::EnsureNamespace => stored = Some(backend("ns", "", "", false)),
                CreateAction::CreateClaim => {
                    let row = stored.as_mut().unwrap();
                    claim_exists = true;
                    row.claim_name = "sandbox-env".into();
                    state = "creating".into();
                    if liveness_stores_pod {
                        row.pod_name = ready.pod_name.clone();
                        row.pod_ip = ready.pod_ip.clone();
                    }
                }
                CreateAction::StoreBackend => {
                    let row = stored.as_mut().unwrap();
                    row.pod_name = ready.pod_name.clone();
                    row.pod_ip = ready.pod_ip.clone();
                }
                CreateAction::MarkRunning => {
                    state = "running".into();
                    reconciled.as_mut().unwrap().entered_running();
                }
                CreateAction::PublishSetup => return (actions, reconciliations),
                other => panic!("unexpected create action {other}"),
            }
        }
    }

    /// #3684: only a warm member's marks wait for "ready". A cold or resumed
    /// Pod's are the breakdown the CLI shows before it returns.
    #[test]
    fn only_a_warm_members_start_marks_wait_until_after_ready() {
        assert!(defers_pod_start_marks(StartPath::Warm));
        assert!(!defers_pod_start_marks(StartPath::Cold));
        assert!(!defers_pod_start_marks(StartPath::Resume));
    }

    /// #3684: a crash after setup committed loses only the deferred marks.
    /// The retry finds nothing to do, so it neither runs setup again nor
    /// reaches `mark_running`.
    #[test]
    fn a_retry_after_ready_has_nothing_left_to_do() {
        assert_eq!(
            next_create_action(
                "running",
                Some(&backend("ns", "sandbox-env", "10.0.0.5", true)),
                true,
                &probe(true, true),
            ),
            CreateAction::Done
        );
    }

    #[test]
    fn pod_start_marks_are_recorded_on_the_path_dev_takes() {
        use CreateAction::*;
        // Dev: create_claim, then straight to mark_running.
        let (dev, dev_reconciliations) = walk_create("pending", true);
        assert_eq!(
            dev,
            [EnsureNamespace, CreateClaim, MarkRunning, PublishSetup]
        );
        let (create_stores_pod, store_reconciliations) = walk_create("pending", false);
        assert_eq!(
            create_stores_pod,
            [
                EnsureNamespace,
                CreateClaim,
                StoreBackend,
                MarkRunning,
                PublishSetup
            ]
        );
        // Every path takes the recording action exactly once;
        // `store_backend` is optional and so cannot own the Pod marks.
        for actions in [&dev, &create_stores_pod] {
            assert_eq!(
                actions
                    .iter()
                    .filter(|action| records_pod_start_marks(**action))
                    .count(),
                1,
                "{actions:?}"
            );
        }
        assert!(!records_pod_start_marks(StoreBackend));
        // One Pod, one reconciliation: the ready actions that follow it in
        // the same attempt reuse it.
        assert_eq!((dev_reconciliations, store_reconciliations), (1, 1));
    }

    #[test]
    fn a_ready_action_reconciles_again_after_any_observed_change() {
        let stored = backend("ns", "sandbox-env", "10.0.0.5", false);
        let ready = probe(true, true);
        let running = environment("running");
        let mut reconciled = ReconciledRuntime::observe(&environment("creating"), &stored, &ready);
        // Only this attempt's own committed `mark_running` may advance state.
        assert_ne!(
            reconciled,
            ReconciledRuntime::observe(&running, &stored, &ready)
        );
        reconciled.entered_running();
        assert_eq!(
            reconciled,
            ReconciledRuntime::observe(&running, &stored, &ready)
        );

        let probed = |change: fn(&mut RuntimeProbe)| {
            let mut probe = ready.clone();
            change(&mut probe);
            ReconciledRuntime::observe(&running, &stored, &probe)
        };
        let recorded = |change: fn(&mut BackendRow)| {
            let mut backend = stored.clone();
            change(&mut backend);
            ReconciledRuntime::observe(&running, &backend, &ready)
        };
        let loaded = |change: fn(&mut EnvironmentRow)| {
            let mut environment = running.clone();
            change(&mut environment);
            ReconciledRuntime::observe(&environment, &stored, &ready)
        };
        let changes = [
            (
                "replaced Pod",
                probed(|p| p.pod_uid = "replacement-uid".into()),
            ),
            ("renamed Pod", probed(|p| p.pod_name = "replacement".into())),
            ("new Pod address", probed(|p| p.pod_ip = "10.0.0.6".into())),
            (
                "new Claim",
                recorded(|b| b.claim_uid = "claim-uid-2".into()),
            ),
            ("new namespace", recorded(|b| b.namespace = "ns-2".into())),
            (
                "state moved elsewhere",
                loaded(|e| e.state = "error".into()),
            ),
            (
                "desired stop",
                loaded(|e| e.desired_state = "stopped".into()),
            ),
            ("new generation", loaded(|e| e.operation_generation = 8)),
            (
                "new managed clients",
                loaded(|e| {
                    e.managed_credential_clients =
                        codewire_access::ManagedCredentialClients::from_profile_slots(["github"])
                            .map_err(|_| codewire_project::PlatformProjectionSelectionError)
                }),
            ),
            (
                "invalid selection",
                loaded(|e| {
                    e.projection_selection = Err(codewire_project::PlatformProjectionSelectionError)
                }),
            ),
            ("resized", loaded(|e| e.memory_mb = 4096)),
        ];
        for (change, observed) in changes {
            assert_ne!(reconciled, observed, "{change}");
        }
        // Backend Pod fields are what `store_backend` writes, not an input.
        assert_eq!(
            reconciled,
            recorded(|b| {
                b.pod_ip.clear();
                b.pod_name.clear();
            })
        );
    }

    const BOUND_POD: &str = "pod-uid";

    /// What [`bind_before_ready`] hands the create loop after recording the
    /// binding of `pod_uid` under `environment` and `backend`.
    fn early_bind(
        path: StartPath,
        environment: &EnvironmentRow,
        backend: &BackendRow,
        pod_uid: &str,
    ) -> EarlyBind {
        EarlyBind {
            recorded: super::super::workspace_binding::RecordedBind {
                elapsed: Duration::from_millis(80),
                path,
                sandbox_uid: "sandbox-uid".into(),
            },
            environment: environment.clone(),
            backend: backend.clone(),
            chain: crate::runtime::VerifiedChain::for_test("sandbox-uid", "sandbox-env", pod_uid),
            pod_ip: "10.0.0.5".into(),
        }
    }

    /// One pool-born create, from `create_claim`, walked the way the
    /// activity loop does with the loop's own runtime identity decisions.
    struct WarmWalk {
        /// What the `create_claim` pass's early bind recorded, if anything.
        bind: Option<StartPath>,
        /// The Claim reports Ready only after one `wait_for_ready` pass.
        claim_ready_late: bool,
        /// What changed between the bind and the first ready action.
        after_bind: fn(&mut EnvironmentRow, &mut RuntimeProbe, &mut BackendRow),
        /// The first full reconcile finds a stale bootstrap and recovers by
        /// replacing the Pod, as `reconcile_or_refresh_runtime_identity` does.
        stale_bootstrap: bool,
    }

    impl Default for WarmWalk {
        fn default() -> Self {
            Self {
                bind: Some(StartPath::Warm),
                claim_ready_late: false,
                after_bind: |_, _, _| {},
                stale_bootstrap: false,
            }
        }
    }

    /// The actions taken and, for each ready action that needed runtime
    /// identity, whether it confirmed the fresh warm bind or ran the full
    /// reconcile (a second bind, the access stack and a second probe).
    fn walk_warm_create(walk: WarmWalk) -> (Vec<CreateAction>, Vec<&'static str>) {
        let mut env = environment("pending");
        let mut stored = backend("ns", "", "", false);
        let mut observed = probe(false, false);
        let mut actions = Vec::new();
        let mut steps = Vec::new();
        let mut reconciled: Option<ReconciledRuntime> = None;
        let mut fresh: Option<FreshWarmBind> = None;
        let mut recovered = false;
        loop {
            let action = next_create_action(&env.state, Some(&stored), false, &observed);
            actions.push(action);
            assert!(actions.len() <= 10, "create did not converge: {actions:?}");
            if create_action_requires_runtime_identity(action) {
                let runtime = ReconciledRuntime::observe(&env, &stored, &observed);
                match runtime_identity_step(reconciled.as_ref(), fresh.take(), &runtime, &stored) {
                    RuntimeIdentityStep::Reuse => {}
                    RuntimeIdentityStep::Confirm(_) => {
                        steps.push("confirm");
                        reconciled = Some(runtime);
                    }
                    RuntimeIdentityStep::Reconcile => {
                        steps.push("reconcile");
                        if walk.stale_bootstrap && !recovered {
                            // Recovery restarts the Pod onto the current
                            // bootstrap and binds the replacement; the loop
                            // then observes it afresh.
                            recovered = true;
                            observed.pod_uid = "replacement-uid".into();
                            stored.pod_uid = Some("replacement-uid".into());
                            continue;
                        }
                        reconciled = Some(runtime);
                    }
                }
            } else {
                reconciled = None;
                if !keeps_fresh_warm_bind(action) {
                    fresh = None;
                }
            }
            match action {
                CreateAction::CreateClaim => {
                    env.state = "creating".into();
                    stored.claim_name = "sandbox-env".into();
                    stored.claim_uid = "claim-uid".into();
                    observed = probe(true, !walk.claim_ready_late);
                    if walk.claim_ready_late {
                        observed.pod_exists = true;
                        observed.pod_phase = "Running".into();
                        observed.pod_name = "sandbox-env".into();
                        observed.pod_uid = BOUND_POD.into();
                        observed.pod_ip = "10.0.0.5".into();
                    }
                    if let Some(path) = walk.bind {
                        // The bind records the pointer; the liveness loop
                        // stores the Pod during the access wait.
                        stored.pod_uid = Some(BOUND_POD.into());
                        stored.pod_name = "sandbox-env".into();
                        stored.pod_ip = "10.0.0.5".into();
                        fresh = FreshWarmBind::from_early_bind(early_bind(
                            path, &env, &stored, BOUND_POD,
                        ));
                    }
                    (walk.after_bind)(&mut env, &mut observed, &mut stored);
                }
                CreateAction::WaitForReady => observed.claim_ready = true,
                CreateAction::StoreBackend => {
                    stored.pod_name = observed.pod_name.clone();
                    stored.pod_ip = observed.pod_ip.clone();
                }
                CreateAction::MarkRunning => {
                    // The next read derives `never_ran` from the new state.
                    env.state = "running".into();
                    env.never_ran = false;
                    reconciled.as_mut().unwrap().entered_running();
                }
                CreateAction::PublishSetup => return (actions, steps),
                other => panic!("unexpected create action {other}"),
            }
        }
    }

    /// #3684: setup skips its health check only when create's full access
    /// proof reached exactly the Pod of the runtime it handed over.
    #[test]
    fn setup_trusts_the_access_proof_only_for_the_pod_it_reached() {
        let env = environment("running");
        let stored = backend("ns", "sandbox-env", "10.0.0.5", false);
        let mut ready = probe(true, true);
        ready.pod_uid = BOUND_POD.into();
        let runtime = ReconciledRuntime::observe(&env, &stored, &ready);
        let handover = |proven: Option<&str>| CreateHandover {
            runtime: runtime.clone(),
            proven_pod_uid: proven.map(str::to_owned),
            defaults_generation: None,
            daemon_ready: false,
            pod_marks: None,
        };
        assert!(handover(Some(BOUND_POD)).proved_its_runtime());
        assert!(!handover(Some("another-pod")).proved_its_runtime());
        assert!(!handover(None).proved_its_runtime());
        assert!(!handover(Some("")).proved_its_runtime());
    }

    /// #3684: setup skips its exec only when the proven daemon reports the
    /// write for exactly the live binding of the runtime handed over.
    #[test]
    fn setup_trusts_the_daemons_defaults_only_for_its_live_binding() {
        let env = environment("running");
        let stored = backend("ns", "sandbox-env", "10.0.0.5", false);
        let mut ready = probe(true, true);
        ready.pod_uid = BOUND_POD.into();
        let runtime = ReconciledRuntime::observe(&env, &stored, &ready);
        let handover = |proven: Option<&str>, written: Option<i64>| CreateHandover {
            runtime: runtime.clone(),
            proven_pod_uid: proven.map(str::to_owned),
            defaults_generation: written,
            daemon_ready: true,
            pod_marks: None,
        };
        let live = Some((BOUND_POD, 7));
        assert!(handover(Some(BOUND_POD), Some(7)).daemon_wrote_defaults(live));
        // An older daemon, or a failed write, reports no generation.
        assert!(!handover(Some(BOUND_POD), None).daemon_wrote_defaults(live));
        // Another generation's write, or another Pod's binding.
        assert!(!handover(Some(BOUND_POD), Some(6)).daemon_wrote_defaults(live));
        assert!(
            !handover(Some(BOUND_POD), Some(7)).daemon_wrote_defaults(Some(("another-pod", 7)))
        );
        // No binding read, or no access proof of this Pod.
        assert!(!handover(Some(BOUND_POD), Some(7)).daemon_wrote_defaults(None));
        assert!(!handover(Some("another-pod"), Some(7)).daemon_wrote_defaults(live));
        assert!(!handover(None, Some(7)).daemon_wrote_defaults(live));
    }

    /// #3627: right after this attempt bound the warm member and reached it,
    /// `mark_running` and `publish_setup` follow with only the confirmation:
    /// no second bind, access stack or probe, also when the Claim reports
    /// Ready one `wait_for_ready` pass later.
    #[test]
    fn a_fresh_warm_bind_goes_to_running_without_a_second_reconcile() {
        use CreateAction::*;
        let (actions, steps) = walk_warm_create(WarmWalk::default());
        assert_eq!(actions, [CreateClaim, MarkRunning, PublishSetup]);
        assert_eq!(steps, ["confirm"]);

        let (actions, steps) = walk_warm_create(WarmWalk {
            claim_ready_late: true,
            ..Default::default()
        });
        assert_eq!(
            actions,
            [CreateClaim, WaitForReady, MarkRunning, PublishSetup]
        );
        assert_eq!(steps, ["confirm"]);

        // The confirmation applies to exactly the bound observation.
        let env = environment("creating");
        let mut stored = backend("ns", "sandbox-env", "10.0.0.5", false);
        stored.claim_uid = "claim-uid".into();
        stored.pod_uid = Some(BOUND_POD.into());
        let mut ready = probe(true, true);
        ready.pod_uid = BOUND_POD.into();
        let observed = ReconciledRuntime::observe(&env, &stored, &ready);
        let fresh =
            FreshWarmBind::from_early_bind(early_bind(StartPath::Warm, &env, &stored, BOUND_POD))
                .expect("a warm bind with an address qualifies");
        assert!(matches!(
            runtime_identity_step(None, Some(fresh), &observed, &stored),
            RuntimeIdentityStep::Confirm(_)
        ));
        // Once reconciled or confirmed, later ready actions reuse it.
        assert_eq!(
            runtime_identity_step(Some(&observed), None, &observed, &stored),
            RuntimeIdentityStep::Reuse
        );
    }

    /// #3627: every other path keeps the full reconcile: a cold bind, no bind
    /// in this attempt (a retry, a Pod some earlier attempt bound), and any
    /// change after the bind, above all a replaced Pod.
    #[test]
    fn anything_but_the_freshly_bound_warm_runtime_still_reconciles() {
        use CreateAction::*;
        type Change = fn(&mut EnvironmentRow, &mut RuntimeProbe, &mut BackendRow);
        let cases: [(&str, Option<StartPath>, Change); 9] = [
            ("cold bind", Some(StartPath::Cold), |_, _, _| {}),
            ("no bind in this attempt", None, |_, _, _| {}),
            (
                "replaced Pod",
                Some(StartPath::Warm),
                |_, probe, backend| {
                    probe.pod_uid = "replacement-uid".into();
                    backend.pod_uid = Some("replacement-uid".into());
                },
            ),
            (
                "replaced Pod not yet bound",
                Some(StartPath::Warm),
                |_, probe, _| {
                    probe.pod_uid = "replacement-uid".into();
                },
            ),
            (
                "new Pod address",
                Some(StartPath::Warm),
                |_, probe, backend| {
                    probe.pod_ip = "10.0.0.6".into();
                    backend.pod_ip = "10.0.0.6".into();
                },
            ),
            (
                "binding released",
                Some(StartPath::Warm),
                |_, _, backend| {
                    backend.pod_uid = None;
                },
            ),
            ("new Claim", Some(StartPath::Warm), |_, _, backend| {
                backend.claim_uid = "claim-uid-2".into();
            }),
            ("resized", Some(StartPath::Warm), |env, _, _| {
                env.memory_mb = 4096
            }),
            ("new generation", Some(StartPath::Warm), |env, _, _| {
                env.operation_generation = 8;
            }),
        ];
        for (case, bind, after_bind) in cases {
            let (actions, steps) = walk_warm_create(WarmWalk {
                bind,
                after_bind,
                ..Default::default()
            });
            assert_eq!(steps, ["reconcile"], "{case}: {actions:?}");
            assert_eq!(*actions.last().unwrap(), PublishSetup, "{case}");
        }

        // A Pod whose address the bind did not see records nothing.
        let env = environment("creating");
        let stored = backend("ns", "sandbox-env", "10.0.0.5", false);
        let mut unaddressed = early_bind(StartPath::Warm, &env, &stored, BOUND_POD);
        unaddressed.pod_ip.clear();
        assert!(FreshWarmBind::from_early_bind(unaddressed).is_none());
        assert!(
            FreshWarmBind::from_early_bind(early_bind(StartPath::Cold, &env, &stored, BOUND_POD))
                .is_none()
        );
        // Only a readiness wait keeps it; a resume or a new Claim drops it,
        // and the first ready action consumes it either way.
        assert!(keeps_fresh_warm_bind(WaitForReady));
        for action in [ResumeWorkspace, EnsureNamespace, CreateClaim] {
            assert!(!keeps_fresh_warm_bind(action), "{action}");
        }
    }

    /// #6005: a release that changes only the reserved names leaves a running
    /// Pod's bootstrap current, and the Pod takes the new names at its next
    /// start. Any change to the environment itself still makes it stale.
    #[test]
    fn a_release_that_changes_only_the_reserved_names_keeps_a_bound_bootstrap() {
        use crate::worker::workspace_binding::{BootstrapCheck, binding_bootstrap_check};
        use codewire_project::ReservedNamesVersion;
        let hex = |digest: [u8; 32]| digest.map(|byte| format!("{byte:02x}")).join("");
        let codex =
            codewire_access::ManagedCredentialClients::from_profile_slots(["codex"]).unwrap();
        let mut env = environment("running");
        let selection = codewire_project::PlatformProjectionSelection {
            creator: "synthetic-creator".into(),
            organization: "org-1".into(),
            organization_selected: true,
            project_id: None,
            project_environment_id: None,
            user_selected: false,
            profile: Some(("98657d60-ce77-40c7-897c-6323b52e3a96".into(), 3)),
            ordinary_keys: ["APP_MODE".into()].into(),
            reserved_keys: codewire_project::platform_projection_reserved_keys(["codex"]).unwrap(),
        };
        env.projection_selection = Ok(Some(selection.clone()));
        env.managed_credential_clients = Ok(codex);
        let identity = |env: &EnvironmentRow, generation| {
            environment_rendering_intent("ghcr.io/codewiresh/workspace:1", "base", env, generation)
                .unwrap()
                .identity
        };
        let first = ReservedNamesVersion::newest_first().last().unwrap();
        let bound = |digest: String| EnvironmentBinding {
            pod_uid: BOUND_POD.into(),
            operation_generation: 7,
            projection_selection_sha256: Some(digest),
            managed_credential_clients: codex.encode(),
            credential_scope: WorkspaceCredentialScope::Pod,
        };
        let earlier = bound(hex(selection
            .at_reserved_version(first)
            .unwrap()
            .sha256()
            .unwrap()));
        let current = bound(hex(selection.sha256().unwrap()));

        assert_eq!(
            binding_bootstrap_check(&current, &identity(&env, 7)),
            BootstrapCheck::Current
        );
        assert_eq!(
            binding_bootstrap_check(&earlier, &identity(&env, 7)),
            BootstrapCheck::EarlierReservedNames
        );
        assert_eq!(
            binding_bootstrap_check(&bound("44".repeat(32)), &identity(&env, 7)),
            BootstrapCheck::Stale("projection selection")
        );

        let mut republished = env.clone();
        if let Ok(Some(selection)) = republished.projection_selection.as_mut() {
            selection.ordinary_keys.insert("APP_REGION".into());
        }
        // New managed clients, such as GitHub lapsing or a release deriving
        // them differently, keep the Pod's bootstrap (#6093, #6092).
        let mut new_clients = env.clone();
        new_clients.managed_credential_clients =
            Ok(codewire_access::ManagedCredentialClients::from_profile_slots(["openai"]).unwrap());
        assert_eq!(
            binding_bootstrap_check(&earlier, &identity(&new_clients, 7)),
            BootstrapCheck::EarlierReservedNames
        );
        let mut new_generation = env.clone();
        new_generation.operation_generation = 8;
        for (republished, generation, differs) in [
            (republished, 7, "projection selection"),
            (new_generation, 8, "generation"),
        ] {
            assert_eq!(
                binding_bootstrap_check(&earlier, &identity(&republished, generation)),
                BootstrapCheck::Stale(differs)
            );
        }
    }

    /// #3627: whatever makes the bound Pod's bootstrap stale (the check that
    /// selects `WorkspaceBootstrapMismatch` recovery) also changes the
    /// environment row the bind captured, so the ready action reconciles and
    /// recovers exactly as before; with the row unchanged, the binding the
    /// bind wrote is current by the same rule.
    #[test]
    fn bootstrap_mismatch_recovery_still_runs_after_a_fresh_warm_bind() {
        use super::super::workspace_binding::pod_scope_capture;
        let cfg = SandboxWorkerCfg {
            credential_runtime: Some(
                crate::sandbox::template::CredentialRuntimeTemplateConfig::synthetic("ns"),
            ),
            ..Default::default()
        };
        let mut bound_env = environment("creating");
        bound_env.projection_selection = Ok(Some(codewire_project::PlatformProjectionSelection {
            creator: "synthetic-creator".into(),
            organization: "org-1".into(),
            organization_selected: true,
            project_id: None,
            project_environment_id: None,
            user_selected: false,
            profile: Some(("98657d60-ce77-40c7-897c-6323b52e3a96".into(), 3)),
            ordinary_keys: ["APP_MODE".into()].into(),
            reserved_keys: codewire_project::platform_projection_reserved_keys([]).unwrap(),
        }));
        bound_env.managed_credential_clients =
            Ok(codewire_access::ManagedCredentialClients::from_profile_slots(["codex"]).unwrap());
        let mut stored = backend("ns", "sandbox-env", "10.0.0.5", false);
        stored.claim_uid = "claim-uid".into();
        stored.pod_uid = Some(BOUND_POD.into());
        let mut ready = probe(true, true);
        ready.pod_uid = BOUND_POD.into();
        // The binding the early bind wrote for this Pod.
        let captured = pod_scope_capture(&bound_env).unwrap();
        let binding = EnvironmentBinding {
            pod_uid: BOUND_POD.into(),
            operation_generation: captured.operation_generation,
            projection_selection_sha256: captured.projection_selection_sha256,
            managed_credential_clients: captured.managed_credential_clients,
            credential_scope: WorkspaceCredentialScope::Pod,
        };
        let opts = |env: &EnvironmentRow| {
            environment_template_opts(&cfg, "ghcr.io/codewiresh/workspace:1", "base", env, 7)
                .unwrap();
            environment_rendering_intent("ghcr.io/codewiresh/workspace:1", "base", env, 7)
                .unwrap()
                .identity
        };
        let step = |env: &EnvironmentRow| {
            let fresh = FreshWarmBind::from_early_bind(early_bind(
                StartPath::Warm,
                &bound_env,
                &stored,
                BOUND_POD,
            ));
            runtime_identity_step(
                None,
                fresh,
                &ReconciledRuntime::observe(env, &stored, &ready),
                &stored,
            )
        };

        assert!(binding_bootstrap_current(&binding, &opts(&bound_env)));
        assert!(matches!(step(&bound_env), RuntimeIdentityStep::Confirm(_)));

        let mut new_clients = bound_env.clone();
        new_clients.managed_credential_clients =
            Ok(codewire_access::ManagedCredentialClients::from_profile_slots(["openai"]).unwrap());
        let mut new_selection = bound_env.clone();
        if let Ok(Some(selection)) = new_selection.projection_selection.as_mut() {
            selection.ordinary_keys = ["APP_MODE".into(), "APP_REGION".into()].into();
        }
        assert!(!binding_bootstrap_current(&binding, &opts(&new_selection)));
        // New clients still miss the fresh bind and reconcile, which finds
        // the bootstrap current and keeps the Pod (#6093).
        assert!(binding_bootstrap_current(&binding, &opts(&new_clients)));
        for (case, republished) in [
            ("new managed clients", new_clients),
            ("republished selection", new_selection),
        ] {
            assert_eq!(step(&republished), RuntimeIdentityStep::Reconcile, "{case}");
        }

        // The loop: the republished row reconciles, finds the stale
        // bootstrap, recovers onto a replacement Pod, and reconciles that.
        let (actions, steps) = walk_warm_create(WarmWalk {
            // A selection published after the bind (#6093: new managed
            // clients alone keep the Pod).
            after_bind: |env, _, _| {
                env.projection_selection =
                    Ok(Some(codewire_project::PlatformProjectionSelection {
                        creator: "synthetic-creator".into(),
                        organization: "org-1".into(),
                        organization_selected: true,
                        project_id: None,
                        project_environment_id: None,
                        user_selected: false,
                        profile: None,
                        ordinary_keys: ["APP_REGION".into()].into(),
                        reserved_keys: codewire_project::platform_projection_reserved_keys([])
                            .unwrap(),
                    }));
            },
            stale_bootstrap: true,
            ..Default::default()
        });
        assert_eq!(steps, ["reconcile", "reconcile"], "{actions:?}");
        assert_eq!(
            actions,
            [
                CreateAction::CreateClaim,
                CreateAction::MarkRunning,
                CreateAction::MarkRunning,
                CreateAction::PublishSetup
            ]
        );
    }

    #[test]
    fn ready_create_actions_including_retry_fast_paths_require_runtime_identity() {
        for action in [
            CreateAction::Done,
            CreateAction::StoreBackend,
            CreateAction::MarkRunning,
            CreateAction::PublishSetup,
        ] {
            assert!(create_action_requires_runtime_identity(action));
        }
        for action in [
            CreateAction::WaitForReady,
            CreateAction::ResumeWorkspace,
            CreateAction::EnsureNamespace,
            CreateAction::CreateClaim,
        ] {
            assert!(!create_action_requires_runtime_identity(action));
        }
    }

    /// #2328: setup's no-Pod fence left the Sandbox suspended while desired
    /// state stayed `started`. Every pending-create retry then waited for a
    /// Claim that cannot become Ready while its Sandbox is suspended.
    #[test]
    fn pending_retry_resumes_a_suspended_sandbox_instead_of_waiting_for_readiness() {
        let b = backend("ns", "sandbox-env", "10.0.0.5", false);
        let suspended = RuntimeProbe {
            claim_exists: true,
            claim_reason: "SandboxSuspended".into(),
            sandbox_suspended: true,
            ..Default::default()
        };
        assert_eq!(
            next_create_action("pending", Some(&b), false, &suspended),
            CreateAction::ResumeWorkspace
        );
        assert_eq!(
            CreateAction::ResumeWorkspace.to_string(),
            "resume_workspace"
        );
        // Only an explicit retry resumes. A first create waits for its own new
        // Claim, and start/running paths own their Sandbox operating mode.
        for state in ["creating", "starting", "running"] {
            assert_eq!(
                next_create_action(state, Some(&b), false, &suspended),
                CreateAction::WaitForReady,
                "{state}"
            );
        }
        // An unbound Claim reads zero replicas without being suspended.
        let unbound = RuntimeProbe {
            sandbox_suspended: false,
            claim_reason: String::new(),
            ..suspended.clone()
        };
        assert_eq!(
            next_create_action("pending", Some(&b), false, &unbound),
            CreateAction::WaitForReady
        );
        // A Ready Claim proceeds through runtime identity, never a resume.
        let ready = RuntimeProbe {
            sandbox_suspended: true,
            ..probe(true, true)
        };
        assert_eq!(
            next_create_action("pending", Some(&b), false, &ready),
            CreateAction::MarkRunning
        );
    }

    #[test]
    fn running_identity_reconciliation_never_resumes_stopped_or_destroying_environments() {
        assert!(requires_running_runtime_identity("running", "started"));
        for (state, desired) in [
            ("running", "stopped"),
            ("running", "destroyed"),
            ("stopped", "started"),
            ("destroying", "started"),
            ("resizing", "resized"),
        ] {
            assert!(!requires_running_runtime_identity(state, desired));
        }
    }

    #[test]
    fn stale_create_commands_do_not_resurrect_deleted_environments() {
        assert!(create_command_cancelled("pending", "destroyed"));
        assert!(create_command_cancelled("creating", "destroyed"));
        assert!(create_command_cancelled("running", "destroyed"));
        assert!(create_command_cancelled("destroying", "destroyed"));
        assert!(create_command_cancelled("destroyed", "destroyed"));
        assert!(create_command_cancelled("destroying", "started"));
        assert!(!create_command_cancelled("pending", "started"));
        assert!(!create_command_cancelled("creating", "started"));
        assert!(!create_command_cancelled("running", "started"));
    }

    #[test]
    fn terminal_pod_recovery_is_scoped_to_explicit_pending_retries() {
        assert!(create_retry_recovery_required("pending"));
        assert!(!create_retry_recovery_required("creating"));
        assert!(!create_retry_recovery_required("starting"));
        assert!(!create_retry_recovery_required("running"));
    }

    #[test]
    fn confidential_create_waits_outside_the_nested_runtime_deadlines() {
        assert_eq!(
            ready_timeout_for_isolation("standard"),
            Duration::from_secs(600)
        );
        assert_eq!(
            ready_timeout_for_isolation("confidential"),
            Duration::from_secs(1800)
        );
    }

    #[test]
    fn claim_opts_always_use_an_environment_scoped_template_and_shadow_pool() {
        let env = EnvironmentRow {
            id: "env-1".into(),
            org_id: "org-1".into(),
            preset_id: None,
            env_type: "sandbox".into(),
            state: "pending".into(),
            desired_state: "started".into(),
            isolation_tier: "standard".into(),
            dedicated_cpu: false,
            systemd_workspace: false,
            systemd_environments_enabled: false,
            runtime_profile: "commodity".into(),
            never_ran: false,
            external_cleanup_completed_at: None,
            cpu_millicores: 1000,
            memory_mb: 2048,
            disk_gb: 10,
            source_snapshot_id: None,
            ttl_seconds: None,
            project_spec: codewire_project::ProjectSpec::default(),
            operation_generation: 7,
            projection_selection: Ok(None),
            managed_credential_clients: Ok(Default::default()),
        };
        // Even the canonical image uses an environment-scoped template: the
        // daemon credential must be present before the workspace process starts.
        let opts = environment_claim_opts(
            crate::sandbox::PUBLIC_CANONICAL_WORKSPACE_RUNTIME_IMAGE,
            "tmpl-base",
            &env,
            7,
        );
        assert_eq!(opts.template_ref, "workspace-env-1");
        assert_eq!(opts.warm_pool_ref, "shadow-pool-workspace-env-1");
        assert!(opts.env_overrides.is_empty());
        assert_eq!(opts.operation_generation, 7);
        assert_eq!(
            opts.additional_pod_labels,
            crate::sandbox::runtime_identity_labels("env-1", "org-1", 7, "workspace")
        );

        // Isolation tier and requested size never select a shared template.
        let mut confidential = env.clone();
        confidential.isolation_tier = "confidential".into();
        confidential.cpu_millicores = 8000;
        let opts = environment_claim_opts(
            crate::sandbox::PUBLIC_CANONICAL_WORKSPACE_RUNTIME_IMAGE,
            "tmpl-base",
            &confidential,
            7,
        );
        assert_eq!(opts.template_ref, "workspace-env-1");
        assert_eq!(opts.warm_pool_ref, "shadow-pool-workspace-env-1");
        assert_eq!(
            environment_per_env_template_name(
                crate::sandbox::PUBLIC_CANONICAL_WORKSPACE_RUNTIME_IMAGE,
                "tmpl-base",
                "env-1",
            ),
            "workspace-env-1"
        );

        // Custom image → per-env template from the preset base name.
        let opts = environment_claim_opts("ghcr.io/acme/custom:1", "tmpl-base", &env, 7);
        assert_eq!(opts.template_ref, "tmpl-base-env-1");
        assert_eq!(opts.warm_pool_ref, "shadow-pool-tmpl-base-env-1");
        assert!(opts.env_overrides.is_empty());
    }

    #[test]
    fn long_per_environment_pool_cleanup_cannot_target_another_claim() {
        let env = EnvironmentRow {
            id: "unused".into(),
            org_id: "org-1".into(),
            preset_id: None,
            env_type: "sandbox".into(),
            state: "pending".into(),
            desired_state: "started".into(),
            isolation_tier: "confidential".into(),
            dedicated_cpu: false,
            systemd_workspace: false,
            systemd_environments_enabled: false,
            runtime_profile: "commodity".into(),
            never_ran: false,
            external_cleanup_completed_at: None,
            cpu_millicores: 2000,
            memory_mb: 16384,
            disk_gb: 50,
            source_snapshot_id: None,
            ttl_seconds: None,
            project_spec: codewire_project::ProjectSpec::default(),
            operation_generation: 7,
            projection_selection: Ok(None),
            managed_credential_clients: Ok(Default::default()),
        };
        let template_base = "codewiresh-workspace-sha256-2058b7f1fd76f6f77b1dba";
        let first_id = "3d6bb495-efac-419f-bf3a-91696e7c7ca4";
        let second_id = "76169e1f-3bbf-46be-96e0-cac68e0ac910";

        let first_env = EnvironmentRow {
            id: first_id.to_owned(),
            ..env.clone()
        };
        let second_env = EnvironmentRow {
            id: second_id.to_owned(),
            ..env.clone()
        };
        let first_claim = environment_claim_opts(
            "ghcr.io/codewiresh/workspace@sha256:2058b7f1fd76f6f77b1dba596a9b54c698c049380e5ace6a0493f10a9d41e1b4",
            template_base,
            &first_env,
            7,
        );
        let second_claim = environment_claim_opts(
            "ghcr.io/codewiresh/workspace@sha256:2058b7f1fd76f6f77b1dba596a9b54c698c049380e5ace6a0493f10a9d41e1b4",
            template_base,
            &second_env,
            7,
        );
        let first_cleanup_template = environment_per_env_template_name(
            "ghcr.io/codewiresh/workspace@sha256:2058b7f1fd76f6f77b1dba596a9b54c698c049380e5ace6a0493f10a9d41e1b4",
            template_base,
            first_id,
        );

        assert_eq!(
            first_claim.warm_pool_ref,
            shadow_warm_pool_name(&first_cleanup_template)
        );
        assert_ne!(first_claim.warm_pool_ref, second_claim.warm_pool_ref);
        assert_ne!(
            shadow_warm_pool_name(&first_cleanup_template),
            second_claim.warm_pool_ref
        );
    }

    /// #3628 PR 8a: the start marks read the volume through the runtime at
    /// the environment's namespace, and read nothing without a backend.
    #[test]
    fn the_marks_volume_reader_is_the_runtime_at_the_namespace() {
        assert!(volume_reader(None, "dev-sandboxes").is_none());
        let runtime = crate::runtime::fake::FakeRuntimeDriver::default();
        let reader = volume_reader(Some(&runtime), "dev-sandboxes").expect("a backend reads");
        assert_eq!(reader.placement, Placement::new("dev-sandboxes"));
    }

    #[test]
    fn template_opts_use_only_the_runtime_profile() {
        let cfg = SandboxWorkerCfg {
            daemon_image: "daemon:1".into(),
            runtime_profile: crate::sandbox::template::RUNTIME_PROFILE_COMMODITY.into(),
            api_base_url: "https://api".into(),
            derp_port: "".into(),
            stun_port: "".into(),
            kata_agent_policy_enabled: true,
            kata_coco_kbs_url: "https://kbs.codewire-dev.sh".into(),
            kata_coco_image_registry_auth_uri: "kbs:///default/containers/auth".into(),
            kata_coco_test_resource_uri: "kbs:///default/codewire/runtime-test-resource".into(),
            kata_coco_test_resource_path:
                "/run/confidential-containers/cdh/kbs/codewire/runtime-test-resource".into(),
            ..Default::default()
        };
        let env = EnvironmentRow {
            id: "env-1".into(),
            org_id: "org-1".into(),
            preset_id: None,
            env_type: "sandbox".into(),
            state: "pending".into(),
            desired_state: "started".into(),
            isolation_tier: "standard".into(),
            dedicated_cpu: false,
            systemd_workspace: false,
            systemd_environments_enabled: false,
            runtime_profile: "commodity".into(),
            never_ran: false,
            external_cleanup_completed_at: None,
            cpu_millicores: 2000,
            memory_mb: 4096,
            disk_gb: 10,
            source_snapshot_id: None,
            ttl_seconds: None,
            project_spec: codewire_project::ProjectSpec::default(),
            operation_generation: 7,
            projection_selection: Ok(None),
            managed_credential_clients: Ok(Default::default()),
        };
        // First-party image: no image command; canonical name swap.
        let opts = environment_template_opts(
            &cfg,
            crate::sandbox::PUBLIC_CANONICAL_WORKSPACE_RUNTIME_IMAGE,
            "preset-base",
            &env,
            7,
        )
        .unwrap();
        assert!(opts.image_command.is_empty());
        assert_eq!(opts.name, "workspace-env-1");
        assert_eq!(opts.organization_id, "org-1");
        assert_eq!(opts.operation_generation, 7);
        assert_eq!(opts.derp_port, 443);
        assert_eq!(opts.stun_port, 3478);
        assert!(opts.kata_agent_policy_enabled);
        assert_eq!(opts.kata_coco_kbs_url, "https://kbs.codewire-dev.sh");
        assert_eq!(
            opts.kata_coco_image_registry_auth_uri,
            "kbs:///default/containers/auth"
        );
        assert_eq!(
            opts.kata_coco_test_resource_uri,
            "kbs:///default/codewire/runtime-test-resource"
        );
        assert_eq!(
            opts.kata_coco_test_resource_path,
            "/run/confidential-containers/cdh/kbs/codewire/runtime-test-resource"
        );
        // Custom image: sleep infinity + preset-derived name.
        let opts =
            environment_template_opts(&cfg, "ghcr.io/acme/img:1", "preset-base", &env, 7).unwrap();
        assert_eq!(
            opts.image_command,
            vec!["sleep".to_string(), "infinity".to_string()]
        );
        assert_eq!(opts.name, "preset-base-env-1");
    }

    #[test]
    fn confidential_tier_coexists_with_commodity_process_default() {
        let cfg = SandboxWorkerCfg {
            pod_namespace: "dev".into(),
            api_base_url: "https://codewire-dev.sh".into(),
            confidential_binding_roots_pem:
                "-----BEGIN CERTIFICATE-----\nMIIBsynthetic\n-----END CERTIFICATE-----\n".into(),
            runtime_profile: crate::sandbox::template::RUNTIME_PROFILE_COMMODITY.into(),
            docker_mode: crate::sandbox::template::DOCKER_MODE_PROFILE_DEFAULT.into(),
            workspace_storage_class: "linstor-local".into(),
            confidential_workspace_storage_class: "linstor-confidential".into(),
            kata_agent_policy_enabled: true,
            kata_coco_init_data_enabled: true,
            kata_coco_kbs_url: "https://kbs.codewire-dev.sh".into(),
            kata_coco_test_resource_uri: "kbs:///default/codewire/runtime-test-resource".into(),
            ..Default::default()
        };
        let standard = EnvironmentRow {
            id: "env-coexist".into(),
            org_id: "org-1".into(),
            preset_id: None,
            env_type: "sandbox".into(),
            state: "pending".into(),
            desired_state: "started".into(),
            isolation_tier: "standard".into(),
            dedicated_cpu: false,
            systemd_workspace: false,
            systemd_environments_enabled: false,
            runtime_profile: "commodity".into(),
            never_ran: false,
            external_cleanup_completed_at: None,
            cpu_millicores: 1000,
            memory_mb: 2048,
            disk_gb: 10,
            source_snapshot_id: None,
            ttl_seconds: None,
            project_spec: codewire_project::ProjectSpec::default(),
            operation_generation: 7,
            projection_selection: Ok(None),
            managed_credential_clients: Ok(Default::default()),
        };

        let standard_opts = environment_template_opts(
            &cfg,
            "ghcr.io/codewiresh/workspace:golden",
            "workspace",
            &standard,
            7,
        )
        .unwrap();
        assert_eq!(
            standard_opts.runtime_profile,
            crate::sandbox::template::RUNTIME_PROFILE_COMMODITY
        );
        assert_eq!(
            standard_opts.runtime_profile_spec().runtime_class_name,
            crate::sandbox::template::RUNTIME_CLASS_COMMODITY
        );
        assert_eq!(
            standard_opts.docker_mode,
            crate::sandbox::template::DOCKER_MODE_GUEST_DIND
        );
        let standard_rendered =
            crate::sandbox::template::render_sandbox_template("codewire-runtime", &standard_opts);
        assert_eq!(
            standard_rendered["spec"]["volumeClaimTemplates"][0]["spec"]["storageClassName"]
                .as_str(),
            Some("linstor-local")
        );
        assert!(
            standard_rendered["spec"]["podTemplate"]["metadata"]["annotations"]
                .get(crate::sandbox::template::KATA_HYPERVISOR_KERNEL_PARAMS_ANNOTATION_KEY)
                .is_none(),
            "commodity environments must not inherit CoCo KBS kernel parameters"
        );

        let mut confidential = standard.clone();
        confidential.isolation_tier = "confidential".into();
        let confidential_opts = environment_template_opts(
            &cfg,
            "ghcr.io/codewiresh/workspace:golden",
            "workspace",
            &confidential,
            7,
        )
        .unwrap();
        assert_eq!(
            confidential_opts.runtime_profile,
            crate::sandbox::template::RUNTIME_PROFILE_CONFIDENTIAL
        );
        assert_eq!(
            confidential_opts.runtime_profile_spec().runtime_class_name,
            crate::sandbox::template::RUNTIME_CLASS_CONFIDENTIAL
        );
        assert_eq!(
            confidential_opts.docker_mode,
            crate::sandbox::template::DOCKER_MODE_GUEST_DIND
        );
        let confidential_rendered = crate::sandbox::template::render_sandbox_template(
            "codewire-runtime",
            &confidential_opts,
        );
        assert_eq!(
            confidential_rendered["spec"]["volumeClaimTemplates"][0]["spec"]["storageClassName"]
                .as_str(),
            Some("linstor-confidential")
        );
        assert!(
            confidential_rendered["spec"]["podTemplate"]["metadata"]["annotations"]
                .get(crate::sandbox::template::KATA_HYPERVISOR_KERNEL_PARAMS_ANNOTATION_KEY)
                .is_some(),
            "confidential environments must receive CoCo KBS kernel parameters"
        );

        // Without a confidential class the confidential template is refused,
        // and the commodity class is never used in its place.
        let unconfigured = SandboxWorkerCfg {
            confidential_workspace_storage_class: String::new(),
            ..cfg.clone()
        };
        let error = environment_template_opts(
            &unconfigured,
            "ghcr.io/codewiresh/workspace:golden",
            "workspace",
            &confidential,
            7,
        )
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains(crate::sandbox::template::CONFIDENTIAL_WORKSPACE_STORAGE_CLASS_ENV),
            "{error}"
        );
        assert!(
            environment_template_opts(
                &unconfigured,
                "ghcr.io/codewiresh/workspace:golden",
                "workspace",
                &standard,
                7,
            )
            .is_ok()
        );
    }

    #[test]
    fn template_opts_enable_direct_udp_lb_for_managed_profiles() {
        let env = EnvironmentRow {
            id: "env-1".into(),
            org_id: "org-1".into(),
            preset_id: None,
            env_type: "sandbox".into(),
            state: "pending".into(),
            desired_state: "started".into(),
            isolation_tier: "standard".into(),
            dedicated_cpu: false,
            systemd_workspace: false,
            systemd_environments_enabled: false,
            runtime_profile: "commodity".into(),
            never_ran: false,
            external_cleanup_completed_at: None,
            cpu_millicores: 1000,
            memory_mb: 2048,
            disk_gb: 10,
            source_snapshot_id: None,
            ttl_seconds: None,
            project_spec: codewire_project::ProjectSpec::default(),
            operation_generation: 7,
            projection_selection: Ok(None),
            managed_credential_clients: Ok(Default::default()),
        };
        let cfg = SandboxWorkerCfg {
            runtime_profile: crate::sandbox::template::RUNTIME_PROFILE_COMMODITY.into(),
            direct_udp_lb_enabled: true,
            direct_udp_lb_ip: "203.0.113.36".into(),
            direct_udp_lb_port_start: "33000".into(),
            direct_udp_lb_port_end: "33010".into(),
            direct_udp_lb_class: "io.cilium/l2-announcer".into(),
            direct_udp_lb_sharing_key: "codewire-direct-udp".into(),
            direct_udp_transport_zone: "example-zone".into(),
            ..Default::default()
        };

        let opts = environment_template_opts(
            &cfg,
            crate::sandbox::PUBLIC_CANONICAL_WORKSPACE_RUNTIME_IMAGE,
            "workspace",
            &env,
            7,
        )
        .unwrap();

        assert!(opts.direct_udp_lb_enabled);
        assert_eq!(opts.direct_udp_lb_ip, "203.0.113.36");
        assert_eq!(opts.direct_udp_lb_port, 0);
        assert_eq!(opts.direct_udp_lb_port_start, 33000);
        assert_eq!(opts.direct_udp_lb_port_end, 33010);
        assert_eq!(opts.direct_udp_lb_class, "io.cilium/l2-announcer");
        assert_eq!(opts.direct_udp_lb_sharing_key, "codewire-direct-udp");
        assert_eq!(opts.direct_udp_transport_zone, "example-zone");

        let diagnostic = SandboxWorkerCfg {
            runtime_profile: crate::sandbox::template::RUNTIME_PROFILE_RUNC.into(),
            direct_udp_lb_enabled: true,
            direct_udp_lb_ip: "203.0.113.36".into(),
            ..cfg
        };
        let opts =
            environment_template_opts(&diagnostic, "ghcr.io/acme/img:1", "workspace", &env, 7)
                .unwrap();
        assert!(!opts.direct_udp_lb_enabled);
    }

    #[test]
    fn template_opts_uses_binding_for_peer_relay_when_transport_registry_is_configured() {
        let env = EnvironmentRow {
            id: "env-1".into(),
            org_id: "org-1".into(),
            preset_id: None,
            env_type: "sandbox".into(),
            state: "pending".into(),
            desired_state: "started".into(),
            isolation_tier: "standard".into(),
            dedicated_cpu: false,
            systemd_workspace: false,
            systemd_environments_enabled: false,
            runtime_profile: "commodity".into(),
            never_ran: false,
            external_cleanup_completed_at: None,
            cpu_millicores: 1000,
            memory_mb: 2048,
            disk_gb: 10,
            source_snapshot_id: None,
            ttl_seconds: None,
            project_spec: codewire_project::ProjectSpec::default(),
            operation_generation: 7,
            projection_selection: Ok(None),
            managed_credential_clients: Ok(Default::default()),
        };
        let cfg = SandboxWorkerCfg {
            runtime_transport_zones_json:
                r#"{"version":1,"zones":[{"name":"example-zone","runtime_region":"dev-eu"}]}"#
                    .into(),
            udp_relay_allocator_url:
                "https://codewire-udp-relay:8097/internal/udp-relay/allocations".into(),
            udp_relay_bind_addrs: "codewire-udp-relay.dev.svc.cluster.local:41641".into(),
            ..Default::default()
        };

        let opts = environment_template_opts(
            &cfg,
            crate::sandbox::PUBLIC_CANONICAL_WORKSPACE_RUNTIME_IMAGE,
            "workspace",
            &env,
            7,
        )
        .unwrap();

        assert!(opts.udp_relay_allocator_url.is_empty());
        assert!(opts.udp_relay_bind_addrs.is_empty());
    }

    #[test]
    fn port_parsing_mirrors_go() {
        assert_eq!(parse_derp_port(""), 443);
        assert_eq!(parse_derp_port("0"), 443);
        assert_eq!(parse_derp_port("8443"), 8443);
        assert_eq!(parse_stun_port(""), 3478);
        assert_eq!(parse_stun_port("-1"), 3478);
        assert_eq!(parse_stun_port("19302"), 19302);
    }
}
