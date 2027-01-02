//! `MetalDriver`: org-gated `metal-v2` implementation of [`RuntimeDriver`]
//! (#3628, #8109) backed by dedicated, tainted Talos `cw-metal-worker` nodes.
//!
//! Strictly parallel and non-breaking: `KubernetesDriver` and standard K8s Pod
//! workloads are untouched. Only organizations explicitly listed in
//! [`MetalV2OrgGate`] are permitted to claim or run `metal-v2` sandboxes.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use anyhow::{Context as _, anyhow, bail};
use async_trait::async_trait;
use codewire_metal_types::migration::{EpochAuthority, INITIAL_MIGRATION_EPOCH};
use codewire_metal_types::overlay::{OverlayDataplane, VirtualIpAllocator, derive_tenant_vni};
use codewire_metal_types::session::SessionRegistry;
use codewire_metal_types::types::{
    AttestResponse, AttestTokenKind, CreateVmRequest, LaunchMode, NodeCapacity, VmPhase, VmRecord,
    VmResources,
};
use codewire_server_core::pod_identity::{
    PodIdentityError, PodIdentityPurpose, VerifiedPodIdentity,
};
use uuid::Uuid;

use super::{
    CaptureStage, ClaimCreated, ClaimReadiness, ClaimRef, ClearingOpts, ClearingProgress,
    ExecTarget, FailedLiveResize, Incarnation, Isolation, KeptSnapshot, MemberEvidence,
    MemberFacts, MemberPhase, MemberReplacement, NamedNetworkPolicy, NetworkPolicyFacts, Placement,
    PoolPass, RenderingIntent, ResizeState, Resources, RuntimeAccess, RuntimeAttestation,
    RuntimeClaims, RuntimeDriver, RuntimeFacts, RuntimeLifecycle, RuntimeMember,
    RuntimeObservation, RuntimeObservations, RuntimePools, RuntimeProbe, RuntimeResize,
    RuntimeSnapshots, RuntimeStorage, RuntimeStream, RuntimeTeardown, ScaledDownRuntime,
    SnapshotCreateOutcome, VerifiedChain, VolumeGrowth, VolumeIdentity, VolumeMode, VolumeRef,
    WorkspaceVolume,
};
use crate::egress::reapply::PolicyReapply;
use crate::sandbox::client::{PodStartTimeline, RuntimeIdentityObservation};
use crate::sandbox::host_keys::HostKeyStore;
use crate::sandbox::snapshots::CaptureKind;
use crate::sandbox::template::{
    DOCKER_MODE_NONE, MetalV2OrgGate, RUNTIME_PROFILE_METAL_V2, runtime_profile_spec,
    validate_managed_runtime_profile,
};
use crate::sandbox::{ClaimOpts, claim_name};

pub use codewire_metal_types::cgroup::{
    CgroupCpuStat, CgroupIoStat, CgroupVmStats, PsiPressure, PsiWindow,
};
pub use codewire_metal_types::ch_api::VmCounters;
pub use codewire_metal_types::memory_budget::PER_VM_MEMORY_OVERHEAD_MIB;
pub use codewire_metal_types::telemetry::{
    DEFAULT_TELEMETRY_POLL_INTERVAL, QuarantineVmRequest, QuarantineVmResponse, ThrottleVmRequest,
    ThrottleVmResponse, UnquarantineVmRequest, VmTelemetrySnapshot,
};
pub use codewire_metal_types::types::{
    CaptureDiskR2MultipartGrant, NodeCapacity as MetalNodeCapacity, UploadCaptureDiskR2Request,
    UploadCaptureDiskR2Response, VmPhase as MetalVmPhase, VmRecord as MetalVmRecord,
};
mod anti_abuse;
mod attestation_cache;
mod capability;
pub use anti_abuse::{
    AbusePolicyMode, AbuseScoreInput, AbuseSignalReason, AbuseVerdict, AntiAbuseScorer,
    ContainmentAction, EgressAbuseSignals, OrgTrustTier,
};
pub use capability::{
    CW_METAL_CAPABILITY_SIGNING_SEED_FILE_ENV, CW_METAL_CAPABILITY_SIGNING_SEED_HEX_ENV,
    CW_METAL_CAPABILITY_TOKENS_ENV, CW_METAL_CAPABILITY_TTL_SECS_ENV, CapabilityMintConfig,
    MintedTunnelCapability,
};
mod confidential;
mod config;
mod containment;
pub use config::{
    CW_METAL_ALLOW_INSECURE_HTTP_ENV, CW_METAL_AUTH_TOKEN_ENV,
    CW_METAL_DEFAULT_GOLDEN_SNAPSHOT_ID_ENV, CW_METAL_DEFAULT_IGVM_PATH_ENV,
    CW_METAL_EPOCH_AUTHORITY_SEED_FILE_ENV, CW_METAL_EPOCH_AUTHORITY_SEED_HEX_ENV,
    CW_METAL_R2_GATEWAY_URL_ENV, CW_METAL_REQUEST_TIMEOUT_SECS_ENV, CW_METAL_REQUIRE_TLS_ENV,
    CW_METAL_V2_ALLOWED_ORGS_ENV, CW_METAL_WORKER_ENDPOINTS_ENV, MetalDriverConfig,
    MetalWorkerEndpoint,
};
mod drain;
pub use drain::{
    DEFAULT_METAL_DRAIN_CONCURRENCY, MAX_METAL_DRAIN_CONCURRENCY, MetalDrainMigrationFailure,
    MetalNodeDrainReport,
};
mod endpoints;
pub use endpoints::{
    CW_METAL_DISCOVERY_ENDPOINTSLICE_NAMESPACE_ENV, CW_METAL_DISCOVERY_ENDPOINTSLICE_SERVICE_ENV,
    CW_METAL_DISCOVERY_PORT_ENV, CW_METAL_DISCOVERY_PORT_NAME_ENV, CW_METAL_DISCOVERY_SCHEME_ENV,
    EndpointRegistry, EndpointSnapshot, FleetDelta, MetalEndpointSliceDiscoveryConfig,
    WorkerEndpointState, extract_endpoints_from_slices,
};
mod migration;
pub use migration::LiveMigrationReceipt;
mod resize;
mod route_cache;
mod scheduler;
mod sleep;
mod snapshots;
mod tls;
pub use tls::{
    CW_METAL_TLS_CA_CERT_PATH_ENV, CW_METAL_TLS_CLIENT_CERT_PATH_ENV,
    CW_METAL_TLS_CLIENT_KEY_PATH_ENV, CW_METAL_TLS_SERVER_NAME_ENV, MetalTlsConfig,
};
mod tunnel;
mod uffd_hibernate;
pub use uffd_hibernate::{
    MetalUffdHibernateOutcome, MetalUffdHibernateReceipt, MetalUffdHibernateRequest,
    MetalUffdWakeOutcome, MetalUffdWakeRequest,
};
mod uffd_wake;
mod worker_pool;
pub use uffd_wake::{
    R2WakeSource, UffdLazyWakeReceipt, UffdLazyWakeRequest, UploadSnapshotR2Params,
    UploadSnapshotR2Response,
};

#[cfg(test)]
mod attestation_cache_tests;
#[cfg(test)]
mod capability_tests;
#[cfg(test)]
mod confidential_tests;
#[cfg(test)]
mod endpoints_tests;
#[cfg(test)]
mod resize_tests;
#[cfg(test)]
mod scheduler_tests;
#[cfg(test)]
mod tests;

/// Structured prefix for `metal-v2` scoped per-VM credentials so
/// `RoutingRuntimeDriver` can dispatch them directly to `MetalDriver` without
/// ever colliding with Kubernetes ServiceAccount JWTs (`eyJ...`).
pub const METAL_V2_TOKEN_PREFIX: &str = "cwmv2.";

/// Return `true` when `token` carries the `metal-v2` scoped credential prefix.
pub fn is_metal_v2_token(token: &str) -> bool {
    token.starts_with(METAL_V2_TOKEN_PREFIX)
}

/// Parse a syntactically valid `metal-v2` binding or sandbox-API-proxy bearer
/// token and return its claimed `vm_id` without attesting the secret.
pub(crate) fn parse_metal_v2_binding_vm_id(token: &str, sandbox_api_proxy: bool) -> Option<&str> {
    let (kind, vm_id) = parse_metal_v2_token(token)?;
    let expected = if sandbox_api_proxy {
        AttestTokenKind::SandboxApiProxy
    } else {
        AttestTokenKind::Daemon
    };
    (kind == expected).then_some(vm_id)
}

/// Extract a Bearer token from HTTP `Authorization` headers when it carries
/// the `metal-v2` scoped credential prefix.
pub fn metal_v2_bearer_token(headers: &axum::http::HeaderMap) -> Option<&str> {
    let raw = headers
        .get(axum::http::header::AUTHORIZATION)?
        .to_str()
        .ok()?;
    let token = raw.strip_prefix("Bearer ")?.trim();
    is_metal_v2_token(token).then_some(token)
}

fn format_metal_v2_token(kind: AttestTokenKind, vm_id: &str) -> String {
    let kind_label = match kind {
        AttestTokenKind::Daemon => "daemon",
        AttestTokenKind::Egress => "egress",
        AttestTokenKind::SandboxApiProxy => "sandbox-api",
    };
    format!(
        "{METAL_V2_TOKEN_PREFIX}{kind_label}.{vm_id}.{}",
        Uuid::new_v4().simple()
    )
}

fn parse_metal_v2_token(token: &str) -> Option<(AttestTokenKind, &str)> {
    let (kind, vm_id, _) = parse_metal_v2_token_with_epoch(token)?;
    Some((kind, vm_id))
}

/// Parse a `metal-v2` scoped credential (`cwmv2.<kind>.<vm_id>.<secret>` or
/// `cwmv2.<kind>.<vm_id>.<secret>.e<epoch>`) and return `(kind, vm_id,
/// presented_epoch)`.
pub(super) fn parse_metal_v2_token_with_epoch(
    token: &str,
) -> Option<(AttestTokenKind, &str, Option<u64>)> {
    let rest = token.strip_prefix(METAL_V2_TOKEN_PREFIX)?;
    let (kind_str, rest) = rest.split_once('.')?;
    let (vm_id, secret) = rest.split_once('.')?;
    if vm_id.is_empty() || secret.is_empty() {
        return None;
    }
    let kind = match kind_str {
        "daemon" => AttestTokenKind::Daemon,
        "egress" => AttestTokenKind::Egress,
        "sandbox-api" => AttestTokenKind::SandboxApiProxy,
        _ => return None,
    };
    let presented_epoch = secret
        .rsplit_once(".e")
        .and_then(|(base, epoch_str)| {
            (!base.is_empty() && !epoch_str.is_empty())
                .then(|| epoch_str.parse::<u64>().ok())
                .flatten()
        })
        .filter(|&epoch| epoch > 0);
    Some((kind, vm_id, presented_epoch))
}

/// Per-VM scoped credentials cached by [`MetalDriver`] so live migration
/// preserves `daemon_token`, `egress_token`, and `sandbox_api_token` on target.
pub(super) struct VmMigrationCredentials {
    pub(super) daemon_token: zeroize::Zeroizing<String>,
    pub(super) egress_token: zeroize::Zeroizing<String>,
    pub(super) sandbox_api_token: Option<zeroize::Zeroizing<String>>,
}

/// Inject the active OpenTelemetry W3C `traceparent`/`tracestate` headers into
/// an outgoing `reqwest::RequestBuilder` targeting `cw-metal-worker`. A no-op
/// when trace export is off or no sampled span is active.
pub(super) trait MetalTraceExt {
    fn with_trace_context(self) -> Self;
}

impl MetalTraceExt for reqwest::RequestBuilder {
    fn with_trace_context(self) -> Self {
        let mut headers = reqwest::header::HeaderMap::new();
        codewire_server_core::obs::inject_http_headers(&mut headers);
        if headers.is_empty() {
            self
        } else {
            self.headers(headers)
        }
    }
}

/// [`RuntimeDriver`] talking directly to `cw-metal-worker` DaemonSet nodes
/// with zero Kubernetes API or kubelet calls on the create hot path.
pub struct MetalDriver {
    worker_pool: worker_pool::MetalWorkerPool,
    config: MetalDriverConfig,
    /// Lock-free dynamic fleet endpoint registry keyed by `node_name` (#9048).
    endpoints: Arc<endpoints::EndpointRegistry>,
    next_endpoint: AtomicUsize,
    scheduler: Arc<scheduler::MetalScheduler>,
    /// O(1) in-memory + optional Valkey `(env_id, vm_id) -> node_name` route
    /// cache eliminating multi-replica `O(N)` `find_vm()` worker scans (#8837).
    route_cache: route_cache::MetalRouteCache,
    /// Bounded concurrency semaphore for async initial overlay route broadcasts.
    overlay_sync_semaphore: Arc<tokio::sync::Semaphore>,
    /// Optional Valkey pub/sub publisher for O(1) fleet overlay route sync (#9048).
    overlay_publisher: Option<Arc<codewire_metal_types::overlay_pubsub::OverlayPubSubPublisher>>,
    /// Maps `vm_id` -> `node_name` so observe/stop/destroy hit the owning
    /// node in one round trip.
    placement_index: Mutex<HashMap<String, String>>,
    /// Maps `environment_id` -> active `vm_id` so checkpoint-restored
    /// incarnations (`sandbox-<env_id>-r<n>`) resolve across tunnels and ops.
    env_vm_index: Mutex<HashMap<String, String>>,
    /// Maps `capture_name` -> `node_name` so snapshot/checkpoint/fork
    /// capture and restore operations hit the owning node in one round trip.
    capture_index: Mutex<HashMap<String, String>>,
    /// Short-lived cache of `CaptureRecord`s returned synchronously by
    /// `POST /v1/captures` and `POST /v1/captures/{name}/hydrate-r2` so
    /// immediate `wait_snapshot` and `capture_storage_node` calls avoid
    /// redundant HTTP round-trips while the source VM is frozen.
    capture_record_cache: Mutex<HashMap<String, codewire_metal_types::types::CaptureRecord>>,
    /// Control-plane Ed25519 epoch authority for Guardrail #4 migration fencing.
    epoch_authority: EpochAuthority,
    /// Control-plane Ed25519 authority minting short-lived (`<= 60 s`)
    /// data-plane capability tokens (#9266).
    capability_authority: codewire_metal_types::capability::CapabilityAuthority,
    /// Feature flag (`CW_METAL_CAPABILITY_TOKENS`) controlling whether
    /// `MetalDriver` attaches signed capability tokens on guest vsock tunnels.
    capability_tokens_enabled: bool,
    /// Lifetime in seconds (`1..=60`) for minted capability tokens.
    capability_ttl_secs: i64,
    /// Stable tenant-scoped virtual IP allocator (`100.96.0.0/12`).
    vip_allocator: VirtualIpAllocator,
    /// eBPF-ready tenant-scoped overlay routing table.
    overlay: Arc<dyn OverlayDataplane>,
    /// Active SSH, `cw-egress`, preview ingress, and raw TCP session registry
    /// keyed on stable `(tenant_vni, virtual_ip)`.
    sessions: Arc<SessionRegistry>,
    /// Bounded monotonic high-water mark of committed `migration_epoch` per
    /// `vm_id` so stale/fenced source workers or stale epoch-tagged tokens can
    /// never attest egress or workspace credentials after a migration cutover.
    pub(super) committed_epochs: Mutex<codewire_metal_types::epoch_watermark::EpochWatermarkMap>,
    /// B2c-authorized confidential launch specs staged by `prepare_cold_claim`,
    /// `publish_measured_runtime`, or `refresh_bootstrap` keyed by `vm_id`.
    prepared_confidential:
        Mutex<HashMap<String, codewire_metal_types::confidential::ConfidentialLaunchSpec>>,
    /// Staged capture restore specs recorded by `prepare_cold_claim` keyed by `vm_id`.
    prepared_restores: Mutex<HashMap<String, snapshots::PreparedMetalRestore>>,
    /// Staged R2 UFFD hibernate metadata recorded by `hibernate_vm_to_r2` and
    /// consumed by `wake_vm_from_r2_uffd`, keyed by `environment_id`.
    hibernated_uffd: Mutex<HashMap<String, uffd_hibernate::StagedUffdHibernate>>,
    /// Bounded, short-TTL positive cache of verified local claim state
    /// (`VmRecord` and inline interception decision) so `attested_pod` avoids
    /// redundant cross-WAN `GET /v1/vms/{vm_id}` calls (#8109).
    verified_claims: Mutex<attestation_cache::VerifiedClaimCache>,
    /// Per-VM scoped tokens retained in memory for zero-disruption live
    /// migration to a peer worker (#8109 M2). Cleared on VM teardown.
    pub(super) vm_credentials: Mutex<HashMap<String, VmMigrationCredentials>>,
    /// VMs currently inside an active live-migration cutover window so H2
    /// vsock tunnels retry across the ~50–150 ms pause instead of failing fast
    /// (#8109 M2 Option 1).
    pub(super) migrating_vms: Mutex<std::collections::HashSet<String>>,
}

/// Prometheus counter name tracking `MetalDriver` creates where orchestration
/// sent a signed inline binding but the worker returned `inline_bound = false`.
pub const METAL_INLINE_BINDING_FALLBACKS_METRIC: &str =
    "codewire_metal_inline_binding_fallbacks_total";

static METAL_INLINE_BINDING_FALLBACKS: OnceLock<prometheus::IntCounterVec> = OnceLock::new();

fn observe_inline_binding_fallback(reason: &'static str) {
    METAL_INLINE_BINDING_FALLBACKS
        .get_or_init(|| {
            prometheus::register_int_counter_vec!(
                prometheus::Opts::new(
                    METAL_INLINE_BINDING_FALLBACKS_METRIC,
                    "Total MetalDriver VM creates where inline workspace binding fell back to BindWorkspace.",
                ),
                &["reason"]
            )
            .expect("metal inline-binding fallback metric registration must be unique")
        })
        .with_label_values(&[reason])
        .inc();
}

impl MetalDriver {
    pub fn new(config: MetalDriverConfig) -> anyhow::Result<Self> {
        Self::new_with_kube(config, None)
    }

    pub fn new_with_overlay(
        config: MetalDriverConfig,
        epoch_authority: EpochAuthority,
        overlay: Arc<dyn OverlayDataplane>,
    ) -> anyhow::Result<Self> {
        Self::new_with_overlay_and_kube(config, epoch_authority, overlay, None)
    }

    pub fn new_with_overlay_and_kube(
        config: MetalDriverConfig,
        epoch_authority: EpochAuthority,
        overlay: Arc<dyn OverlayDataplane>,
        kube_client: Option<kube::Client>,
    ) -> anyhow::Result<Self> {
        Self::new_inner(
            config,
            epoch_authority,
            overlay,
            worker_pool::DiscoveryWatchMode::Kube(kube_client),
        )
    }

    fn new_inner(
        config: MetalDriverConfig,
        epoch_authority: EpochAuthority,
        overlay: Arc<dyn OverlayDataplane>,
        watch_mode: worker_pool::DiscoveryWatchMode,
    ) -> anyhow::Result<Self> {
        anyhow::ensure!(
            !config.endpoints.is_empty() || config.discovery.is_some(),
            "MetalDriver requires at least one cw-metal-worker endpoint or EndpointSlice discovery"
        );
        anyhow::ensure!(
            !config.auth_token.trim().is_empty(),
            "MetalDriver requires a non-empty auth_token"
        );
        let tls_required = config.tls.is_some();
        if tls_required {
            for ep in &config.endpoints {
                anyhow::ensure!(
                    ep.base_url.starts_with("https://"),
                    "MetalDriver plaintext http:// endpoint {:?} is forbidden when TLS/mTLS is configured",
                    ep.base_url
                );
            }
            if let Some(discovery) = &config.discovery {
                anyhow::ensure!(
                    discovery.scheme == "https",
                    "MetalDriver plaintext http discovery scheme is forbidden when TLS/mTLS is configured"
                );
            }
        }
        let endpoints = Arc::new(endpoints::EndpointRegistry::new(
            config.endpoints.clone(),
            tls_required,
        )?);
        let scheduler = Arc::new(scheduler::MetalScheduler::new(
            Arc::clone(&endpoints),
            scheduler::DEFAULT_CAPACITY_CACHE_TTL,
        ));
        let worker_pool = worker_pool::MetalWorkerPool::new(
            &config,
            Arc::clone(&endpoints),
            Arc::clone(&scheduler),
            watch_mode,
        )?;
        let route_cache = route_cache::MetalRouteCache::from_env();
        let overlay_publisher =
            codewire_metal_types::overlay_pubsub::OverlayPubSubPublisher::from_env().map(Arc::new);
        let cap_cfg = CapabilityMintConfig::from_env()?;
        let capability_authority = cap_cfg
            .authority
            .unwrap_or_else(|| epoch_authority.to_capability_authority());
        Ok(Self {
            worker_pool,
            config,
            endpoints,
            next_endpoint: AtomicUsize::new(0),
            scheduler,
            route_cache,
            overlay_sync_semaphore: Arc::new(tokio::sync::Semaphore::new(64)),
            overlay_publisher,
            placement_index: Mutex::new(HashMap::new()),
            env_vm_index: Mutex::new(HashMap::new()),
            capture_index: Mutex::new(HashMap::new()),
            capture_record_cache: Mutex::new(HashMap::new()),
            epoch_authority,
            capability_authority,
            capability_tokens_enabled: cap_cfg.enabled,
            capability_ttl_secs: cap_cfg.ttl_secs,
            vip_allocator: VirtualIpAllocator::default(),
            overlay,
            sessions: Arc::new(SessionRegistry::new()),
            committed_epochs: Mutex::new(
                codewire_metal_types::epoch_watermark::EpochWatermarkMap::default(),
            ),
            prepared_confidential: Mutex::new(HashMap::new()),
            prepared_restores: Mutex::new(HashMap::new()),
            hibernated_uffd: Mutex::new(HashMap::new()),
            verified_claims: Mutex::new(attestation_cache::VerifiedClaimCache::new()),
            vm_credentials: Mutex::new(HashMap::new()),
            migrating_vms: Mutex::new(std::collections::HashSet::new()),
        })
    }

    pub fn shared(config: MetalDriverConfig) -> anyhow::Result<Arc<dyn RuntimeDriver>> {
        Self::shared_with_kube(config, None)
    }

    /// Override the optional Valkey pub/sub publisher used for O(1) fleet
    /// overlay route distribution.
    pub fn with_overlay_publisher(
        mut self,
        publisher: Option<Arc<codewire_metal_types::overlay_pubsub::OverlayPubSubPublisher>>,
    ) -> Self {
        self.overlay_publisher = publisher;
        self
    }

    pub(super) fn control_client(&self) -> reqwest::Client {
        self.worker_pool.control_client()
    }

    pub(super) fn is_vm_migrating(&self, vm_id: &str) -> bool {
        self.migrating_vms
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(vm_id)
    }

    pub fn org_gate(&self) -> &MetalV2OrgGate {
        &self.config.org_gate
    }

    fn require_org_allowed(&self, organization_id: &str) -> anyhow::Result<()> {
        if !self.config.org_gate.is_allowed(organization_id) {
            bail!(
                "organization {organization_id:?} is not opted into the {RUNTIME_PROFILE_METAL_V2} runtime profile"
            );
        }
        Ok(())
    }

    fn pick_tie_break_cursor(&self) -> usize {
        self.next_endpoint.fetch_add(1, Ordering::Relaxed)
    }

    fn endpoint_for_vm(&self, vm_id: &str) -> Option<String> {
        let node_name = self
            .placement_index
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(vm_id)
            .cloned()?;
        self.endpoints.contains(&node_name).then_some(node_name)
    }

    fn record_vm_endpoint(&self, vm_id: &str, node_name: &str) {
        self.placement_index
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(vm_id.to_owned(), node_name.to_owned());
        self.route_cache.record_vm(vm_id, node_name);
    }

    fn forget_vm_endpoint(&self, vm_id: &str) {
        self.placement_index
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(vm_id);
        self.route_cache.invalidate_vm(vm_id);
        self.invalidate_verified_claim(vm_id);
    }

    pub(super) async fn lookup_cached_endpoint_for_vm(&self, vm_id: &str) -> Option<String> {
        let node_name = self.route_cache.lookup_vm(vm_id).await?;
        if !self.endpoints.contains(&node_name) {
            return None;
        }
        self.placement_index
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(vm_id.to_owned(), node_name.clone());
        Some(node_name)
    }

    pub(super) async fn lookup_cached_route_for_env(
        &self,
        environment_id: &str,
    ) -> Option<(String, String)> {
        let (vm_id, node_name) = self.route_cache.lookup_env(environment_id).await?;
        if !self.endpoints.contains(&node_name) {
            return None;
        }
        self.env_vm_index
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(environment_id.to_owned(), vm_id.clone());
        self.placement_index
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(vm_id.clone(), node_name.clone());
        Some((vm_id, node_name))
    }

    fn vm_id_for_env(environment_id: &str) -> String {
        claim_name(environment_id)
    }

    async fn fetch_vm_on(&self, node_name: &str, vm_id: &str) -> anyhow::Result<Option<VmRecord>> {
        let ep = self
            .endpoints
            .get(node_name)
            .ok_or_else(|| anyhow!("metal worker node {node_name:?} is not active"))?;
        let url = format!("{}/v1/vms/{vm_id}", ep.base_url.trim_end_matches('/'));
        let resp = self
            .control_client()
            .get(&url)
            .bearer_auth(&self.config.auth_token)
            .with_trace_context()
            .send()
            .await
            .with_context(|| format!("GET {url}"))?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        let resp = resp
            .error_for_status()
            .with_context(|| format!("GET {url} status"))?;
        let record: VmRecord = resp.json().await.with_context(|| format!("decode {url}"))?;
        Ok(Some(record))
    }

    async fn find_vm(&self, vm_id: &str) -> anyhow::Result<Option<(String, VmRecord)>> {
        let mut last_err: Option<anyhow::Error> = None;
        let cached_node = match self.endpoint_for_vm(vm_id) {
            Some(node) => Some(node),
            None => self.lookup_cached_endpoint_for_vm(vm_id).await,
        };
        if let Some(ref node_name) = cached_node {
            match self.fetch_vm_on(node_name, vm_id).await {
                Ok(Some(rec)) => return Ok(Some((node_name.clone(), rec))),
                Ok(None) => {
                    self.route_cache.invalidate_vm(vm_id);
                }
                Err(err) => {
                    tracing::warn!(
                        vm_id,
                        node = %node_name,
                        error = %err,
                        "metal worker unreachable while looking up cached VM; scanning remaining nodes"
                    );
                    last_err = Some(err);
                }
            }
        }
        let snap = self.endpoints.snapshot();
        let probes = snap
            .sorted_nodes
            .iter()
            .filter(|node| cached_node.as_deref() != Some(node.as_str()))
            .map(|node| {
                let node_name = node.clone();
                async move {
                    let res = self.fetch_vm_on(&node_name, vm_id).await;
                    (node_name, res)
                }
            });
        for (node_name, result) in futures_util::future::join_all(probes).await {
            match result {
                Ok(Some(rec)) => {
                    self.record_vm_endpoint(vm_id, &node_name);
                    return Ok(Some((node_name, rec)));
                }
                Ok(None) => {}
                Err(err) => {
                    tracing::warn!(
                        vm_id,
                        node = %node_name,
                        error = %err,
                        "metal worker unreachable while scanning for VM"
                    );
                    last_err = Some(err);
                }
            }
        }
        // Fail closed when any worker was unreachable and the VM was not found
        // elsewhere: returning `Ok(None)` would falsely tell liveness or create
        // that a VM running on the unreachable node does not exist.
        match last_err {
            Some(err) => Err(err),
            None => Ok(None),
        }
    }

    /// Query capacity and security posture (`shared=off`, `pagemap_verified`)
    /// from every active `cw-metal-worker` node.
    pub async fn node_capacities(&self) -> anyhow::Result<Vec<NodeCapacity>> {
        let active = self.endpoints.all_endpoints();
        let mut out = Vec::with_capacity(active.len());
        for ep in &active {
            let url = format!("{}/v1/capacity", ep.base_url.trim_end_matches('/'));
            let cap: NodeCapacity = self
                .control_client()
                .get(&url)
                .bearer_auth(&self.config.auth_token)
                .with_trace_context()
                .send()
                .await
                .with_context(|| format!("GET {url}"))?
                .error_for_status()
                .with_context(|| format!("GET {url} status"))?
                .json()
                .await
                .with_context(|| format!("decode {url}"))?;
            out.push(cap);
        }
        Ok(out)
    }

    /// Attest a VM's scoped daemon token directly against its owning
    /// `cw-metal-worker` node.
    pub async fn attest_vm_token(
        &self,
        vm_id: &str,
        daemon_token: &str,
    ) -> anyhow::Result<AttestResponse> {
        self.attest_vm_token_with_kind(vm_id, daemon_token, AttestTokenKind::Daemon)
            .await
    }

    /// Attest a VM's scoped daemon or egress token directly against its owning
    /// `cw-metal-worker` node.
    pub async fn attest_vm_token_with_kind(
        &self,
        vm_id: &str,
        token: &str,
        token_kind: AttestTokenKind,
    ) -> anyhow::Result<AttestResponse> {
        self.attest_vm_token_direct(vm_id, token, token_kind).await
    }

    fn record_to_member(placement: &Placement, rec: &VmRecord) -> RuntimeMember {
        let phase = match rec.phase {
            VmPhase::Creating => MemberPhase::Pending,
            VmPhase::Running | VmPhase::Paused | VmPhase::Snapshotting | VmPhase::Migrating => {
                MemberPhase::Running
            }
            VmPhase::Stopped | VmPhase::Fenced | VmPhase::Terminated => MemberPhase::Terminated,
        };
        let cpu_millicores =
            i32::try_from(rec.resources.vcpus.saturating_mul(1_000)).unwrap_or(i32::MAX);
        let memory_mib = i32::try_from(rec.resources.memory_mib).unwrap_or(i32::MAX);
        let disk_gib = i32::try_from(rec.resources.disk_gib).unwrap_or(i32::MAX);
        let declared = Resources {
            cpu_millicores,
            memory_mib,
            disk_gib,
            runtime_class: Some(RUNTIME_PROFILE_METAL_V2.to_owned()),
        };
        RuntimeMember {
            namespace: placement.namespace.clone(),
            name: rec.vm_id.clone(),
            uid: rec.pod_uid().to_owned(),
            environment_id: rec.environment_id.clone(),
            organization_id: rec.organization_id.clone(),
            claim_uid: rec.claim_uid.clone(),
            snapshot_clearing: false,
            phase,
            phase_reason: rec.phase.as_str().to_owned(),
            stopped_at: rec.stopped_at.and_then(|ts| {
                crate::time_util::from_unix_timestamp_parts(ts.unix_timestamp(), ts.nanosecond())
            }),
            declared: declared.clone(),
            workspace: declared,
        }
    }

    fn record_to_member_facts(placement: &Placement, rec: &VmRecord) -> MemberFacts {
        Self::record_to_member_facts_with_inline(placement, rec, None)
    }

    pub(super) fn record_to_member_facts_with_inline(
        placement: &Placement,
        rec: &VmRecord,
        inline_interception: Option<bool>,
    ) -> MemberFacts {
        let mut labels = BTreeMap::new();
        labels.insert(
            crate::sandbox::RUNTIME_PROFILE_LABEL.to_owned(),
            RUNTIME_PROFILE_METAL_V2.to_owned(),
        );
        labels.insert(
            crate::sandbox::LABEL_TYPE.to_owned(),
            "workspace".to_owned(),
        );
        labels.insert(
            crate::egress::admission::EGRESS_MODE_LABEL.to_owned(),
            crate::egress::admission::EGRESS_MODE_BROKER.to_owned(),
        );
        labels.insert(
            crate::sandbox::LABEL_ENV_ID.to_owned(),
            rec.environment_id.clone(),
        );
        labels.insert(
            crate::sandbox::LABEL_ORG_ID.to_owned(),
            rec.organization_id.clone(),
        );
        if rec.confidential {
            labels.insert(
                crate::sandbox::direct_pool::ISOLATION_TIER_LABEL.to_owned(),
                crate::sandbox::direct_pool::ISOLATION_TIER_CONFIDENTIAL.to_owned(),
            );
        }
        if let Some(zone) = rec
            .transport_zone
            .as_deref()
            .map(str::trim)
            .filter(|z| !z.is_empty())
        {
            labels.insert(
                crate::runtime_transport::TRANSPORT_ZONE_LABEL.to_owned(),
                zone.to_owned(),
            );
        }
        let phase_str = match rec.phase {
            VmPhase::Running | VmPhase::Paused | VmPhase::Snapshotting | VmPhase::Migrating => {
                "Running"
            }
            VmPhase::Creating => "Pending",
            VmPhase::Stopped | VmPhase::Fenced | VmPhase::Terminated => "Succeeded",
        };
        let stable_ip = rec.virtual_ip.to_string();
        let mut ips = vec![stable_ip.clone()];
        if let Some(worker_ip) = rec.worker_ip {
            let worker_ip_str = worker_ip.to_string();
            if !ips.contains(&worker_ip_str) {
                ips.push(worker_ip_str);
            }
        }
        let mut spec_json = serde_json::json!({
            "runtimeClassName": RUNTIME_PROFILE_METAL_V2,
            "imageSource": if rec.image_ref.is_some() {
                codewire_daemon_proto::POD_RUNTIME_IMAGE_SOURCE_OCI_PULL
            } else {
                "image-disk"
            },
            "sharedMemoryDisabled": rec.shared_memory_disabled,
            "pagemapVerified": rec.pagemap_verified,
            "uid": rec.uid,
            "gid": rec.gid,
            "cgroupPath": rec.cgroup_path,
            "netnsName": rec.netns_name,
            "tenantVni": rec.tenant_vni,
            "migrationEpoch": rec.migration_epoch,
            "restoreGeneration": rec.restore_generation,
            "confidential": rec.confidential,
        });
        let effective_inline_interception = inline_interception.or_else(|| {
            rec.inline_bound
                .then_some(rec.inline_interception)
                .flatten()
        });
        if let (Some(interception), Some(obj)) =
            (effective_inline_interception, spec_json.as_object_mut())
        {
            obj.insert(
                "inlineInterception".to_owned(),
                serde_json::Value::Bool(interception),
            );
        }
        MemberFacts {
            name: Some(rec.vm_id.clone()),
            namespace: Some(placement.namespace.clone()),
            uid: Some(rec.pod_uid().to_owned()),
            terminating: rec.phase == VmPhase::Terminated,
            service_account: Some(codewire_daemon_proto::SANDBOX_SERVICE_ACCOUNT.to_owned()),
            controllers: Vec::new(),
            labels,
            annotations: BTreeMap::new(),
            has_spec: true,
            volumes: Vec::new(),
            containers: Vec::new(),
            init_containers: Vec::new(),
            image_ids: rec
                .image_digest
                .as_ref()
                .map(|digest| vec![("workspace".to_owned(), digest.clone())])
                .unwrap_or_default(),
            ip: stable_ip,
            ips,
            phase: Some(phase_str.to_owned()),
            node_name: Some(rec.node_name.clone()),
            spec_json,
        }
    }

    async fn wait_vm_ready(&self, vm_id: &str, timeout: Duration) -> anyhow::Result<VmRecord> {
        tls::poll_vm_ready(vm_id, timeout, || async {
            Ok(self.find_vm(vm_id).await?.map(|(_, rec)| rec))
        })
        .await
    }

    async fn probe_vm_id(&self, vm_id: &str) -> anyhow::Result<RuntimeProbe> {
        let Some((_, rec)) = self.find_vm(vm_id).await? else {
            return Ok(RuntimeProbe::default());
        };
        let running = rec.phase == VmPhase::Running;
        Ok(RuntimeProbe {
            claim_exists: true,
            claim_ready: running,
            claim_reason: rec.phase.as_str().to_owned(),
            replicas: i64::from(running),
            sandbox_suspended: rec.phase == VmPhase::Stopped,
            pod_exists: rec.phase != VmPhase::Terminated,
            pod_phase: if running {
                "Running".into()
            } else {
                rec.phase.as_str().to_owned()
            },
            pod_deleting_at: None,
            pod_uid: rec.pod_uid().to_owned(),
            node_name: rec.node_name,
            pod_name: rec.vm_id,
            pod_ip: rec.virtual_ip.to_string(),
            pod_timeline: PodStartTimeline::default(),
            workspace_pvc_name: String::new(),
            launch_type: "metal-v2".into(),
        })
    }
}

#[async_trait]
impl RuntimePools for MetalDriver {
    async fn drain_legacy_pools(&self, _placement: &Placement) -> anyhow::Result<PoolPass> {
        Ok(PoolPass::Unchanged)
    }

    async fn confidential_hosts(&self, _placement: &Placement) -> Option<u32> {
        Some(
            self.scheduler
                .sev_snp_host_count(&self.control_client(), &self.config)
                .await,
        )
    }
}

#[async_trait]
impl RuntimeClaims for MetalDriver {
    async fn ensure_placement(&self, _placement: &Placement) -> anyhow::Result<()> {
        Ok(())
    }

    async fn prepare_cold_claim(
        &self,
        _placement: &Placement,
        intent: &RenderingIntent,
        claim: &ClaimOpts,
        authorized: Option<&[u8; 32]>,
    ) -> anyhow::Result<()> {
        self.require_org_allowed(&intent.identity.organization_id)?;
        let vm_id = claim
            .claim_name_override
            .clone()
            .unwrap_or_else(|| Self::vm_id_for_env(&claim.environment_id));
        let staged = confidential::build_authorized_launch_spec(&self.config, intent, authorized)?;
        let mut guard = self
            .prepared_confidential
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match staged {
            Some(spec) => {
                guard.insert(vm_id.clone(), spec);
            }
            None => {
                guard.remove(&vm_id);
            }
        }
        drop(guard);
        let restore_spec = intent.identity.source_snapshot_id.as_deref().map(|id| {
            let kind = intent
                .identity
                .source_capture_kind
                .unwrap_or(CaptureKind::Snapshot);
            snapshots::PreparedMetalRestore {
                capture_kind: kind,
                capture_name: crate::sandbox::snapshots::kept_capture_name(kind, id),
                restore_generation: intent.identity.vm_restore_generation,
            }
        });
        let mut restore_guard = self
            .prepared_restores
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match restore_spec {
            Some(spec) => {
                restore_guard.insert(vm_id, spec);
            }
            None => {
                restore_guard.remove(&vm_id);
            }
        }
        Ok(())
    }

    async fn claim(&self, placement: &Placement, claim: &ClaimOpts) -> anyhow::Result<ClaimRef> {
        Ok(self.claim_with_details(placement, claim).await?.claim)
    }

    async fn claim_with_details(
        &self,
        placement: &Placement,
        claim: &ClaimOpts,
    ) -> anyhow::Result<ClaimCreated> {
        self.require_org_allowed(&claim.org_id)?;
        let vm_id = claim
            .claim_name_override
            .clone()
            .unwrap_or_else(|| Self::vm_id_for_env(&claim.environment_id));

        // Only probe pre-POST when this driver already has a cached placement
        // for `vm_id` (same-replica retry after a partial failure). Fresh
        // creates skip the multi-worker `find_vm()` scan and go straight to
        // `POST /v1/vms`, which atomically returns `409 Conflict` if `vm_id`
        // already exists on the target worker.
        if let Some(cached_node) = self.endpoint_for_vm(&vm_id)
            && let Ok(Some(existing)) = self.fetch_vm_on(&cached_node, &vm_id).await
        {
            return Ok(ClaimCreated {
                claim: ClaimRef {
                    placement: placement.clone(),
                    environment_id: claim.environment_id.clone(),
                    organization_id: claim.org_id.clone(),
                    operation_generation: existing.operation_generation,
                    name: existing.vm_id,
                    uid: existing.claim_uid,
                },
                resource_version: None,
                freshly_created: false,
                member_ip: (!existing.virtual_ip.is_unspecified())
                    .then(|| existing.virtual_ip.to_string()),
                inline_bound: existing.inline_bound,
                host_public_key_openssh: existing.host_public_key_openssh,
                defaults_generation: existing.defaults_generation,
                daemon_ready: existing.daemon_ready,
                node_name: Some(existing.node_name),
                claim_timing: None,
            });
        }

        let claim_uid = claim
            .inline_binding
            .as_ref()
            .map(|spec| spec.pod_uid.clone())
            .or_else(|| claim.claim_uid_override.clone())
            .unwrap_or_else(|| Uuid::new_v4().to_string());
        let vcpus = u32::try_from((claim.cpu_millicores.max(1_000) + 999) / 1_000).unwrap_or(1);
        let memory_mib = u32::try_from(claim.memory_mib.max(512)).unwrap_or(512);
        let confidential_spec = self
            .prepared_confidential
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&vm_id)
            .cloned();
        let disk_gib = confidential::resolve_metal_create_disk_gib(
            claim.disk_gib,
            confidential_spec.is_some(),
        )?;
        if confidential_spec.is_some()
            && claim
                .image_ref
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
        {
            bail!("host-side OCI image_ref is forbidden for confidential metal-v2 sandboxes");
        }
        let prepared_restore = self
            .prepared_restores
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&vm_id)
            .cloned();
        if confidential_spec.is_some() && claim.nested_kvm {
            bail!("nested KVM is forbidden for confidential metal-v2 sandboxes");
        }
        if confidential_spec.is_some() && !claim.volumes.is_empty() {
            bail!("persistent volumes are forbidden for confidential metal-v2 sandboxes");
        }
        if confidential_spec.is_some()
            && claim.vmm_backend == codewire_metal_types::types::VmmBackend::Wirevm
        {
            bail!("wirevm backend is forbidden for confidential metal-v2 sandboxes");
        }
        if confidential_spec.is_some() && prepared_restore.is_some() {
            bail!("confidential metal-v2 sandboxes cannot restore from snapshots or checkpoints");
        }
        let mut pinned_restore_node: Option<String> = None;
        if let Some(required_node) = claim.required_node.as_deref() {
            anyhow::ensure!(
                self.endpoints.contains(required_node),
                "required volume home node {required_node} is not active on MetalDriver"
            );
            pinned_restore_node = Some(required_node.to_owned());
        }
        let mut portable_snapshot_restore: Option<(
            snapshots::PreparedMetalRestore,
            Option<String>,
        )> = None;
        let launch_mode = if confidential_spec.is_some() {
            LaunchMode::ColdBoot
        } else if let Some(restore) = prepared_restore {
            let local_node = self
                .find_capture_best_effort(&restore.capture_name)
                .await
                .map(|(node, _)| node);
            if restore.capture_kind == CaptureKind::Snapshot
                && claim.metal_snapshot_r2_download.is_some()
            {
                let launch = LaunchMode::CaptureRestore {
                    capture_name: restore.capture_name.clone(),
                    restore_generation: restore.restore_generation,
                };
                portable_snapshot_restore = Some((restore, local_node));
                launch
            } else {
                let node = local_node.ok_or_else(|| {
                    anyhow!(
                        "kept metal capture {} not found on any worker",
                        restore.capture_name
                    )
                })?;
                if let Some(ref req_node) = pinned_restore_node
                    && req_node != &node
                {
                    bail!("volume home node conflicts with kept metal capture node");
                }
                pinned_restore_node = Some(node);
                LaunchMode::CaptureRestore {
                    capture_name: restore.capture_name,
                    restore_generation: restore.restore_generation,
                }
            }
        } else if claim.nested_kvm
            || !claim.volumes.is_empty()
            || claim.vmm_backend != codewire_metal_types::types::VmmBackend::CloudHypervisor
        {
            // Default golden snapshots are captured with Cloud Hypervisor
            // without `nested=on` or extra persistent volumes; always cold-boot
            // so default golden snapshots are never tainted or mismatched.
            LaunchMode::ColdBoot
        } else {
            match &self.config.default_golden_snapshot_id {
                Some(snapshot_id) => LaunchMode::GoldenSnapshotFork {
                    snapshot_id: snapshot_id.clone(),
                },
                None => LaunchMode::ColdBoot,
            }
        };
        let tenant_vni = derive_tenant_vni(&claim.org_id);
        let virtual_ip = self
            .vip_allocator
            .allocate(tenant_vni)
            .context("allocate stable tenant-scoped virtual IP")?;
        let daemon_token = format_metal_v2_token(AttestTokenKind::Daemon, &vm_id);
        let egress_token = format_metal_v2_token(AttestTokenKind::Egress, &vm_id);
        let sandbox_api_token = confidential_spec
            .is_none()
            .then(|| format_metal_v2_token(AttestTokenKind::SandboxApiProxy, &vm_id));
        let inline_binding = if confidential_spec.is_some() {
            None
        } else {
            claim.inline_binding.as_ref().map(|spec| {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .ok()
                    .and_then(|d| i64::try_from(d.as_secs()).ok())
                    .unwrap_or(0);
                let mut signed = codewire_vmm_guest_probe::hosted_control::SignedInlineBinding {
                    environment_id: claim.environment_id.clone(),
                    pod_uid: claim_uid.clone(),
                    operation_generation: claim.operation_generation,
                    daemon_credential: spec.daemon_credential.clone(),
                    projection_selection_sha256: spec.projection_selection_sha256.clone(),
                    managed_credential_clients: spec.managed_credential_clients.clone(),
                    working_directory: spec.working_directory.clone(),
                    server_url: spec.server_url.clone(),
                    interception: spec.interception,
                    has_defaults: spec.has_defaults,
                    defaults_environment: spec.defaults_environment.clone(),
                    git_email: spec.git_email.clone(),
                    git_name: spec.git_name.clone(),
                    migration_epoch: INITIAL_MIGRATION_EPOCH,
                    binding_token_sha256:
                        codewire_vmm_guest_probe::hosted_control::binding_token_sha256_hex(
                            &daemon_token,
                        ),
                    issued_at_unix_secs: now,
                    expires_at_unix_secs: now.saturating_add(60),
                    signature_hex: String::new(),
                };
                self.epoch_authority.sign_inline_binding(&mut signed);
                signed
            })
        };
        let cached_creds = VmMigrationCredentials {
            daemon_token: zeroize::Zeroizing::new(daemon_token.clone()),
            egress_token: zeroize::Zeroizing::new(egress_token.clone()),
            sandbox_api_token: sandbox_api_token
                .as_ref()
                .map(|t| zeroize::Zeroizing::new(t.clone())),
        };
        let req = CreateVmRequest {
            vm_id: vm_id.clone(),
            environment_id: claim.environment_id.clone(),
            organization_id: claim.org_id.clone(),
            claim_uid: claim_uid.clone(),
            operation_generation: claim.operation_generation,
            resources: VmResources {
                vcpus,
                memory_mib,
                disk_gib,
            },
            launch_mode,
            daemon_token,
            egress_token,
            sandbox_api_token,
            image_digest: None,
            image_ref: if confidential_spec.is_some() {
                None
            } else {
                claim.image_ref.clone()
            },
            virtual_ip: Some(virtual_ip),
            tenant_vni: Some(tenant_vni),
            migration_epoch: Some(INITIAL_MIGRATION_EPOCH),
            dedicated_cpu: claim.dedicated_cpu,
            inline_binding,
            confidential: confidential_spec,
            nested_kvm: claim.nested_kvm,
            volumes: claim.volumes.clone(),
            vmm_backend: claim.vmm_backend,
        };

        let attempt = if let Some((restore, local_node)) = portable_snapshot_restore {
            let r2_download = claim
                .metal_snapshot_r2_download
                .as_ref()
                .expect("checked is_some above");
            self.create_vm_from_portable_snapshot(
                &req,
                &restore,
                r2_download,
                local_node.as_deref(),
                pinned_restore_node.as_deref(),
                claim.sync_live_restore,
            )
            .await?
        } else {
            match pinned_restore_node.as_deref() {
                Some(node_name) => {
                    self.create_vm_on_endpoint_with_sync(node_name, &req, claim.sync_live_restore)
                        .await?
                }
                None => self.create_vm_with_failover(&req).await?,
            }
        };
        let (node_name, record, inline_binding_skipped_for_capability, scheduling_ms, vm_create_ms) =
            match attempt {
                scheduler::CreateVmAttemptOutcome::Created {
                    node_name,
                    record,
                    inline_binding_skipped_for_capability,
                    scheduling_ms,
                    vm_create_ms,
                } => (
                    node_name,
                    *record,
                    inline_binding_skipped_for_capability,
                    scheduling_ms,
                    vm_create_ms,
                ),
                scheduler::CreateVmAttemptOutcome::Conflict => {
                    if let Some((_, existing)) = self.find_vm(&vm_id).await? {
                        return Ok(ClaimCreated {
                            claim: ClaimRef {
                                placement: placement.clone(),
                                environment_id: claim.environment_id.clone(),
                                organization_id: claim.org_id.clone(),
                                operation_generation: existing.operation_generation,
                                name: existing.vm_id,
                                uid: existing.claim_uid,
                            },
                            resource_version: None,
                            freshly_created: false,
                            member_ip: (!existing.virtual_ip.is_unspecified())
                                .then(|| existing.virtual_ip.to_string()),
                            inline_bound: existing.inline_bound,
                            host_public_key_openssh: existing.host_public_key_openssh,
                            defaults_generation: existing.defaults_generation,
                            daemon_ready: existing.daemon_ready,
                            node_name: Some(existing.node_name),
                            claim_timing: None,
                        });
                    }
                    bail!("metal VM {vm_id} returned 409 Conflict but was not found on any worker");
                }
            };

        if req.inline_binding.is_some() && !record.inline_bound {
            let reason = if inline_binding_skipped_for_capability {
                "worker_lacks_inline_async_access"
            } else if self.config.epoch_authority.is_none() {
                "ephemeral_epoch_authority"
            } else {
                "worker_returned_false"
            };
            observe_inline_binding_fallback(reason);
            tracing::warn!(
                vm_id = %record.vm_id,
                environment_id = %record.environment_id,
                node_name = %record.node_name,
                reason,
                "metal worker fell back from inline workspace binding to BindWorkspace"
            );
        }

        let overlay_started = std::time::Instant::now();
        self.vm_credentials
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(record.vm_id.clone(), cached_creds);
        self.register_initial_overlay_route(&record, &node_name)
            .await?;
        self.record_vm_endpoint(&record.vm_id, &node_name);
        self.record_env_vm(&record.environment_id, &record.vm_id);
        let inline_interception = record
            .inline_bound
            .then(|| req.inline_binding.as_ref().map(|b| b.interception))
            .flatten();
        self.record_verified_claim(
            &record,
            &vm_id,
            &claim_uid,
            &claim.environment_id,
            &claim.org_id,
            inline_interception,
        );
        self.prepared_restores
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&record.vm_id);
        let overlay_ms = u64::try_from(overlay_started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let claim_timing = super::ClaimTiming {
            scheduling_ms,
            vm_create_ms,
            overlay_ms,
        };
        tracing::debug!(
            environment_id = %record.environment_id,
            vm_id = %record.vm_id,
            node_name = %record.node_name,
            scheduling_ms,
            vm_create_ms,
            overlay_ms,
            inline_bound = record.inline_bound,
            daemon_ready = record.daemon_ready,
            "metal claim_with_details completed"
        );
        Ok(ClaimCreated {
            claim: ClaimRef {
                placement: placement.clone(),
                environment_id: record.environment_id,
                organization_id: record.organization_id,
                operation_generation: record.operation_generation,
                name: record.vm_id,
                uid: record.claim_uid,
            },
            resource_version: None,
            freshly_created: true,
            member_ip: (!record.virtual_ip.is_unspecified()).then(|| record.virtual_ip.to_string()),
            inline_bound: record.inline_bound,
            host_public_key_openssh: record.host_public_key_openssh,
            defaults_generation: record.defaults_generation,
            daemon_ready: record.daemon_ready,
            node_name: Some(record.node_name),
            claim_timing: Some(claim_timing),
        })
    }
}

#[async_trait]
impl RuntimeLifecycle for MetalDriver {
    fn has_metal_driver(&self) -> bool {
        true
    }

    fn metal_v2_allowed_for_org(&self, organization_id: &str) -> bool {
        self.config.org_gate.is_allowed(organization_id)
    }

    fn metal_r2_uffd_enabled(&self) -> bool {
        self.r2_uffd_enabled()
    }

    async fn upload_metal_snapshot_to_r2(
        &self,
        req: UploadSnapshotR2Params,
    ) -> anyhow::Result<UploadSnapshotR2Response> {
        self.upload_snapshot_to_r2(req).await
    }

    async fn ensure_metal_volume(
        &self,
        node_name: Option<&str>,
        req: codewire_metal_types::volumes::EnsureVolumeRequest,
    ) -> anyhow::Result<(String, codewire_metal_types::volumes::WorkerVolumeInfo)> {
        let ep = match node_name {
            Some(target) => self
                .endpoints
                .get(target)
                .ok_or_else(|| anyhow!("metal worker node {target} is not active"))?,
            None => self
                .endpoints
                .all_endpoints()
                .into_iter()
                .next()
                .ok_or_else(|| anyhow!("no active metal worker endpoints available"))?,
        };
        let url = format!("{}/v1/volumes", ep.base_url.trim_end_matches('/'));
        let response = self
            .control_client()
            .post(&url)
            .bearer_auth(&self.config.auth_token)
            .with_trace_context()
            .json(&req)
            .send()
            .await
            .with_context(|| format!("POST {url} failed"))?;
        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            bail!("POST {url} returned {status}: {body}");
        }
        let info: codewire_metal_types::volumes::WorkerVolumeInfo = response
            .json()
            .await
            .with_context(|| format!("decode WorkerVolumeInfo from {url}"))?;
        Ok((ep.node_name.clone(), info))
    }

    async fn delete_metal_volume(&self, node_name: &str, volume_id: &str) -> anyhow::Result<()> {
        let ep = self
            .endpoints
            .get(node_name)
            .ok_or_else(|| anyhow!("metal worker node {node_name} is not active"))?;
        let url = format!(
            "{}/v1/volumes/{volume_id}",
            ep.base_url.trim_end_matches('/')
        );
        let response = self
            .control_client()
            .delete(&url)
            .bearer_auth(&self.config.auth_token)
            .with_trace_context()
            .send()
            .await
            .with_context(|| format!("DELETE {url} failed"))?;
        let status = response.status();
        if status.is_success() || status == reqwest::StatusCode::NOT_FOUND {
            return Ok(());
        }
        let body = response.text().await.unwrap_or_default();
        bail!("DELETE {url} returned {status}: {body}");
    }

    async fn uffd_lazy_wake_metal_vm(
        &self,
        req: UffdLazyWakeRequest,
    ) -> anyhow::Result<UffdLazyWakeReceipt> {
        self.uffd_lazy_wake_vm(req).await
    }

    async fn hibernate_metal_vm_to_r2(
        &self,
        req: MetalUffdHibernateRequest,
    ) -> anyhow::Result<MetalUffdHibernateOutcome> {
        self.hibernate_vm_to_r2(req).await
    }

    async fn wake_metal_vm_from_r2_uffd(
        &self,
        req: MetalUffdWakeRequest,
    ) -> anyhow::Result<MetalUffdWakeOutcome> {
        self.wake_vm_from_r2_uffd(req).await
    }

    async fn live_migrate_metal_vm(
        &self,
        vm_id: &str,
        target_node: &str,
    ) -> anyhow::Result<LiveMigrationReceipt> {
        self.live_migrate_vm(vm_id, target_node).await
    }

    fn has_metal_node(&self, node_name: &str) -> bool {
        self.has_node(node_name)
    }

    async fn list_metal_node_vms(
        &self,
        node_name: &str,
    ) -> anyhow::Result<Vec<codewire_metal_types::types::VmRecord>> {
        self.list_vms_on_node(node_name).await
    }

    async fn list_metal_capacities(
        &self,
    ) -> anyhow::Result<Vec<codewire_metal_types::types::NodeCapacity>> {
        Ok(self.list_capacities().await)
    }

    async fn cordon_metal_node(
        &self,
        node_name: &str,
    ) -> anyhow::Result<codewire_metal_types::types::NodeCordonResponse> {
        self.cordon_node(node_name).await
    }

    async fn uncordon_metal_node(
        &self,
        node_name: &str,
    ) -> anyhow::Result<codewire_metal_types::types::NodeCordonResponse> {
        self.uncordon_node(node_name).await
    }

    async fn drain_metal_node(
        &self,
        node_name: &str,
        max_concurrency: usize,
    ) -> anyhow::Result<MetalNodeDrainReport> {
        self.drain_node(node_name, max_concurrency).await
    }

    async fn list_metal_telemetry(&self) -> anyhow::Result<Vec<VmTelemetrySnapshot>> {
        Ok(self.list_all_telemetry().await)
    }

    async fn fetch_metal_vm_telemetry(
        &self,
        environment_id: &str,
    ) -> anyhow::Result<VmTelemetrySnapshot> {
        self.fetch_vm_telemetry(environment_id).await
    }

    async fn throttle_metal_vm(
        &self,
        environment_id: &str,
        req: ThrottleVmRequest,
    ) -> anyhow::Result<ThrottleVmResponse> {
        self.throttle_vm(environment_id, req).await
    }

    async fn quarantine_metal_vm(
        &self,
        environment_id: &str,
        req: QuarantineVmRequest,
    ) -> anyhow::Result<QuarantineVmResponse> {
        self.quarantine_vm(environment_id, req).await
    }

    async fn unquarantine_metal_vm(
        &self,
        environment_id: &str,
        req: UnquarantineVmRequest,
    ) -> anyhow::Result<QuarantineVmResponse> {
        self.unquarantine_vm(environment_id, req).await
    }

    async fn evaluate_and_contain_metal_vm(
        &self,
        environment_id: &str,
        scorer: &AntiAbuseScorer,
        input: &AbuseScoreInput,
    ) -> anyhow::Result<AbuseVerdict> {
        self.evaluate_and_contain_vm(environment_id, scorer, input)
            .await
    }

    async fn direct_suspend_vm(
        &self,
        _placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<super::DirectVmSleepOutcome> {
        self.direct_sleep_vm_http(environment_id, "suspend").await
    }

    async fn direct_resume_vm(
        &self,
        _placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<super::DirectVmSleepOutcome> {
        self.direct_sleep_vm_http(environment_id, "resume").await
    }

    fn check_rendering(&self, intent: &RenderingIntent) -> anyhow::Result<()> {
        self.require_org_allowed(&intent.identity.organization_id)?;
        if intent.isolation == Isolation::Confidential {
            confidential::check_confidential_rendering(&self.config, intent)?;
        }
        Ok(())
    }

    fn check_runtime_profile(&self, intent: &RenderingIntent) -> Result<(), String> {
        if !self
            .config
            .org_gate
            .is_allowed(&intent.identity.organization_id)
        {
            return Err(format!(
                "organization {:?} is not opted into {RUNTIME_PROFILE_METAL_V2}",
                intent.identity.organization_id
            ));
        }
        let spec = runtime_profile_spec(RUNTIME_PROFILE_METAL_V2, DOCKER_MODE_NONE, false);
        validate_managed_runtime_profile(&spec, false)
    }

    fn measured_init_data(&self, intent: &RenderingIntent) -> anyhow::Result<Option<String>> {
        self.require_org_allowed(&intent.identity.organization_id)?;
        confidential::render_measured_init_data(&self.config, intent)
    }

    async fn probe(
        &self,
        _placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<RuntimeProbe> {
        let vm_id = self.resolve_vm_id_for_env(environment_id).await;
        self.probe_vm_id(&vm_id).await
    }

    async fn probe_known(
        &self,
        _placement: &Placement,
        environment_id: &str,
        known_member: &str,
    ) -> anyhow::Result<RuntimeProbe> {
        let vm_id = if known_member.trim().is_empty() {
            self.resolve_vm_id_for_env(environment_id).await
        } else {
            known_member.to_owned()
        };
        self.probe_vm_id(&vm_id).await
    }

    async fn probe_claim(
        &self,
        _placement: &Placement,
        environment_id: &str,
        claim_name: &str,
    ) -> anyhow::Result<RuntimeProbe> {
        let vm_id = if claim_name.trim().is_empty() {
            Self::vm_id_for_env(environment_id)
        } else {
            claim_name.to_owned()
        };
        self.probe_vm_id(&vm_id).await
    }

    async fn list_members(&self, placement: &Placement) -> anyhow::Result<Vec<RuntimeMember>> {
        let mut members = Vec::new();
        for ep in self.endpoints.all_endpoints() {
            let url = format!("{}/v1/vms", ep.base_url.trim_end_matches('/'));
            let records: Vec<VmRecord> = self
                .control_client()
                .get(&url)
                .bearer_auth(&self.config.auth_token)
                .with_trace_context()
                .send()
                .await
                .with_context(|| format!("GET {url}"))?
                .error_for_status()
                .with_context(|| format!("GET {url} status"))?
                .json()
                .await
                .with_context(|| format!("decode {url}"))?;
            for rec in records {
                self.record_vm_endpoint(&rec.vm_id, &ep.node_name);
                members.push(Self::record_to_member(placement, &rec));
            }
        }
        Ok(members)
    }

    async fn members(
        &self,
        _placement: &Placement,
        environment_id: &str,
        known_member: &str,
    ) -> anyhow::Result<Vec<Incarnation>> {
        let vm_id = if known_member.trim().is_empty() {
            self.resolve_vm_id_for_env(environment_id).await
        } else {
            known_member.to_owned()
        };
        let Some((_, rec)) = self.find_vm(&vm_id).await? else {
            return Ok(Vec::new());
        };
        if matches!(rec.phase, VmPhase::Stopped | VmPhase::Terminated) {
            return Ok(Vec::new());
        }
        let uid = rec.pod_uid().to_owned();
        Ok(vec![Incarnation {
            name: rec.vm_id,
            uid,
        }])
    }

    async fn scale_down(&self, claim: &ClaimRef) -> anyhow::Result<()> {
        let _ = self
            .post_vm_action_with_timeout(
                &claim.name,
                "stop?async=true",
                sleep::HIBERNATE_STOP_HTTP_TIMEOUT,
            )
            .await?;
        Ok(())
    }

    async fn wait_scaled_down(
        &self,
        claim: &ClaimRef,
        _known_member: &str,
        _previous: &[Incarnation],
        timeout: Duration,
    ) -> anyhow::Result<ScaledDownRuntime> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let (_, rec) = self
                .find_vm(&claim.name)
                .await?
                .ok_or_else(|| anyhow!("metal VM {} not found", claim.name))?;
            if matches!(rec.phase, VmPhase::Stopped | VmPhase::Terminated) {
                return Ok(ScaledDownRuntime::from_verified_driver(
                    rec.vm_id,
                    rec.claim_uid,
                ));
            }
            if tokio::time::Instant::now() >= deadline {
                bail!(
                    "metal VM {} did not reach stopped state within {:?} (phase={})",
                    claim.name,
                    timeout,
                    rec.phase.as_str()
                );
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    async fn reconcile_identity(&self, _claim: &ClaimRef) -> anyhow::Result<()> {
        Ok(())
    }

    async fn scale_up(
        &self,
        claim: &ClaimRef,
        _suspended: &ScaledDownRuntime,
        _support_image: &str,
    ) -> anyhow::Result<()> {
        let _ = self
            .post_vm_start_with_timeout(&claim.name, sleep::RESTORE_START_HTTP_TIMEOUT)
            .await?;
        Ok(())
    }

    async fn wait_ready(
        &self,
        _placement: &Placement,
        environment_id: &str,
        timeout: Duration,
    ) -> anyhow::Result<()> {
        let vm_id = self.resolve_vm_id_for_env(environment_id).await;
        let _ = self.wait_vm_ready(&vm_id, timeout).await?;
        Ok(())
    }

    async fn wait_claim_ready(
        &self,
        _placement: &Placement,
        environment_id: &str,
        claim_name: &str,
        timeout: Duration,
    ) -> anyhow::Result<()> {
        let vm_id = if claim_name.trim().is_empty() {
            Self::vm_id_for_env(environment_id)
        } else {
            claim_name.to_owned()
        };
        let _ = self.wait_vm_ready(&vm_id, timeout).await?;
        Ok(())
    }

    async fn delete_incarnation(
        &self,
        placement: &Placement,
        claim_name: &str,
        known_member: &str,
        _recorded_pvc_name: Option<&str>,
        timeout: Duration,
    ) -> anyhow::Result<()> {
        let target = if !known_member.trim().is_empty() {
            known_member
        } else {
            claim_name
        };
        if target.trim().is_empty() {
            return Ok(());
        }
        self.tear_down(
            placement,
            &RuntimeTeardown {
                environment_id: target,
                known_member: target,
                per_environment_template: None,
                prove_confidential_storage_absent: false,
                recorded_volume_uid: None,
                timeout,
            },
        )
        .await
    }

    async fn placement_exists(&self, _placement: &Placement) -> anyhow::Result<bool> {
        Ok(!self.endpoints.is_empty() || self.config.discovery.is_some())
    }

    async fn tear_down(
        &self,
        _placement: &Placement,
        teardown: &RuntimeTeardown<'_>,
    ) -> anyhow::Result<()> {
        let vm_id = if teardown.known_member.is_empty() {
            self.resolve_vm_id_for_env(teardown.environment_id).await
        } else {
            teardown.known_member.to_owned()
        };
        if let Some((node_name, rec)) = self.find_vm(&vm_id).await? {
            let ep = self
                .endpoints
                .get(&node_name)
                .ok_or_else(|| anyhow!("metal worker node {node_name:?} is not active"))?;
            let url = format!("{}/v1/vms/{vm_id}", ep.base_url.trim_end_matches('/'));
            self.control_client()
                .delete(&url)
                .bearer_auth(&self.config.auth_token)
                .with_trace_context()
                .send()
                .await
                .with_context(|| format!("DELETE {url}"))?
                .error_for_status()
                .with_context(|| format!("DELETE {url} status"))?;
            self.remove_overlay_route_for_vm(&rec).await;
        }
        self.forget_vm_endpoint(&vm_id);
        self.forget_env_vm(&vm_id);
        self.prepared_confidential
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&vm_id);
        self.prepared_restores
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&vm_id);
        self.forget_hibernated_uffd(teardown.environment_id);
        Ok(())
    }

    async fn current_member(
        &self,
        _placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<Option<Incarnation>> {
        let vm_id = self.resolve_vm_id_for_env(environment_id).await;
        Ok(self.find_vm(&vm_id).await?.map(|(_, rec)| {
            let uid = rec.pod_uid().to_owned();
            Incarnation {
                name: rec.vm_id,
                uid,
            }
        }))
    }

    async fn member_name(
        &self,
        _placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<String> {
        Ok(self.resolve_vm_id_for_env(environment_id).await)
    }

    async fn member_named(
        &self,
        _placement: &Placement,
        member_name: &str,
    ) -> anyhow::Result<Option<Incarnation>> {
        Ok(self.find_vm(member_name).await?.map(|(_, rec)| {
            let uid = rec.pod_uid().to_owned();
            Incarnation {
                name: rec.vm_id,
                uid,
            }
        }))
    }

    async fn scale_down_current(
        &self,
        _placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<()> {
        let vm_id = self.resolve_vm_id_for_env(environment_id).await;
        let _ = self
            .post_vm_action_with_timeout(
                &vm_id,
                "stop?async=true",
                sleep::HIBERNATE_STOP_HTTP_TIMEOUT,
            )
            .await?;
        Ok(())
    }

    async fn scale_up_current(
        &self,
        _placement: &Placement,
        environment_id: &str,
        _support_image: &str,
    ) -> anyhow::Result<()> {
        let vm_id = self.resolve_vm_id_for_env(environment_id).await;
        let _ = self
            .post_vm_start_with_timeout(&vm_id, sleep::RESTORE_START_HTTP_TIMEOUT)
            .await?;
        Ok(())
    }

    async fn replace_member(
        &self,
        _placement: &Placement,
        environment_id: &str,
        member: &Incarnation,
        support_image: &str,
    ) -> anyhow::Result<MemberReplacement> {
        self.replace_member_impl(environment_id, member, support_image)
            .await
    }

    async fn wait_replacement(
        &self,
        _placement: &Placement,
        previous: &Incarnation,
        timeout: Duration,
    ) -> anyhow::Result<Incarnation> {
        self.wait_replacement_impl(previous, timeout).await
    }

    async fn terminal_member(
        &self,
        _placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<Option<Incarnation>> {
        let vm_id = Self::vm_id_for_env(environment_id);
        Ok(self.find_vm(&vm_id).await?.and_then(|(_, rec)| {
            let uid = rec.pod_uid().to_owned();
            (rec.phase == VmPhase::Terminated).then_some(Incarnation {
                name: rec.vm_id,
                uid,
            })
        }))
    }

    async fn publish_measured_runtime(
        &self,
        _placement: &Placement,
        environment_id: &str,
        member_name: &str,
        intent: &RenderingIntent,
        authorized: &[u8; 32],
    ) -> anyhow::Result<String> {
        self.require_org_allowed(&intent.identity.organization_id)?;
        anyhow::ensure!(
            confidential::is_measured_confidential(intent),
            "only a measured confidential runtime is published"
        );
        let spec =
            confidential::build_authorized_launch_spec(&self.config, intent, Some(authorized))?
                .ok_or_else(|| anyhow!("only a measured confidential runtime is published"))?;
        let init_data_toml = spec.init_data_toml.clone();
        let mut guard = self
            .prepared_confidential
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.insert(member_name.to_owned(), spec.clone());
        guard.insert(Self::vm_id_for_env(environment_id), spec);
        Ok(init_data_toml)
    }

    async fn wait_measured_runtime(
        &self,
        _placement: &Placement,
        member: &Incarnation,
        measured: &str,
        _timeout: Duration,
    ) -> anyhow::Result<()> {
        let staged_matches = self
            .prepared_confidential
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&member.name)
            .is_some_and(|spec| spec.init_data_toml == measured);
        if staged_matches {
            return Ok(());
        }
        if let Some((_, rec)) = self.find_vm(&member.name).await?
            && rec.confidential
            && rec.pod_uid() == member.uid
        {
            return Ok(());
        }
        bail!(
            "measured confidential runtime for metal VM {} ({}) was not observed",
            member.name,
            member.uid
        )
    }

    async fn refresh_bootstrap(
        &self,
        claim: &ClaimRef,
        intent: &RenderingIntent,
        _suspended: &ScaledDownRuntime,
        authorized: Option<&[u8; 32]>,
    ) -> anyhow::Result<()> {
        self.require_org_allowed(&intent.identity.organization_id)?;
        let staged = confidential::build_authorized_launch_spec(&self.config, intent, authorized)?;
        let mut guard = self
            .prepared_confidential
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match staged {
            Some(spec) => {
                guard.insert(claim.name.clone(), spec);
            }
            None => {
                guard.remove(&claim.name);
            }
        }
        Ok(())
    }
}

#[async_trait]
impl RuntimeObservations for MetalDriver {
    async fn observe(&self, claim: &ClaimRef) -> anyhow::Result<RuntimeObservation> {
        let (_, rec) = self
            .find_vm(&claim.name)
            .await?
            .ok_or_else(|| anyhow!("metal VM {} not found", claim.name))?;
        let member = Self::record_to_member_facts(&claim.placement, &rec);
        let runtime = RuntimeFacts {
            api_version: Some("metal.codewire.sh/v1".into()),
            kind: Some("MetalVm".into()),
            name: Some(rec.vm_id.clone()),
            namespace: Some(claim.placement.namespace.clone()),
            uid: Some(rec.claim_uid.clone()),
            terminating: rec.phase == VmPhase::Terminated,
            controllers: Vec::new(),
            labels: member.labels.clone(),
            template_containers: None,
            template_init_containers: None,
            json: serde_json::to_value(&rec)?,
        };
        let running = rec.phase == VmPhase::Running;
        let obs = RuntimeIdentityObservation::from_verified_driver(
            rec.claim_uid.clone(),
            Incarnation {
                name: rec.vm_id.clone(),
                uid: rec.pod_uid().to_owned(),
            },
        );
        // During `start_vm_async` hibernate restore, `cw-metal-worker` keeps
        // `phase == Creating` with `restore_generation` set while awaiting
        // guest `rebind-ok` (`BindWorkspace` + `EgressService/Admit`). Mark
        // `bind_ready` true so `wait_with_early_bind` inserts
        // `workspace_bindings` immediately for the rotated `pod_uid` (#8109).
        let bind_ready =
            running || (rec.phase == VmPhase::Creating && rec.restore_generation.is_some());
        Ok(RuntimeObservation {
            chain: VerifiedChain::new(obs, rec.claim_uid.clone(), Some(rec.claim_uid)),
            member,
            runtime,
            converged: running,
            bind_ready,
            pool: RUNTIME_PROFILE_METAL_V2.to_owned(),
            claim_name: rec.vm_id,
            claim_revision: String::new(),
            member_revision: String::new(),
        })
    }

    fn hint_environment_node(
        &self,
        _placement: &Placement,
        environment_id: &str,
        member_name: &str,
        node_name: &str,
    ) {
        let trimmed_node = node_name.trim();
        if !self.endpoints.contains(trimmed_node) {
            return;
        }
        let vm_id = if member_name.trim().is_empty() {
            Self::vm_id_for_env(environment_id)
        } else {
            member_name.trim().to_owned()
        };
        self.placement_index
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(vm_id.clone(), trimmed_node.to_owned());
        if !environment_id.is_empty() {
            self.env_vm_index
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(environment_id.to_owned(), vm_id.clone());
            self.route_cache
                .record_env(environment_id, &vm_id, trimmed_node);
        } else {
            self.route_cache.record_vm(&vm_id, trimmed_node);
        }
    }

    async fn observe_member(
        &self,
        placement: &Placement,
        member_name: &str,
    ) -> anyhow::Result<Option<MemberFacts>> {
        Ok(self
            .find_vm(member_name)
            .await?
            .filter(|(_, rec)| !matches!(rec.phase, VmPhase::Stopped | VmPhase::Terminated))
            .map(|(_, rec)| Self::record_to_member_facts(placement, &rec)))
    }

    async fn current_member_facts(
        &self,
        placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<MemberFacts> {
        let vm_id = self.resolve_vm_id_for_env(environment_id).await;
        let (_, rec) = self
            .find_vm(&vm_id)
            .await?
            .ok_or_else(|| anyhow!("metal VM {vm_id} not found"))?;
        Ok(Self::record_to_member_facts(placement, &rec))
    }

    async fn workspace_volume(
        &self,
        _placement: &Placement,
        _volume: &VolumeRef,
    ) -> anyhow::Result<WorkspaceVolume> {
        Ok(WorkspaceVolume::VolumeLess)
    }

    async fn wait_member_change(
        &self,
        _placement: &Placement,
        _observation: &RuntimeObservation,
        _poll: Duration,
        fallback: Duration,
    ) {
        tokio::time::sleep(fallback).await;
    }

    async fn wait_claim_change(
        &self,
        _placement: &Placement,
        _observation: &RuntimeObservation,
        fallback: Duration,
    ) {
        tokio::time::sleep(fallback).await;
    }

    async fn wait_runtime_identity(
        &self,
        _claim: &ClaimRef,
        _chain: &VerifiedChain,
        _timeout: Duration,
    ) -> anyhow::Result<()> {
        Ok(())
    }

    async fn repin_daemon_image(
        &self,
        _placement: &Placement,
        _environment_id: &str,
        _support_image: &str,
    ) -> anyhow::Result<()> {
        Ok(())
    }

    async fn mark_vm_state_existing(
        &self,
        _placement: &Placement,
        _runtime: &RuntimeFacts,
    ) -> anyhow::Result<()> {
        Ok(())
    }

    async fn set_vm_restore_generation(
        &self,
        _placement: &Placement,
        environment_id: &str,
        generation: Option<u64>,
    ) -> anyhow::Result<()> {
        let vm_id = self.resolve_vm_id_for_env(environment_id).await;
        self.set_vm_restore_generation_http(&vm_id, generation)
            .await
    }

    async fn set_claim_vm_restore_generation(
        &self,
        _placement: &Placement,
        claim_name: &str,
        generation: Option<u64>,
    ) -> anyhow::Result<()> {
        self.set_vm_restore_generation_http(claim_name, generation)
            .await
    }

    async fn delete_refused_member(
        &self,
        placement: &Placement,
        member: &Incarnation,
    ) -> anyhow::Result<()> {
        self.tear_down(
            placement,
            &RuntimeTeardown {
                environment_id: &member.name,
                known_member: &member.name,
                per_environment_template: None,
                prove_confidential_storage_absent: false,
                recorded_volume_uid: None,
                timeout: self.config.request_timeout,
            },
        )
        .await
    }

    async fn volume_created_at(
        &self,
        _placement: &Placement,
        probe: &RuntimeProbe,
    ) -> anyhow::Result<Option<k8s_openapi::jiff::Timestamp>> {
        self.volume_created_at_http(probe).await
    }
}

#[async_trait]
impl RuntimeAttestation for MetalDriver {
    async fn review_member_credential(
        &self,
        headers: &axum::http::HeaderMap,
    ) -> Result<VerifiedPodIdentity, PodIdentityError> {
        let Some(token) = metal_v2_bearer_token(headers) else {
            return Err(PodIdentityError::Unauthenticated);
        };
        let Some((AttestTokenKind::Daemon, vm_id)) = parse_metal_v2_token(token) else {
            return Err(PodIdentityError::Unauthenticated);
        };
        let resp = self
            .attest_vm_token_with_kind(vm_id, token, AttestTokenKind::Daemon)
            .await
            .map_err(|_| PodIdentityError::Unauthenticated)?;
        let pod_uid = resp.record.pod_uid().to_owned();
        Ok(VerifiedPodIdentity::from_attested_metal_vm(
            RUNTIME_PROFILE_METAL_V2.to_owned(),
            resp.record.vm_id,
            pod_uid,
            PodIdentityPurpose::WorkspaceBinding,
        ))
    }

    async fn review_sandbox_api_proxy_credential(
        &self,
        headers: &axum::http::HeaderMap,
    ) -> Result<VerifiedPodIdentity, PodIdentityError> {
        let Some(token) = metal_v2_bearer_token(headers) else {
            return Err(PodIdentityError::Unauthenticated);
        };
        let Some((AttestTokenKind::SandboxApiProxy, vm_id)) = parse_metal_v2_token(token) else {
            return Err(PodIdentityError::Unauthenticated);
        };
        let resp = self
            .attest_vm_token_with_kind(vm_id, token, AttestTokenKind::SandboxApiProxy)
            .await
            .map_err(|_| PodIdentityError::Unauthenticated)?;
        let pod_uid = resp.record.pod_uid().to_owned();
        Ok(VerifiedPodIdentity::from_attested_metal_vm(
            RUNTIME_PROFILE_METAL_V2.to_owned(),
            resp.record.vm_id,
            pod_uid,
            PodIdentityPurpose::SandboxApiProxy,
        ))
    }

    async fn attested_member(
        &self,
        identity: &VerifiedPodIdentity,
    ) -> anyhow::Result<Option<MemberFacts>> {
        self.attested_member_cached(identity).await
    }

    async fn review_egress_node(
        &self,
        _headers: &axum::http::HeaderMap,
        _namespace: &str,
    ) -> Result<VerifiedPodIdentity, PodIdentityError> {
        Err(PodIdentityError::Unavailable)
    }

    async fn review_egress_guest(
        &self,
        token: &str,
        _namespace: &str,
    ) -> Result<VerifiedPodIdentity, PodIdentityError> {
        let Some((AttestTokenKind::Egress, vm_id)) = parse_metal_v2_token(token.trim()) else {
            return Err(PodIdentityError::Unauthenticated);
        };
        let resp = self
            .attest_vm_token_with_kind(vm_id, token.trim(), AttestTokenKind::Egress)
            .await
            .map_err(|_| PodIdentityError::Unauthenticated)?;
        let pod_uid = resp.record.pod_uid().to_owned();
        Ok(VerifiedPodIdentity::from_attested_metal_vm(
            RUNTIME_PROFILE_METAL_V2.to_owned(),
            resp.record.vm_id,
            pod_uid,
            PodIdentityPurpose::Egress,
        ))
    }

    async fn attested_pod(
        &self,
        namespace: &str,
        name: &str,
    ) -> anyhow::Result<Option<MemberFacts>> {
        self.attested_pod_cached(namespace, name).await
    }

    async fn attested_pod_live(
        &self,
        namespace: &str,
        name: &str,
    ) -> anyhow::Result<Option<MemberFacts>> {
        self.attested_pod_live_impl(namespace, name).await
    }

    fn invalidate_pod_attestation(&self, pod_uid: &str) {
        self.invalidate_verified_pod_uid(pod_uid);
    }

    fn invalidate_pod_name_attestation(&self, _namespace: &str, pod_name: &str) {
        self.invalidate_verified_claim(pod_name);
    }

    fn invalidate_environment_attestation(&self, _namespace: Option<&str>, environment_id: &str) {
        self.invalidate_verified_environment(environment_id);
    }

    async fn workspace_network_policies(
        &self,
        _namespace: &str,
    ) -> anyhow::Result<Vec<NamedNetworkPolicy>> {
        Ok(Vec::new())
    }

    fn rendered_template_network_policy(
        &self,
        _isolation: Isolation,
        _template_ref_hash: &str,
    ) -> anyhow::Result<Option<NetworkPolicyFacts>> {
        Ok(None)
    }

    fn rendered_workspace_network_policy(
        &self,
        _namespace: &str,
        _environment_id: &str,
        _isolation: Isolation,
        _runtime_class: Option<&str>,
    ) -> anyhow::Result<Option<NetworkPolicyFacts>> {
        Ok(None)
    }

    async fn attested_runtime(
        &self,
        placement: &Placement,
        name: &str,
    ) -> anyhow::Result<Option<RuntimeFacts>> {
        let Some((_, rec)) = self.find_vm(name).await? else {
            return Ok(None);
        };
        let member = Self::record_to_member_facts(placement, &rec);
        Ok(Some(RuntimeFacts {
            api_version: Some("metal.codewire.sh/v1".into()),
            kind: Some("MetalVm".into()),
            name: Some(rec.vm_id.clone()),
            namespace: Some(placement.namespace.clone()),
            uid: Some(rec.pod_uid().to_owned()),
            terminating: rec.phase == VmPhase::Terminated,
            controllers: Vec::new(),
            labels: member.labels,
            template_containers: None,
            template_init_containers: None,
            json: serde_json::to_value(&rec)?,
        }))
    }

    async fn member_transport_zone(&self, member: &MemberFacts) -> anyhow::Result<Option<String>> {
        if let Some(zone) = member
            .labels
            .get(crate::runtime_transport::TRANSPORT_ZONE_LABEL)
            .map(|v| v.trim())
            .filter(|v| !v.is_empty())
        {
            return Ok(Some(zone.to_owned()));
        }
        let Some(node_name) = member
            .node_name
            .as_deref()
            .map(str::trim)
            .filter(|name| !name.is_empty())
        else {
            return Ok(None);
        };
        if !self.endpoints.contains(node_name) {
            return Ok(None);
        }
        Ok(self
            .scheduler
            .node_transport_zone(&self.control_client(), &self.config, node_name)
            .await)
    }

    async fn direct_udp_endpoints(
        &self,
        _placement: &Placement,
        environment_id: &str,
    ) -> Vec<String> {
        let cached_record = {
            let mut guard = self
                .verified_claims
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            guard.get_by_environment(environment_id, std::time::Instant::now())
        };
        let record = match cached_record {
            Some(rec) => Some(rec),
            None => {
                let vm_id = self
                    .env_vm_index
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get(environment_id)
                    .cloned();
                let vm_id = match vm_id {
                    Some(id) => id,
                    None => self
                        .lookup_cached_route_for_env(environment_id)
                        .await
                        .map(|(id, _)| id)
                        .unwrap_or_else(|| Self::vm_id_for_env(environment_id)),
                };
                match self.find_vm(&vm_id).await {
                    Ok(Some((_, rec))) => Some(rec),
                    Ok(None) => None,
                    Err(err) => {
                        tracing::debug!(
                            environment_id,
                            vm_id = %vm_id,
                            error = %err,
                            "failed to look up metal VM direct-UDP endpoint"
                        );
                        None
                    }
                }
            }
        };
        let Some(rec) = record else {
            return Vec::new();
        };
        if rec.confidential
            || matches!(
                rec.phase,
                VmPhase::Stopped | VmPhase::Fenced | VmPhase::Terminated
            )
        {
            return Vec::new();
        }
        let Some(raw) = rec.direct_udp_endpoint.as_deref() else {
            return Vec::new();
        };
        match codewire_metal_types::direct_udp::parse_direct_udp_endpoint(raw) {
            Ok(addr) => vec![addr.to_string()],
            Err(err) => {
                tracing::warn!(
                    environment_id,
                    vm_id = %rec.vm_id,
                    raw_endpoint = %raw,
                    error = %err,
                    "ignoring invalid metal worker direct_udp_endpoint"
                );
                Vec::new()
            }
        }
    }
}

#[async_trait]
impl RuntimeResize for MetalDriver {
    async fn resize_state(
        &self,
        _placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<ResizeState> {
        self.resize_state_impl(environment_id).await
    }

    async fn set_desired_size(
        &self,
        _placement: &Placement,
        environment_id: &str,
        cpu_millicores: i32,
        memory_mb: i32,
        disk_gb: i32,
    ) -> anyhow::Result<()> {
        self.set_desired_size_impl(environment_id, cpu_millicores, memory_mb, disk_gb)
            .await
    }

    async fn resize_in_place(
        &self,
        _placement: &Placement,
        environment_id: &str,
        member_uid: &str,
        cpu_millicores: i32,
        memory_mb: i32,
        timeout: Duration,
    ) -> anyhow::Result<ResizeState> {
        self.resize_in_place_impl(
            environment_id,
            member_uid,
            cpu_millicores,
            memory_mb,
            timeout,
        )
        .await
    }

    async fn settle_failed_resize(
        &self,
        _placement: &Placement,
        environment_id: &str,
        member_uid: &str,
        previous: (i32, i32),
        requested: (i32, i32),
        timeout: Duration,
    ) -> FailedLiveResize {
        self.settle_failed_resize_impl(environment_id, member_uid, previous, requested, timeout)
            .await
    }
}

#[async_trait]
impl RuntimeStorage for MetalDriver {
    async fn volume(
        &self,
        _placement: &Placement,
        volume: &VolumeRef,
    ) -> anyhow::Result<VolumeIdentity> {
        self.volume_impl(volume).await
    }

    async fn check_volume_growth(
        &self,
        _placement: &Placement,
        volume: &VolumeRef,
        disk_gb: i32,
    ) -> anyhow::Result<VolumeIdentity> {
        self.check_volume_growth_impl(volume, disk_gb).await
    }

    async fn grow_volume(
        &self,
        _placement: &Placement,
        volume: &VolumeRef,
        disk_gb: i32,
    ) -> anyhow::Result<()> {
        self.grow_volume_impl(volume, disk_gb).await
    }

    async fn wait_volume_growth(
        &self,
        _placement: &Placement,
        volume: &VolumeRef,
        disk_gb: i32,
        timeout: Duration,
    ) -> anyhow::Result<VolumeGrowth> {
        self.wait_volume_growth_impl(volume, disk_gb, timeout).await
    }

    async fn wait_volume_capacity(
        &self,
        _placement: &Placement,
        volume: &VolumeRef,
        disk_gb: i32,
        timeout: Duration,
    ) -> anyhow::Result<()> {
        self.wait_volume_capacity_impl(volume, disk_gb, timeout)
            .await
    }
}

#[async_trait]
impl RuntimeSnapshots for MetalDriver {
    async fn snapshot_volume_for(
        &self,
        _placement: &Placement,
        kind: CaptureKind,
        capture_id: &str,
        source: &VolumeIdentity,
        source_mode: VolumeMode,
        _snapshot_class: &str,
    ) -> anyhow::Result<SnapshotCreateOutcome> {
        self.metal_create_capture(
            kind,
            capture_id,
            source,
            codewire_metal_types::types::CaptureStageKind::Raw,
            source_mode,
        )
        .await
    }

    async fn keep_cleared_volume_for(
        &self,
        _placement: &Placement,
        kind: CaptureKind,
        capture_id: &str,
        _snapshot_class: &str,
    ) -> anyhow::Result<()> {
        self.metal_keep_cleared_volume(kind, capture_id).await
    }

    async fn keep_direct_volume_for(
        &self,
        _placement: &Placement,
        kind: CaptureKind,
        capture_id: &str,
        source: &VolumeIdentity,
        _snapshot_class: &str,
    ) -> anyhow::Result<SnapshotCreateOutcome> {
        self.metal_create_capture(
            kind,
            capture_id,
            source,
            codewire_metal_types::types::CaptureStageKind::Kept,
            VolumeMode::StandardVmLiveCheckpoint,
        )
        .await
    }

    async fn wait_snapshot_for(
        &self,
        _placement: &Placement,
        kind: CaptureKind,
        capture_id: &str,
        stage: CaptureStage,
        timeout: Duration,
    ) -> anyhow::Result<String> {
        self.metal_wait_snapshot(kind, capture_id, stage, timeout)
            .await
    }

    async fn raw_snapshot_mode_for(
        &self,
        _placement: &Placement,
        kind: CaptureKind,
        capture_id: &str,
    ) -> anyhow::Result<VolumeMode> {
        self.metal_raw_snapshot_mode(kind, capture_id).await
    }

    async fn start_clearing(
        &self,
        _placement: &Placement,
        opts: &ClearingOpts<'_>,
    ) -> anyhow::Result<()> {
        self.metal_start_clearing(opts).await
    }

    async fn clearing_progress_for(
        &self,
        _placement: &Placement,
        kind: CaptureKind,
        capture_id: &str,
    ) -> anyhow::Result<ClearingProgress> {
        self.metal_clearing_progress(kind, capture_id).await
    }

    async fn stop_clearing_for(
        &self,
        _placement: &Placement,
        kind: CaptureKind,
        capture_id: &str,
        _timeout: Duration,
    ) -> anyhow::Result<()> {
        self.metal_stop_clearing(kind, capture_id).await
    }

    async fn delete_capture_for(
        &self,
        _placement: &Placement,
        kind: CaptureKind,
        capture_id: &str,
        kept: KeptSnapshot,
        _timeout: Duration,
    ) -> anyhow::Result<()> {
        self.metal_delete_capture(kind, capture_id, kept).await
    }

    async fn capture_storage_node(
        &self,
        _placement: &Placement,
        kind: CaptureKind,
        capture_id: &str,
    ) -> anyhow::Result<Option<String>> {
        self.metal_capture_storage_node(kind, capture_id).await
    }

    async fn upload_capture_disk_to_r2(
        &self,
        _placement: &Placement,
        kind: CaptureKind,
        capture_id: &str,
        req: &codewire_metal_types::types::UploadCaptureDiskR2Request,
    ) -> anyhow::Result<Option<codewire_metal_types::types::UploadCaptureDiskR2Response>> {
        self.metal_upload_capture_disk_to_r2(kind, capture_id, req)
            .await
    }

    async fn can_serve_local_capture_restore(
        &self,
        _placement: &Placement,
        kind: CaptureKind,
        capture_id: &str,
        org_id: &str,
        cpu_millicores: i64,
        memory_mib: i64,
        disk_gib: i64,
        nested_kvm: bool,
        dedicated_cpu: bool,
    ) -> anyhow::Result<bool> {
        self.metal_can_serve_local_capture_restore(
            kind,
            capture_id,
            org_id,
            cpu_millicores,
            memory_mib,
            disk_gib,
            nested_kvm,
            dedicated_cpu,
        )
        .await
    }
}

#[async_trait]
impl RuntimeAccess for MetalDriver {
    async fn member_evidence(
        &self,
        _placement: &Placement,
        member_name: &str,
    ) -> Option<MemberEvidence> {
        let (_, rec) = self.find_vm(member_name).await.ok().flatten()?;
        Some(MemberEvidence {
            runtime: Some(RUNTIME_PROFILE_METAL_V2.to_owned()),
            host: Some(rec.node_name),
            address: Some(rec.virtual_ip.to_string()),
            workspace_image_id: rec.image_digest,
            ..MemberEvidence::default()
        })
    }

    async fn member_address(
        &self,
        _placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<String> {
        let vm_id = self.resolve_vm_id_for_env(environment_id).await;
        let (_, rec) = self
            .find_vm(&vm_id)
            .await?
            .ok_or_else(|| anyhow!("metal VM {vm_id} not found"))?;
        Ok(rec.virtual_ip.to_string())
    }

    async fn claim_member_address(
        &self,
        _placement: &Placement,
        claim_name: &str,
    ) -> anyhow::Result<String> {
        let (_, rec) = self
            .find_vm(claim_name)
            .await?
            .ok_or_else(|| anyhow!("metal VM {claim_name} not found"))?;
        Ok(rec.virtual_ip.to_string())
    }

    async fn ensure_access(
        &self,
        _placement: &Placement,
        intent: &RenderingIntent,
    ) -> anyhow::Result<()> {
        self.require_org_allowed(&intent.identity.organization_id)
    }

    async fn delete_access(
        &self,
        _placement: &Placement,
        _environment_id: &str,
    ) -> anyhow::Result<()> {
        Ok(())
    }

    async fn reapply_broker_policy(
        &self,
        _placement: &Placement,
        _intent: &RenderingIntent,
    ) -> anyhow::Result<PolicyReapply> {
        Ok(PolicyReapply::NotBroker)
    }

    async fn wait_access_ready(
        &self,
        placement: &Placement,
        environment_id: &str,
        timeout: Duration,
        _host_keys: &dyn HostKeyStore,
    ) -> anyhow::Result<()> {
        self.wait_ready(placement, environment_id, timeout).await
    }

    async fn prove_access(
        &self,
        placement: &Placement,
        environment_id: &str,
        timeout: Duration,
        host_keys: &dyn HostKeyStore,
    ) -> anyhow::Result<String> {
        self.prove_access_fast(placement, environment_id, timeout, host_keys, None, None)
            .await
    }

    async fn prove_access_fast(
        &self,
        _placement: &Placement,
        environment_id: &str,
        timeout: Duration,
        host_keys: &dyn HostKeyStore,
        host_key_notifications: Option<Arc<crate::workspace_binding::HostKeyNotifications>>,
        _bound_pod_hint: Option<tokio::sync::watch::Receiver<Option<super::BoundPodHint>>>,
    ) -> anyhow::Result<String> {
        let deadline = tokio::time::Instant::now() + timeout;
        let vm_id = self.resolve_vm_id_for_env(environment_id).await;
        let rec = self.wait_vm_ready(&vm_id, timeout).await?;
        let pod_uid = rec.pod_uid().to_owned();
        if rec.confidential {
            return Ok(pod_uid);
        }
        // Wait until the guest daemon's SSH host key for this exact incarnation
        // (`pod_uid`) is recorded so callers never mark the VM running before
        // `GetEnvironmentHostKey` can serve the current key.
        let mut notify = host_key_notifications
            .as_ref()
            .map(|hub| hub.subscribe(environment_id));
        loop {
            match host_keys.current_host_key_with_pod(environment_id).await {
                Ok(Some((_, recorded_pod_uid, key)))
                    if crate::workspace_binding::valid_host_key(&key)
                        && recorded_pod_uid
                            .as_deref()
                            .is_none_or(|recorded| recorded == pod_uid) =>
                {
                    return Ok(pod_uid);
                }
                Ok(_) => {}
                Err(error) => {
                    tracing::debug!(
                        environment_id,
                        pod_uid = %pod_uid,
                        %error,
                        "retrying metal host-key readiness lookup"
                    );
                }
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                bail!(
                    "timed out waiting for metal VM {vm_id} (pod_uid={pod_uid}) to record its SSH host key"
                );
            }
            let sleep_for = Duration::from_millis(25).min(remaining);
            match notify.as_mut() {
                Some(sub) => {
                    tokio::select! {
                        _ = tokio::time::sleep(sleep_for) => {}
                        _ = sub.notified() => {}
                    }
                }
                None => tokio::time::sleep(sleep_for).await,
            }
        }
    }

    async fn ssh_ready(
        &self,
        _placement: &Placement,
        environment_id: &str,
        host_keys: &dyn HostKeyStore,
    ) -> anyhow::Result<()> {
        let vm_id = self.resolve_vm_id_for_env(environment_id).await;
        let (_, rec) = self
            .find_vm(&vm_id)
            .await?
            .ok_or_else(|| anyhow!("metal VM {vm_id} not found"))?;
        tls::check_metal_ssh_ready(environment_id, &rec, host_keys, || {
            self.open_vm_tunnel(&vm_id, "ssh")
        })
        .await
    }

    async fn claim_readiness(
        &self,
        placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<ClaimReadiness> {
        let probe = self.probe(placement, environment_id).await?;
        if !probe.claim_exists {
            return Ok(ClaimReadiness::Absent);
        }
        if probe.claim_ready {
            return Ok(ClaimReadiness::Ready);
        }
        Ok(ClaimReadiness::NotReady {
            reason: probe.claim_reason,
        })
    }

    async fn start_exec(
        &self,
        _placement: &Placement,
        target: &ExecTarget<'_>,
        command: &[String],
        work_dir: &str,
        env: &BTreeMap<String, String>,
    ) -> anyhow::Result<super::RuntimeExec> {
        let credential = target
            .daemon_credential
            .ok_or_else(|| anyhow!("workspace exec: no daemon credential for the metal-v2 VM"))?;
        let stream = self.open_vm_tunnel(target.member_name, "daemon").await?;
        crate::sandbox::daemon_exec::start_daemon_exec_on_stream(
            stream, credential, command, work_dir, env,
        )
        .await
    }

    async fn workspace_logs(
        &self,
        _placement: &Placement,
        member_name: &str,
        tail_lines: i64,
    ) -> anyhow::Result<Vec<u8>> {
        self.workspace_logs_http(member_name, tail_lines).await
    }

    async fn runtime_log_since(
        &self,
        _placement: &Placement,
        member_name: &str,
        since: Duration,
        limit_bytes: i64,
    ) -> anyhow::Result<Vec<u8>> {
        self.runtime_log_since_http(member_name, since, limit_bytes)
            .await
    }

    async fn ssh_stream(
        &self,
        _placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<RuntimeStream> {
        self.open_env_tunnel(environment_id, "ssh").await
    }

    async fn daemon_stream(
        &self,
        _placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<RuntimeStream> {
        self.open_env_tunnel(environment_id, "daemon").await
    }

    async fn exec_daemon_stream(
        &self,
        _placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<RuntimeStream> {
        self.open_env_exec_tunnel(environment_id).await
    }
}
