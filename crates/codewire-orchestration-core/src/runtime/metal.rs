//! `MetalDriver`: org-gated `metal-v2` implementation of [`RuntimeDriver`]
//! (#3628, #8109) backed by dedicated, tainted Talos `cw-metal-worker` nodes.
//!
//! Strictly parallel and non-breaking: `KubernetesDriver` and standard K8s Pod
//! workloads are untouched. Only organizations explicitly listed in
//! [`MetalV2OrgGate`] are permitted to claim or run `metal-v2` sandboxes.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use anyhow::{Context as _, anyhow, bail};
use async_trait::async_trait;
use codewire_metal_worker::migration::{EpochAuthority, INITIAL_MIGRATION_EPOCH};
use codewire_metal_worker::overlay::{
    InMemoryOverlayDataplane, OverlayDataplane, VirtualIpAllocator, derive_tenant_vni,
};
use codewire_metal_worker::session::SessionRegistry;
use codewire_metal_worker::types::{
    AttestRequest, AttestResponse, CreateVmRequest, LaunchMode, NodeCapacity, VmPhase, VmRecord,
    VmResources,
};
use codewire_server_core::pod_identity::{PodIdentityError, VerifiedPodIdentity};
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
    WantedPool, WorkspaceVolume,
};
use crate::egress::reapply::PolicyReapply;
use crate::sandbox::client::{PodStartTimeline, RuntimeIdentityObservation};
use crate::sandbox::host_keys::HostKeyStore;
use crate::sandbox::snapshots::CaptureKind;
use crate::sandbox::template::{
    DOCKER_MODE_NONE, METAL_V2_ALLOWED_ORG_IDS_ENV, MetalV2OrgGate, RUNTIME_PROFILE_METAL_V2,
    runtime_profile_spec, validate_managed_runtime_profile,
};
use crate::sandbox::{ClaimOpts, claim_name};

mod migration;
pub use migration::LiveMigrationReceipt;
mod tls;
pub use tls::{
    CW_METAL_TLS_CA_CERT_PATH_ENV, CW_METAL_TLS_CLIENT_CERT_PATH_ENV,
    CW_METAL_TLS_CLIENT_KEY_PATH_ENV, MetalTlsConfig,
};
mod uffd_wake;
pub use uffd_wake::{UffdLazyWakeReceipt, UffdLazyWakeRequest};

#[cfg(test)]
mod tests;

/// Comma-separated list of `cw-metal-worker` endpoints (`node=http://host:9443`
/// or `http://host:9443`). Unset or blank keeps `MetalDriver` strictly dormant.
pub const CW_METAL_WORKER_ENDPOINTS_ENV: &str = "CW_METAL_WORKER_ENDPOINTS";
/// Shared bearer token authenticating `MetalDriver` calls to `cw-metal-worker`.
/// Required whenever `CW_METAL_WORKER_ENDPOINTS` is set.
pub const CW_METAL_AUTH_TOKEN_ENV: &str = "CW_METAL_AUTH_TOKEN";
/// Comma-separated allowlist of organization IDs opted into `metal-v2` (#8109).
/// Falls back to `METAL_V2_ALLOWED_ORG_IDS` when unset; empty fails closed.
pub const CW_METAL_V2_ALLOWED_ORGS_ENV: &str = "CW_METAL_V2_ALLOWED_ORGS";
/// Optional golden snapshot ID for `MAP_PRIVATE` CoW forks (`shared=off`).
pub const CW_METAL_DEFAULT_GOLDEN_SNAPSHOT_ID_ENV: &str = "CW_METAL_DEFAULT_GOLDEN_SNAPSHOT_ID";
/// Optional HTTP request timeout (seconds) for `cw-metal-worker` calls.
pub const CW_METAL_REQUEST_TIMEOUT_SECS_ENV: &str = "CW_METAL_REQUEST_TIMEOUT_SECS";

const DEFAULT_METAL_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Connection target for one dedicated, tainted `metal-v2` Talos worker node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MetalWorkerEndpoint {
    pub node_name: String,
    pub base_url: String,
}

/// Configuration for [`MetalDriver`].
#[derive(Clone)]
pub struct MetalDriverConfig {
    pub endpoints: Vec<MetalWorkerEndpoint>,
    pub auth_token: String,
    /// Optional golden snapshot ID for `MAP_PRIVATE` CoW forks (`shared=off`).
    pub default_golden_snapshot_id: Option<String>,
    /// Explicit organization allowlist; empty by default (fail-closed).
    pub org_gate: MetalV2OrgGate,
    pub request_timeout: Duration,
    /// Optional TLS/mTLS configuration for `cw-metal-worker` connections.
    pub tls: Option<MetalTlsConfig>,
}

impl MetalDriverConfig {
    /// Load `MetalDriver` configuration from process environment variables.
    ///
    /// Returns `Ok(None)` when `CW_METAL_WORKER_ENDPOINTS` is unset or blank so
    /// standard Kubernetes deployments stay strictly dormant and untouched.
    pub fn from_env() -> anyhow::Result<Option<Self>> {
        Self::from_env_lookup(|key| std::env::var(key).ok())
    }

    /// Pure environment parser for unit testing without mutating process env.
    pub fn from_env_lookup<F>(get: F) -> anyhow::Result<Option<Self>>
    where
        F: Fn(&str) -> Option<String>,
    {
        let raw_endpoints = match get(CW_METAL_WORKER_ENDPOINTS_ENV) {
            Some(v) if !v.trim().is_empty() => v,
            _ => return Ok(None),
        };
        let endpoints = parse_metal_worker_endpoints(&raw_endpoints)?;
        let auth_token = get(CW_METAL_AUTH_TOKEN_ENV)
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .ok_or_else(|| {
                anyhow!(
                    "{CW_METAL_AUTH_TOKEN_ENV} must be set when {CW_METAL_WORKER_ENDPOINTS_ENV} is configured"
                )
            })?;
        let raw_orgs = get(CW_METAL_V2_ALLOWED_ORGS_ENV)
            .or_else(|| get(METAL_V2_ALLOWED_ORG_IDS_ENV))
            .unwrap_or_default();
        let org_gate = MetalV2OrgGate::parse(&raw_orgs)
            .map_err(|msg| anyhow!("{CW_METAL_V2_ALLOWED_ORGS_ENV}: {msg}"))?;
        let default_golden_snapshot_id = get(CW_METAL_DEFAULT_GOLDEN_SNAPSHOT_ID_ENV)
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty());
        let request_timeout = match get(CW_METAL_REQUEST_TIMEOUT_SECS_ENV) {
            Some(raw) if !raw.trim().is_empty() => {
                let secs: u64 = raw.trim().parse().with_context(|| {
                    format!("{CW_METAL_REQUEST_TIMEOUT_SECS_ENV} must be a positive integer")
                })?;
                anyhow::ensure!(
                    secs > 0,
                    "{CW_METAL_REQUEST_TIMEOUT_SECS_ENV} must be greater than zero"
                );
                Duration::from_secs(secs)
            }
            _ => DEFAULT_METAL_REQUEST_TIMEOUT,
        };
        let tls = MetalTlsConfig::from_env_lookup(&get)?;
        Ok(Some(Self {
            endpoints,
            auth_token,
            default_golden_snapshot_id,
            org_gate,
            request_timeout,
            tls,
        }))
    }
}

fn parse_metal_worker_endpoints(raw: &str) -> anyhow::Result<Vec<MetalWorkerEndpoint>> {
    let mut endpoints = Vec::new();
    let mut seen_nodes = std::collections::BTreeSet::new();
    for entry in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let (explicit_name, raw_url) = match entry.split_once('=') {
            Some((name, url)) => (Some(name.trim()), url.trim()),
            None => (None, entry),
        };
        let parsed = reqwest::Url::parse(raw_url).with_context(|| {
            format!("{CW_METAL_WORKER_ENDPOINTS_ENV}: invalid endpoint URL {raw_url:?}")
        })?;
        anyhow::ensure!(
            matches!(parsed.scheme(), "http" | "https"),
            "{CW_METAL_WORKER_ENDPOINTS_ENV}: endpoint URL {raw_url:?} must use http or https"
        );
        let host = parsed.host_str().ok_or_else(|| {
            anyhow!("{CW_METAL_WORKER_ENDPOINTS_ENV}: endpoint URL {raw_url:?} has no host")
        })?;
        let node_name = match explicit_name {
            Some(name) if !name.is_empty() => name.to_owned(),
            Some(_) => {
                bail!("{CW_METAL_WORKER_ENDPOINTS_ENV}: empty node name in entry {entry:?}")
            }
            None => host.to_owned(),
        };
        anyhow::ensure!(
            seen_nodes.insert(node_name.clone()),
            "{CW_METAL_WORKER_ENDPOINTS_ENV}: duplicate node name {node_name:?}"
        );
        endpoints.push(MetalWorkerEndpoint {
            node_name,
            base_url: raw_url.trim_end_matches('/').to_owned(),
        });
    }
    anyhow::ensure!(
        !endpoints.is_empty(),
        "{CW_METAL_WORKER_ENDPOINTS_ENV} must contain at least one endpoint"
    );
    Ok(endpoints)
}

impl std::fmt::Debug for MetalDriverConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MetalDriverConfig")
            .field("endpoints", &self.endpoints)
            .field("auth_token", &"[REDACTED]")
            .field(
                "default_golden_snapshot_id",
                &self.default_golden_snapshot_id,
            )
            .field("org_gate", &self.org_gate)
            .field("request_timeout", &self.request_timeout)
            .field("tls", &self.tls)
            .finish()
    }
}

/// [`RuntimeDriver`] talking directly to `cw-metal-worker` DaemonSet nodes
/// with zero Kubernetes API or kubelet calls on the create hot path.
pub struct MetalDriver {
    client: reqwest::Client,
    config: MetalDriverConfig,
    next_endpoint: AtomicUsize,
    /// Maps `vm_id` -> endpoint index so observe/stop/destroy hit the owning
    /// node in one round trip.
    placement_index: Mutex<HashMap<String, usize>>,
    /// Control-plane Ed25519 epoch authority for Guardrail #4 migration fencing.
    epoch_authority: EpochAuthority,
    /// Stable tenant-scoped virtual IP allocator (`100.96.0.0/12`).
    vip_allocator: VirtualIpAllocator,
    /// eBPF-ready tenant-scoped overlay routing table.
    overlay: Arc<dyn OverlayDataplane>,
    /// Active SSH, `cw-egress`, preview ingress, and raw TCP session registry
    /// keyed on stable `(tenant_vni, virtual_ip)`.
    sessions: Arc<SessionRegistry>,
}

impl MetalDriver {
    pub fn new(config: MetalDriverConfig) -> anyhow::Result<Self> {
        let authority = EpochAuthority::generate();
        let overlay = Arc::new(InMemoryOverlayDataplane::new(authority.verifier()));
        Self::new_with_overlay(config, authority, overlay)
    }

    pub fn new_with_overlay(
        config: MetalDriverConfig,
        epoch_authority: EpochAuthority,
        overlay: Arc<dyn OverlayDataplane>,
    ) -> anyhow::Result<Self> {
        anyhow::ensure!(
            !config.endpoints.is_empty(),
            "MetalDriver requires at least one cw-metal-worker endpoint"
        );
        anyhow::ensure!(
            !config.auth_token.trim().is_empty(),
            "MetalDriver requires a non-empty auth_token"
        );
        let client = tls::build_metal_http_client(config.request_timeout, config.tls.as_ref())?;
        Ok(Self {
            client,
            config,
            next_endpoint: AtomicUsize::new(0),
            placement_index: Mutex::new(HashMap::new()),
            epoch_authority,
            vip_allocator: VirtualIpAllocator::default(),
            overlay,
            sessions: Arc::new(SessionRegistry::new()),
        })
    }

    pub fn shared(config: MetalDriverConfig) -> anyhow::Result<Arc<dyn RuntimeDriver>> {
        Ok(Arc::new(Self::new(config)?))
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

    fn pick_endpoint_index(&self) -> usize {
        self.next_endpoint.fetch_add(1, Ordering::Relaxed) % self.config.endpoints.len()
    }

    fn endpoint_for_vm(&self, vm_id: &str) -> Option<usize> {
        self.placement_index
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(vm_id)
            .copied()
    }

    fn record_vm_endpoint(&self, vm_id: &str, idx: usize) {
        self.placement_index
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(vm_id.to_owned(), idx);
    }

    fn forget_vm_endpoint(&self, vm_id: &str) {
        self.placement_index
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(vm_id);
    }

    fn vm_id_for_env(environment_id: &str) -> String {
        claim_name(environment_id)
    }

    async fn fetch_vm_on(&self, idx: usize, vm_id: &str) -> anyhow::Result<Option<VmRecord>> {
        let ep = &self.config.endpoints[idx];
        let url = format!("{}/v1/vms/{vm_id}", ep.base_url.trim_end_matches('/'));
        let resp = self
            .client
            .get(&url)
            .bearer_auth(&self.config.auth_token)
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

    async fn find_vm(&self, vm_id: &str) -> anyhow::Result<Option<(usize, VmRecord)>> {
        if let Some(idx) = self.endpoint_for_vm(vm_id)
            && let Some(rec) = self.fetch_vm_on(idx, vm_id).await?
        {
            return Ok(Some((idx, rec)));
        }
        for idx in 0..self.config.endpoints.len() {
            if let Some(rec) = self.fetch_vm_on(idx, vm_id).await? {
                self.record_vm_endpoint(vm_id, idx);
                return Ok(Some((idx, rec)));
            }
        }
        Ok(None)
    }

    async fn post_vm_action(&self, vm_id: &str, action: &str) -> anyhow::Result<VmRecord> {
        let (idx, _) = self
            .find_vm(vm_id)
            .await?
            .ok_or_else(|| anyhow!("metal VM {vm_id} not found"))?;
        let ep = &self.config.endpoints[idx];
        let url = format!(
            "{}/v1/vms/{vm_id}/{action}",
            ep.base_url.trim_end_matches('/')
        );
        let resp = self
            .client
            .post(&url)
            .bearer_auth(&self.config.auth_token)
            .send()
            .await
            .with_context(|| format!("POST {url}"))?
            .error_for_status()
            .with_context(|| format!("POST {url} status"))?;
        resp.json().await.with_context(|| format!("decode {url}"))
    }

    /// Query capacity and security posture (`shared=off`, `pagemap_verified`)
    /// from every configured `cw-metal-worker` node.
    pub async fn node_capacities(&self) -> anyhow::Result<Vec<NodeCapacity>> {
        let mut out = Vec::with_capacity(self.config.endpoints.len());
        for ep in &self.config.endpoints {
            let url = format!("{}/v1/capacity", ep.base_url.trim_end_matches('/'));
            let cap: NodeCapacity = self
                .client
                .get(&url)
                .bearer_auth(&self.config.auth_token)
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
        let (idx, _) = self
            .find_vm(vm_id)
            .await?
            .ok_or_else(|| anyhow!("metal VM {vm_id} not found"))?;
        let ep = &self.config.endpoints[idx];
        let url = format!("{}/v1/attest", ep.base_url.trim_end_matches('/'));
        let resp = self
            .client
            .post(&url)
            .bearer_auth(&self.config.auth_token)
            .json(&AttestRequest {
                vm_id: vm_id.to_owned(),
                daemon_token: daemon_token.to_owned(),
            })
            .send()
            .await
            .with_context(|| format!("POST {url}"))?
            .error_for_status()
            .with_context(|| format!("POST {url} status"))?;
        resp.json().await.with_context(|| format!("decode {url}"))
    }

    fn record_to_member(placement: &Placement, rec: &VmRecord) -> RuntimeMember {
        let phase = match rec.phase {
            VmPhase::Creating => MemberPhase::Pending,
            VmPhase::Running | VmPhase::Paused | VmPhase::Migrating => MemberPhase::Running,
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
            uid: rec.claim_uid.clone(),
            environment_id: rec.environment_id.clone(),
            organization_id: rec.organization_id.clone(),
            claim_uid: rec.claim_uid.clone(),
            snapshot_clearing: false,
            phase,
            phase_reason: rec.phase.as_str().to_owned(),
            stopped_at: rec.stopped_at,
            declared: declared.clone(),
            workspace: declared,
        }
    }

    fn record_to_member_facts(placement: &Placement, rec: &VmRecord) -> MemberFacts {
        let mut labels = BTreeMap::new();
        labels.insert(
            crate::sandbox::RUNTIME_PROFILE_LABEL.to_owned(),
            RUNTIME_PROFILE_METAL_V2.to_owned(),
        );
        labels.insert(
            "codewire.sh/environment-id".to_owned(),
            rec.environment_id.clone(),
        );
        labels.insert(
            "codewire.sh/organization-id".to_owned(),
            rec.organization_id.clone(),
        );
        let phase_str = match rec.phase {
            VmPhase::Running | VmPhase::Paused | VmPhase::Migrating => "Running",
            VmPhase::Creating => "Pending",
            VmPhase::Stopped | VmPhase::Fenced | VmPhase::Terminated => "Succeeded",
        };
        let stable_ip = rec.virtual_ip.to_string();
        MemberFacts {
            name: Some(rec.vm_id.clone()),
            namespace: Some(placement.namespace.clone()),
            uid: Some(rec.claim_uid.clone()),
            terminating: rec.phase == VmPhase::Terminated,
            service_account: None,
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
            ip: stable_ip.clone(),
            ips: vec![stable_ip],
            phase: Some(phase_str.to_owned()),
            node_name: Some(rec.node_name.clone()),
            spec_json: serde_json::json!({
                "runtimeClassName": RUNTIME_PROFILE_METAL_V2,
                "sharedMemoryDisabled": rec.shared_memory_disabled,
                "pagemapVerified": rec.pagemap_verified,
                "uid": rec.uid,
                "gid": rec.gid,
                "cgroupPath": rec.cgroup_path,
                "netnsName": rec.netns_name,
                "tenantVni": rec.tenant_vni,
                "migrationEpoch": rec.migration_epoch,
            }),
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
            node_name: rec.node_name,
            pod_name: rec.vm_id,
            pod_uid: rec.claim_uid,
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

    async fn pool_birth(
        &self,
        _placement: &Placement,
        _pool: &WantedPool,
        _observation: &RuntimeObservation,
    ) -> Result<(), String> {
        Err(
            "metal-v2 uses direct MAP_PRIVATE golden-snapshot forks rather than K8s warm pools"
                .into(),
        )
    }

    async fn confidential_hosts(&self, _placement: &Placement) -> Option<u32> {
        Some(0)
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
        _claim: &ClaimOpts,
        _authorized: Option<&[u8; 32]>,
    ) -> anyhow::Result<()> {
        self.require_org_allowed(&intent.identity.organization_id)?;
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
            });
        }

        let idx = self.pick_endpoint_index();
        let ep = &self.config.endpoints[idx];
        let claim_uid = Uuid::new_v4().to_string();
        let vcpus = u32::try_from((claim.cpu_millicores.max(1_000) + 999) / 1_000).unwrap_or(1);
        let memory_mib = u32::try_from(claim.memory_mib.max(512)).unwrap_or(512);
        let disk_gib = u32::try_from(claim.disk_gib.max(10)).unwrap_or(10);
        let launch_mode = match &self.config.default_golden_snapshot_id {
            Some(snapshot_id) => LaunchMode::GoldenSnapshotFork {
                snapshot_id: snapshot_id.clone(),
            },
            None => LaunchMode::ColdBoot,
        };
        let tenant_vni = derive_tenant_vni(&claim.org_id);
        let virtual_ip = self
            .vip_allocator
            .allocate(tenant_vni)
            .context("allocate stable tenant-scoped virtual IP")?;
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
            daemon_token: Uuid::new_v4().to_string(),
            egress_token: Uuid::new_v4().to_string(),
            image_digest: None,
            virtual_ip: Some(virtual_ip),
            tenant_vni: Some(tenant_vni),
            migration_epoch: Some(INITIAL_MIGRATION_EPOCH),
        };

        let url = format!("{}/v1/vms", ep.base_url.trim_end_matches('/'));
        let record: VmRecord = self
            .client
            .post(&url)
            .bearer_auth(&self.config.auth_token)
            .json(&req)
            .send()
            .await
            .with_context(|| format!("POST {url}"))?
            .error_for_status()
            .with_context(|| format!("POST {url} status"))?
            .json()
            .await
            .with_context(|| format!("decode {url}"))?;

        self.register_initial_overlay_route(&record, idx).await?;
        self.record_vm_endpoint(&record.vm_id, idx);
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

    fn check_rendering(&self, intent: &RenderingIntent) -> anyhow::Result<()> {
        self.require_org_allowed(&intent.identity.organization_id)?;
        if intent.isolation == Isolation::Confidential {
            bail!("confidential isolation is not supported on metal-v2 in Milestone 1");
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

    fn measured_init_data(&self, _intent: &RenderingIntent) -> anyhow::Result<Option<String>> {
        Ok(None)
    }

    async fn probe(
        &self,
        _placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<RuntimeProbe> {
        let vm_id = Self::vm_id_for_env(environment_id);
        self.probe_vm_id(&vm_id).await
    }

    async fn probe_known(
        &self,
        _placement: &Placement,
        environment_id: &str,
        known_member: &str,
    ) -> anyhow::Result<RuntimeProbe> {
        let vm_id = if known_member.trim().is_empty() {
            Self::vm_id_for_env(environment_id)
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
        for (idx, ep) in self.config.endpoints.iter().enumerate() {
            let url = format!("{}/v1/vms", ep.base_url.trim_end_matches('/'));
            let records: Vec<VmRecord> = self
                .client
                .get(&url)
                .bearer_auth(&self.config.auth_token)
                .send()
                .await
                .with_context(|| format!("GET {url}"))?
                .error_for_status()
                .with_context(|| format!("GET {url} status"))?
                .json()
                .await
                .with_context(|| format!("decode {url}"))?;
            for rec in records {
                self.record_vm_endpoint(&rec.vm_id, idx);
                members.push(Self::record_to_member(placement, &rec));
            }
        }
        Ok(members)
    }

    async fn members(
        &self,
        _placement: &Placement,
        environment_id: &str,
        _known_member: &str,
    ) -> anyhow::Result<Vec<Incarnation>> {
        let vm_id = Self::vm_id_for_env(environment_id);
        let Some((_, rec)) = self.find_vm(&vm_id).await? else {
            return Ok(Vec::new());
        };
        Ok(vec![Incarnation {
            name: rec.vm_id,
            uid: rec.claim_uid,
        }])
    }

    async fn scale_down(&self, claim: &ClaimRef) -> anyhow::Result<()> {
        let _ = self.post_vm_action(&claim.name, "stop").await?;
        Ok(())
    }

    async fn wait_scaled_down(
        &self,
        claim: &ClaimRef,
        _known_member: &str,
        _previous: &[Incarnation],
        _timeout: Duration,
    ) -> anyhow::Result<ScaledDownRuntime> {
        let (_, rec) = self
            .find_vm(&claim.name)
            .await?
            .ok_or_else(|| anyhow!("metal VM {} not found", claim.name))?;
        Ok(ScaledDownRuntime::from_verified_driver(
            rec.vm_id,
            rec.claim_uid,
        ))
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
        let _ = self.post_vm_action(&claim.name, "start").await?;
        Ok(())
    }

    async fn wait_ready(
        &self,
        _placement: &Placement,
        environment_id: &str,
        timeout: Duration,
    ) -> anyhow::Result<()> {
        let vm_id = Self::vm_id_for_env(environment_id);
        let _ = self.wait_vm_ready(&vm_id, timeout).await?;
        Ok(())
    }

    async fn placement_exists(&self, _placement: &Placement) -> anyhow::Result<bool> {
        Ok(!self.config.endpoints.is_empty())
    }

    async fn tear_down(
        &self,
        _placement: &Placement,
        teardown: &RuntimeTeardown<'_>,
    ) -> anyhow::Result<()> {
        let vm_id = if teardown.known_member.is_empty() {
            Self::vm_id_for_env(teardown.environment_id)
        } else {
            teardown.known_member.to_owned()
        };
        if let Some((idx, rec)) = self.find_vm(&vm_id).await? {
            let ep = &self.config.endpoints[idx];
            let url = format!("{}/v1/vms/{vm_id}", ep.base_url.trim_end_matches('/'));
            self.client
                .delete(&url)
                .bearer_auth(&self.config.auth_token)
                .send()
                .await
                .with_context(|| format!("DELETE {url}"))?
                .error_for_status()
                .with_context(|| format!("DELETE {url} status"))?;
            self.remove_overlay_route_for_vm(&rec).await;
        }
        self.forget_vm_endpoint(&vm_id);
        Ok(())
    }

    async fn current_member(
        &self,
        _placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<Option<Incarnation>> {
        let vm_id = Self::vm_id_for_env(environment_id);
        Ok(self.find_vm(&vm_id).await?.map(|(_, rec)| Incarnation {
            name: rec.vm_id,
            uid: rec.claim_uid,
        }))
    }

    async fn member_name(
        &self,
        _placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<String> {
        Ok(Self::vm_id_for_env(environment_id))
    }

    async fn member_named(
        &self,
        _placement: &Placement,
        member_name: &str,
    ) -> anyhow::Result<Option<Incarnation>> {
        Ok(self
            .find_vm(member_name)
            .await?
            .map(|(_, rec)| Incarnation {
                name: rec.vm_id,
                uid: rec.claim_uid,
            }))
    }

    async fn scale_down_current(
        &self,
        _placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<()> {
        let vm_id = Self::vm_id_for_env(environment_id);
        let _ = self.post_vm_action(&vm_id, "stop").await?;
        Ok(())
    }

    async fn scale_up_current(
        &self,
        _placement: &Placement,
        environment_id: &str,
        _support_image: &str,
    ) -> anyhow::Result<()> {
        let vm_id = Self::vm_id_for_env(environment_id);
        let _ = self.post_vm_action(&vm_id, "start").await?;
        Ok(())
    }

    async fn replace_member(
        &self,
        _placement: &Placement,
        _environment_id: &str,
        _member: &Incarnation,
        _support_image: &str,
    ) -> anyhow::Result<MemberReplacement> {
        bail!("replace_member is not implemented on metal-v2 in Milestone 1")
    }

    async fn wait_replacement(
        &self,
        _placement: &Placement,
        _previous: &Incarnation,
        _timeout: Duration,
    ) -> anyhow::Result<Incarnation> {
        bail!("wait_replacement is not implemented on metal-v2 in Milestone 1")
    }

    async fn terminal_member(
        &self,
        _placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<Option<Incarnation>> {
        let vm_id = Self::vm_id_for_env(environment_id);
        Ok(self.find_vm(&vm_id).await?.and_then(|(_, rec)| {
            (rec.phase == VmPhase::Terminated).then_some(Incarnation {
                name: rec.vm_id,
                uid: rec.claim_uid,
            })
        }))
    }

    async fn publish_measured_runtime(
        &self,
        _placement: &Placement,
        _environment_id: &str,
        _member_name: &str,
        _intent: &RenderingIntent,
        _authorized: &[u8; 32],
    ) -> anyhow::Result<String> {
        bail!("measured confidential runtimes are not supported on metal-v2 in Milestone 1")
    }

    async fn wait_measured_runtime(
        &self,
        _placement: &Placement,
        _member: &Incarnation,
        _measured: &str,
        _timeout: Duration,
    ) -> anyhow::Result<()> {
        bail!("measured confidential runtimes are not supported on metal-v2 in Milestone 1")
    }

    async fn refresh_bootstrap(
        &self,
        _claim: &ClaimRef,
        _intent: &RenderingIntent,
        _suspended: &ScaledDownRuntime,
        _authorized: Option<&[u8; 32]>,
    ) -> anyhow::Result<()> {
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
                uid: rec.claim_uid.clone(),
            },
        );
        Ok(RuntimeObservation {
            chain: VerifiedChain::new(obs, rec.claim_uid.clone(), Some(rec.claim_uid)),
            member,
            runtime,
            converged: running,
            bind_ready: running,
            pool: RUNTIME_PROFILE_METAL_V2.to_owned(),
            claim_name: rec.vm_id,
            claim_revision: String::new(),
            member_revision: String::new(),
        })
    }

    async fn observe_member(
        &self,
        placement: &Placement,
        member_name: &str,
    ) -> anyhow::Result<Option<MemberFacts>> {
        Ok(self
            .find_vm(member_name)
            .await?
            .map(|(_, rec)| Self::record_to_member_facts(placement, &rec)))
    }

    async fn current_member_facts(
        &self,
        placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<MemberFacts> {
        let vm_id = Self::vm_id_for_env(environment_id);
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
        bail!("Kubernetes PVC volumes are not used on metal-v2")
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
        _environment_id: &str,
        _generation: Option<u64>,
    ) -> anyhow::Result<()> {
        Ok(())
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
        _probe: &RuntimeProbe,
    ) -> anyhow::Result<Option<k8s_openapi::jiff::Timestamp>> {
        Ok(None)
    }
}

#[async_trait]
impl RuntimeAttestation for MetalDriver {
    async fn review_member_credential(
        &self,
        _headers: &axum::http::HeaderMap,
    ) -> Result<VerifiedPodIdentity, PodIdentityError> {
        Err(PodIdentityError::Unavailable)
    }

    async fn attested_member(
        &self,
        identity: &VerifiedPodIdentity,
    ) -> anyhow::Result<Option<MemberFacts>> {
        self.observe_member(&Placement::new(identity.namespace()), identity.pod_name())
            .await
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
        _token: &str,
        _namespace: &str,
    ) -> Result<VerifiedPodIdentity, PodIdentityError> {
        Err(PodIdentityError::Unavailable)
    }

    async fn attested_pod(
        &self,
        namespace: &str,
        name: &str,
    ) -> anyhow::Result<Option<MemberFacts>> {
        self.observe_member(&Placement::new(namespace), name).await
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

    fn rendered_warm_member_bridge(
        &self,
        _namespace: &str,
        _environment_id: &str,
        _isolation: Isolation,
        _sandbox_uid: &str,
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
            uid: Some(rec.claim_uid.clone()),
            terminating: rec.phase == VmPhase::Terminated,
            controllers: Vec::new(),
            labels: member.labels,
            template_containers: None,
            template_init_containers: None,
            json: serde_json::to_value(&rec)?,
        }))
    }

    async fn member_transport_zone(&self, _member: &MemberFacts) -> anyhow::Result<Option<String>> {
        Ok(None)
    }

    async fn direct_udp_endpoints(
        &self,
        _placement: &Placement,
        _environment_id: &str,
    ) -> Vec<String> {
        Vec::new()
    }
}

#[async_trait]
impl RuntimeResize for MetalDriver {
    async fn resize_state(
        &self,
        _placement: &Placement,
        _environment_id: &str,
    ) -> anyhow::Result<ResizeState> {
        bail!("in-place resize is not implemented on metal-v2 in Milestone 1")
    }

    async fn set_desired_size(
        &self,
        _placement: &Placement,
        _environment_id: &str,
        _cpu_millicores: i32,
        _memory_mb: i32,
        _disk_gb: i32,
    ) -> anyhow::Result<()> {
        bail!("set_desired_size is not implemented on metal-v2 in Milestone 1")
    }

    async fn resize_in_place(
        &self,
        _placement: &Placement,
        _environment_id: &str,
        _member_uid: &str,
        _cpu_millicores: i32,
        _memory_mb: i32,
        _timeout: Duration,
    ) -> anyhow::Result<ResizeState> {
        bail!("resize_in_place is not implemented on metal-v2 in Milestone 1")
    }

    async fn settle_failed_resize(
        &self,
        _placement: &Placement,
        _environment_id: &str,
        _member_uid: &str,
        _previous: (i32, i32),
        _requested: (i32, i32),
        _timeout: Duration,
    ) -> FailedLiveResize {
        FailedLiveResize::Unknown(
            "in-place resize is not implemented on metal-v2 in Milestone 1".into(),
        )
    }
}

#[async_trait]
impl RuntimeStorage for MetalDriver {
    async fn volume(
        &self,
        _placement: &Placement,
        _volume: &VolumeRef,
    ) -> anyhow::Result<VolumeIdentity> {
        bail!("Kubernetes PVC storage is not used on metal-v2")
    }

    async fn check_volume_growth(
        &self,
        _placement: &Placement,
        _volume: &VolumeRef,
        _disk_gb: i32,
    ) -> anyhow::Result<VolumeIdentity> {
        bail!("Kubernetes PVC growth is not used on metal-v2")
    }

    async fn grow_volume(
        &self,
        _placement: &Placement,
        _volume: &VolumeRef,
        _disk_gb: i32,
    ) -> anyhow::Result<()> {
        bail!("Kubernetes PVC growth is not used on metal-v2")
    }

    async fn wait_volume_growth(
        &self,
        _placement: &Placement,
        _volume: &VolumeRef,
        _disk_gb: i32,
        _timeout: Duration,
    ) -> anyhow::Result<VolumeGrowth> {
        bail!("Kubernetes PVC growth is not used on metal-v2")
    }

    async fn wait_volume_capacity(
        &self,
        _placement: &Placement,
        _volume: &VolumeRef,
        _disk_gb: i32,
        _timeout: Duration,
    ) -> anyhow::Result<()> {
        bail!("Kubernetes PVC growth is not used on metal-v2")
    }
}

#[async_trait]
impl RuntimeSnapshots for MetalDriver {
    async fn snapshot_volume_for(
        &self,
        _placement: &Placement,
        _kind: CaptureKind,
        _capture_id: &str,
        _source: &VolumeIdentity,
        _source_mode: VolumeMode,
        _snapshot_class: &str,
    ) -> anyhow::Result<SnapshotCreateOutcome> {
        bail!("CSI snapshots are not used on metal-v2 in Milestone 1")
    }

    async fn keep_cleared_volume_for(
        &self,
        _placement: &Placement,
        _kind: CaptureKind,
        _capture_id: &str,
        _snapshot_class: &str,
    ) -> anyhow::Result<()> {
        bail!("CSI snapshots are not used on metal-v2 in Milestone 1")
    }

    async fn keep_direct_volume_for(
        &self,
        _placement: &Placement,
        _kind: CaptureKind,
        _capture_id: &str,
        _source: &VolumeIdentity,
        _snapshot_class: &str,
    ) -> anyhow::Result<SnapshotCreateOutcome> {
        bail!("CSI snapshots are not used on metal-v2 in Milestone 1")
    }

    async fn wait_snapshot_for(
        &self,
        _placement: &Placement,
        _kind: CaptureKind,
        _capture_id: &str,
        _stage: CaptureStage,
        _timeout: Duration,
    ) -> anyhow::Result<String> {
        bail!("CSI snapshots are not used on metal-v2 in Milestone 1")
    }

    async fn raw_snapshot_mode_for(
        &self,
        _placement: &Placement,
        _kind: CaptureKind,
        _capture_id: &str,
    ) -> anyhow::Result<VolumeMode> {
        bail!("CSI snapshots are not used on metal-v2 in Milestone 1")
    }

    async fn start_clearing(
        &self,
        _placement: &Placement,
        _opts: &ClearingOpts<'_>,
    ) -> anyhow::Result<()> {
        bail!("CSI snapshots are not used on metal-v2 in Milestone 1")
    }

    async fn clearing_progress_for(
        &self,
        _placement: &Placement,
        _kind: CaptureKind,
        _capture_id: &str,
    ) -> anyhow::Result<ClearingProgress> {
        bail!("CSI snapshots are not used on metal-v2 in Milestone 1")
    }

    async fn stop_clearing_for(
        &self,
        _placement: &Placement,
        _kind: CaptureKind,
        _capture_id: &str,
        _timeout: Duration,
    ) -> anyhow::Result<()> {
        bail!("CSI snapshots are not used on metal-v2 in Milestone 1")
    }

    async fn delete_capture_for(
        &self,
        _placement: &Placement,
        _kind: CaptureKind,
        _capture_id: &str,
        _kept: KeptSnapshot,
        _timeout: Duration,
    ) -> anyhow::Result<()> {
        bail!("CSI snapshots are not used on metal-v2 in Milestone 1")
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
        let vm_id = Self::vm_id_for_env(environment_id);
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
        _placement: &Placement,
        environment_id: &str,
        timeout: Duration,
        _host_keys: &dyn HostKeyStore,
    ) -> anyhow::Result<String> {
        let vm_id = Self::vm_id_for_env(environment_id);
        let rec = self.wait_vm_ready(&vm_id, timeout).await?;
        Ok(rec.claim_uid)
    }

    async fn ssh_ready(
        &self,
        placement: &Placement,
        environment_id: &str,
        _host_keys: &dyn HostKeyStore,
    ) -> anyhow::Result<()> {
        let probe = self.probe(placement, environment_id).await?;
        anyhow::ensure!(probe.claim_ready, "metal VM {environment_id} is not ready");
        Ok(())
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
        _target: &ExecTarget<'_>,
        _command: &[String],
        _work_dir: &str,
        _env: &BTreeMap<String, String>,
    ) -> anyhow::Result<super::RuntimeExec> {
        bail!("start_exec via K8s pod exec is not used on metal-v2")
    }

    async fn workspace_logs(
        &self,
        _placement: &Placement,
        _member_name: &str,
        _tail_lines: i64,
    ) -> anyhow::Result<Vec<u8>> {
        Ok(Vec::new())
    }

    async fn ssh_stream(
        &self,
        _placement: &Placement,
        _environment_id: &str,
    ) -> anyhow::Result<RuntimeStream> {
        bail!("direct TCP ssh_stream via eBPF overlay arrives in Milestone 2 (#8109)")
    }

    async fn daemon_stream(
        &self,
        _placement: &Placement,
        _environment_id: &str,
    ) -> anyhow::Result<RuntimeStream> {
        bail!("direct TCP daemon_stream via eBPF overlay arrives in Milestone 2 (#8109)")
    }
}
