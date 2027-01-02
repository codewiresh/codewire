//! Non-breaking composite [`RuntimeDriver`] routing `metal-v2` workloads to
//! [`MetalDriver`] while keeping all standard Kubernetes workloads on
//! [`KubernetesDriver`](super::kubernetes::KubernetesDriver) (#8109).
//!
//! When `CW_METAL_WORKER_ENDPOINTS` is unset or blank, [`build_runtime_driver_from_env`]
//! returns the primary Kubernetes driver directly without any wrapper so
//! existing deployments remain strictly untouched.

use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use async_trait::async_trait;

use super::metal::{MetalDriver, MetalDriverConfig, is_metal_v2_token, metal_v2_bearer_token};
use super::{
    BoundPodHint, CaptureStage, ClaimCreated, ClaimReadiness, ClaimRef, ClearingOpts,
    ClearingProgress, DeferredDaemonServiceOp, DirectPodAttestationExpectation, ExecTarget,
    FailedLiveResize, Incarnation, Isolation, KeptSnapshot, MemberEvidence, MemberFacts,
    MemberReplacement, NamedNetworkPolicy, NetworkPolicyFacts, Placement, PoolPass, PostBindAccess,
    PreBindAccess, RenderingIntent, ResizeState, RuntimeAccess, RuntimeAttestation, RuntimeClaims,
    RuntimeDriver, RuntimeExec, RuntimeFacts, RuntimeLifecycle, RuntimeMember, RuntimeObservation,
    RuntimeObservations, RuntimePools, RuntimeProbe, RuntimeResize, RuntimeSnapshots,
    RuntimeStorage, RuntimeStream, RuntimeTeardown, ScaledDownRuntime, SnapshotCreateOutcome,
    VerifiedChain, VolumeGrowth, VolumeIdentity, VolumeMode, VolumeRef, WorkspaceVolume,
};
use crate::egress::reapply::PolicyReapply;
use crate::sandbox::host_keys::HostKeyStore;
use crate::sandbox::snapshots::CaptureKind;
use crate::sandbox::template::RUNTIME_PROFILE_METAL_V2;
use crate::sandbox::{ClaimOpts, claim_name};

/// Build the process [`RuntimeDriver`] from an optional Kubernetes driver and
/// `CW_METAL_*` environment variables.
///
/// Strictly dormant when `CW_METAL_WORKER_ENDPOINTS` is unset or blank: returns
/// `kubernetes` unchanged with zero overhead or wrapper.
pub fn build_runtime_driver_from_env(
    kubernetes: Option<Arc<dyn RuntimeDriver>>,
) -> anyhow::Result<Option<Arc<dyn RuntimeDriver>>> {
    build_runtime_driver_from_env_with_render_config(kubernetes, None)
}

/// Like [`build_runtime_driver_from_env`], also supplying the deployment's
/// shared confidential rendering configuration to [`MetalDriver`] so
/// confidential `metal-v2` sandboxes render identical measured `init_data.toml`
/// payloads to Kubernetes (#8399).
pub fn build_runtime_driver_from_env_with_render_config(
    kubernetes: Option<Arc<dyn RuntimeDriver>>,
    render_config: Option<super::kubernetes::rendering::KubernetesRenderConfig>,
) -> anyhow::Result<Option<Arc<dyn RuntimeDriver>>> {
    build_runtime_driver_from_env_with_kube(kubernetes, None, render_config)
}

/// Like [`build_runtime_driver_from_env_with_render_config`], also passing the
/// process's authenticated [`kube::Client`] so single-namespace `EndpointSlice`
/// fleet discovery reuses the existing Kubernetes client (#9048).
pub fn build_runtime_driver_from_env_with_kube(
    kubernetes: Option<Arc<dyn RuntimeDriver>>,
    kube_client: Option<kube::Client>,
    render_config: Option<super::kubernetes::rendering::KubernetesRenderConfig>,
) -> anyhow::Result<Option<Arc<dyn RuntimeDriver>>> {
    let metal_cfg = MetalDriverConfig::from_env()?.map(|mut cfg| {
        cfg.confidential_render = render_config;
        cfg
    });
    build_runtime_driver_with_kube(kubernetes, metal_cfg, kube_client)
}

/// Pure constructor pairing an optional Kubernetes driver with an optional
/// [`MetalDriverConfig`].
pub fn build_runtime_driver(
    kubernetes: Option<Arc<dyn RuntimeDriver>>,
    metal_config: Option<MetalDriverConfig>,
) -> anyhow::Result<Option<Arc<dyn RuntimeDriver>>> {
    build_runtime_driver_with_kube(kubernetes, metal_config, None)
}

/// Like [`build_runtime_driver`], forwarding an optional [`kube::Client`] to
/// [`MetalDriver`] for dynamic `EndpointSlice` fleet discovery (#9048).
pub fn build_runtime_driver_with_kube(
    kubernetes: Option<Arc<dyn RuntimeDriver>>,
    metal_config: Option<MetalDriverConfig>,
    kube_client: Option<kube::Client>,
) -> anyhow::Result<Option<Arc<dyn RuntimeDriver>>> {
    let Some(cfg) = metal_config else {
        return Ok(kubernetes);
    };
    let node_names: Vec<String> = cfg
        .endpoints
        .iter()
        .map(|ep| ep.node_name.clone())
        .collect();
    let discovery_service = cfg
        .discovery
        .as_ref()
        .map(|d| format!("{}/{}", d.namespace, d.service_name));
    let org_gate_empty = cfg.org_gate.is_empty();
    let metal = MetalDriver::shared_with_kube(cfg, kube_client)?;
    tracing::info!(
        endpoint_count = node_names.len(),
        ?node_names,
        ?discovery_service,
        org_gate_empty,
        "metal-v2 RuntimeDriver enabled alongside primary runtime"
    );
    Ok(Some(match kubernetes {
        Some(primary) => RoutingRuntimeDriver::shared(primary, metal),
        None => metal,
    }))
}

/// Composite [`RuntimeDriver`] that routes `metal-v2` placements, intents, and
/// tracked `metal-v2` environments to `metal`, and everything else to `primary`.
pub struct RoutingRuntimeDriver {
    primary: Arc<dyn RuntimeDriver>,
    metal: Arc<dyn RuntimeDriver>,
    /// Tracks environment IDs and member/claim names explicitly routed to
    /// `metal-v2` so subsequent lifecycle/access calls that carry the cluster's
    /// default sandbox namespace still reach `metal`.
    metal_keys: Mutex<HashSet<String>>,
}

impl RoutingRuntimeDriver {
    pub fn new(primary: Arc<dyn RuntimeDriver>, metal: Arc<dyn RuntimeDriver>) -> Self {
        Self {
            primary,
            metal,
            metal_keys: Mutex::new(HashSet::new()),
        }
    }

    pub fn shared(
        primary: Arc<dyn RuntimeDriver>,
        metal: Arc<dyn RuntimeDriver>,
    ) -> Arc<dyn RuntimeDriver> {
        Arc::new(Self::new(primary, metal))
    }

    fn is_metal_placement(placement: &Placement) -> bool {
        placement.namespace == RUNTIME_PROFILE_METAL_V2
    }

    fn is_metal_intent(placement: &Placement, intent: &RenderingIntent) -> bool {
        intent.runtime_profile == RUNTIME_PROFILE_METAL_V2 || Self::is_metal_placement(placement)
    }

    fn record_metal_env(&self, environment_id: &str, claim_override: Option<&str>) {
        let mut keys = self
            .metal_keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        keys.insert(environment_id.to_owned());
        keys.insert(claim_name(environment_id));
        if let Some(name) = claim_override {
            keys.insert(name.to_owned());
        }
    }

    fn forget_metal_env(&self, environment_id: &str) {
        let mut keys = self
            .metal_keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        keys.remove(environment_id);
        keys.remove(&claim_name(environment_id));
    }

    fn has_metal_key(&self, key: &str) -> bool {
        self.metal_keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(key)
    }

    fn driver_for_placement(&self, placement: &Placement) -> &dyn RuntimeDriver {
        if Self::is_metal_placement(placement) {
            self.metal.as_ref()
        } else {
            self.primary.as_ref()
        }
    }

    fn driver_for_env(&self, placement: &Placement, environment_id: &str) -> &dyn RuntimeDriver {
        if Self::is_metal_placement(placement) || self.has_metal_key(environment_id) {
            self.metal.as_ref()
        } else {
            self.primary.as_ref()
        }
    }

    fn driver_for_member(&self, placement: &Placement, member_name: &str) -> &dyn RuntimeDriver {
        if Self::is_metal_placement(placement) || self.has_metal_key(member_name) {
            self.metal.as_ref()
        } else {
            self.primary.as_ref()
        }
    }

    fn driver_for_claim(&self, claim: &ClaimRef) -> &dyn RuntimeDriver {
        self.driver_for_env(&claim.placement, &claim.environment_id)
    }

    /// Appends Kubernetes-attested `cw-metal-vmm-holder` Pod IPs for
    /// `member.node_name` to `member.ips` so guest VM outbound streams
    /// originating from a separate per-node holder Pod pass `peer_is_pod`
    /// while remaining strictly fail-closed on node, namespace, SA, label,
    /// phase, and termination state (#8109).
    async fn append_attested_metal_holder_ips(
        &self,
        member: &mut MemberFacts,
        live: bool,
    ) -> anyhow::Result<()> {
        let Some(node_name) = member
            .node_name
            .as_deref()
            .map(str::trim)
            .filter(|n| !n.is_empty())
        else {
            return Ok(());
        };
        let holder_ips = self
            .primary
            .attested_metal_vmm_holder_ips(None, node_name, live)
            .await?;
        for ip in holder_ips {
            let ip_str = ip.to_string();
            if !member.ips.contains(&ip_str) {
                member.ips.push(ip_str);
            }
        }
        Ok(())
    }
}

#[async_trait]
impl RuntimePools for RoutingRuntimeDriver {
    async fn drain_legacy_pools(&self, placement: &Placement) -> anyhow::Result<PoolPass> {
        self.driver_for_placement(placement)
            .drain_legacy_pools(placement)
            .await
    }

    async fn confidential_hosts(&self, placement: &Placement) -> Option<u32> {
        self.driver_for_placement(placement)
            .confidential_hosts(placement)
            .await
    }
}

#[async_trait]
impl RuntimeClaims for RoutingRuntimeDriver {
    async fn ensure_placement(&self, placement: &Placement) -> anyhow::Result<()> {
        self.driver_for_placement(placement)
            .ensure_placement(placement)
            .await
    }

    async fn prepare_cold_claim(
        &self,
        placement: &Placement,
        intent: &RenderingIntent,
        claim: &ClaimOpts,
        authorized: Option<&[u8; 32]>,
    ) -> anyhow::Result<()> {
        if Self::is_metal_intent(placement, intent) {
            self.metal
                .prepare_cold_claim(placement, intent, claim, authorized)
                .await?;
            self.record_metal_env(
                &intent.identity.environment_id,
                claim.claim_name_override.as_deref(),
            );
            Ok(())
        } else {
            self.primary
                .prepare_cold_claim(placement, intent, claim, authorized)
                .await
        }
    }

    async fn claim(&self, placement: &Placement, claim: &ClaimOpts) -> anyhow::Result<ClaimRef> {
        if Self::is_metal_placement(placement) || self.has_metal_key(&claim.environment_id) {
            let created = self.metal.claim(placement, claim).await?;
            self.record_metal_env(&claim.environment_id, claim.claim_name_override.as_deref());
            Ok(created)
        } else {
            self.primary.claim(placement, claim).await
        }
    }

    async fn claim_with_details(
        &self,
        placement: &Placement,
        claim: &ClaimOpts,
    ) -> anyhow::Result<ClaimCreated> {
        if Self::is_metal_placement(placement) || self.has_metal_key(&claim.environment_id) {
            let created = self.metal.claim_with_details(placement, claim).await?;
            self.record_metal_env(&claim.environment_id, claim.claim_name_override.as_deref());
            Ok(created)
        } else {
            self.primary.claim_with_details(placement, claim).await
        }
    }
}

#[async_trait]
impl RuntimeLifecycle for RoutingRuntimeDriver {
    fn check_rendering(&self, intent: &RenderingIntent) -> anyhow::Result<()> {
        if intent.runtime_profile == RUNTIME_PROFILE_METAL_V2 {
            self.metal.check_rendering(intent)
        } else {
            self.primary.check_rendering(intent)
        }
    }

    fn check_runtime_profile(&self, intent: &RenderingIntent) -> Result<(), String> {
        if intent.runtime_profile == RUNTIME_PROFILE_METAL_V2 {
            self.metal.check_runtime_profile(intent)
        } else {
            self.primary.check_runtime_profile(intent)
        }
    }

    fn has_metal_driver(&self) -> bool {
        self.metal.has_metal_driver()
    }

    fn metal_v2_allowed_for_org(&self, organization_id: &str) -> bool {
        self.metal.metal_v2_allowed_for_org(organization_id)
    }

    fn metal_r2_uffd_enabled(&self) -> bool {
        self.metal.metal_r2_uffd_enabled()
    }

    async fn upload_metal_snapshot_to_r2(
        &self,
        req: super::metal::UploadSnapshotR2Params,
    ) -> anyhow::Result<super::metal::UploadSnapshotR2Response> {
        self.metal.upload_metal_snapshot_to_r2(req).await
    }

    async fn ensure_metal_volume(
        &self,
        node_name: Option<&str>,
        req: codewire_metal_types::volumes::EnsureVolumeRequest,
    ) -> anyhow::Result<(String, codewire_metal_types::volumes::WorkerVolumeInfo)> {
        self.metal.ensure_metal_volume(node_name, req).await
    }

    async fn delete_metal_volume(&self, node_name: &str, volume_id: &str) -> anyhow::Result<()> {
        self.metal.delete_metal_volume(node_name, volume_id).await
    }

    async fn uffd_lazy_wake_metal_vm(
        &self,
        req: super::metal::UffdLazyWakeRequest,
    ) -> anyhow::Result<super::metal::UffdLazyWakeReceipt> {
        self.metal.uffd_lazy_wake_metal_vm(req).await
    }

    async fn hibernate_metal_vm_to_r2(
        &self,
        req: super::metal::MetalUffdHibernateRequest,
    ) -> anyhow::Result<super::metal::MetalUffdHibernateOutcome> {
        self.metal.hibernate_metal_vm_to_r2(req).await
    }

    async fn wake_metal_vm_from_r2_uffd(
        &self,
        req: super::metal::MetalUffdWakeRequest,
    ) -> anyhow::Result<super::metal::MetalUffdWakeOutcome> {
        self.metal.wake_metal_vm_from_r2_uffd(req).await
    }

    async fn live_migrate_metal_vm(
        &self,
        vm_id: &str,
        target_node: &str,
    ) -> anyhow::Result<super::metal::LiveMigrationReceipt> {
        self.metal.live_migrate_metal_vm(vm_id, target_node).await
    }

    fn has_metal_node(&self, node_name: &str) -> bool {
        self.metal.has_metal_node(node_name)
    }

    async fn list_metal_node_vms(
        &self,
        node_name: &str,
    ) -> anyhow::Result<Vec<codewire_metal_types::types::VmRecord>> {
        self.metal.list_metal_node_vms(node_name).await
    }

    async fn list_metal_capacities(
        &self,
    ) -> anyhow::Result<Vec<codewire_metal_types::types::NodeCapacity>> {
        self.metal.list_metal_capacities().await
    }

    async fn cordon_metal_node(
        &self,
        node_name: &str,
    ) -> anyhow::Result<codewire_metal_types::types::NodeCordonResponse> {
        self.metal.cordon_metal_node(node_name).await
    }

    async fn uncordon_metal_node(
        &self,
        node_name: &str,
    ) -> anyhow::Result<codewire_metal_types::types::NodeCordonResponse> {
        self.metal.uncordon_metal_node(node_name).await
    }

    async fn drain_metal_node(
        &self,
        node_name: &str,
        max_concurrency: usize,
    ) -> anyhow::Result<super::metal::MetalNodeDrainReport> {
        self.metal
            .drain_metal_node(node_name, max_concurrency)
            .await
    }

    async fn list_metal_telemetry(&self) -> anyhow::Result<Vec<super::metal::VmTelemetrySnapshot>> {
        self.metal.list_metal_telemetry().await
    }

    async fn fetch_metal_vm_telemetry(
        &self,
        environment_id: &str,
    ) -> anyhow::Result<super::metal::VmTelemetrySnapshot> {
        self.metal.fetch_metal_vm_telemetry(environment_id).await
    }

    async fn throttle_metal_vm(
        &self,
        environment_id: &str,
        req: super::metal::ThrottleVmRequest,
    ) -> anyhow::Result<super::metal::ThrottleVmResponse> {
        self.metal.throttle_metal_vm(environment_id, req).await
    }

    async fn quarantine_metal_vm(
        &self,
        environment_id: &str,
        req: super::metal::QuarantineVmRequest,
    ) -> anyhow::Result<super::metal::QuarantineVmResponse> {
        self.metal.quarantine_metal_vm(environment_id, req).await
    }

    async fn unquarantine_metal_vm(
        &self,
        environment_id: &str,
        req: super::metal::UnquarantineVmRequest,
    ) -> anyhow::Result<super::metal::QuarantineVmResponse> {
        self.metal.unquarantine_metal_vm(environment_id, req).await
    }

    async fn evaluate_and_contain_metal_vm(
        &self,
        environment_id: &str,
        scorer: &super::metal::AntiAbuseScorer,
        input: &super::metal::AbuseScoreInput,
    ) -> anyhow::Result<super::metal::AbuseVerdict> {
        self.metal
            .evaluate_and_contain_metal_vm(environment_id, scorer, input)
            .await
    }

    async fn direct_suspend_vm(
        &self,
        placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<super::DirectVmSleepOutcome> {
        self.driver_for_env(placement, environment_id)
            .direct_suspend_vm(placement, environment_id)
            .await
    }

    async fn direct_resume_vm(
        &self,
        placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<super::DirectVmSleepOutcome> {
        self.driver_for_env(placement, environment_id)
            .direct_resume_vm(placement, environment_id)
            .await
    }

    fn measured_init_data(&self, intent: &RenderingIntent) -> anyhow::Result<Option<String>> {
        if intent.runtime_profile == RUNTIME_PROFILE_METAL_V2 {
            self.metal.measured_init_data(intent)
        } else {
            self.primary.measured_init_data(intent)
        }
    }

    async fn probe(
        &self,
        placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<RuntimeProbe> {
        self.driver_for_env(placement, environment_id)
            .probe(placement, environment_id)
            .await
    }

    async fn probe_known(
        &self,
        placement: &Placement,
        environment_id: &str,
        known_member: &str,
    ) -> anyhow::Result<RuntimeProbe> {
        self.driver_for_env(placement, environment_id)
            .probe_known(placement, environment_id, known_member)
            .await
    }

    async fn probe_claim(
        &self,
        placement: &Placement,
        environment_id: &str,
        claim_name: &str,
    ) -> anyhow::Result<RuntimeProbe> {
        self.driver_for_env(placement, environment_id)
            .probe_claim(placement, environment_id, claim_name)
            .await
    }

    async fn list_members(&self, placement: &Placement) -> anyhow::Result<Vec<RuntimeMember>> {
        self.driver_for_placement(placement)
            .list_members(placement)
            .await
    }

    async fn members(
        &self,
        placement: &Placement,
        environment_id: &str,
        known_member: &str,
    ) -> anyhow::Result<Vec<Incarnation>> {
        self.driver_for_env(placement, environment_id)
            .members(placement, environment_id, known_member)
            .await
    }

    async fn scale_down(&self, claim: &ClaimRef) -> anyhow::Result<()> {
        self.driver_for_claim(claim).scale_down(claim).await
    }

    async fn wait_scaled_down(
        &self,
        claim: &ClaimRef,
        known_member: &str,
        previous: &[Incarnation],
        timeout: Duration,
    ) -> anyhow::Result<ScaledDownRuntime> {
        self.driver_for_claim(claim)
            .wait_scaled_down(claim, known_member, previous, timeout)
            .await
    }

    async fn reconcile_identity(&self, claim: &ClaimRef) -> anyhow::Result<()> {
        self.driver_for_claim(claim).reconcile_identity(claim).await
    }

    async fn scale_up(
        &self,
        claim: &ClaimRef,
        suspended: &ScaledDownRuntime,
        support_image: &str,
    ) -> anyhow::Result<()> {
        self.driver_for_claim(claim)
            .scale_up(claim, suspended, support_image)
            .await
    }

    async fn wait_ready(
        &self,
        placement: &Placement,
        environment_id: &str,
        timeout: Duration,
    ) -> anyhow::Result<()> {
        self.driver_for_env(placement, environment_id)
            .wait_ready(placement, environment_id, timeout)
            .await
    }

    async fn wait_claim_ready(
        &self,
        placement: &Placement,
        environment_id: &str,
        claim_name: &str,
        timeout: Duration,
    ) -> anyhow::Result<()> {
        self.driver_for_env(placement, environment_id)
            .wait_claim_ready(placement, environment_id, claim_name, timeout)
            .await
    }

    async fn delete_incarnation(
        &self,
        placement: &Placement,
        claim_name: &str,
        known_member: &str,
        recorded_pvc_name: Option<&str>,
        timeout: Duration,
    ) -> anyhow::Result<()> {
        self.driver_for_member(placement, claim_name)
            .delete_incarnation(
                placement,
                claim_name,
                known_member,
                recorded_pvc_name,
                timeout,
            )
            .await
    }

    async fn placement_exists(&self, placement: &Placement) -> anyhow::Result<bool> {
        self.driver_for_placement(placement)
            .placement_exists(placement)
            .await
    }

    async fn tear_down(
        &self,
        placement: &Placement,
        teardown: &RuntimeTeardown<'_>,
    ) -> anyhow::Result<()> {
        let is_metal =
            Self::is_metal_placement(placement) || self.has_metal_key(teardown.environment_id);
        let result = if is_metal {
            self.metal.tear_down(placement, teardown).await
        } else {
            self.primary.tear_down(placement, teardown).await
        };
        if is_metal && result.is_ok() {
            self.forget_metal_env(teardown.environment_id);
        }
        result
    }

    async fn current_member(
        &self,
        placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<Option<Incarnation>> {
        self.driver_for_env(placement, environment_id)
            .current_member(placement, environment_id)
            .await
    }

    async fn member_name(
        &self,
        placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<String> {
        self.driver_for_env(placement, environment_id)
            .member_name(placement, environment_id)
            .await
    }

    async fn member_named(
        &self,
        placement: &Placement,
        member_name: &str,
    ) -> anyhow::Result<Option<Incarnation>> {
        self.driver_for_member(placement, member_name)
            .member_named(placement, member_name)
            .await
    }

    async fn scale_down_current(
        &self,
        placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<()> {
        self.driver_for_env(placement, environment_id)
            .scale_down_current(placement, environment_id)
            .await
    }

    async fn scale_up_current(
        &self,
        placement: &Placement,
        environment_id: &str,
        support_image: &str,
    ) -> anyhow::Result<()> {
        self.driver_for_env(placement, environment_id)
            .scale_up_current(placement, environment_id, support_image)
            .await
    }

    async fn replace_member(
        &self,
        placement: &Placement,
        environment_id: &str,
        member: &Incarnation,
        support_image: &str,
    ) -> anyhow::Result<MemberReplacement> {
        self.driver_for_env(placement, environment_id)
            .replace_member(placement, environment_id, member, support_image)
            .await
    }

    async fn wait_replacement(
        &self,
        placement: &Placement,
        previous: &Incarnation,
        timeout: Duration,
    ) -> anyhow::Result<Incarnation> {
        self.driver_for_member(placement, &previous.name)
            .wait_replacement(placement, previous, timeout)
            .await
    }

    async fn terminal_member(
        &self,
        placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<Option<Incarnation>> {
        self.driver_for_env(placement, environment_id)
            .terminal_member(placement, environment_id)
            .await
    }

    async fn publish_measured_runtime(
        &self,
        placement: &Placement,
        environment_id: &str,
        member_name: &str,
        intent: &RenderingIntent,
        authorized: &[u8; 32],
    ) -> anyhow::Result<String> {
        if Self::is_metal_intent(placement, intent) {
            self.metal
                .publish_measured_runtime(
                    placement,
                    environment_id,
                    member_name,
                    intent,
                    authorized,
                )
                .await
        } else {
            self.primary
                .publish_measured_runtime(
                    placement,
                    environment_id,
                    member_name,
                    intent,
                    authorized,
                )
                .await
        }
    }

    async fn wait_measured_runtime(
        &self,
        placement: &Placement,
        member: &Incarnation,
        measured: &str,
        timeout: Duration,
    ) -> anyhow::Result<()> {
        self.driver_for_member(placement, &member.name)
            .wait_measured_runtime(placement, member, measured, timeout)
            .await
    }

    async fn refresh_bootstrap(
        &self,
        claim: &ClaimRef,
        intent: &RenderingIntent,
        suspended: &ScaledDownRuntime,
        authorized: Option<&[u8; 32]>,
    ) -> anyhow::Result<()> {
        if Self::is_metal_intent(&claim.placement, intent)
            || self.has_metal_key(&claim.environment_id)
        {
            self.metal
                .refresh_bootstrap(claim, intent, suspended, authorized)
                .await
        } else {
            self.primary
                .refresh_bootstrap(claim, intent, suspended, authorized)
                .await
        }
    }
}

#[async_trait]
impl RuntimeObservations for RoutingRuntimeDriver {
    async fn observe(&self, claim: &ClaimRef) -> anyhow::Result<RuntimeObservation> {
        self.driver_for_claim(claim).observe(claim).await
    }

    async fn observe_known(
        &self,
        claim: &ClaimRef,
        runtime_name: &str,
    ) -> anyhow::Result<RuntimeObservation> {
        self.driver_for_claim(claim)
            .observe_known(claim, runtime_name)
            .await
    }

    async fn observe_member(
        &self,
        placement: &Placement,
        member_name: &str,
    ) -> anyhow::Result<Option<MemberFacts>> {
        self.driver_for_member(placement, member_name)
            .observe_member(placement, member_name)
            .await
    }

    fn cached_member(&self, placement: &Placement, member_name: &str) -> Option<MemberFacts> {
        self.driver_for_member(placement, member_name)
            .cached_member(placement, member_name)
    }

    fn hint_environment_node(
        &self,
        placement: &Placement,
        environment_id: &str,
        member_name: &str,
        node_name: &str,
    ) {
        self.driver_for_env(placement, environment_id)
            .hint_environment_node(placement, environment_id, member_name, node_name);
    }

    async fn current_member_facts(
        &self,
        placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<MemberFacts> {
        self.driver_for_env(placement, environment_id)
            .current_member_facts(placement, environment_id)
            .await
    }

    async fn workspace_volume(
        &self,
        placement: &Placement,
        volume: &VolumeRef,
    ) -> anyhow::Result<WorkspaceVolume> {
        self.driver_for_member(placement, &volume.claim_name)
            .workspace_volume(placement, volume)
            .await
    }

    async fn wait_member_change(
        &self,
        placement: &Placement,
        observation: &RuntimeObservation,
        poll: Duration,
        fallback: Duration,
    ) {
        self.driver_for_placement(placement)
            .wait_member_change(placement, observation, poll, fallback)
            .await
    }

    async fn wait_claim_change(
        &self,
        placement: &Placement,
        observation: &RuntimeObservation,
        fallback: Duration,
    ) {
        self.driver_for_placement(placement)
            .wait_claim_change(placement, observation, fallback)
            .await
    }

    async fn observe_after_adoption(
        &self,
        claim: &ClaimRef,
        resource_version: Option<&str>,
        fallback: Duration,
    ) -> anyhow::Result<Option<RuntimeObservation>> {
        self.driver_for_claim(claim)
            .observe_after_adoption(claim, resource_version, fallback)
            .await
    }

    async fn wait_runtime_identity(
        &self,
        claim: &ClaimRef,
        chain: &VerifiedChain,
        timeout: Duration,
    ) -> anyhow::Result<()> {
        self.driver_for_claim(claim)
            .wait_runtime_identity(claim, chain, timeout)
            .await
    }

    async fn repin_daemon_image(
        &self,
        placement: &Placement,
        environment_id: &str,
        support_image: &str,
    ) -> anyhow::Result<()> {
        self.driver_for_env(placement, environment_id)
            .repin_daemon_image(placement, environment_id, support_image)
            .await
    }

    async fn mark_vm_state_existing(
        &self,
        placement: &Placement,
        runtime: &RuntimeFacts,
    ) -> anyhow::Result<()> {
        let is_metal = Self::is_metal_placement(placement)
            || runtime
                .name
                .as_deref()
                .is_some_and(|name| self.has_metal_key(name));
        if is_metal {
            self.metal.mark_vm_state_existing(placement, runtime).await
        } else {
            self.primary
                .mark_vm_state_existing(placement, runtime)
                .await
        }
    }

    async fn set_vm_restore_generation(
        &self,
        placement: &Placement,
        environment_id: &str,
        generation: Option<u64>,
    ) -> anyhow::Result<()> {
        self.driver_for_env(placement, environment_id)
            .set_vm_restore_generation(placement, environment_id, generation)
            .await
    }

    async fn set_claim_vm_restore_generation(
        &self,
        placement: &Placement,
        claim_name: &str,
        generation: Option<u64>,
    ) -> anyhow::Result<()> {
        self.driver_for_member(placement, claim_name)
            .set_claim_vm_restore_generation(placement, claim_name, generation)
            .await
    }

    async fn delete_refused_member(
        &self,
        placement: &Placement,
        member: &Incarnation,
    ) -> anyhow::Result<()> {
        self.driver_for_member(placement, &member.name)
            .delete_refused_member(placement, member)
            .await
    }

    async fn volume_created_at(
        &self,
        placement: &Placement,
        probe: &RuntimeProbe,
    ) -> anyhow::Result<Option<k8s_openapi::jiff::Timestamp>> {
        self.driver_for_placement(placement)
            .volume_created_at(placement, probe)
            .await
    }
}

#[async_trait]
impl RuntimeAttestation for RoutingRuntimeDriver {
    async fn review_member_credential(
        &self,
        headers: &axum::http::HeaderMap,
    ) -> Result<
        codewire_server_core::pod_identity::VerifiedPodIdentity,
        codewire_server_core::pod_identity::PodIdentityError,
    > {
        if metal_v2_bearer_token(headers).is_some() {
            self.metal.review_member_credential(headers).await
        } else {
            self.primary.review_member_credential(headers).await
        }
    }

    async fn review_member_credential_live(
        &self,
        headers: &axum::http::HeaderMap,
    ) -> Result<
        codewire_server_core::pod_identity::VerifiedPodIdentity,
        codewire_server_core::pod_identity::PodIdentityError,
    > {
        if metal_v2_bearer_token(headers).is_some() {
            self.metal.review_member_credential_live(headers).await
        } else {
            self.primary.review_member_credential_live(headers).await
        }
    }

    async fn review_sandbox_api_proxy_credential(
        &self,
        headers: &axum::http::HeaderMap,
    ) -> Result<
        codewire_server_core::pod_identity::VerifiedPodIdentity,
        codewire_server_core::pod_identity::PodIdentityError,
    > {
        if metal_v2_bearer_token(headers).is_some() {
            self.metal
                .review_sandbox_api_proxy_credential(headers)
                .await
        } else {
            self.primary
                .review_sandbox_api_proxy_credential(headers)
                .await
        }
    }

    async fn attested_member(
        &self,
        identity: &codewire_server_core::pod_identity::VerifiedPodIdentity,
    ) -> anyhow::Result<Option<MemberFacts>> {
        if identity.namespace() == RUNTIME_PROFILE_METAL_V2
            || self.has_metal_key(identity.pod_name())
        {
            let mut facts = self.metal.attested_member(identity).await?;
            if let Some(member) = facts.as_mut() {
                self.append_attested_metal_holder_ips(member, false).await?;
            }
            Ok(facts)
        } else {
            self.primary.attested_member(identity).await
        }
    }

    async fn attested_member_live(
        &self,
        identity: &codewire_server_core::pod_identity::VerifiedPodIdentity,
    ) -> anyhow::Result<Option<MemberFacts>> {
        if identity.namespace() == RUNTIME_PROFILE_METAL_V2
            || self.has_metal_key(identity.pod_name())
        {
            let mut facts = self.metal.attested_member_live(identity).await?;
            if let Some(member) = facts.as_mut() {
                self.append_attested_metal_holder_ips(member, true).await?;
            }
            Ok(facts)
        } else {
            self.primary.attested_member_live(identity).await
        }
    }

    async fn review_egress_node(
        &self,
        headers: &axum::http::HeaderMap,
        namespace: &str,
    ) -> Result<
        codewire_server_core::pod_identity::VerifiedPodIdentity,
        codewire_server_core::pod_identity::PodIdentityError,
    > {
        self.primary.review_egress_node(headers, namespace).await
    }

    async fn review_credential_service(
        &self,
        headers: &axum::http::HeaderMap,
        namespace: &str,
    ) -> Result<
        codewire_server_core::pod_identity::VerifiedPodIdentity,
        codewire_server_core::pod_identity::PodIdentityError,
    > {
        self.primary
            .review_credential_service(headers, namespace)
            .await
    }

    async fn review_coordinator(
        &self,
        headers: &axum::http::HeaderMap,
        namespace: &str,
    ) -> Result<
        codewire_server_core::pod_identity::VerifiedPodIdentity,
        codewire_server_core::pod_identity::PodIdentityError,
    > {
        self.primary.review_coordinator(headers, namespace).await
    }

    async fn review_egress_guest(
        &self,
        token: &str,
        namespace: &str,
    ) -> Result<
        codewire_server_core::pod_identity::VerifiedPodIdentity,
        codewire_server_core::pod_identity::PodIdentityError,
    > {
        if is_metal_v2_token(token.trim()) {
            self.metal.review_egress_guest(token, namespace).await
        } else {
            self.primary.review_egress_guest(token, namespace).await
        }
    }

    async fn review_metal_worker_image_pull(
        &self,
        token: &str,
        server_namespace: &str,
    ) -> Result<
        codewire_server_core::pod_identity::VerifiedPodIdentity,
        codewire_server_core::pod_identity::PodIdentityError,
    > {
        self.primary
            .review_metal_worker_image_pull(token, server_namespace)
            .await
    }

    async fn attested_pod(
        &self,
        namespace: &str,
        name: &str,
    ) -> anyhow::Result<Option<MemberFacts>> {
        if namespace == RUNTIME_PROFILE_METAL_V2 || self.has_metal_key(name) {
            let mut facts = self
                .metal
                .attested_pod(RUNTIME_PROFILE_METAL_V2, name)
                .await?;
            if let Some(member) = facts.as_mut() {
                self.append_attested_metal_holder_ips(member, false).await?;
            }
            return Ok(facts);
        }
        if let Some(facts) = self.primary.attested_pod(namespace, name).await? {
            return Ok(Some(facts));
        }
        // Multi-replica egress RPCs (`ReportEnforcement`, `WatchAssignment`)
        // name a `metal-v2` VM using the default sandbox namespace on a replica
        // whose in-memory `metal_keys` map did not create it. Fall back to
        // `MetalDriver` only after the primary runtime reports not found.
        let mut facts = self
            .metal
            .attested_pod(RUNTIME_PROFILE_METAL_V2, name)
            .await?;
        if let Some(member) = facts.as_mut() {
            self.append_attested_metal_holder_ips(member, false).await?;
        }
        Ok(facts)
    }

    async fn attested_pod_live(
        &self,
        namespace: &str,
        name: &str,
    ) -> anyhow::Result<Option<MemberFacts>> {
        if namespace == RUNTIME_PROFILE_METAL_V2 || self.has_metal_key(name) {
            let mut facts = self
                .metal
                .attested_pod_live(RUNTIME_PROFILE_METAL_V2, name)
                .await?;
            if let Some(member) = facts.as_mut() {
                self.append_attested_metal_holder_ips(member, true).await?;
            }
            return Ok(facts);
        }
        if let Some(facts) = self.primary.attested_pod_live(namespace, name).await? {
            return Ok(Some(facts));
        }
        let mut facts = self
            .metal
            .attested_pod_live(RUNTIME_PROFILE_METAL_V2, name)
            .await?;
        if let Some(member) = facts.as_mut() {
            self.append_attested_metal_holder_ips(member, true).await?;
        }
        Ok(facts)
    }

    async fn attested_metal_vmm_holder_ips(
        &self,
        server_namespace: Option<&str>,
        node_name: &str,
        live: bool,
    ) -> anyhow::Result<Vec<std::net::IpAddr>> {
        self.primary
            .attested_metal_vmm_holder_ips(server_namespace, node_name, live)
            .await
    }

    fn invalidate_pod_attestation(&self, pod_uid: &str) {
        self.primary.invalidate_pod_attestation(pod_uid);
        self.metal.invalidate_pod_attestation(pod_uid);
    }

    fn invalidate_pod_name_attestation(&self, namespace: &str, pod_name: &str) {
        self.primary
            .invalidate_pod_name_attestation(namespace, pod_name);
        self.metal
            .invalidate_pod_name_attestation(namespace, pod_name);
    }

    fn observe_patched_direct_pod_attestation(
        &self,
        expected: &DirectPodAttestationExpectation<'_>,
        facts: &MemberFacts,
    ) {
        self.primary
            .observe_patched_direct_pod_attestation(expected, facts);
    }

    fn invalidate_environment_attestation(&self, namespace: Option<&str>, environment_id: &str) {
        self.primary
            .invalidate_environment_attestation(namespace, environment_id);
        self.metal
            .invalidate_environment_attestation(namespace, environment_id);
    }

    async fn workspace_network_policies(
        &self,
        namespace: &str,
    ) -> anyhow::Result<Vec<NamedNetworkPolicy>> {
        if namespace == RUNTIME_PROFILE_METAL_V2 {
            self.metal.workspace_network_policies(namespace).await
        } else {
            self.primary.workspace_network_policies(namespace).await
        }
    }

    fn rendered_template_network_policy(
        &self,
        isolation: Isolation,
        template_ref_hash: &str,
    ) -> anyhow::Result<Option<NetworkPolicyFacts>> {
        self.primary
            .rendered_template_network_policy(isolation, template_ref_hash)
    }

    fn rendered_direct_warm_pool_network_policy(
        &self,
        isolation: Isolation,
    ) -> anyhow::Result<Option<NetworkPolicyFacts>> {
        self.primary
            .rendered_direct_warm_pool_network_policy(isolation)
    }

    fn rendered_direct_warm_claimed_network_policy(
        &self,
        isolation: Isolation,
        runtime_class: Option<&str>,
    ) -> anyhow::Result<Option<NetworkPolicyFacts>> {
        self.primary
            .rendered_direct_warm_claimed_network_policy(isolation, runtime_class)
    }

    fn rendered_workspace_network_policy(
        &self,
        namespace: &str,
        environment_id: &str,
        isolation: Isolation,
        runtime_class: Option<&str>,
    ) -> anyhow::Result<Option<NetworkPolicyFacts>> {
        if namespace == RUNTIME_PROFILE_METAL_V2
            || runtime_class == Some(RUNTIME_PROFILE_METAL_V2)
            || self.has_metal_key(environment_id)
        {
            self.metal.rendered_workspace_network_policy(
                namespace,
                environment_id,
                isolation,
                runtime_class,
            )
        } else {
            self.primary.rendered_workspace_network_policy(
                namespace,
                environment_id,
                isolation,
                runtime_class,
            )
        }
    }

    async fn attested_runtime(
        &self,
        placement: &Placement,
        name: &str,
    ) -> anyhow::Result<Option<RuntimeFacts>> {
        self.driver_for_member(placement, name)
            .attested_runtime(placement, name)
            .await
    }

    async fn member_transport_zone(&self, member: &MemberFacts) -> anyhow::Result<Option<String>> {
        let is_metal = member.namespace.as_deref() == Some(RUNTIME_PROFILE_METAL_V2)
            || member
                .name
                .as_deref()
                .is_some_and(|name| self.has_metal_key(name));
        if is_metal {
            if let Some(zone) = self.metal.member_transport_zone(member).await? {
                return Ok(Some(zone));
            }
            // Fall back to the cluster Node label (`node.codewire.sh/transport-zone`,
            // cached per node name in `KubernetesDriver`) when a metal worker has
            // not yet published `CW_METAL_TRANSPORT_ZONE` during rolling upgrade.
            return self.primary.member_transport_zone(member).await;
        }
        self.primary.member_transport_zone(member).await
    }

    async fn direct_udp_endpoints(
        &self,
        placement: &Placement,
        environment_id: &str,
    ) -> Vec<String> {
        self.driver_for_env(placement, environment_id)
            .direct_udp_endpoints(placement, environment_id)
            .await
    }

    fn direct_udp_endpoint_deferred(&self, placement: &Placement, environment_id: &str) -> bool {
        self.driver_for_env(placement, environment_id)
            .direct_udp_endpoint_deferred(placement, environment_id)
    }
}

#[async_trait]
impl RuntimeResize for RoutingRuntimeDriver {
    async fn resize_state(
        &self,
        placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<ResizeState> {
        self.driver_for_env(placement, environment_id)
            .resize_state(placement, environment_id)
            .await
    }

    async fn set_desired_size(
        &self,
        placement: &Placement,
        environment_id: &str,
        cpu_millicores: i32,
        memory_mb: i32,
        disk_gb: i32,
    ) -> anyhow::Result<()> {
        self.driver_for_env(placement, environment_id)
            .set_desired_size(
                placement,
                environment_id,
                cpu_millicores,
                memory_mb,
                disk_gb,
            )
            .await
    }

    async fn resize_in_place(
        &self,
        placement: &Placement,
        environment_id: &str,
        member_uid: &str,
        cpu_millicores: i32,
        memory_mb: i32,
        timeout: Duration,
    ) -> anyhow::Result<ResizeState> {
        self.driver_for_env(placement, environment_id)
            .resize_in_place(
                placement,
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
        placement: &Placement,
        environment_id: &str,
        member_uid: &str,
        previous: (i32, i32),
        requested: (i32, i32),
        timeout: Duration,
    ) -> FailedLiveResize {
        self.driver_for_env(placement, environment_id)
            .settle_failed_resize(
                placement,
                environment_id,
                member_uid,
                previous,
                requested,
                timeout,
            )
            .await
    }
}

#[async_trait]
impl RuntimeStorage for RoutingRuntimeDriver {
    async fn volume(
        &self,
        placement: &Placement,
        volume: &VolumeRef,
    ) -> anyhow::Result<VolumeIdentity> {
        self.driver_for_member(placement, &volume.claim_name)
            .volume(placement, volume)
            .await
    }

    async fn check_volume_growth(
        &self,
        placement: &Placement,
        volume: &VolumeRef,
        disk_gb: i32,
    ) -> anyhow::Result<VolumeIdentity> {
        self.driver_for_member(placement, &volume.claim_name)
            .check_volume_growth(placement, volume, disk_gb)
            .await
    }

    async fn grow_volume(
        &self,
        placement: &Placement,
        volume: &VolumeRef,
        disk_gb: i32,
    ) -> anyhow::Result<()> {
        self.driver_for_member(placement, &volume.claim_name)
            .grow_volume(placement, volume, disk_gb)
            .await
    }

    async fn wait_volume_growth(
        &self,
        placement: &Placement,
        volume: &VolumeRef,
        disk_gb: i32,
        timeout: Duration,
    ) -> anyhow::Result<VolumeGrowth> {
        self.driver_for_member(placement, &volume.claim_name)
            .wait_volume_growth(placement, volume, disk_gb, timeout)
            .await
    }

    async fn wait_volume_capacity(
        &self,
        placement: &Placement,
        volume: &VolumeRef,
        disk_gb: i32,
        timeout: Duration,
    ) -> anyhow::Result<()> {
        self.driver_for_member(placement, &volume.claim_name)
            .wait_volume_capacity(placement, volume, disk_gb, timeout)
            .await
    }
}

#[async_trait]
impl RuntimeSnapshots for RoutingRuntimeDriver {
    async fn snapshot_volume_for(
        &self,
        placement: &Placement,
        kind: CaptureKind,
        capture_id: &str,
        source: &VolumeIdentity,
        source_mode: VolumeMode,
        snapshot_class: &str,
    ) -> anyhow::Result<SnapshotCreateOutcome> {
        self.driver_for_placement(placement)
            .snapshot_volume_for(
                placement,
                kind,
                capture_id,
                source,
                source_mode,
                snapshot_class,
            )
            .await
    }

    async fn keep_cleared_volume_for(
        &self,
        placement: &Placement,
        kind: CaptureKind,
        capture_id: &str,
        snapshot_class: &str,
    ) -> anyhow::Result<()> {
        self.driver_for_placement(placement)
            .keep_cleared_volume_for(placement, kind, capture_id, snapshot_class)
            .await
    }

    async fn keep_direct_volume_for(
        &self,
        placement: &Placement,
        kind: CaptureKind,
        capture_id: &str,
        source: &VolumeIdentity,
        snapshot_class: &str,
    ) -> anyhow::Result<SnapshotCreateOutcome> {
        self.driver_for_placement(placement)
            .keep_direct_volume_for(placement, kind, capture_id, source, snapshot_class)
            .await
    }

    async fn wait_snapshot_for(
        &self,
        placement: &Placement,
        kind: CaptureKind,
        capture_id: &str,
        stage: CaptureStage,
        timeout: Duration,
    ) -> anyhow::Result<String> {
        self.driver_for_placement(placement)
            .wait_snapshot_for(placement, kind, capture_id, stage, timeout)
            .await
    }

    async fn raw_snapshot_mode_for(
        &self,
        placement: &Placement,
        kind: CaptureKind,
        capture_id: &str,
    ) -> anyhow::Result<VolumeMode> {
        self.driver_for_placement(placement)
            .raw_snapshot_mode_for(placement, kind, capture_id)
            .await
    }

    async fn start_clearing(
        &self,
        placement: &Placement,
        opts: &ClearingOpts<'_>,
    ) -> anyhow::Result<()> {
        self.driver_for_placement(placement)
            .start_clearing(placement, opts)
            .await
    }

    async fn clearing_progress_for(
        &self,
        placement: &Placement,
        kind: CaptureKind,
        capture_id: &str,
    ) -> anyhow::Result<ClearingProgress> {
        self.driver_for_placement(placement)
            .clearing_progress_for(placement, kind, capture_id)
            .await
    }

    async fn stop_clearing_for(
        &self,
        placement: &Placement,
        kind: CaptureKind,
        capture_id: &str,
        timeout: Duration,
    ) -> anyhow::Result<()> {
        self.driver_for_placement(placement)
            .stop_clearing_for(placement, kind, capture_id, timeout)
            .await
    }

    async fn delete_capture_for(
        &self,
        placement: &Placement,
        kind: CaptureKind,
        capture_id: &str,
        kept: KeptSnapshot,
        timeout: Duration,
    ) -> anyhow::Result<()> {
        self.driver_for_placement(placement)
            .delete_capture_for(placement, kind, capture_id, kept, timeout)
            .await
    }

    async fn capture_storage_node(
        &self,
        placement: &Placement,
        kind: CaptureKind,
        capture_id: &str,
    ) -> anyhow::Result<Option<String>> {
        self.driver_for_placement(placement)
            .capture_storage_node(placement, kind, capture_id)
            .await
    }

    async fn upload_capture_disk_to_r2(
        &self,
        placement: &Placement,
        kind: CaptureKind,
        capture_id: &str,
        req: &codewire_metal_types::types::UploadCaptureDiskR2Request,
    ) -> anyhow::Result<Option<codewire_metal_types::types::UploadCaptureDiskR2Response>> {
        self.driver_for_placement(placement)
            .upload_capture_disk_to_r2(placement, kind, capture_id, req)
            .await
    }

    async fn can_serve_local_capture_restore(
        &self,
        placement: &Placement,
        kind: CaptureKind,
        capture_id: &str,
        org_id: &str,
        cpu_millicores: i64,
        memory_mib: i64,
        disk_gib: i64,
        nested_kvm: bool,
        dedicated_cpu: bool,
    ) -> anyhow::Result<bool> {
        self.driver_for_placement(placement)
            .can_serve_local_capture_restore(
                placement,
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
impl RuntimeAccess for RoutingRuntimeDriver {
    async fn member_evidence(
        &self,
        placement: &Placement,
        member_name: &str,
    ) -> Option<MemberEvidence> {
        self.driver_for_member(placement, member_name)
            .member_evidence(placement, member_name)
            .await
    }

    async fn member_address(
        &self,
        placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<String> {
        self.driver_for_env(placement, environment_id)
            .member_address(placement, environment_id)
            .await
    }

    async fn claim_member_address(
        &self,
        placement: &Placement,
        claim_name: &str,
    ) -> anyhow::Result<String> {
        self.driver_for_member(placement, claim_name)
            .claim_member_address(placement, claim_name)
            .await
    }

    async fn ensure_access(
        &self,
        placement: &Placement,
        intent: &RenderingIntent,
    ) -> anyhow::Result<()> {
        if Self::is_metal_intent(placement, intent) {
            self.metal.ensure_access(placement, intent).await
        } else {
            self.primary.ensure_access(placement, intent).await
        }
    }

    async fn ensure_direct_access(
        &self,
        placement: &Placement,
        intent: &RenderingIntent,
    ) -> anyhow::Result<()> {
        if Self::is_metal_intent(placement, intent) {
            self.metal.ensure_direct_access(placement, intent).await
        } else {
            self.primary.ensure_direct_access(placement, intent).await
        }
    }

    async fn ensure_access_for_create(
        &self,
        placement: &Placement,
        intent: &RenderingIntent,
    ) -> anyhow::Result<()> {
        if Self::is_metal_intent(placement, intent) {
            self.metal.ensure_access_for_create(placement, intent).await
        } else {
            self.primary
                .ensure_access_for_create(placement, intent)
                .await
        }
    }

    async fn ensure_pre_bind_access_for_create(
        &self,
        placement: &Placement,
        intent: &RenderingIntent,
    ) -> anyhow::Result<PreBindAccess> {
        if Self::is_metal_intent(placement, intent) {
            self.metal
                .ensure_pre_bind_access_for_create(placement, intent)
                .await
        } else {
            self.primary
                .ensure_pre_bind_access_for_create(placement, intent)
                .await
        }
    }

    async fn ensure_daemon_service_for_create(
        &self,
        placement: &Placement,
        intent: &RenderingIntent,
    ) -> anyhow::Result<PostBindAccess> {
        if Self::is_metal_intent(placement, intent) {
            self.metal
                .ensure_daemon_service_for_create(placement, intent)
                .await
        } else {
            self.primary
                .ensure_daemon_service_for_create(placement, intent)
                .await
        }
    }

    async fn apply_deferred_daemon_service(
        &self,
        placement: &Placement,
        intent: &RenderingIntent,
        op: DeferredDaemonServiceOp,
    ) -> anyhow::Result<()> {
        if Self::is_metal_intent(placement, intent) {
            self.metal
                .apply_deferred_daemon_service(placement, intent, op)
                .await
        } else {
            self.primary
                .apply_deferred_daemon_service(placement, intent, op)
                .await
        }
    }

    async fn apply_deferred_direct_udp_service(
        &self,
        placement: &Placement,
        intent: &RenderingIntent,
        op: DeferredDaemonServiceOp,
    ) -> anyhow::Result<()> {
        if Self::is_metal_intent(placement, intent) {
            self.metal
                .apply_deferred_direct_udp_service(placement, intent, op)
                .await
        } else {
            self.primary
                .apply_deferred_direct_udp_service(placement, intent, op)
                .await
        }
    }

    async fn delete_access(
        &self,
        placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<()> {
        self.driver_for_env(placement, environment_id)
            .delete_access(placement, environment_id)
            .await
    }

    async fn reapply_broker_policy(
        &self,
        placement: &Placement,
        intent: &RenderingIntent,
    ) -> anyhow::Result<PolicyReapply> {
        if Self::is_metal_intent(placement, intent) {
            self.metal.reapply_broker_policy(placement, intent).await
        } else {
            self.primary.reapply_broker_policy(placement, intent).await
        }
    }

    async fn wait_access_ready(
        &self,
        placement: &Placement,
        environment_id: &str,
        timeout: Duration,
        host_keys: &dyn HostKeyStore,
    ) -> anyhow::Result<()> {
        self.driver_for_env(placement, environment_id)
            .wait_access_ready(placement, environment_id, timeout, host_keys)
            .await
    }

    async fn prove_access(
        &self,
        placement: &Placement,
        environment_id: &str,
        timeout: Duration,
        host_keys: &dyn HostKeyStore,
    ) -> anyhow::Result<String> {
        self.driver_for_env(placement, environment_id)
            .prove_access(placement, environment_id, timeout, host_keys)
            .await
    }

    async fn prove_access_fast(
        &self,
        placement: &Placement,
        environment_id: &str,
        timeout: Duration,
        host_keys: &dyn HostKeyStore,
        host_key_notifications: Option<Arc<crate::workspace_binding::HostKeyNotifications>>,
        bound_pod_hint: Option<tokio::sync::watch::Receiver<Option<BoundPodHint>>>,
    ) -> anyhow::Result<String> {
        self.driver_for_env(placement, environment_id)
            .prove_access_fast(
                placement,
                environment_id,
                timeout,
                host_keys,
                host_key_notifications,
                bound_pod_hint,
            )
            .await
    }

    async fn ssh_ready(
        &self,
        placement: &Placement,
        environment_id: &str,
        host_keys: &dyn HostKeyStore,
    ) -> anyhow::Result<()> {
        self.driver_for_env(placement, environment_id)
            .ssh_ready(placement, environment_id, host_keys)
            .await
    }

    async fn claim_readiness(
        &self,
        placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<ClaimReadiness> {
        self.driver_for_env(placement, environment_id)
            .claim_readiness(placement, environment_id)
            .await
    }

    async fn start_exec(
        &self,
        placement: &Placement,
        target: &ExecTarget<'_>,
        command: &[String],
        work_dir: &str,
        env: &BTreeMap<String, String>,
    ) -> anyhow::Result<RuntimeExec> {
        self.driver_for_member(placement, target.member_name)
            .start_exec(placement, target, command, work_dir, env)
            .await
    }

    async fn workspace_logs(
        &self,
        placement: &Placement,
        member_name: &str,
        tail_lines: i64,
    ) -> anyhow::Result<Vec<u8>> {
        self.driver_for_member(placement, member_name)
            .workspace_logs(placement, member_name, tail_lines)
            .await
    }

    async fn runtime_log_since(
        &self,
        placement: &Placement,
        member_name: &str,
        since: Duration,
        limit_bytes: i64,
    ) -> anyhow::Result<Vec<u8>> {
        self.driver_for_member(placement, member_name)
            .runtime_log_since(placement, member_name, since, limit_bytes)
            .await
    }

    async fn stage_ram_blob_upload_grant(
        &self,
        placement: &Placement,
        member_name: &str,
        grant_json: &[u8],
    ) -> anyhow::Result<()> {
        self.driver_for_member(placement, member_name)
            .stage_ram_blob_upload_grant(placement, member_name, grant_json)
            .await
    }

    async fn stage_live_migration_receive(
        &self,
        placement: &Placement,
        member_name: &str,
        payload_json: &[u8],
    ) -> anyhow::Result<()> {
        self.driver_for_member(placement, member_name)
            .stage_live_migration_receive(placement, member_name, payload_json)
            .await
    }

    async fn stage_live_migration_send(
        &self,
        placement: &Placement,
        member_name: &str,
        payload_json: &[u8],
    ) -> anyhow::Result<()> {
        self.driver_for_member(placement, member_name)
            .stage_live_migration_send(placement, member_name, payload_json)
            .await
    }

    async fn ssh_stream(
        &self,
        placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<RuntimeStream> {
        self.driver_for_env(placement, environment_id)
            .ssh_stream(placement, environment_id)
            .await
    }

    async fn daemon_stream(
        &self,
        placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<RuntimeStream> {
        self.driver_for_env(placement, environment_id)
            .daemon_stream(placement, environment_id)
            .await
    }

    async fn exec_daemon_stream(
        &self,
        placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<RuntimeStream> {
        self.driver_for_env(placement, environment_id)
            .exec_daemon_stream(placement, environment_id)
            .await
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::Duration;

    use codewire_metal_worker::cgroup::InMemoryCgroupManager;
    use codewire_metal_worker::manager::{MetalVmManager, WorkerConfig};
    use codewire_metal_worker::netns::InMemoryNetnsManager;
    use codewire_metal_worker::server::{ServerState, build_router};
    use codewire_metal_worker::uid_pool::DEFAULT_UID_BASE;
    use codewire_metal_worker::vmm::InProcessVmmBackend;
    use tokio::net::TcpListener;

    use super::*;
    use crate::runtime::fake::FakeRuntimeDriver;
    use crate::runtime::metal::{
        CW_METAL_AUTH_TOKEN_ENV, CW_METAL_DEFAULT_GOLDEN_SNAPSHOT_ID_ENV,
        CW_METAL_REQUEST_TIMEOUT_SECS_ENV, CW_METAL_V2_ALLOWED_ORGS_ENV,
        CW_METAL_WORKER_ENDPOINTS_ENV, MetalWorkerEndpoint,
    };
    use crate::runtime::{RenderingIdentity, WorkspaceShape};
    use crate::sandbox::template::{
        METAL_V2_ALLOWED_ORG_IDS_ENV, RUNTIME_PROFILE_STANDARD, StandardStorageLayout,
    };

    fn lookup_from(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        move |key| map.get(key).cloned()
    }

    async fn spawn_test_metal_worker(auth_token: &str) -> (tempfile::TempDir, String) {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg = WorkerConfig {
            node_name: "metal-v2-route-0".into(),
            state_root: dir.path().to_path_buf(),
            kernel_path: PathBuf::from("/opt/codewire/vmlinux"),
            snapshot_root: dir.path().join("snapshots"),
            total_vcpus: 16,
            total_memory_mib: 16_384,
            max_vms: 64,
            uid_base: DEFAULT_UID_BASE,
        };
        let manager = Arc::new(
            MetalVmManager::new_with_epoch_verifier(
                cfg,
                Arc::new(InMemoryCgroupManager::default()),
                Arc::new(InMemoryNetnsManager::default()),
                Arc::new(InProcessVmmBackend::new()),
                None,
            )
            .expect("manager"),
        );
        let app = build_router(ServerState {
            manager,
            auth_token: Arc::new(auth_token.to_owned()),
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (dir, format!("http://{addr}"))
    }

    fn sample_intent(env_id: &str, org_id: &str, profile: &str) -> RenderingIntent {
        RenderingIntent {
            image: "ghcr.io/example/workspace:latest".into(),
            template_base: "workspace".into(),
            isolation: Isolation::Standard,
            dedicated_cpu: false,
            systemd_workspace: false,
            runtime_profile: profile.into(),
            standard_storage_layout: StandardStorageLayout::Filesystem,
            systemd_opted_in: false,
            prewarm_browser: false,
            shape: WorkspaceShape {
                cpu_millicores: 2_000,
                memory_mib: 2_048,
                disk_gib: 20,
            },
            identity: RenderingIdentity {
                environment_id: env_id.into(),
                organization_id: org_id.into(),
                operation_generation: 1,
                projection_selection_sha256: None,
                earlier_projection_selection_sha256: Vec::new(),
                managed_credential_clients: Default::default(),
                source_snapshot_id: None,
                source_capture_kind: None,
                vm_restore_generation: None,
                confidential_storage_manifest_uri: String::new(),
            },
        }
    }

    #[test]
    fn metal_driver_config_is_strictly_dormant_when_endpoints_unset_or_blank() {
        assert!(
            MetalDriverConfig::from_env_lookup(lookup_from(&[]))
                .expect("unset")
                .is_none()
        );
        assert!(
            MetalDriverConfig::from_env_lookup(lookup_from(&[(
                CW_METAL_WORKER_ENDPOINTS_ENV,
                "   "
            )]))
            .expect("blank")
            .is_none()
        );
    }

    #[test]
    fn metal_driver_config_fails_closed_on_missing_token_or_malformed_org_gate() {
        let missing_token = MetalDriverConfig::from_env_lookup(lookup_from(&[(
            CW_METAL_WORKER_ENDPOINTS_ENV,
            "node-0=http://127.0.0.1:9443",
        )]));
        assert!(missing_token.is_err());

        for invalid_orgs in ["org-1, *", "*=invalid", "org-*"] {
            let malformed_org = MetalDriverConfig::from_env_lookup(lookup_from(&[
                (
                    CW_METAL_WORKER_ENDPOINTS_ENV,
                    "node-0=https://10.0.0.1:9443",
                ),
                (CW_METAL_AUTH_TOKEN_ENV, "tok-secret"),
                (CW_METAL_V2_ALLOWED_ORGS_ENV, invalid_orgs),
            ]));
            assert!(
                malformed_org.is_err(),
                "expected {invalid_orgs:?} to fail closed"
            );
        }

        let wildcard_cfg = MetalDriverConfig::from_env_lookup(lookup_from(&[
            (
                CW_METAL_WORKER_ENDPOINTS_ENV,
                "node-0=https://10.0.0.1:9443",
            ),
            (CW_METAL_AUTH_TOKEN_ENV, "tok-secret"),
            (CW_METAL_V2_ALLOWED_ORGS_ENV, "*"),
        ]))
        .expect("parse wildcard")
        .expect("configured");
        assert!(wildcard_cfg.org_gate.is_allow_all());
        assert!(!wildcard_cfg.org_gate.is_empty());
        assert!(wildcard_cfg.org_gate.is_allowed("org-any"));
        assert!(!wildcard_cfg.org_gate.is_allowed(""));

        let dup_node = MetalDriverConfig::from_env_lookup(lookup_from(&[
            (
                CW_METAL_WORKER_ENDPOINTS_ENV,
                "node-0=http://127.0.0.1:9443,node-0=http://127.0.0.2:9443",
            ),
            (CW_METAL_AUTH_TOKEN_ENV, "tok-secret"),
        ]));
        assert!(dup_node.is_err());
    }

    #[test]
    fn metal_driver_config_parses_endpoints_orgs_and_optional_settings() {
        let cfg = MetalDriverConfig::from_env_lookup(lookup_from(&[
            (
                CW_METAL_WORKER_ENDPOINTS_ENV,
                "metal-0=https://10.0.0.1:9443/, https://10.0.0.2:9443",
            ),
            (CW_METAL_AUTH_TOKEN_ENV, "tok-1"),
            (CW_METAL_V2_ALLOWED_ORGS_ENV, "org-a, org-b"),
            (CW_METAL_DEFAULT_GOLDEN_SNAPSHOT_ID_ENV, "snap-gold"),
            (CW_METAL_REQUEST_TIMEOUT_SECS_ENV, "15"),
        ]))
        .expect("parse")
        .expect("configured");

        assert_eq!(
            cfg.endpoints,
            vec![
                MetalWorkerEndpoint {
                    node_name: "metal-0".into(),
                    base_url: "https://10.0.0.1:9443".into(),
                },
                MetalWorkerEndpoint {
                    node_name: "10.0.0.2".into(),
                    base_url: "https://10.0.0.2:9443".into(),
                },
            ]
        );
        assert!(cfg.org_gate.is_allowed("org-a"));
        assert!(cfg.org_gate.is_allowed("org-b"));
        assert!(!cfg.org_gate.is_allowed("org-c"));
        assert_eq!(cfg.default_golden_snapshot_id.as_deref(), Some("snap-gold"));
        assert_eq!(cfg.request_timeout, Duration::from_secs(15));

        // Legacy env name fallback remains supported when CW_METAL_V2_ALLOWED_ORGS is unset.
        let fallback_cfg = MetalDriverConfig::from_env_lookup(lookup_from(&[
            (CW_METAL_WORKER_ENDPOINTS_ENV, "https://10.0.0.3:9443"),
            (CW_METAL_AUTH_TOKEN_ENV, "tok-2"),
            (METAL_V2_ALLOWED_ORG_IDS_ENV, "org-legacy"),
        ]))
        .expect("parse fallback")
        .expect("configured");
        assert!(fallback_cfg.org_gate.is_allowed("org-legacy"));
    }

    #[test]
    fn build_runtime_driver_returns_primary_unwrapped_when_dormant() {
        let primary = Arc::new(FakeRuntimeDriver::default());
        let primary_dyn: Arc<dyn RuntimeDriver> = primary.clone();
        let built = build_runtime_driver(Some(primary_dyn.clone()), None)
            .expect("build")
            .expect("some");
        assert!(Arc::ptr_eq(&primary_dyn, &built));
        assert!(build_runtime_driver(None, None).expect("none").is_none());
    }

    #[tokio::test]
    async fn routing_driver_isolates_standard_k8s_and_routes_metal_v2_with_org_gate() {
        let (_dir, base_url) = spawn_test_metal_worker("route-tok").await;
        let primary = Arc::new(FakeRuntimeDriver::default());
        let metal_cfg = MetalDriverConfig {
            endpoints: vec![MetalWorkerEndpoint {
                node_name: "metal-v2-route-0".into(),
                base_url,
            }],
            discovery: None,
            auth_token: "route-tok".into(),
            default_golden_snapshot_id: None,
            org_gate: crate::sandbox::template::MetalV2OrgGate::parse("org-metal")
                .expect("org gate"),
            request_timeout: Duration::from_secs(5),
            tls: None,
            epoch_authority: None,
            default_igvm_path: None,
            r2_gateway_url: None,
            confidential_render: None,
        };
        let driver = build_runtime_driver(Some(primary.clone()), Some(metal_cfg))
            .expect("build")
            .expect("some");

        // 1. Standard placement stays strictly on the primary Kubernetes driver.
        let std_placement = Placement::new("dev-sandboxes");
        let std_members = driver
            .list_members(&std_placement)
            .await
            .expect("standard list_members");
        assert!(std_members.is_empty());

        // 2. Non-opted-in org on metal-v2 intent is rejected by MetalDriver's org gate.
        let denied_intent = sample_intent("env-denied", "org-standard", RUNTIME_PROFILE_METAL_V2);
        let denied_claim = ClaimOpts {
            environment_id: "env-denied".into(),
            org_id: "org-standard".into(),
            operation_generation: 1,
            cpu_millicores: 2_000,
            memory_mib: 2_048,
            disk_gib: 20,
            ..Default::default()
        };
        assert!(
            driver
                .prepare_cold_claim(&std_placement, &denied_intent, &denied_claim, None)
                .await
                .is_err()
        );

        // 3. Opted-in org with metal-v2 intent routes to MetalDriver even when
        //    carrying the default sandbox namespace, and subsequent probe/tear_down
        //    calls follow the tracked environment to MetalDriver.
        let metal_intent = sample_intent("env-m1", "org-metal", RUNTIME_PROFILE_METAL_V2);
        let metal_claim = ClaimOpts {
            environment_id: "env-m1".into(),
            org_id: "org-metal".into(),
            operation_generation: 1,
            cpu_millicores: 2_000,
            memory_mib: 2_048,
            disk_gib: 20,
            ..Default::default()
        };
        driver
            .prepare_cold_claim(&std_placement, &metal_intent, &metal_claim, None)
            .await
            .expect("prepare metal-v2 cold claim");
        let created = driver
            .claim_with_details(&std_placement, &metal_claim)
            .await
            .expect("claim metal-v2");
        assert!(created.freshly_created);

        let probe = driver
            .probe(&std_placement, "env-m1")
            .await
            .expect("probe metal-v2");
        assert_eq!(probe.launch_type, RUNTIME_PROFILE_METAL_V2);

        // Standard check_runtime_profile still routes to primary.
        let std_intent = sample_intent("env-std", "org-standard", RUNTIME_PROFILE_STANDARD);
        assert!(driver.check_runtime_profile(&std_intent).is_ok());
        assert!(driver.check_runtime_profile(&metal_intent).is_ok());

        driver
            .tear_down(
                &std_placement,
                &RuntimeTeardown {
                    environment_id: "env-m1",
                    known_member: "",
                    per_environment_template: None,
                    prove_confidential_storage_absent: false,
                    recorded_volume_uid: None,
                    timeout: Duration::from_secs(5),
                },
            )
            .await
            .expect("tear_down metal-v2");
    }

    #[tokio::test]
    async fn metal_placement_routes_across_fresh_driver_instances_and_supports_cold_boot() {
        let (_dir, base_url) = spawn_test_metal_worker("tok-restart").await;
        let make_driver = || {
            let primary = Arc::new(FakeRuntimeDriver::default());
            let metal_cfg = MetalDriverConfig {
                endpoints: vec![MetalWorkerEndpoint {
                    node_name: "metal-node-b".into(),
                    base_url: base_url.clone(),
                }],
                discovery: None,
                auth_token: "tok-restart".into(),
                default_golden_snapshot_id: None, // ColdBoot mode
                org_gate: crate::sandbox::template::MetalV2OrgGate::parse("org-metal")
                    .expect("gate"),
                request_timeout: Duration::from_secs(5),
                tls: None,
                epoch_authority: None,
                default_igvm_path: None,
                r2_gateway_url: None,
                confidential_render: None,
            };
            build_runtime_driver(Some(primary), Some(metal_cfg))
                .expect("build routing driver")
                .expect("some driver")
        };

        let metal_placement = Placement::new(RUNTIME_PROFILE_METAL_V2);
        let creator = make_driver();
        assert!(creator.has_metal_driver());
        assert!(creator.metal_v2_allowed_for_org("org-metal"));
        assert!(!creator.metal_v2_allowed_for_org("org-other"));

        let intent = sample_intent("env-cold-1", "org-metal", RUNTIME_PROFILE_METAL_V2);
        let claim_opts = ClaimOpts {
            environment_id: "env-cold-1".into(),
            org_id: "org-metal".into(),
            operation_generation: 1,
            cpu_millicores: 4_000,
            memory_mib: 4_096,
            disk_gib: 30,
            ..Default::default()
        };
        creator
            .prepare_cold_claim(&metal_placement, &intent, &claim_opts, None)
            .await
            .expect("prepare ColdBoot claim");
        let created = creator
            .claim_with_details(&metal_placement, &claim_opts)
            .await
            .expect("create ColdBoot VM");
        assert!(created.freshly_created);

        // Simulate a restarted process or separate replica with empty in-memory
        // metal_keys: Placement::new("metal-v2") still routes every lifecycle
        // call straight to MetalDriver.
        let restarted = make_driver();
        restarted
            .wait_ready(&metal_placement, "env-cold-1", Duration::from_secs(5))
            .await
            .expect("wait_ready on restarted driver");
        let probe = restarted
            .probe_known(&metal_placement, "env-cold-1", &created.claim.name)
            .await
            .expect("probe_known on restarted driver");
        assert!(probe.claim_ready);
        assert_eq!(probe.launch_type, RUNTIME_PROFILE_METAL_V2);
        assert_eq!(
            restarted
                .claim_readiness(&metal_placement, "env-cold-1")
                .await
                .expect("claim_readiness"),
            ClaimReadiness::Ready
        );
        let addr = restarted
            .member_address(&metal_placement, "env-cold-1")
            .await
            .expect("member_address");
        assert!(!addr.is_empty());

        restarted
            .tear_down(
                &metal_placement,
                &RuntimeTeardown {
                    environment_id: "env-cold-1",
                    known_member: &created.claim.name,
                    per_environment_template: None,
                    prove_confidential_storage_absent: false,
                    recorded_volume_uid: None,
                    timeout: Duration::from_secs(5),
                },
            )
            .await
            .expect("tear_down on restarted driver");
        assert_eq!(
            restarted
                .claim_readiness(&metal_placement, "env-cold-1")
                .await
                .expect("claim_readiness after teardown"),
            ClaimReadiness::Absent
        );
    }
}
