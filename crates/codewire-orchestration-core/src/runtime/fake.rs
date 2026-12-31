//! A second driver, to prove the traits don't depend on Kubernetes and to
//! drive caller logic in tests. Behaviour stays proven against
//! [`KubernetesDriver`](super::kubernetes::KubernetesDriver): a fake only
//! returns what its test scripted.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Mutex;
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::oneshot;

use super::{
    CaptureKind, CaptureStage, ClaimReadiness, ClaimRef, ClearingOpts, ClearingProgress,
    DeferredDaemonServiceOp, ExecTarget, FailedLiveResize, Incarnation, KeptSnapshot,
    MemberEvidence, MemberReplacement, Placement, PoolPass, PostBindAccess, RenderingIntent,
    ResizeState, RuntimeAccess, RuntimeClaims, RuntimeExec, RuntimeLifecycle, RuntimeMember,
    RuntimePools, RuntimeProbe, RuntimeResize, RuntimeSnapshots, RuntimeStorage, RuntimeStream,
    RuntimeTeardown, ScaledDownRuntime, VolumeGrowth, VolumeIdentity, VolumeMode, VolumeRef,
};
use super::{
    Isolation, MemberFacts, NamedNetworkPolicy, NetworkPolicyFacts, RuntimeAttestation,
    RuntimeFacts, RuntimeObservation, RuntimeObservations, VerifiedChain, WorkspaceVolume,
};
use crate::sandbox::ClaimOpts;
use crate::sandbox::host_keys::HostKeyStore;

#[derive(Default)]
pub struct FakeRuntimeDriver {
    pub probe: RuntimeProbe,
    /// When true, `has_metal_driver()` returns `true` so callers and
    /// `RoutingRuntimeDriver` tests can exercise `metal-v2` branches.
    pub has_metal: bool,
    /// Scripted streams returned by `daemon_stream`, in order.
    pub daemon_streams: Mutex<VecDeque<RuntimeStream>>,
    /// Environment IDs passed to `daemon_stream`, in order.
    pub daemon_stream_calls: Mutex<Vec<String>>,
    pub members: Mutex<Vec<RuntimeMember>>,
    /// When set, listing members fails with this message.
    pub members_error: Mutex<Option<String>>,
    /// When set, `ensure_placement` refuses with this message, as a Sandbox
    /// namespace without its labels does.
    pub placement_error: Mutex<Option<String>>,
    /// Each read of an environment's members, in order; the last one repeats.
    pub member_reads: Mutex<VecDeque<Vec<Incarnation>>>,
    /// What replacing a member answers.
    pub replacement: Mutex<Option<MemberReplacement>>,
    /// Each replacement and replacement wait asked for, in order.
    pub replacement_calls: Mutex<Vec<String>>,
    /// What waiting for a replacement answers; unscripted, it fails.
    pub replaced: Mutex<Option<Incarnation>>,
    /// What publishing a measured runtime returns; unscripted, it fails. The
    /// publish and its wait are recorded with the replacement calls, in order.
    pub measured_runtime: Mutex<Option<String>>,
    /// The init data a measured runtime is measured with; unscripted, no
    /// runtime is measured.
    pub measured_init_data: Mutex<Option<String>>,
    /// The authorization each bootstrap refresh was given, in order.
    pub refreshed: Mutex<Vec<Option<[u8; 32]>>>,
    /// The claim's readiness; an error is its message.
    pub claim_readiness: Mutex<Option<Result<ClaimReadiness, String>>>,
    /// Every placement a method was asked about, in order.
    pub placements: Mutex<Vec<Placement>>,
    /// What reading an incarnation again answers; unscripted, it fails.
    pub member_facts: Mutex<Option<MemberFacts>>,
    /// Each step of a capture's keep asked for, in order.
    pub snapshot_calls: Mutex<Vec<String>>,
    /// Each `(stage, timeout)` passed to `wait_snapshot`, in order.
    pub wait_snapshot_timeouts: Mutex<Vec<(CaptureStage, Duration)>>,
    /// What `volume` answers; unscripted, it fails.
    pub volume_identity: Mutex<Option<VolumeIdentity>>,
    /// When set, `snapshot_volume` fails with this message after recording the call.
    pub raw_snapshot_error: Mutex<Option<String>>,
    /// What waiting for the raw snapshot answers, its restore size.
    pub raw_size: Mutex<Option<String>>,
    /// When set, waiting for the raw snapshot says it has begun on the sender,
    /// then waits for the receiver before it returns.
    pub raw_wait_gate: Mutex<Option<(oneshot::Sender<()>, oneshot::Receiver<()>)>>,
    /// When true, waiting for the raw snapshot pends forever so timeout cleanup
    /// paths can be tested deterministically.
    pub raw_wait_hang: Mutex<bool>,
    /// What waiting for the kept snapshot answers, its restore size.
    pub kept_size: Mutex<Option<String>>,
    /// When set, keeping the cleared volume says it has begun on the sender,
    /// then waits for the receiver before it returns.
    pub keep_gate: Mutex<Option<(oneshot::Sender<()>, oneshot::Receiver<()>)>>,
    /// What `confidential_hosts` answers; unscripted, unknown.
    pub confidential_hosts: Mutex<Option<u32>>,
    /// Each pool pass's answer, in order; an error is its message.
    pub pool_passes: Mutex<VecDeque<Result<PoolPass, String>>>,
    /// Each environment whose broker policy was applied again, in order.
    pub reapplied: Mutex<Vec<String>>,
    /// Environments whose re-apply fails.
    pub reapply_fails: Mutex<Vec<String>>,
    /// When true, `ensure_access` and `ensure_access_for_create` succeed and
    /// record their method name in `ensure_access_calls`.
    pub ensure_access_ok: Mutex<bool>,
    /// When true, `ensure_pre_bind_access_for_create` returns
    /// [`PreBindAccess::DirectUdpDeferred`].
    pub defer_direct_udp_service: Mutex<bool>,
    /// When true, `ensure_daemon_service_for_create` returns
    /// [`PostBindAccess::DaemonServiceDeferred`].
    pub defer_daemon_service: Mutex<bool>,
    /// Recorded calls to `ensure_access` / `ensure_access_for_create`, in order.
    pub ensure_access_calls: Mutex<Vec<&'static str>>,
    /// Configured `server_namespace` used when `attested_metal_vmm_holder_ips`
    /// is called with `server_namespace = None`.
    pub server_namespace: Mutex<String>,
    /// Candidate Pods filtered by `attested_metal_vmm_holder_ips` in tests.
    pub metal_vmm_holder_pods: Mutex<Vec<MemberFacts>>,
    /// Recorded `apply_deferred_daemon_service` operations, in order.
    pub deferred_daemon_service_ops: Mutex<Vec<(String, DeferredDaemonServiceOp)>>,
    /// Recorded `apply_deferred_direct_udp_service` operations, in order.
    pub deferred_direct_udp_service_ops: Mutex<Vec<(String, DeferredDaemonServiceOp)>>,
    /// Environments whose re-apply never answers.
    pub reapply_hangs: Mutex<Vec<String>>,
    /// What a read of a `standard` member's runtime log returns.
    pub runtime_log: Mutex<Option<Result<Vec<u8>, String>>>,
    /// Recorded `stage_ram_blob_upload_grant(member_name, grant_json)` calls.
    pub staged_ram_blob_grants: Mutex<Vec<(String, Vec<u8>)>>,
    /// Scripted error for `stage_ram_blob_upload_grant`.
    pub stage_ram_blob_error: Mutex<Option<String>>,
    /// Recorded `stage_live_migration_receive(member_name, payload_json)` calls.
    pub staged_live_migration_receives: Mutex<Vec<(String, Vec<u8>)>>,
    /// Recorded `stage_live_migration_send(member_name, payload_json)` calls.
    pub staged_live_migration_sends: Mutex<Vec<(String, Vec<u8>)>>,
    /// Recorded `set_vm_restore_generation(environment_id, generation)` calls.
    pub vm_restore_generation_calls: Mutex<Vec<(String, Option<u64>)>>,
    /// Recorded `set_claim_vm_restore_generation(claim_name, generation)` calls.
    pub claim_vm_restore_generation_calls: Mutex<Vec<(String, Option<u64>)>>,
    /// Recorded `probe_claim(claim_name)` calls.
    pub probe_claim_calls: Mutex<Vec<String>>,
    /// Recorded `claim_member_address(claim_name)` calls.
    pub claim_member_address_calls: Mutex<Vec<String>>,
    /// When true, `snapshot_volume` returns `SnapshotCreateOutcome::AlreadyExists`.
    pub raw_snapshot_already_exists: Mutex<bool>,
    /// Recorded `delete_incarnation(claim_name, known_member, recorded_pvc_name)` calls.
    pub incarnation_deletes: Mutex<Vec<String>>,
    /// Scripted `wait_claim_ready` outcome (None = `Ok(())` when scripted via `restore_ok`, else error).
    pub wait_claim_ready_error: Mutex<Option<String>>,
    /// Scripted `claim` / `scale_down` / `scale_up` / `wait_claim_ready` call log for restore tests.
    pub restore_calls: Mutex<Vec<String>>,
    /// When true, `prepare_cold_claim`, `claim`, `scale_down`, `wait_scaled_down`, `scale_up`,
    /// `wait_claim_ready`, `delete_access`, `member_address`, and `probe_known` succeed with synthetic values.
    pub restore_scripted: Mutex<bool>,
    /// Recorded `direct_suspend_vm(environment_id)` calls.
    pub direct_suspend_calls: Mutex<Vec<String>>,
    /// Recorded `direct_resume_vm(environment_id)` calls.
    pub direct_resume_calls: Mutex<Vec<String>>,
    /// Scripted outcome for `direct_suspend_vm` (`None` returns `Unsupported`).
    pub direct_suspend_outcome: Mutex<Option<Result<super::DirectVmSleepOutcome, String>>>,
    /// Scripted outcome for `direct_resume_vm` (`None` returns `Unsupported`).
    pub direct_resume_outcome: Mutex<Option<Result<super::DirectVmSleepOutcome, String>>>,
    /// Whether `metal_r2_uffd_enabled()` reports `true` on this fake driver.
    pub metal_r2_uffd_enabled: bool,
    /// Recorded `hibernate_metal_vm_to_r2` requests.
    pub uffd_hibernate_calls: Mutex<Vec<super::metal::MetalUffdHibernateRequest>>,
    /// Recorded `wake_metal_vm_from_r2_uffd` requests.
    pub uffd_wake_calls: Mutex<Vec<super::metal::MetalUffdWakeRequest>>,
    /// Scripted outcome for `hibernate_metal_vm_to_r2` (`None` returns `Unconfigured`).
    pub uffd_hibernate_outcome:
        Mutex<Option<Result<super::metal::MetalUffdHibernateOutcome, String>>>,
    /// Scripted outcome for `wake_metal_vm_from_r2_uffd` (`None` returns `UnconfiguredOrNoSnapshot`).
    pub uffd_wake_outcome: Mutex<Option<Result<super::metal::MetalUffdWakeOutcome, String>>>,
}

#[async_trait]
impl RuntimePools for FakeRuntimeDriver {
    async fn confidential_hosts(&self, placement: &Placement) -> Option<u32> {
        self.placements.lock().unwrap().push(placement.clone());
        *self.confidential_hosts.lock().unwrap()
    }

    async fn drain_legacy_pools(&self, placement: &Placement) -> anyhow::Result<PoolPass> {
        self.placements.lock().unwrap().push(placement.clone());
        self.pool_passes
            .lock()
            .unwrap()
            .pop_front()
            .expect("the test scripts every pool pass")
            .map_err(anyhow::Error::msg)
    }
}

#[async_trait]
impl RuntimeClaims for FakeRuntimeDriver {
    async fn ensure_placement(&self, placement: &Placement) -> anyhow::Result<()> {
        if let Some(error) = self.placement_error.lock().unwrap().clone() {
            anyhow::bail!(error);
        }
        self.placements.lock().unwrap().push(placement.clone());
        Ok(())
    }

    async fn prepare_cold_claim(
        &self,
        placement: &Placement,
        intent: &RenderingIntent,
        claim: &ClaimOpts,
        _authorized: Option<&[u8; 32]>,
    ) -> anyhow::Result<()> {
        self.placements.lock().unwrap().push(placement.clone());
        if *self.restore_scripted.lock().unwrap() {
            let name = claim
                .claim_name_override
                .as_deref()
                .unwrap_or(&claim.template_ref);
            self.restore_calls.lock().unwrap().push(format!(
                "prepare_cold_claim {name} snap={:?} kind={:?} gen={:?}",
                intent.identity.source_snapshot_id,
                intent.identity.source_capture_kind,
                intent.identity.vm_restore_generation
            ));
        }
        Ok(())
    }

    async fn claim(&self, placement: &Placement, claim: &ClaimOpts) -> anyhow::Result<ClaimRef> {
        self.placements.lock().unwrap().push(placement.clone());
        let name = claim
            .claim_name_override
            .clone()
            .unwrap_or_else(|| format!("claim-{}", claim.environment_id));
        if *self.restore_scripted.lock().unwrap() {
            self.restore_calls
                .lock()
                .unwrap()
                .push(format!("claim {name}"));
        }
        Ok(ClaimRef {
            placement: placement.clone(),
            environment_id: claim.environment_id.clone(),
            organization_id: claim.org_id.clone(),
            operation_generation: claim.operation_generation,
            name: name.clone(),
            uid: format!("claim-uid-{name}"),
        })
    }
}

#[async_trait]
impl RuntimeAttestation for FakeRuntimeDriver {
    async fn review_member_credential(
        &self,
        _headers: &axum::http::HeaderMap,
    ) -> Result<
        codewire_server_core::pod_identity::VerifiedPodIdentity,
        codewire_server_core::pod_identity::PodIdentityError,
    > {
        Err(codewire_server_core::pod_identity::PodIdentityError::Unavailable)
    }

    async fn attested_member(
        &self,
        _identity: &codewire_server_core::pod_identity::VerifiedPodIdentity,
    ) -> anyhow::Result<Option<MemberFacts>> {
        anyhow::bail!("not scripted")
    }

    async fn review_egress_node(
        &self,
        _headers: &axum::http::HeaderMap,
        _namespace: &str,
    ) -> Result<
        codewire_server_core::pod_identity::VerifiedPodIdentity,
        codewire_server_core::pod_identity::PodIdentityError,
    > {
        Err(codewire_server_core::pod_identity::PodIdentityError::Unavailable)
    }

    async fn review_egress_guest(
        &self,
        _token: &str,
        _namespace: &str,
    ) -> Result<
        codewire_server_core::pod_identity::VerifiedPodIdentity,
        codewire_server_core::pod_identity::PodIdentityError,
    > {
        Err(codewire_server_core::pod_identity::PodIdentityError::Unavailable)
    }

    async fn attested_pod(
        &self,
        _namespace: &str,
        _name: &str,
    ) -> anyhow::Result<Option<MemberFacts>> {
        anyhow::bail!("not scripted")
    }

    async fn attested_metal_vmm_holder_ips(
        &self,
        server_namespace: Option<&str>,
        node_name: &str,
        _live: bool,
    ) -> anyhow::Result<Vec<std::net::IpAddr>> {
        let configured_ns = self.server_namespace.lock().unwrap().clone();
        let ns = server_namespace.unwrap_or(configured_ns.as_str());
        let pods = self.metal_vmm_holder_pods.lock().unwrap().clone();
        Ok(crate::egress::admission::attested_metal_vmm_holder_ips(
            &pods, ns, node_name,
        ))
    }

    async fn workspace_network_policies(
        &self,
        _namespace: &str,
    ) -> anyhow::Result<Vec<NamedNetworkPolicy>> {
        anyhow::bail!("not scripted")
    }

    fn rendered_template_network_policy(
        &self,
        _isolation: Isolation,
        _template_ref_hash: &str,
    ) -> anyhow::Result<Option<NetworkPolicyFacts>> {
        anyhow::bail!("not scripted")
    }

    fn rendered_workspace_network_policy(
        &self,
        _namespace: &str,
        _environment_id: &str,
        _isolation: Isolation,
        _runtime_class: Option<&str>,
    ) -> anyhow::Result<Option<NetworkPolicyFacts>> {
        anyhow::bail!("not scripted")
    }

    async fn attested_runtime(
        &self,
        placement: &Placement,
        _name: &str,
    ) -> anyhow::Result<Option<RuntimeFacts>> {
        self.placements.lock().unwrap().push(placement.clone());
        anyhow::bail!("not scripted")
    }

    async fn member_transport_zone(&self, _member: &MemberFacts) -> anyhow::Result<Option<String>> {
        anyhow::bail!("not scripted")
    }

    async fn direct_udp_endpoints(
        &self,
        placement: &Placement,
        _environment_id: &str,
    ) -> Vec<String> {
        self.placements.lock().unwrap().push(placement.clone());
        Vec::new()
    }
}

#[async_trait]
impl RuntimeObservations for FakeRuntimeDriver {
    async fn observe(&self, claim: &ClaimRef) -> anyhow::Result<RuntimeObservation> {
        self.placements
            .lock()
            .unwrap()
            .push(claim.placement.clone());
        anyhow::bail!("not scripted")
    }

    async fn observe_member(
        &self,
        placement: &Placement,
        _member_name: &str,
    ) -> anyhow::Result<Option<MemberFacts>> {
        self.placements.lock().unwrap().push(placement.clone());
        match self.member_facts.lock().unwrap().clone() {
            Some(facts) => Ok(Some(facts)),
            None => anyhow::bail!("not scripted"),
        }
    }

    async fn current_member_facts(
        &self,
        placement: &Placement,
        _environment_id: &str,
    ) -> anyhow::Result<MemberFacts> {
        self.placements.lock().unwrap().push(placement.clone());
        anyhow::bail!("not scripted")
    }

    async fn workspace_volume(
        &self,
        placement: &Placement,
        _volume: &VolumeRef,
    ) -> anyhow::Result<WorkspaceVolume> {
        self.placements.lock().unwrap().push(placement.clone());
        anyhow::bail!("not scripted")
    }

    async fn wait_member_change(
        &self,
        _placement: &Placement,
        _observation: &RuntimeObservation,
        _poll: Duration,
        _fallback: Duration,
    ) {
    }

    async fn wait_claim_change(
        &self,
        _placement: &Placement,
        _observation: &RuntimeObservation,
        _fallback: Duration,
    ) {
    }

    async fn wait_runtime_identity(
        &self,
        _claim: &ClaimRef,
        _chain: &VerifiedChain,
        _timeout: Duration,
    ) -> anyhow::Result<()> {
        anyhow::bail!("not scripted")
    }

    async fn repin_daemon_image(
        &self,
        _placement: &Placement,
        _environment_id: &str,
        _support_image: &str,
    ) -> anyhow::Result<()> {
        anyhow::bail!("not scripted")
    }

    async fn mark_vm_state_existing(
        &self,
        _placement: &Placement,
        _runtime: &RuntimeFacts,
    ) -> anyhow::Result<()> {
        anyhow::bail!("not scripted")
    }

    async fn set_vm_restore_generation(
        &self,
        _placement: &Placement,
        environment_id: &str,
        generation: Option<u64>,
    ) -> anyhow::Result<()> {
        self.vm_restore_generation_calls
            .lock()
            .unwrap()
            .push((environment_id.to_owned(), generation));
        Ok(())
    }

    async fn set_claim_vm_restore_generation(
        &self,
        _placement: &Placement,
        claim_name: &str,
        generation: Option<u64>,
    ) -> anyhow::Result<()> {
        self.claim_vm_restore_generation_calls
            .lock()
            .unwrap()
            .push((claim_name.to_owned(), generation));
        Ok(())
    }

    async fn delete_refused_member(
        &self,
        _placement: &Placement,
        _member: &Incarnation,
    ) -> anyhow::Result<()> {
        anyhow::bail!("not scripted")
    }

    async fn volume_created_at(
        &self,
        placement: &Placement,
        _probe: &RuntimeProbe,
    ) -> anyhow::Result<Option<k8s_openapi::jiff::Timestamp>> {
        self.placements.lock().unwrap().push(placement.clone());
        Ok(None)
    }
}

#[async_trait]
impl RuntimeLifecycle for FakeRuntimeDriver {
    fn check_rendering(&self, _intent: &RenderingIntent) -> anyhow::Result<()> {
        Ok(())
    }

    fn check_runtime_profile(&self, _intent: &RenderingIntent) -> Result<(), String> {
        Ok(())
    }

    fn has_metal_driver(&self) -> bool {
        self.has_metal
    }

    fn metal_r2_uffd_enabled(&self) -> bool {
        self.metal_r2_uffd_enabled
    }

    async fn hibernate_metal_vm_to_r2(
        &self,
        req: super::metal::MetalUffdHibernateRequest,
    ) -> anyhow::Result<super::metal::MetalUffdHibernateOutcome> {
        self.uffd_hibernate_calls.lock().unwrap().push(req);
        match self.uffd_hibernate_outcome.lock().unwrap().clone() {
            Some(Ok(outcome)) => Ok(outcome),
            Some(Err(msg)) => anyhow::bail!("{msg}"),
            None => Ok(super::metal::MetalUffdHibernateOutcome::Unconfigured),
        }
    }

    async fn wake_metal_vm_from_r2_uffd(
        &self,
        req: super::metal::MetalUffdWakeRequest,
    ) -> anyhow::Result<super::metal::MetalUffdWakeOutcome> {
        self.uffd_wake_calls.lock().unwrap().push(req);
        match self.uffd_wake_outcome.lock().unwrap().clone() {
            Some(Ok(outcome)) => Ok(outcome),
            Some(Err(msg)) => anyhow::bail!("{msg}"),
            None => Ok(super::metal::MetalUffdWakeOutcome::UnconfiguredOrNoSnapshot),
        }
    }

    async fn direct_suspend_vm(
        &self,
        placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<super::DirectVmSleepOutcome> {
        self.placements.lock().unwrap().push(placement.clone());
        self.direct_suspend_calls
            .lock()
            .unwrap()
            .push(environment_id.to_owned());
        match self.direct_suspend_outcome.lock().unwrap().clone() {
            Some(Ok(outcome)) => Ok(outcome),
            Some(Err(msg)) => anyhow::bail!("{msg}"),
            None => Ok(super::DirectVmSleepOutcome::Unsupported),
        }
    }

    async fn direct_resume_vm(
        &self,
        placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<super::DirectVmSleepOutcome> {
        self.placements.lock().unwrap().push(placement.clone());
        self.direct_resume_calls
            .lock()
            .unwrap()
            .push(environment_id.to_owned());
        match self.direct_resume_outcome.lock().unwrap().clone() {
            Some(Ok(outcome)) => Ok(outcome),
            Some(Err(msg)) => anyhow::bail!("{msg}"),
            None => Ok(super::DirectVmSleepOutcome::Unsupported),
        }
    }

    fn measured_init_data(&self, _intent: &RenderingIntent) -> anyhow::Result<Option<String>> {
        Ok(self.measured_init_data.lock().unwrap().clone())
    }

    async fn probe(
        &self,
        placement: &Placement,
        _environment_id: &str,
    ) -> anyhow::Result<RuntimeProbe> {
        self.placements.lock().unwrap().push(placement.clone());
        Ok(self.probe.clone())
    }

    async fn probe_claim(
        &self,
        placement: &Placement,
        _environment_id: &str,
        claim_name: &str,
    ) -> anyhow::Result<RuntimeProbe> {
        self.placements.lock().unwrap().push(placement.clone());
        self.probe_claim_calls
            .lock()
            .unwrap()
            .push(claim_name.to_owned());
        if *self.restore_scripted.lock().unwrap() {
            return Ok(RuntimeProbe {
                claim_exists: true,
                claim_ready: true,
                pod_exists: true,
                pod_name: claim_name.to_owned(),
                pod_ip: "10.0.0.42".to_owned(),
                workspace_pvc_name: format!("pvc-{claim_name}"),
                ..self.probe.clone()
            });
        }
        Ok(self.probe.clone())
    }

    async fn list_members(&self, placement: &Placement) -> anyhow::Result<Vec<RuntimeMember>> {
        self.placements.lock().unwrap().push(placement.clone());
        if let Some(error) = self.members_error.lock().unwrap().clone() {
            anyhow::bail!(error);
        }
        Ok(self.members.lock().unwrap().clone())
    }

    async fn members(
        &self,
        _placement: &Placement,
        _environment_id: &str,
        _known_member: &str,
    ) -> anyhow::Result<Vec<Incarnation>> {
        let mut reads = self.member_reads.lock().unwrap();
        if reads.len() > 1 {
            return Ok(reads.pop_front().expect("more than one read"));
        }
        match reads.front() {
            Some(read) => Ok(read.clone()),
            None => anyhow::bail!("not scripted"),
        }
    }

    async fn scale_down(&self, claim: &ClaimRef) -> anyhow::Result<()> {
        if *self.restore_scripted.lock().unwrap() {
            self.restore_calls
                .lock()
                .unwrap()
                .push(format!("scale_down {}", claim.name));
            return Ok(());
        }
        anyhow::bail!("not scripted")
    }

    async fn wait_scaled_down(
        &self,
        claim: &ClaimRef,
        known_member: &str,
        _previous: &[Incarnation],
        _timeout: Duration,
    ) -> anyhow::Result<ScaledDownRuntime> {
        if *self.restore_scripted.lock().unwrap() {
            self.restore_calls
                .lock()
                .unwrap()
                .push(format!("wait_scaled_down {}", claim.name));
            return Ok(ScaledDownRuntime::synthetic(
                known_member,
                &format!("sb-uid-{}", claim.name),
            ));
        }
        anyhow::bail!("not scripted")
    }

    async fn reconcile_identity(&self, claim: &ClaimRef) -> anyhow::Result<()> {
        if *self.restore_scripted.lock().unwrap() {
            self.restore_calls
                .lock()
                .unwrap()
                .push(format!("reconcile_identity {}", claim.name));
            return Ok(());
        }
        anyhow::bail!("not scripted")
    }

    async fn scale_up(
        &self,
        claim: &ClaimRef,
        _suspended: &ScaledDownRuntime,
        _support_image: &str,
    ) -> anyhow::Result<()> {
        if *self.restore_scripted.lock().unwrap() {
            self.restore_calls
                .lock()
                .unwrap()
                .push(format!("scale_up {}", claim.name));
            return Ok(());
        }
        anyhow::bail!("not scripted")
    }

    async fn wait_ready(
        &self,
        _placement: &Placement,
        _environment_id: &str,
        _timeout: Duration,
    ) -> anyhow::Result<()> {
        if *self.restore_scripted.lock().unwrap() {
            return Ok(());
        }
        anyhow::bail!("not scripted")
    }

    async fn wait_claim_ready(
        &self,
        _placement: &Placement,
        _environment_id: &str,
        claim_name: &str,
        _timeout: Duration,
    ) -> anyhow::Result<()> {
        self.restore_calls
            .lock()
            .unwrap()
            .push(format!("wait_claim_ready {claim_name}"));
        if let Some(error) = self.wait_claim_ready_error.lock().unwrap().clone() {
            anyhow::bail!("{error}");
        }
        if *self.restore_scripted.lock().unwrap() {
            return Ok(());
        }
        anyhow::bail!("not scripted")
    }

    async fn delete_incarnation(
        &self,
        _placement: &Placement,
        claim_name: &str,
        known_member: &str,
        recorded_pvc_name: Option<&str>,
        _timeout: Duration,
    ) -> anyhow::Result<()> {
        let entry = format!(
            "delete_incarnation {claim_name} {known_member} {}",
            recorded_pvc_name.unwrap_or("-")
        );
        self.incarnation_deletes.lock().unwrap().push(entry.clone());
        self.restore_calls.lock().unwrap().push(entry);
        Ok(())
    }

    async fn placement_exists(&self, _placement: &Placement) -> anyhow::Result<bool> {
        anyhow::bail!("not scripted")
    }

    async fn tear_down(
        &self,
        _placement: &Placement,
        _teardown: &RuntimeTeardown<'_>,
    ) -> anyhow::Result<()> {
        anyhow::bail!("not scripted")
    }

    async fn current_member(
        &self,
        _placement: &Placement,
        _environment_id: &str,
    ) -> anyhow::Result<Option<Incarnation>> {
        anyhow::bail!("not scripted")
    }

    async fn member_name(
        &self,
        _placement: &Placement,
        _environment_id: &str,
    ) -> anyhow::Result<String> {
        anyhow::bail!("not scripted")
    }

    async fn member_named(
        &self,
        _placement: &Placement,
        _member_name: &str,
    ) -> anyhow::Result<Option<Incarnation>> {
        anyhow::bail!("not scripted")
    }

    async fn scale_down_current(
        &self,
        _placement: &Placement,
        _environment_id: &str,
    ) -> anyhow::Result<()> {
        anyhow::bail!("not scripted")
    }

    async fn scale_up_current(
        &self,
        _placement: &Placement,
        environment_id: &str,
        _support_image: &str,
    ) -> anyhow::Result<()> {
        if *self.restore_scripted.lock().unwrap() {
            self.restore_calls
                .lock()
                .unwrap()
                .push(format!("scale_up_current {environment_id}"));
            return Ok(());
        }
        anyhow::bail!("not scripted")
    }

    async fn replace_member(
        &self,
        _placement: &Placement,
        environment_id: &str,
        member: &Incarnation,
        support_image: &str,
    ) -> anyhow::Result<MemberReplacement> {
        self.replacement_calls.lock().unwrap().push(format!(
            "replace {environment_id} {} {} {support_image}",
            member.name, member.uid
        ));
        (*self.replacement.lock().unwrap()).ok_or_else(|| anyhow::anyhow!("not scripted"))
    }

    async fn wait_replacement(
        &self,
        _placement: &Placement,
        previous: &Incarnation,
        _timeout: Duration,
    ) -> anyhow::Result<Incarnation> {
        self.replacement_calls
            .lock()
            .unwrap()
            .push(format!("wait {} {}", previous.name, previous.uid));
        self.replaced
            .lock()
            .unwrap()
            .clone()
            .ok_or_else(|| anyhow::anyhow!("not scripted"))
    }

    async fn terminal_member(
        &self,
        placement: &Placement,
        _environment_id: &str,
    ) -> anyhow::Result<Option<Incarnation>> {
        self.placements.lock().unwrap().push(placement.clone());
        Ok(None)
    }

    async fn publish_measured_runtime(
        &self,
        _placement: &Placement,
        environment_id: &str,
        member_name: &str,
        _intent: &RenderingIntent,
        authorized: &[u8; 32],
    ) -> anyhow::Result<String> {
        self.replacement_calls.lock().unwrap().push(format!(
            "publish {environment_id} {member_name} {}",
            authorized[..4]
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        ));
        self.measured_runtime
            .lock()
            .unwrap()
            .clone()
            .ok_or_else(|| anyhow::anyhow!("not scripted"))
    }

    async fn wait_measured_runtime(
        &self,
        _placement: &Placement,
        member: &Incarnation,
        measured: &str,
        _timeout: Duration,
    ) -> anyhow::Result<()> {
        self.replacement_calls.lock().unwrap().push(format!(
            "wait-measured {} {} {measured}",
            member.name, member.uid
        ));
        Ok(())
    }

    async fn refresh_bootstrap(
        &self,
        claim: &ClaimRef,
        _intent: &RenderingIntent,
        _suspended: &ScaledDownRuntime,
        authorized: Option<&[u8; 32]>,
    ) -> anyhow::Result<()> {
        self.placements
            .lock()
            .unwrap()
            .push(claim.placement.clone());
        self.refreshed.lock().unwrap().push(authorized.copied());
        Ok(())
    }
}

#[async_trait]
impl RuntimeResize for FakeRuntimeDriver {
    async fn resize_state(
        &self,
        _placement: &Placement,
        _environment_id: &str,
    ) -> anyhow::Result<ResizeState> {
        anyhow::bail!("not scripted")
    }

    async fn set_desired_size(
        &self,
        _placement: &Placement,
        _environment_id: &str,
        _cpu_millicores: i32,
        _memory_mb: i32,
        _disk_gb: i32,
    ) -> anyhow::Result<()> {
        anyhow::bail!("not scripted")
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
        anyhow::bail!("not scripted")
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
        FailedLiveResize::Unknown("not scripted".into())
    }
}

#[async_trait]
impl RuntimeStorage for FakeRuntimeDriver {
    async fn volume(
        &self,
        _placement: &Placement,
        _volume: &VolumeRef,
    ) -> anyhow::Result<VolumeIdentity> {
        self.volume_identity
            .lock()
            .unwrap()
            .clone()
            .ok_or_else(|| anyhow::anyhow!("not scripted"))
    }

    async fn check_volume_growth(
        &self,
        _placement: &Placement,
        _volume: &VolumeRef,
        _disk_gb: i32,
    ) -> anyhow::Result<VolumeIdentity> {
        anyhow::bail!("not scripted")
    }

    async fn grow_volume(
        &self,
        _placement: &Placement,
        _volume: &VolumeRef,
        _disk_gb: i32,
    ) -> anyhow::Result<()> {
        anyhow::bail!("not scripted")
    }

    async fn wait_volume_growth(
        &self,
        _placement: &Placement,
        _volume: &VolumeRef,
        _disk_gb: i32,
        _timeout: Duration,
    ) -> anyhow::Result<VolumeGrowth> {
        anyhow::bail!("not scripted")
    }

    async fn wait_volume_capacity(
        &self,
        _placement: &Placement,
        _volume: &VolumeRef,
        _disk_gb: i32,
        _timeout: Duration,
    ) -> anyhow::Result<()> {
        anyhow::bail!("not scripted")
    }
}

#[async_trait]
impl RuntimeSnapshots for FakeRuntimeDriver {
    async fn snapshot_volume_for(
        &self,
        _placement: &Placement,
        kind: CaptureKind,
        snapshot_id: &str,
        _source: &VolumeIdentity,
        source_mode: VolumeMode,
        snapshot_class: &str,
    ) -> anyhow::Result<super::SnapshotCreateOutcome> {
        let prefix = match kind {
            CaptureKind::Snapshot => "",
            CaptureKind::Checkpoint => "ckpt:",
            CaptureKind::EphemeralFork => "fork:",
        };
        self.snapshot_calls.lock().unwrap().push(format!(
            "raw {prefix}{snapshot_id} {} {snapshot_class}",
            source_mode.as_str()
        ));
        if let Some(error) = self.raw_snapshot_error.lock().unwrap().clone() {
            anyhow::bail!(error);
        }
        if *self.raw_snapshot_already_exists.lock().unwrap() {
            Ok(super::SnapshotCreateOutcome::AlreadyExists)
        } else {
            Ok(super::SnapshotCreateOutcome::Created)
        }
    }

    async fn keep_cleared_volume_for(
        &self,
        _placement: &Placement,
        kind: CaptureKind,
        snapshot_id: &str,
        snapshot_class: &str,
    ) -> anyhow::Result<()> {
        let prefix = match kind {
            CaptureKind::Snapshot => "",
            CaptureKind::Checkpoint => "ckpt:",
            CaptureKind::EphemeralFork => "fork:",
        };
        self.snapshot_calls
            .lock()
            .unwrap()
            .push(format!("keep {prefix}{snapshot_id} {snapshot_class}"));
        let gate = self.keep_gate.lock().unwrap().take();
        if let Some((begun, release)) = gate {
            begun.send(()).expect("the test waits for the keep");
            release.await.expect("the test releases the keep");
        }
        Ok(())
    }

    async fn keep_direct_volume_for(
        &self,
        _placement: &Placement,
        kind: CaptureKind,
        snapshot_id: &str,
        _source: &VolumeIdentity,
        snapshot_class: &str,
    ) -> anyhow::Result<super::SnapshotCreateOutcome> {
        let prefix = match kind {
            CaptureKind::Snapshot => "",
            CaptureKind::Checkpoint => "ckpt:",
            CaptureKind::EphemeralFork => "fork:",
        };
        self.snapshot_calls.lock().unwrap().push(format!(
            "direct-keep {prefix}{snapshot_id} {snapshot_class}"
        ));
        if let Some(error) = self.raw_snapshot_error.lock().unwrap().clone() {
            anyhow::bail!(error);
        }
        if *self.raw_snapshot_already_exists.lock().unwrap() {
            Ok(super::SnapshotCreateOutcome::AlreadyExists)
        } else {
            Ok(super::SnapshotCreateOutcome::Created)
        }
    }

    async fn wait_snapshot_for(
        &self,
        _placement: &Placement,
        kind: CaptureKind,
        snapshot_id: &str,
        stage: CaptureStage,
        timeout: Duration,
    ) -> anyhow::Result<String> {
        let prefix = match kind {
            CaptureKind::Snapshot => "",
            CaptureKind::Checkpoint => "ckpt:",
            CaptureKind::EphemeralFork => "fork:",
        };
        self.snapshot_calls
            .lock()
            .unwrap()
            .push(format!("wait {prefix}{snapshot_id} {stage:?}"));
        self.wait_snapshot_timeouts
            .lock()
            .unwrap()
            .push((stage, timeout));
        if stage == CaptureStage::Raw {
            let gate = self.raw_wait_gate.lock().unwrap().take();
            if let Some((begun, release)) = gate {
                begun.send(()).expect("the test waits for the raw snapshot");
                release.await.expect("the test releases the raw snapshot");
            }
            if *self.raw_wait_hang.lock().unwrap() {
                return std::future::pending().await;
            }
            if let Some(size) = self.raw_size.lock().unwrap().clone() {
                return Ok(size);
            }
        }
        match (stage, self.kept_size.lock().unwrap().clone()) {
            (CaptureStage::Kept, Some(size)) => Ok(size),
            _ => anyhow::bail!("not scripted"),
        }
    }

    async fn raw_snapshot_mode_for(
        &self,
        _placement: &Placement,
        _kind: CaptureKind,
        _snapshot_id: &str,
    ) -> anyhow::Result<VolumeMode> {
        anyhow::bail!("not scripted")
    }

    async fn start_clearing(
        &self,
        _placement: &Placement,
        _opts: &ClearingOpts<'_>,
    ) -> anyhow::Result<()> {
        anyhow::bail!("not scripted")
    }

    async fn clearing_progress_for(
        &self,
        _placement: &Placement,
        _kind: CaptureKind,
        _snapshot_id: &str,
    ) -> anyhow::Result<ClearingProgress> {
        anyhow::bail!("not scripted")
    }

    async fn stop_clearing_for(
        &self,
        _placement: &Placement,
        kind: CaptureKind,
        snapshot_id: &str,
        _timeout: Duration,
    ) -> anyhow::Result<()> {
        let prefix = match kind {
            CaptureKind::Snapshot => "",
            CaptureKind::Checkpoint => "ckpt:",
            CaptureKind::EphemeralFork => "fork:",
        };
        self.snapshot_calls
            .lock()
            .unwrap()
            .push(format!("stop {prefix}{snapshot_id}"));
        Ok(())
    }

    async fn delete_capture_for(
        &self,
        _placement: &Placement,
        kind: CaptureKind,
        snapshot_id: &str,
        kept: KeptSnapshot,
        _timeout: Duration,
    ) -> anyhow::Result<()> {
        let prefix = match kind {
            CaptureKind::Snapshot => "",
            CaptureKind::Checkpoint => "ckpt:",
            CaptureKind::EphemeralFork => "fork:",
        };
        self.snapshot_calls
            .lock()
            .unwrap()
            .push(format!("delete {prefix}{snapshot_id} {kept:?}"));
        Ok(())
    }
}

#[async_trait]
impl RuntimeAccess for FakeRuntimeDriver {
    async fn member_evidence(
        &self,
        placement: &Placement,
        _member_name: &str,
    ) -> Option<MemberEvidence> {
        self.placements.lock().unwrap().push(placement.clone());
        None
    }

    async fn member_address(
        &self,
        _placement: &Placement,
        _environment_id: &str,
    ) -> anyhow::Result<String> {
        if *self.restore_scripted.lock().unwrap() {
            return Ok("10.0.0.42".to_owned());
        }
        anyhow::bail!("not scripted")
    }

    async fn claim_member_address(
        &self,
        _placement: &Placement,
        claim_name: &str,
    ) -> anyhow::Result<String> {
        self.claim_member_address_calls
            .lock()
            .unwrap()
            .push(claim_name.to_owned());
        if *self.restore_scripted.lock().unwrap() {
            return Ok("10.0.0.42".to_owned());
        }
        anyhow::bail!("not scripted")
    }

    async fn ensure_access(
        &self,
        placement: &Placement,
        _intent: &RenderingIntent,
    ) -> anyhow::Result<()> {
        self.placements.lock().unwrap().push(placement.clone());
        self.ensure_access_calls
            .lock()
            .unwrap()
            .push("ensure_access");
        if *self.ensure_access_ok.lock().unwrap() {
            return Ok(());
        }
        anyhow::bail!("not scripted")
    }

    async fn ensure_direct_access(
        &self,
        placement: &Placement,
        _intent: &RenderingIntent,
    ) -> anyhow::Result<()> {
        self.placements.lock().unwrap().push(placement.clone());
        self.ensure_access_calls
            .lock()
            .unwrap()
            .push("ensure_direct_access");
        if *self.ensure_access_ok.lock().unwrap() {
            return Ok(());
        }
        anyhow::bail!("not scripted")
    }

    async fn ensure_access_for_create(
        &self,
        placement: &Placement,
        _intent: &RenderingIntent,
    ) -> anyhow::Result<()> {
        self.placements.lock().unwrap().push(placement.clone());
        self.ensure_access_calls
            .lock()
            .unwrap()
            .push("ensure_access_for_create");
        if *self.ensure_access_ok.lock().unwrap() {
            return Ok(());
        }
        anyhow::bail!("not scripted")
    }

    async fn ensure_pre_bind_access_for_create(
        &self,
        placement: &Placement,
        _intent: &RenderingIntent,
    ) -> anyhow::Result<super::PreBindAccess> {
        self.placements.lock().unwrap().push(placement.clone());
        self.ensure_access_calls
            .lock()
            .unwrap()
            .push("ensure_pre_bind_access_for_create");
        if *self.ensure_access_ok.lock().unwrap() {
            return Ok(if *self.defer_direct_udp_service.lock().unwrap() {
                super::PreBindAccess::DirectUdpDeferred
            } else {
                super::PreBindAccess::Complete
            });
        }
        anyhow::bail!("not scripted")
    }

    async fn ensure_daemon_service_for_create(
        &self,
        placement: &Placement,
        _intent: &RenderingIntent,
    ) -> anyhow::Result<PostBindAccess> {
        self.placements.lock().unwrap().push(placement.clone());
        self.ensure_access_calls
            .lock()
            .unwrap()
            .push("ensure_daemon_service_for_create");
        if *self.ensure_access_ok.lock().unwrap() {
            return Ok(if *self.defer_daemon_service.lock().unwrap() {
                PostBindAccess::DaemonServiceDeferred
            } else {
                PostBindAccess::Complete
            });
        }
        anyhow::bail!("not scripted")
    }

    async fn apply_deferred_daemon_service(
        &self,
        placement: &Placement,
        intent: &RenderingIntent,
        op: DeferredDaemonServiceOp,
    ) -> anyhow::Result<()> {
        self.placements.lock().unwrap().push(placement.clone());
        self.deferred_daemon_service_ops
            .lock()
            .unwrap()
            .push((intent.identity.environment_id.clone(), op));
        if *self.ensure_access_ok.lock().unwrap() {
            return Ok(());
        }
        anyhow::bail!("not scripted")
    }

    async fn apply_deferred_direct_udp_service(
        &self,
        placement: &Placement,
        intent: &RenderingIntent,
        op: DeferredDaemonServiceOp,
    ) -> anyhow::Result<()> {
        self.placements.lock().unwrap().push(placement.clone());
        self.deferred_direct_udp_service_ops
            .lock()
            .unwrap()
            .push((intent.identity.environment_id.clone(), op));
        if *self.ensure_access_ok.lock().unwrap() {
            return Ok(());
        }
        anyhow::bail!("not scripted")
    }

    async fn reapply_broker_policy(
        &self,
        placement: &Placement,
        intent: &RenderingIntent,
    ) -> anyhow::Result<crate::egress::reapply::PolicyReapply> {
        self.placements.lock().unwrap().push(placement.clone());
        let environment = intent.identity.environment_id.clone();
        self.reapplied.lock().unwrap().push(environment.clone());
        if self.reapply_hangs.lock().unwrap().contains(&environment) {
            return std::future::pending().await;
        }
        anyhow::ensure!(
            !self.reapply_fails.lock().unwrap().contains(&environment),
            "not scripted"
        );
        Ok(crate::egress::reapply::PolicyReapply::Applied)
    }

    async fn delete_access(
        &self,
        _placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<()> {
        if *self.restore_scripted.lock().unwrap() {
            self.restore_calls
                .lock()
                .unwrap()
                .push(format!("delete_access {environment_id}"));
            return Ok(());
        }
        anyhow::bail!("not scripted")
    }

    async fn wait_access_ready(
        &self,
        _placement: &Placement,
        _environment_id: &str,
        _timeout: Duration,
        _host_keys: &dyn HostKeyStore,
    ) -> anyhow::Result<()> {
        anyhow::bail!("not scripted")
    }

    async fn prove_access(
        &self,
        _placement: &Placement,
        _environment_id: &str,
        _timeout: Duration,
        _host_keys: &dyn HostKeyStore,
    ) -> anyhow::Result<String> {
        anyhow::bail!("not scripted")
    }

    async fn ssh_ready(
        &self,
        _placement: &Placement,
        _environment_id: &str,
        _host_keys: &dyn HostKeyStore,
    ) -> anyhow::Result<()> {
        anyhow::bail!("not scripted")
    }

    async fn start_exec(
        &self,
        _placement: &Placement,
        _target: &ExecTarget<'_>,
        _command: &[String],
        _work_dir: &str,
        _env: &BTreeMap<String, String>,
    ) -> anyhow::Result<RuntimeExec> {
        anyhow::bail!("not scripted")
    }

    async fn claim_readiness(
        &self,
        placement: &Placement,
        _environment_id: &str,
    ) -> anyhow::Result<ClaimReadiness> {
        self.placements.lock().unwrap().push(placement.clone());
        match self.claim_readiness.lock().unwrap().clone() {
            Some(Ok(readiness)) => Ok(readiness),
            Some(Err(message)) => Err(anyhow::anyhow!(message)),
            None => anyhow::bail!("not scripted"),
        }
    }

    async fn workspace_logs(
        &self,
        _placement: &Placement,
        _member_name: &str,
        _tail_lines: i64,
    ) -> anyhow::Result<Vec<u8>> {
        anyhow::bail!("not scripted")
    }

    async fn runtime_log_since(
        &self,
        _placement: &Placement,
        _member_name: &str,
        _since: std::time::Duration,
        _limit_bytes: i64,
    ) -> anyhow::Result<Vec<u8>> {
        match self.runtime_log.lock().unwrap().clone() {
            Some(Ok(log)) => Ok(log),
            Some(Err(message)) => Err(anyhow::anyhow!(message)),
            None => anyhow::bail!("not scripted"),
        }
    }

    async fn stage_ram_blob_upload_grant(
        &self,
        _placement: &Placement,
        member_name: &str,
        grant_json: &[u8],
    ) -> anyhow::Result<()> {
        if let Some(error) = self.stage_ram_blob_error.lock().unwrap().clone() {
            anyhow::bail!(error);
        }
        self.staged_ram_blob_grants
            .lock()
            .unwrap()
            .push((member_name.to_owned(), grant_json.to_vec()));
        Ok(())
    }

    async fn stage_live_migration_receive(
        &self,
        _placement: &Placement,
        member_name: &str,
        payload_json: &[u8],
    ) -> anyhow::Result<()> {
        self.staged_live_migration_receives
            .lock()
            .unwrap()
            .push((member_name.to_owned(), payload_json.to_vec()));
        Ok(())
    }

    async fn stage_live_migration_send(
        &self,
        _placement: &Placement,
        member_name: &str,
        payload_json: &[u8],
    ) -> anyhow::Result<()> {
        self.staged_live_migration_sends
            .lock()
            .unwrap()
            .push((member_name.to_owned(), payload_json.to_vec()));
        Ok(())
    }

    async fn ssh_stream(
        &self,
        _placement: &Placement,
        _environment_id: &str,
    ) -> anyhow::Result<RuntimeStream> {
        anyhow::bail!("not scripted")
    }

    async fn daemon_stream(
        &self,
        _placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<RuntimeStream> {
        self.daemon_stream_calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(environment_id.to_owned());
        self.daemon_streams
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .pop_front()
            .ok_or_else(|| anyhow::anyhow!("not scripted"))
    }
}
