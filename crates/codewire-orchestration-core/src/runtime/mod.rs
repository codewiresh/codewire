//! The seam between orchestration and whatever hosts an environment's runtime
//! (#3628).
//!
//! Orchestration owns the binding record, credentials, billing, the state
//! machine and metrics, and asks a [`RuntimeDriver`] for the rest by intent.
//! [`kubernetes::KubernetesDriver`] is today's only driver, and delegates to
//! [`SandboxClient`](crate::sandbox::client::SandboxClient) without changing
//! behaviour. A capability's methods arrive with the callers that move onto
//! them, so a signature is never declared before something needs it.

mod backend;
#[cfg(any(test, feature = "test-support"))]
pub mod fake;
pub mod kubernetes;
pub mod metal;
pub mod observation;
pub mod rendering;
pub mod routing;

use std::collections::BTreeMap;
use std::time::Duration;

use async_trait::async_trait;

use crate::sandbox::ClaimOpts;
pub use crate::sandbox::client::{
    ClearingProgress, FailedLiveResize, KeptSnapshot, PodResizeInfeasible,
    ProbeResult as RuntimeProbe, WorkspacePodIdentity as Incarnation,
    WorkspacePodReplacement as MemberReplacement, WorkspacePodResizeState as ResizeState,
    WorkspacePvc as WorkspaceVolume, WorkspacePvcAnchor as VolumeRef,
    WorkspaceSandboxIdentity as ScaledDownRuntime, WorkspaceStorage as VolumeIdentity,
    WorkspaceStorageResizeOutcome as VolumeGrowth,
};
pub use crate::sandbox::exec::WorkspaceExecHandle as RuntimeExec;

/// The member a command runs in, and the credential a `standard` member's
/// daemon is called with (#5602): its container is outside the VM, so the
/// command goes to the daemon over the daemon port. `None` where it could not
/// be derived, which refuses only a `standard` member's command.
pub struct ExecTarget<'a> {
    pub member_name: &'a str,
    pub daemon_credential: Option<&'a crate::sandbox::daemon_exec::WorkspaceExecCredential>,
}
use crate::sandbox::host_keys::HostKeyStore;
pub use crate::sandbox::sidecar::PortForwardedStream as RuntimeStream;
pub use crate::sandbox::snapshots::{CaptureKind, ClearingOpts, SnapshotCreateOutcome, VolumeMode};
use crate::sandbox::warm_pool::{ConfiguredShape, shape_label};
pub use backend::RuntimeBackend;
pub use observation::{
    ContainerFact, ControllerFact, EnvFact, MemberFacts, NamedNetworkPolicy, NetworkPolicyFacts,
    RuntimeFacts, RuntimeObservation, VerifiedChain, VolumeFact,
};
pub use rendering::{
    DeferredDaemonServiceOp, Isolation, PostBindAccess, PreBindAccess, RenderingIdentity,
    RenderingIntent, WorkspaceShape,
};

/// Where a runtime object lives. A caller names this rather than holding a
/// client per location; for Kubernetes it is the namespace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Placement {
    pub namespace: String,
}

impl Placement {
    pub fn new(namespace: &str) -> Self {
        Self {
            namespace: namespace.to_string(),
        }
    }
}

/// Mirrors `sessions.Phase`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemberPhase {
    Pending,
    Running,
    Terminated,
}

/// Mirrors `sessions.Resources` — the declared (requested) compute the
/// row is billed against. Integer widths match the schema
/// (`cpu_millicores`/`memory_mib`/`disk_gib` are INT4 → i32).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Resources {
    pub cpu_millicores: i32,
    pub memory_mib: i32,
    pub disk_gib: i32,
    pub runtime_class: Option<String>,
}

/// One runtime the driver holds, whether or not an environment has it yet.
#[derive(Debug, Clone)]
pub struct RuntimeMember {
    pub namespace: String,
    pub name: String,
    pub uid: String,
    /// What the runtime itself records of its owner; each is empty when it
    /// records nothing, and is a claim to check rather than an authority.
    pub environment_id: String,
    pub organization_id: String,
    pub claim_uid: String,
    /// A snapshot's clearing runtime: it has a claim but no environment.
    pub snapshot_clearing: bool,
    /// `Pending` also covers a runtime the driver listed but couldn't read:
    /// it then has no owner and declares nothing, so a caller changes nothing
    /// for it and doesn't take it for a vanished one.
    pub phase: MemberPhase,
    /// Why it is in that phase; may be empty.
    pub phase_reason: String,
    /// When a `Terminated` runtime records that it stopped running: it stopped
    /// reporting ready, or its deletion was requested, whichever came first.
    /// `None` in any other phase, or when it records neither.
    pub stopped_at: Option<time::OffsetDateTime>,
    /// Everything it declares, sidecars included.
    pub declared: Resources,
    /// The workspace's share of `declared`.
    pub workspace: Resources,
}

/// The claim an environment's operation holds on its runtime. A driver acts
/// only on the claim this names, fenced by its UID and generation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimRef {
    pub placement: Placement,
    pub environment_id: String,
    pub organization_id: String,
    pub operation_generation: i64,
    pub name: String,
    pub uid: String,
}

/// Millisecond phase breakdown captured by a runtime driver during
/// `claim_with_details` so orchestration and the CLI can distinguish
/// control-plane scheduling and overlay bookkeeping from actual VM boot/claim
/// work on the host worker.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClaimTiming {
    pub scheduling_ms: u64,
    pub vm_create_ms: u64,
    pub overlay_ms: u64,
}

/// Result of creating or reusing a claim with optional watch-start metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimCreated {
    pub claim: ClaimRef,
    pub resource_version: Option<String>,
    /// True when this call created the claim fresh (HTTP 201), so its identity
    /// labels already match without a follow-up GET.
    pub freshly_created: bool,
    /// Optional member IP already known from the create response (e.g. metal-v2
    /// `VmRecord.virtual_ip`), avoiding a redundant follow-up `observe_member` GET.
    pub member_ip: Option<String>,
    /// True when the guest verified and applied a signed inline workspace
    /// binding over `HostedMessage::Tokens` and acknowledged via `TokensAck`
    /// (#8109).
    pub inline_bound: bool,
    /// Guest daemon's Ed25519 SSH host public key returned in `TokensAck`
    /// during inline vsock workspace binding (#8109).
    pub host_public_key_openssh: Option<String>,
    /// Workspace defaults generation folded into `POST /v1/vms` when the guest
    /// completed inline binding + defaults (#8109).
    pub defaults_generation: Option<i64>,
    /// True when the guest daemon reported ready inline in `POST /v1/vms`
    /// (#8109).
    pub daemon_ready: bool,
    /// Optional worker node hostname that provisioned this VM (`metal-v2`).
    pub node_name: Option<String>,
    /// Optional driver-level phase breakdown (`scheduling_ms`, `vm_create_ms`,
    /// `overlay_ms`).
    pub claim_timing: Option<ClaimTiming>,
}

/// Live address of a just-bound Pod passed from `bind_before_ready` to
/// `prove_workspace_access_fast` so the SSH probe dials directly without
/// repeating Claim → Sandbox → Pod GETs (#6790).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoundPodHint {
    pub pod_name: String,
    pub pod_uid: String,
    pub pod_ip: String,
}

/// What to remove when an environment is destroyed, and what must be proven
/// gone before that counts as done.
pub struct RuntimeTeardown<'a> {
    pub environment_id: &'a str,
    /// The member the backend recorded, or empty.
    pub known_member: &'a str,
    pub per_environment_template: Option<&'a str>,
    pub prove_confidential_storage_absent: bool,
    pub recorded_volume_uid: Option<&'a str>,
    pub timeout: Duration,
}

/// Which of a capture's two disk snapshots.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaptureStage {
    /// The source's disk as it was, sign-ins included.
    Raw,
    /// A restore of the raw snapshot after clearing: what is kept.
    Kept,
}

/// Whether an environment's claim can take a connection yet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClaimReadiness {
    Absent,
    /// The reason is the runtime's own, and may be empty.
    NotReady {
        reason: String,
    },
    Ready,
}

/// One pool orchestration wants: an exact shape and its unclaimed member
/// count. The driver renders it, identity-free, from its own configuration;
/// orchestration never handles the rendering.
#[derive(Clone)]
pub struct WantedPool {
    pub configured: ConfiguredShape,
    /// Optional per-pool runtime profile override (`None` inherits the
    /// deployment's default warm-pool runtime profile).
    pub profile: Option<String>,
    /// Whether members of this pool pre-warm headless Chromium before pausing
    /// (`preload: "browser"`, #7566).
    pub prewarm_browser: bool,
    /// Diagnostic runtimes only: members' images need not be digest-pinned.
    pub allow_unpinned_images: bool,
}

impl WantedPool {
    pub fn label(&self) -> String {
        shape_label(self.configured.shape)
    }
}

impl std::fmt::Debug for WantedPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WantedPool")
            .field("configured", &self.configured)
            .field("profile", &self.profile)
            .field("prewarm_browser", &self.prewarm_browser)
            .field("allow_unpinned_images", &self.allow_unpinned_images)
            .finish_non_exhaustive()
    }
}

/// The warm capacity orchestration wants at a placement.
#[derive(Clone, Debug)]
pub struct WantedPools {
    /// In configuration order, which is the order the cap clamps them in.
    pub pools: Vec<WantedPool>,
    /// Validated percentage (1..=100): the share of each schedulable runtime
    /// host that every pool together may reserve. Drivers without shared hosts
    /// bound pools by their own limits.
    pub max_host_percent: u8,
    /// Where the image cache's DaemonSet lives, the namespace its writer
    /// writes it in, or `None` when nothing is cached ahead of the pools, so
    /// nothing waits for a cache.
    pub image_cache_namespace: Option<String>,
    /// The configuration was invalid: no pool is wanted, so every existing
    /// one drains (review L7).
    pub draining: bool,
}

/// Outcome of a direct host-side VM suspend or resume call on a runtime driver
/// (e.g. `MetalDriver` calling `cw-metal-worker`'s `/suspend` or `/resume`
/// endpoints, #8109 L4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DirectVmSleepOutcome {
    /// The host runtime paused or resumed the VM directly (or confirmed it was
    /// already in the target state).
    Applied,
    /// This driver does not support direct host-side VM suspend/resume; callers
    /// should use the daemon-mediated path.
    Unsupported,
    /// The host runtime explicitly refused the operation fail-closed (for
    /// example, confidential SEV-SNP VMs or epoch-fenced live migration).
    Forbidden { reason: String },
    /// The VM is currently in a conflicting lifecycle state (for example,
    /// stopping or stopped).
    Conflict { reason: String },
    /// The VM was not found on any configured host worker.
    NotFound,
}

/// What one pass over the pools did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PoolPass {
    Unchanged,
    Wrote,
    /// Something changed after it was read; the next pass plans again.
    Conflict,
}

/// Warm capacity held ahead of any environment.
#[async_trait]
pub trait RuntimePools: Send + Sync {
    /// Drain and remove any leftover legacy `SandboxWarmPool` and
    /// `SandboxTemplate` objects at `placement` once no `SandboxClaim` or
    /// `Sandbox` still references them. Run by one replica at a time.
    async fn drain_legacy_pools(&self, placement: &Placement) -> anyhow::Result<PoolPass>;

    /// How many hosts at `placement` can run a confidential member now, or
    /// `None` when that can't be known (#4281). Orchestration bounds how many
    /// confidential activations run at once from it. A placement without
    /// confidential hosts answers `Some(0)`.
    async fn confidential_hosts(&self, placement: &Placement) -> Option<u32>;
}

/// An environment's claim on a runtime, from a shared pool or cold.
#[async_trait]
pub trait RuntimeClaims: Send + Sync {
    /// Make the placement ready to hold claims.
    async fn ensure_placement(&self, placement: &Placement) -> anyhow::Result<()>;

    /// Make ready what a cold claim names: the environment's own rendering,
    /// then the empty pool `claim` selects it through. If the pool can't be
    /// made, the rendering is removed again. Each step's error says which.
    /// `authorized` is the SHA-256 of the init data confidential storage
    /// authorized when the runtime is measured, and `None` otherwise; the
    /// driver refuses a mismatch before writing anything, as it does when it
    /// publishes or refreshes a runtime.
    async fn prepare_cold_claim(
        &self,
        placement: &Placement,
        intent: &RenderingIntent,
        claim: &ClaimOpts,
        authorized: Option<&[u8; 32]>,
    ) -> anyhow::Result<()>;

    /// Create the environment's claim, or find it if it exists. Its identity
    /// is not converged yet: that is
    /// [`reconcile_identity`](RuntimeLifecycle::reconcile_identity).
    async fn claim(&self, placement: &Placement, claim: &ClaimOpts) -> anyhow::Result<ClaimRef>;

    /// Like [`Self::claim`], returning the claim's initial resourceVersion and
    /// whether this call freshly created it (#6790).
    async fn claim_with_details(
        &self,
        placement: &Placement,
        claim: &ClaimOpts,
    ) -> anyhow::Result<ClaimCreated> {
        let claim = self.claim(placement, claim).await?;
        Ok(ClaimCreated {
            claim,
            resource_version: None,
            freshly_created: false,
            member_ip: None,
            inline_bound: false,
            host_public_key_openssh: None,
            defaults_generation: None,
            daemon_ready: false,
            node_name: None,
            claim_timing: None,
        })
    }
}

/// An environment's runtime over its life.
#[async_trait]
pub trait RuntimeLifecycle: Send + Sync {
    /// Whether this driver can render `intent` at all, refusing with the
    /// reason: an isolation it can't provide, or a deployment that lacks what
    /// the intent needs.
    fn check_rendering(&self, intent: &RenderingIntent) -> anyhow::Result<()>;

    /// Whether the runtime `intent` would run on is a managed one, or a
    /// diagnostic one this deployment allows.
    fn check_runtime_profile(&self, intent: &RenderingIntent) -> Result<(), String>;

    /// Whether a `MetalDriver` backend is configured on this runtime driver
    /// (#8109). Defaults to `false` for non-metal drivers.
    fn has_metal_driver(&self) -> bool {
        false
    }

    /// Whether `organization_id` is explicitly opted into `metal-v2` on this
    /// runtime driver (#8109). Always fails closed (`false`) when `MetalDriver`
    /// is unconfigured or the organization is not allowlisted.
    fn metal_v2_allowed_for_org(&self, _organization_id: &str) -> bool {
        false
    }

    /// Whether R2 UFFD snapshot upload and cold lazy wake are configured on
    /// this runtime driver (`CW_METAL_R2_GATEWAY_URL`, #8538/#8539).
    fn metal_r2_uffd_enabled(&self) -> bool {
        false
    }

    /// Stream an indexed `metal-v2` snapshot's AEAD-encrypted RAM chunks to the
    /// configured R2 gateway (`POST /v1/snapshots/{id}/upload-r2`). Non-metal
    /// drivers and unconfigured gateways fail closed.
    async fn upload_metal_snapshot_to_r2(
        &self,
        req: metal::UploadSnapshotR2Params,
    ) -> anyhow::Result<metal::UploadSnapshotR2Response> {
        let _ = req;
        anyhow::bail!(
            "metal-v2 R2 snapshot upload requires MetalDriver (CW_METAL_WORKER_ENDPOINTS is not configured)"
        )
    }

    /// Creates or O(1)-forks a persistent volume on a `metal-v2` worker node.
    async fn ensure_metal_volume(
        &self,
        node_name: Option<&str>,
        req: codewire_metal_types::volumes::EnsureVolumeRequest,
    ) -> anyhow::Result<(String, codewire_metal_types::volumes::WorkerVolumeInfo)> {
        let _ = (node_name, req);
        anyhow::bail!(
            "persistent volumes require MetalDriver (CW_METAL_WORKER_ENDPOINTS is not configured)"
        )
    }

    /// Deletes an unattached persistent volume on a `metal-v2` worker node.
    async fn delete_metal_volume(&self, node_name: &str, volume_id: &str) -> anyhow::Result<()> {
        let _ = (node_name, volume_id);
        anyhow::bail!(
            "persistent volumes require MetalDriver (CW_METAL_WORKER_ENDPOINTS is not configured)"
        )
    }

    /// Launch a `metal-v2` VM via `userfaultfd` lazy memory paging from a peer
    /// worker or configured R2 gateway (#8538/#8539/#8540). Non-metal drivers
    /// fail closed.
    async fn uffd_lazy_wake_metal_vm(
        &self,
        req: metal::UffdLazyWakeRequest,
    ) -> anyhow::Result<metal::UffdLazyWakeReceipt> {
        let _ = req;
        anyhow::bail!(
            "metal-v2 UFFD lazy wake requires MetalDriver (CW_METAL_WORKER_ENDPOINTS is not configured)"
        )
    }

    /// Hibernate a `metal-v2` VM by capturing a sparse snapshot and uploading
    /// its AEAD-encrypted RAM chunks to the configured R2 gateway (#8538/#8539).
    /// Non-metal drivers and unconfigured gateways return
    /// [`metal::MetalUffdHibernateOutcome::Unconfigured`].
    async fn hibernate_metal_vm_to_r2(
        &self,
        req: metal::MetalUffdHibernateRequest,
    ) -> anyhow::Result<metal::MetalUffdHibernateOutcome> {
        let _ = req;
        Ok(metal::MetalUffdHibernateOutcome::Unconfigured)
    }

    /// Wake a hibernated `metal-v2` VM from its staged R2 UFFD snapshot via
    /// `LaunchMode::UffdLazyWake` (#8538/#8539). Non-metal drivers and
    /// unconfigured gateways return
    /// [`metal::MetalUffdWakeOutcome::UnconfiguredOrNoSnapshot`].
    async fn wake_metal_vm_from_r2_uffd(
        &self,
        req: metal::MetalUffdWakeRequest,
    ) -> anyhow::Result<metal::MetalUffdWakeOutcome> {
        let _ = req;
        Ok(metal::MetalUffdWakeOutcome::UnconfiguredOrNoSnapshot)
    }

    /// Execute a cryptographically epoch-fenced live migration of a `metal-v2`
    /// VM onto `target_node` (#8109 M2). Non-metal drivers fail closed.
    async fn live_migrate_metal_vm(
        &self,
        vm_id: &str,
        target_node: &str,
    ) -> anyhow::Result<metal::LiveMigrationReceipt> {
        let _ = (vm_id, target_node);
        anyhow::bail!(
            "metal-v2 live migration requires MetalDriver (CW_METAL_WORKER_ENDPOINTS is not configured)"
        )
    }

    /// Whether `node_name` is a configured `metal-v2` worker node (#8109 M2).
    fn has_metal_node(&self, _node_name: &str) -> bool {
        false
    }

    /// List all VMs currently tracked on `node_name` (`GET /v1/vms`) (#8109 M2).
    async fn list_metal_node_vms(
        &self,
        _node_name: &str,
    ) -> anyhow::Result<Vec<codewire_metal_types::types::VmRecord>> {
        Ok(Vec::new())
    }

    /// Snapshot `GET /v1/capacity` across all reachable `metal-v2` worker nodes
    /// (#8109 M2).
    async fn list_metal_capacities(
        &self,
    ) -> anyhow::Result<Vec<codewire_metal_types::types::NodeCapacity>> {
        Ok(Vec::new())
    }

    /// Cordon a `metal-v2` worker node so no new VMs are placed on it (#8109 M2).
    async fn cordon_metal_node(
        &self,
        node_name: &str,
    ) -> anyhow::Result<codewire_metal_types::types::NodeCordonResponse> {
        let _ = node_name;
        anyhow::bail!(
            "metal-v2 node cordon requires MetalDriver (CW_METAL_WORKER_ENDPOINTS is not configured)"
        )
    }

    /// Uncordon a `metal-v2` worker node after maintenance/reboot (#8109 M2).
    async fn uncordon_metal_node(
        &self,
        node_name: &str,
    ) -> anyhow::Result<codewire_metal_types::types::NodeCordonResponse> {
        let _ = node_name;
        anyhow::bail!(
            "metal-v2 node uncordon requires MetalDriver (CW_METAL_WORKER_ENDPOINTS is not configured)"
        )
    }

    /// Cordon `node_name`, live-migrate all running non-confidential VMs off it
    /// with bounded parallelism, and verify 0 active VMs remain (#8109 M2).
    async fn drain_metal_node(
        &self,
        node_name: &str,
        max_concurrency: usize,
    ) -> anyhow::Result<metal::MetalNodeDrainReport> {
        let _ = (node_name, max_concurrency);
        anyhow::bail!(
            "metal-v2 node drain requires MetalDriver (CW_METAL_WORKER_ENDPOINTS is not configured)"
        )
    }

    /// Fetch host-side VM telemetry snapshots across all configured `metal-v2`
    /// worker nodes (#8552). Non-metal drivers return an empty list.
    async fn list_metal_telemetry(&self) -> anyhow::Result<Vec<metal::VmTelemetrySnapshot>> {
        Ok(Vec::new())
    }

    /// Fetch fresh host-side telemetry for a single `metal-v2` VM (#8552).
    /// Non-metal drivers fail closed.
    async fn fetch_metal_vm_telemetry(
        &self,
        environment_id: &str,
    ) -> anyhow::Result<metal::VmTelemetrySnapshot> {
        let _ = environment_id;
        anyhow::bail!(
            "metal-v2 VM telemetry requires MetalDriver (CW_METAL_WORKER_ENDPOINTS is not configured)"
        )
    }

    /// Apply host-enforced live cgroup v2 `cpu.max` throttling (or restore
    /// `100%` quota) on a `metal-v2` VM (#8552). Non-metal drivers fail closed.
    async fn throttle_metal_vm(
        &self,
        environment_id: &str,
        req: metal::ThrottleVmRequest,
    ) -> anyhow::Result<metal::ThrottleVmResponse> {
        let _ = (environment_id, req);
        anyhow::bail!(
            "metal-v2 containment requires MetalDriver (CW_METAL_WORKER_ENDPOINTS is not configured)"
        )
    }

    /// Apply host-enforced quarantine containment (TAP eBPF lockdown,
    /// `vm.pause`, optional forensic snapshot) on a `metal-v2` VM (#8552).
    /// Non-metal drivers fail closed.
    async fn quarantine_metal_vm(
        &self,
        environment_id: &str,
        req: metal::QuarantineVmRequest,
    ) -> anyhow::Result<metal::QuarantineVmResponse> {
        let _ = (environment_id, req);
        anyhow::bail!(
            "metal-v2 containment requires MetalDriver (CW_METAL_WORKER_ENDPOINTS is not configured)"
        )
    }

    /// Lift host-enforced quarantine on a `metal-v2` VM (#8552). Non-metal
    /// drivers fail closed.
    async fn unquarantine_metal_vm(
        &self,
        environment_id: &str,
        req: metal::UnquarantineVmRequest,
    ) -> anyhow::Result<metal::QuarantineVmResponse> {
        let _ = (environment_id, req);
        anyhow::bail!(
            "metal-v2 containment requires MetalDriver (CW_METAL_WORKER_ENDPOINTS is not configured)"
        )
    }

    /// Evaluate correlated anti-abuse signals and enforce host-side containment
    /// (`throttle` / `quarantine`) on a `metal-v2` VM (#8552). Non-metal
    /// drivers fail closed.
    async fn evaluate_and_contain_metal_vm(
        &self,
        environment_id: &str,
        scorer: &metal::AntiAbuseScorer,
        input: &metal::AbuseScoreInput,
    ) -> anyhow::Result<metal::AbuseVerdict> {
        let _ = (environment_id, scorer, input);
        anyhow::bail!(
            "metal-v2 anti-abuse containment requires MetalDriver (CW_METAL_WORKER_ENDPOINTS is not configured)"
        )
    }

    /// Directly pause a running VM via the host runtime (e.g. `MetalDriver`
    /// calling `POST /v1/vms/{vm_id}/suspend`) without the legacy K8s Pod
    /// daemon `ANSWER_LEAD` wait (#8109 L4).
    async fn direct_suspend_vm(
        &self,
        placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<DirectVmSleepOutcome> {
        let _ = (placement, environment_id);
        Ok(DirectVmSleepOutcome::Unsupported)
    }

    /// Directly resume a paused VM via the host runtime (e.g. `MetalDriver`
    /// calling `POST /v1/vms/{vm_id}/resume`) without the legacy 2.5s K8s Pod
    /// settle wait (#8109 L4).
    async fn direct_resume_vm(
        &self,
        placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<DirectVmSleepOutcome> {
        let _ = (placement, environment_id);
        Ok(DirectVmSleepOutcome::Unsupported)
    }

    /// The init data the runtime for `intent` is measured with, as this
    /// driver renders it; `None` when that runtime isn't measured.
    /// Confidential storage authorizes exactly these bytes before the runtime
    /// is published.
    fn measured_init_data(&self, intent: &RenderingIntent) -> anyhow::Result<Option<String>>;

    /// Observe an environment's runtime as it stands now.
    async fn probe(
        &self,
        placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<RuntimeProbe>;

    /// As [`Self::probe`], hinting the expected Sandbox/Pod name so drivers
    /// can fetch Claim, Sandbox, and Pod in one parallel round trip.
    async fn probe_known(
        &self,
        placement: &Placement,
        environment_id: &str,
        known_member: &str,
    ) -> anyhow::Result<RuntimeProbe> {
        let _ = known_member;
        self.probe(placement, environment_id).await
    }

    /// Probe one exact `SandboxClaim` by name (e.g. `sandbox-<env_id>-r<gen>`
    /// while both old and staged claims coexist during a checkpoint restore).
    async fn probe_claim(
        &self,
        placement: &Placement,
        environment_id: &str,
        claim_name: &str,
    ) -> anyhow::Result<RuntimeProbe> {
        self.probe_known(placement, environment_id, claim_name)
            .await
    }

    /// Every runtime at a placement, as it stands now.
    async fn list_members(&self, placement: &Placement) -> anyhow::Result<Vec<RuntimeMember>>;

    /// The environment's current members, and the one the backend recorded if
    /// it still exists. Refuses an incomplete identity.
    async fn members(
        &self,
        placement: &Placement,
        environment_id: &str,
        known_member: &str,
    ) -> anyhow::Result<Vec<Incarnation>>;

    /// Ask for the claim's runtime to scale down: its Pod goes and its volume
    /// stays, which is a stop (agent-sandbox's `operatingMode: Suspended`). It is
    /// not the `suspended` state, where a `standard` VM pauses in its running Pod.
    /// This is not evidence it has scaled down.
    async fn scale_down(&self, claim: &ClaimRef) -> anyhow::Result<()>;

    /// Wait until the claim's runtime is scaled down and every one of `previous`
    /// and any replacement is gone. The result is what `scale_up` requires.
    async fn wait_scaled_down(
        &self,
        claim: &ClaimRef,
        known_member: &str,
        previous: &[Incarnation],
        timeout: Duration,
    ) -> anyhow::Result<ScaledDownRuntime>;

    /// Converge the runtime's identity for the claim's generation.
    async fn reconcile_identity(&self, claim: &ClaimRef) -> anyhow::Result<()>;

    /// Start the exact runtime whose scale-down was observed.
    async fn scale_up(
        &self,
        claim: &ClaimRef,
        suspended: &ScaledDownRuntime,
        support_image: &str,
    ) -> anyhow::Result<()>;

    /// Wait until the environment's runtime reports ready.
    async fn wait_ready(
        &self,
        placement: &Placement,
        environment_id: &str,
        timeout: Duration,
    ) -> anyhow::Result<()>;

    /// Wait until a specific named claim (`sandbox-<env_id>-r<gen>`, #6819)
    /// reports Ready.
    async fn wait_claim_ready(
        &self,
        placement: &Placement,
        environment_id: &str,
        claim_name: &str,
        timeout: Duration,
    ) -> anyhow::Result<()> {
        let _ = claim_name;
        self.wait_ready(placement, environment_id, timeout).await
    }

    /// Remove ONLY one specific incarnation (`claim_name` + its Sandbox CR +
    /// Pod + PVC) and wait until absent, leaving any sibling incarnation for
    /// the same environment untouched (#6819).
    async fn delete_incarnation(
        &self,
        placement: &Placement,
        claim_name: &str,
        known_member: &str,
        recorded_pvc_name: Option<&str>,
        timeout: Duration,
    ) -> anyhow::Result<()> {
        let _ = (
            placement,
            claim_name,
            known_member,
            recorded_pvc_name,
            timeout,
        );
        Ok(())
    }

    /// Whether a placement still exists at all.
    async fn placement_exists(&self, placement: &Placement) -> anyhow::Result<bool>;

    /// Remove the environment's runtime and storage, and wait until they have
    /// gone.
    async fn tear_down(
        &self,
        placement: &Placement,
        teardown: &RuntimeTeardown<'_>,
    ) -> anyhow::Result<()>;

    /// The incarnation the environment's claim currently points at, if it
    /// exists.
    async fn current_member(
        &self,
        placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<Option<Incarnation>>;

    /// The name the environment's current runtime has or will have. One read
    /// fewer than [`current_member`](Self::current_member), and it doesn't
    /// require the runtime to exist.
    async fn member_name(
        &self,
        placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<String>;

    /// The incarnation holding this name now, if any, whoever controls it.
    async fn member_named(
        &self,
        placement: &Placement,
        member_name: &str,
    ) -> anyhow::Result<Option<Incarnation>>;

    /// Ask for the environment's runtime to scale down, for a caller that holds
    /// no claim: the runtime is the one its claim's status names now, so unlike
    /// [`scale_down`](Self::scale_down) this doesn't fence on the claim's identity.
    /// This is not evidence it has scaled down.
    async fn scale_down_current(
        &self,
        placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<()>;

    /// Ask for the environment's runtime to run again, re-pinned to
    /// `support_image`. The counterpart of
    /// [`scale_down_current`](Self::scale_down_current), found the same way.
    async fn scale_up_current(
        &self,
        placement: &Placement,
        environment_id: &str,
        support_image: &str,
    ) -> anyhow::Result<()>;

    /// Replace exactly this incarnation, re-pinned to `support_image`. It never
    /// touches a newer one.
    async fn replace_member(
        &self,
        placement: &Placement,
        environment_id: &str,
        member: &Incarnation,
        support_image: &str,
    ) -> anyhow::Result<MemberReplacement>;

    /// Wait until a ready incarnation other than `previous` has taken its name.
    async fn wait_replacement(
        &self,
        placement: &Placement,
        previous: &Incarnation,
        timeout: Duration,
    ) -> anyhow::Result<Incarnation>;

    /// The environment's incarnation that has ended and that a retry must
    /// replace. A healthy or still-starting one is never returned.
    async fn terminal_member(
        &self,
        placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<Option<Incarnation>>;

    /// Publish the measured confidential runtime `intent` describes, so that
    /// the incarnation replacing `member_name` runs it. `authorized` is the
    /// SHA-256 of the init data confidential storage authorized for it: the
    /// driver refuses, before writing anything, a runtime whose own init data
    /// differs. Returns what
    /// [`wait_measured_runtime`](Self::wait_measured_runtime) waits to see.
    async fn publish_measured_runtime(
        &self,
        placement: &Placement,
        environment_id: &str,
        member_name: &str,
        intent: &RenderingIntent,
        authorized: &[u8; 32],
    ) -> anyhow::Result<String>;

    /// Wait until this exact incarnation shows the published measured runtime:
    /// the proof that its replacement will run it.
    async fn wait_measured_runtime(
        &self,
        placement: &Placement,
        member: &Incarnation,
        measured: &str,
        timeout: Duration,
    ) -> anyhow::Result<()>;

    /// Bring the claim's suspended runtime to `intent` before it resumes. It
    /// never changes a running incarnation. With hosted egress on, a Sandbox
    /// made before it moves to `intent`'s broker-mode render here (#4000). A measured runtime takes the
    /// SHA-256 of its authorized init data, as
    /// [`publish_measured_runtime`](Self::publish_measured_runtime) does; any
    /// other takes none.
    async fn refresh_bootstrap(
        &self,
        claim: &ClaimRef,
        intent: &RenderingIntent,
        suspended: &ScaledDownRuntime,
        authorized: Option<&[u8; 32]>,
    ) -> anyhow::Result<()>;
}

/// What the bind reads of an environment's runtime (#3628 PR 5a). Each method
/// is one read, or one write of the bind's §5.6 enforcement; the bind's
/// checks stay in orchestration and read what these return.
#[async_trait]
pub trait RuntimeObservations: Send + Sync {
    /// Read the claim's chain once, without waiting. Every link's controller
    /// reference is verified, or this fails.
    async fn observe(&self, claim: &ClaimRef) -> anyhow::Result<RuntimeObservation>;

    /// Like [`Self::observe`], when the adopted runtime's name is already known
    /// so the driver can read Claim, Sandbox and Pod in a single parallel
    /// round trip (#6790). Every link is still read live and verified.
    async fn observe_known(
        &self,
        claim: &ClaimRef,
        _runtime_name: &str,
    ) -> anyhow::Result<RuntimeObservation> {
        self.observe(claim).await
    }

    /// Read again the incarnation holding this name; `None` when it is gone.
    async fn observe_member(
        &self,
        placement: &Placement,
        member_name: &str,
    ) -> anyhow::Result<Option<MemberFacts>>;

    /// Returns a freshly cached, positively attested settled Pod snapshot for
    /// `(placement.namespace, member_name)` when available, or `None` to force
    /// a live `observe_member` read.
    fn cached_member(&self, _placement: &Placement, _member_name: &str) -> Option<MemberFacts> {
        None
    }

    /// Seed the driver's O(1) route cache from a persisted backend node name
    /// (`sandbox_environment_backend.node_name`) so subsequent operations hit
    /// the owning worker directly without `O(N)` multi-node scans (#8837).
    fn hint_environment_node(
        &self,
        _placement: &Placement,
        _environment_id: &str,
        _member_name: &str,
        _node_name: &str,
    ) {
    }

    /// The incarnation the environment's claim names now, through its runtime.
    async fn current_member_facts(
        &self,
        placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<MemberFacts>;

    /// The workspace volume the claim's runtime owns, found through what the
    /// backend recorded.
    async fn workspace_volume(
        &self,
        placement: &Placement,
        volume: &VolumeRef,
    ) -> anyhow::Result<WorkspaceVolume>;

    /// Return once the observed incarnation changed, polling only it every
    /// `poll`, or once `fallback` elapses. A failed read counts as unchanged.
    async fn wait_member_change(
        &self,
        placement: &Placement,
        observation: &RuntimeObservation,
        poll: Duration,
        fallback: Duration,
    );

    /// Return on the first change to the claim after the observation, or once
    /// `fallback` elapses.
    async fn wait_claim_change(
        &self,
        placement: &Placement,
        observation: &RuntimeObservation,
        fallback: Duration,
    );

    /// Watches `claim` from `resource_version` until the controller populates
    /// `status.sandbox.name`, then reads the adopted Sandbox and Pod in one
    /// parallel round trip (#6790). Defaults to sleeping `fallback` and
    /// returning `Ok(None)` for drivers without watch support.
    async fn observe_after_adoption(
        &self,
        _claim: &ClaimRef,
        _resource_version: Option<&str>,
        fallback: Duration,
    ) -> anyhow::Result<Option<RuntimeObservation>> {
        tokio::time::sleep(fallback).await;
        Ok(None)
    }

    /// Wait until the claim's chain, still exactly `chain`, has converged.
    async fn wait_runtime_identity(
        &self,
        claim: &ClaimRef,
        chain: &VerifiedChain,
        timeout: Duration,
    ) -> anyhow::Result<()>;

    /// Re-pin the environment's runtime to `support_image` (§5.6).
    async fn repin_daemon_image(
        &self,
        placement: &Placement,
        environment_id: &str,
        support_image: &str,
    ) -> anyhow::Result<()>;

    /// Mark `runtime`, as the bind read it, as having held its workspace, so
    /// no later incarnation creates its disks afresh (#5602). Nothing changes
    /// for a runtime that never creates them, or once it is marked.
    async fn mark_vm_state_existing(
        &self,
        placement: &Placement,
        runtime: &RuntimeFacts,
    ) -> anyhow::Result<()>;

    /// Sets or clears `CODEWIRE_VM_RESTORE_GENERATION` on a `standard`
    /// Sandbox's pod template (#6647). No-op on non-`standard` Sandboxes.
    async fn set_vm_restore_generation(
        &self,
        placement: &Placement,
        environment_id: &str,
        generation: Option<u64>,
    ) -> anyhow::Result<()>;

    /// Sets or clears `CODEWIRE_VM_RESTORE_GENERATION` on the `Sandbox` bound
    /// to one exact `SandboxClaim` name (avoiding dual-claim ambiguity during
    /// staged checkpoint restores, #6819).
    async fn set_claim_vm_restore_generation(
        &self,
        placement: &Placement,
        claim_name: &str,
        generation: Option<u64>,
    ) -> anyhow::Result<()> {
        let _ = (placement, claim_name, generation);
        Ok(())
    }

    /// Delete exactly this incarnation, only while it holds this UID (§5.6).
    async fn delete_refused_member(
        &self,
        placement: &Placement,
        member: &Incarnation,
    ) -> anyhow::Result<()>;

    /// When the workspace volume `probe` found was created, for the start
    /// marks; `None` when there is none, it is not bound yet, or the volume
    /// bound to that name belongs to another incarnation of the claim.
    async fn volume_created_at(
        &self,
        placement: &Placement,
        probe: &RuntimeProbe,
    ) -> anyhow::Result<Option<k8s_openapi::jiff::Timestamp>>;
}

/// How the workspace-binding service learns who is calling and what it is
/// (#3628 PR 5b, design §4). Each method is one review or one read; the
/// service keeps §4's order and every decision. Between
/// [`review_member_credential`](Self::review_member_credential) and
/// [`attested_member`](Self::attested_member) it applies the namespace check
/// and the per-member slot, so no request limit crosses this trait.
/// Expected stamped identity of a direct warm-pool Pod returned by
/// `PATCH Pod` before pre-populating the positive attestation cache.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectPodAttestationExpectation<'a> {
    pub namespace: &'a str,
    pub pod_name: &'a str,
    pub pod_uid: &'a str,
    pub pod_ip: &'a str,
    pub environment_id: &'a str,
    pub organization_id: &'a str,
    pub operation_generation: i64,
}

#[async_trait]
pub trait RuntimeAttestation: Send + Sync {
    /// Authenticate an incarnation's credential for the binding audience: the
    /// only authentication. The identity it returns can be built nowhere else.
    /// May reuse a short-TTL positive verified entry for burst binding calls;
    /// credential-minting RPCs use [`Self::review_member_credential_live`].
    async fn review_member_credential(
        &self,
        headers: &axum::http::HeaderMap,
    ) -> Result<
        codewire_server_core::pod_identity::VerifiedPodIdentity,
        codewire_server_core::pod_identity::PodIdentityError,
    >;

    /// Always performs a live `TokenReview` bypassing the short-TTL cache
    /// (used by credential-minting RPCs such as `IssueIdentityToken`).
    async fn review_member_credential_live(
        &self,
        headers: &axum::http::HeaderMap,
    ) -> Result<
        codewire_server_core::pod_identity::VerifiedPodIdentity,
        codewire_server_core::pod_identity::PodIdentityError,
    > {
        self.review_member_credential(headers).await
    }

    /// Always performs a live review of the host-only Sandbox API proxy
    /// credential (`codewire.internal.sandbox-api-proxy.v1` on Kubernetes, or
    /// `cwmv2.sandbox-api.<vm_id>.<secret>` on Metal V2) for
    /// `WorkspaceBindingService.IssueSandboxApiToken` (#8587). Rejects
    /// guest-mounted workspace-binding tokens.
    async fn review_sandbox_api_proxy_credential(
        &self,
        _headers: &axum::http::HeaderMap,
    ) -> Result<
        codewire_server_core::pod_identity::VerifiedPodIdentity,
        codewire_server_core::pod_identity::PodIdentityError,
    > {
        Err(codewire_server_core::pod_identity::PodIdentityError::Unauthenticated)
    }

    /// The incarnation the reviewed identity names, read by its namespace and
    /// name; `None` when there is none. The caller compares its UID with the
    /// reviewed one. May be served from a short-TTL positive cache for settled
    /// bound Pods; use [`Self::attested_member_live`] for post-wait re-reads.
    async fn attested_member(
        &self,
        identity: &codewire_server_core::pod_identity::VerifiedPodIdentity,
    ) -> anyhow::Result<Option<MemberFacts>>;

    /// Always performs a live read of the incarnation named by `identity`
    /// (bypassing any short-TTL metadata cache and reconciling the cache with
    /// the live result). Used by `BindWorkspace` §4.6 post-wait re-reads.
    async fn attested_member_live(
        &self,
        identity: &codewire_server_core::pod_identity::VerifiedPodIdentity,
    ) -> anyhow::Result<Option<MemberFacts>> {
        self.attested_member(identity).await
    }

    /// Authenticate cw-egress calling `EgressService` (#4000): the egress-node
    /// audience, cw-egress's service account, and a Pod in `namespace`. The
    /// caller then reads cw-egress's node from its live Pod.
    async fn review_egress_node(
        &self,
        headers: &axum::http::HeaderMap,
        namespace: &str,
    ) -> Result<
        codewire_server_core::pod_identity::VerifiedPodIdentity,
        codewire_server_core::pod_identity::PodIdentityError,
    >;

    /// Authenticate the credential service reporting credential uses to
    /// `SandboxAuditService` (#6189): the credential-service audience, its
    /// service account, and a Pod in `namespace`. A runtime with no
    /// TokenReview answers unavailable.
    async fn review_credential_service(
        &self,
        _headers: &axum::http::HeaderMap,
        _namespace: &str,
    ) -> Result<
        codewire_server_core::pod_identity::VerifiedPodIdentity,
        codewire_server_core::pod_identity::PodIdentityError,
    > {
        Err(codewire_server_core::pod_identity::PodIdentityError::Unavailable)
    }

    /// Authenticate the coordinator reporting tailnet client access to
    /// `SandboxAuditService` (#6189): the coordinator audience, its service
    /// account, and a Pod in `namespace`. A runtime with no TokenReview
    /// answers unavailable.
    async fn review_coordinator(
        &self,
        _headers: &axum::http::HeaderMap,
        _namespace: &str,
    ) -> Result<
        codewire_server_core::pod_identity::VerifiedPodIdentity,
        codewire_server_core::pod_identity::PodIdentityError,
    > {
        Err(codewire_server_core::pod_identity::PodIdentityError::Unavailable)
    }

    /// Authenticate a guest's egress token that cw-egress forwarded: the
    /// egress audience and the sandbox service account, in `namespace`.
    async fn review_egress_guest(
        &self,
        token: &str,
        namespace: &str,
    ) -> Result<
        codewire_server_core::pod_identity::VerifiedPodIdentity,
        codewire_server_core::pod_identity::PodIdentityError,
    >;

    /// Authenticate a `cw-metal-worker` Pod's projected image-pull token
    /// forwarded by `cw-egress` strictly for Phase-1 `ImagePull` pre-seeding
    /// (#8109): the `MetalWorkerImagePull` audience and `cw-metal-worker`
    /// service account in `server_namespace`.
    async fn review_metal_worker_image_pull(
        &self,
        _token: &str,
        _server_namespace: &str,
    ) -> Result<
        codewire_server_core::pod_identity::VerifiedPodIdentity,
        codewire_server_core::pod_identity::PodIdentityError,
    > {
        Err(codewire_server_core::pod_identity::PodIdentityError::Unauthenticated)
    }

    /// The Pod of this name in `namespace`, any role; `None` when there is
    /// none. The caller compares its UID. May be served from a short-TTL
    /// positive cache for settled Pods; use [`Self::attested_pod_live`] for
    /// open-stream liveness rechecks.
    async fn attested_pod(
        &self,
        namespace: &str,
        name: &str,
    ) -> anyhow::Result<Option<MemberFacts>>;

    /// Always performs a live read of `namespace/name` (bypassing any
    /// short-TTL metadata cache and reconciling the cache with the live
    /// result). Used by `WatchAssignment` rechecks.
    async fn attested_pod_live(
        &self,
        namespace: &str,
        name: &str,
    ) -> anyhow::Result<Option<MemberFacts>> {
        self.attested_pod(namespace, name).await
    }

    /// Live Kubernetes-attested IP addresses of any running, non-terminating
    /// `cw-metal-vmm-holder` Pod on `node_name` in `server_namespace` (or the
    /// runtime's configured `server_namespace` when `None`). Fail-closed:
    /// returns an empty list on direct-mode nodes without a holder Pod or on
    /// runtimes without Kubernetes Pod attestation (#8109).
    async fn attested_metal_vmm_holder_ips(
        &self,
        _server_namespace: Option<&str>,
        _node_name: &str,
        _live: bool,
    ) -> anyhow::Result<Vec<std::net::IpAddr>> {
        Ok(Vec::new())
    }

    /// Evicts any cached `TokenReview` and Pod metadata entries for `pod_uid`.
    fn invalidate_pod_attestation(&self, _pod_uid: &str) {}

    /// Evicts any cached `TokenReview` and Pod metadata entries for
    /// `namespace/pod_name`.
    fn invalidate_pod_name_attestation(&self, _namespace: &str, _pod_name: &str) {}

    /// Pre-populates the short-TTL positive Pod attestation cache from a
    /// `PATCH Pod` response only after verifying exact namespace, pod name,
    /// Pod UID, Pod IP, running/non-terminating state, and stamped identity
    /// labels. Falls back to fail-closed invalidation on any mismatch.
    fn observe_patched_direct_pod_attestation(
        &self,
        expected: &DirectPodAttestationExpectation<'_>,
        _facts: &MemberFacts,
    ) {
        self.invalidate_pod_name_attestation(expected.namespace, expected.pod_name);
    }

    /// Evicts any cached `TokenReview` and Pod metadata entries associated
    /// with `environment_id` (optionally scoped to `namespace`).
    fn invalidate_environment_attestation(&self, _namespace: Option<&str>, _environment_id: &str) {}

    /// Every NetworkPolicy in `namespace`, with its name (#4000 P6 and #4964,
    /// the egress lockdown's out-of-band check, which compares each one that
    /// selects the guest).
    async fn workspace_network_policies(
        &self,
        namespace: &str,
    ) -> anyhow::Result<Vec<NamedNetworkPolicy>>;

    /// The NetworkPolicy the sandbox controller makes from a workspace
    /// template of `isolation` for the Sandboxes whose template hash is
    /// `template_ref_hash`, in the form [`Self::workspace_network_policies`]
    /// reads it back. `None` when this deployment leaves workspace
    /// NetworkPolicies to someone else.
    fn rendered_template_network_policy(
        &self,
        isolation: Isolation,
        template_ref_hash: &str,
    ) -> anyhow::Result<Option<NetworkPolicyFacts>>;

    /// The static cluster-owned `cw-direct-warm-pool` NetworkPolicy rendered
    /// for broker-mode direct warm-pool Pods (#7060), in the form
    /// [`Self::workspace_network_policies`] reads back.
    fn rendered_direct_warm_pool_network_policy(
        &self,
        _isolation: Isolation,
    ) -> anyhow::Result<Option<NetworkPolicyFacts>> {
        Ok(None)
    }

    /// The static cluster-owned `cw-direct-warm-claimed` NetworkPolicy rendered
    /// for claimed broker-mode direct warm-pool Pods (#7140), in the form
    /// [`Self::workspace_network_policies`] reads back.
    fn rendered_direct_warm_claimed_network_policy(
        &self,
        _isolation: Isolation,
        _runtime_class: Option<&str>,
    ) -> anyhow::Result<Option<NetworkPolicyFacts>> {
        Ok(None)
    }

    /// The NetworkPolicy this runtime renders for the workspace of
    /// `environment_id`: what [`Self::workspace_network_policies`] reads back
    /// while nobody has changed it. `None` when this deployment leaves
    /// workspace NetworkPolicies to someone else, so there is no rendering
    /// to compare with.
    fn rendered_workspace_network_policy(
        &self,
        namespace: &str,
        environment_id: &str,
        isolation: Isolation,
        runtime_class: Option<&str>,
    ) -> anyhow::Result<Option<NetworkPolicyFacts>>;

    /// The runtime of this name; `None` when there is none.
    async fn attested_runtime(
        &self,
        placement: &Placement,
        name: &str,
    ) -> anyhow::Result<Option<RuntimeFacts>>;

    /// The transport zone the incarnation's node is labelled with, if any.
    async fn member_transport_zone(&self, member: &MemberFacts) -> anyhow::Result<Option<String>>;

    /// The environment's direct-UDP endpoints; empty when it has none.
    async fn direct_udp_endpoints(
        &self,
        placement: &Placement,
        environment_id: &str,
    ) -> Vec<String>;

    /// Whether `environment_id`'s direct-UDP Service is currently deferred
    /// post-`running` on this replica so an empty `direct_udp_endpoints` is
    /// expected until the background task completes.
    fn direct_udp_endpoint_deferred(&self, _placement: &Placement, _environment_id: &str) -> bool {
        false
    }
}

/// How a running environment changes size without losing its identity.
#[async_trait]
pub trait RuntimeResize: Send + Sync {
    /// What the environment's current member runs, and whether it can change
    /// CPU and memory without a restart.
    async fn resize_state(
        &self,
        placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<ResizeState>;

    /// Record the size the environment's next member should have.
    async fn set_desired_size(
        &self,
        placement: &Placement,
        environment_id: &str,
        cpu_millicores: i32,
        memory_mb: i32,
        disk_gb: i32,
    ) -> anyhow::Result<()>;

    /// Change this exact member's CPU and memory, and wait until it runs them.
    /// It never restarts or replaces the member. A size the member's host can
    /// never fit fails with [`PodResizeInfeasible`].
    async fn resize_in_place(
        &self,
        placement: &Placement,
        environment_id: &str,
        member_uid: &str,
        cpu_millicores: i32,
        memory_mb: i32,
        timeout: Duration,
    ) -> anyhow::Result<ResizeState>;

    /// What a failed in-place resize left on this exact member, withdrawing a
    /// request still pending. Sizes are `(cpu_millicores, memory_mb)`.
    async fn settle_failed_resize(
        &self,
        placement: &Placement,
        environment_id: &str,
        member_uid: &str,
        previous: (i32, i32),
        requested: (i32, i32),
        timeout: Duration,
    ) -> FailedLiveResize;
}

/// An environment's persistent volume, found through what the backend recorded
/// and never by name alone.
#[async_trait]
pub trait RuntimeStorage: Send + Sync {
    /// The volume as it is now. Fails if the environment has none.
    async fn volume(
        &self,
        placement: &Placement,
        volume: &VolumeRef,
    ) -> anyhow::Result<VolumeIdentity>;

    /// The volume, if it can grow to this size. Writes nothing.
    async fn check_volume_growth(
        &self,
        placement: &Placement,
        volume: &VolumeRef,
        disk_gb: i32,
    ) -> anyhow::Result<VolumeIdentity>;

    /// Ask for the volume to grow to this size. This is not evidence it has.
    async fn grow_volume(
        &self,
        placement: &Placement,
        volume: &VolumeRef,
        disk_gb: i32,
    ) -> anyhow::Result<()>;

    /// Wait until the volume has grown, or until only a new member can finish
    /// growing it. It never replaces the member itself.
    async fn wait_volume_growth(
        &self,
        placement: &Placement,
        volume: &VolumeRef,
        disk_gb: i32,
        timeout: Duration,
    ) -> anyhow::Result<VolumeGrowth>;

    /// Wait until the volume has this capacity, for a new member that finishes
    /// growing it.
    async fn wait_volume_capacity(
        &self,
        placement: &Placement,
        volume: &VolumeRef,
        disk_gb: i32,
        timeout: Duration,
    ) -> anyhow::Result<()>;
}

/// A disk snapshot's capture, step by step, each keyed by the snapshot's id so
/// that a retry resumes it. A step that creates something runs under the
/// caller's lock on the capture, which is why this is not one call.
#[async_trait]
pub trait RuntimeSnapshots: Send + Sync {
    /// Take the raw snapshot of this volume for `kind` + `capture_id`, or find
    /// it. Records the volume's mode.
    async fn snapshot_volume_for(
        &self,
        placement: &Placement,
        kind: CaptureKind,
        capture_id: &str,
        source: &VolumeIdentity,
        source_mode: VolumeMode,
        snapshot_class: &str,
    ) -> anyhow::Result<SnapshotCreateOutcome>;

    /// Take the raw snapshot of this volume (`CaptureKind::Snapshot`).
    async fn snapshot_volume(
        &self,
        placement: &Placement,
        snapshot_id: &str,
        source: &VolumeIdentity,
        source_mode: VolumeMode,
        snapshot_class: &str,
    ) -> anyhow::Result<SnapshotCreateOutcome> {
        self.snapshot_volume_for(
            placement,
            CaptureKind::Snapshot,
            snapshot_id,
            source,
            source_mode,
            snapshot_class,
        )
        .await
    }

    /// Take the kept snapshot of the cleared volume for `kind` + `capture_id`.
    async fn keep_cleared_volume_for(
        &self,
        placement: &Placement,
        kind: CaptureKind,
        capture_id: &str,
        snapshot_class: &str,
    ) -> anyhow::Result<()>;

    /// Take the kept snapshot of the cleared volume (`CaptureKind::Snapshot`).
    async fn keep_cleared_volume(
        &self,
        placement: &Placement,
        snapshot_id: &str,
        snapshot_class: &str,
    ) -> anyhow::Result<()> {
        self.keep_cleared_volume_for(
            placement,
            CaptureKind::Snapshot,
            snapshot_id,
            snapshot_class,
        )
        .await
    }

    /// Take the kept snapshot directly from a paused, intercepted,
    /// host-verified `standard` live-checkpoint source volume (`#7140`).
    async fn keep_direct_volume_for(
        &self,
        placement: &Placement,
        kind: CaptureKind,
        capture_id: &str,
        source: &VolumeIdentity,
        snapshot_class: &str,
    ) -> anyhow::Result<SnapshotCreateOutcome>;

    /// Wait until this snapshot for `kind` + `capture_id` is ready, and return
    /// its size.
    async fn wait_snapshot_for(
        &self,
        placement: &Placement,
        kind: CaptureKind,
        capture_id: &str,
        stage: CaptureStage,
        timeout: Duration,
    ) -> anyhow::Result<String>;

    /// Wait until this snapshot is ready (`CaptureKind::Snapshot`).
    async fn wait_snapshot(
        &self,
        placement: &Placement,
        snapshot_id: &str,
        stage: CaptureStage,
        timeout: Duration,
    ) -> anyhow::Result<String> {
        self.wait_snapshot_for(
            placement,
            CaptureKind::Snapshot,
            snapshot_id,
            stage,
            timeout,
        )
        .await
    }

    /// The source volume's mode, as the raw snapshot for `kind` + `capture_id`
    /// recorded it.
    async fn raw_snapshot_mode_for(
        &self,
        placement: &Placement,
        kind: CaptureKind,
        capture_id: &str,
    ) -> anyhow::Result<VolumeMode>;

    /// The source volume's mode (`CaptureKind::Snapshot`).
    async fn raw_snapshot_mode(
        &self,
        placement: &Placement,
        snapshot_id: &str,
    ) -> anyhow::Result<VolumeMode> {
        self.raw_snapshot_mode_for(placement, CaptureKind::Snapshot, snapshot_id)
            .await
    }

    /// Start clearing a restore of the raw snapshot, or find it started.
    async fn start_clearing(
        &self,
        placement: &Placement,
        opts: &ClearingOpts<'_>,
    ) -> anyhow::Result<()>;

    async fn clearing_progress_for(
        &self,
        placement: &Placement,
        kind: CaptureKind,
        capture_id: &str,
    ) -> anyhow::Result<ClearingProgress>;

    async fn clearing_progress(
        &self,
        placement: &Placement,
        snapshot_id: &str,
    ) -> anyhow::Result<ClearingProgress> {
        self.clearing_progress_for(placement, CaptureKind::Snapshot, snapshot_id)
            .await
    }

    /// Stop the clearing and wait until the volume is unmounted.
    async fn stop_clearing_for(
        &self,
        placement: &Placement,
        kind: CaptureKind,
        capture_id: &str,
        timeout: Duration,
    ) -> anyhow::Result<()>;

    /// Stop the clearing (`CaptureKind::Snapshot`).
    async fn stop_clearing(
        &self,
        placement: &Placement,
        snapshot_id: &str,
        timeout: Duration,
    ) -> anyhow::Result<()> {
        self.stop_clearing_for(placement, CaptureKind::Snapshot, snapshot_id, timeout)
            .await
    }

    /// Delete what a capture made for `kind` + `capture_id`, the kept snapshot
    /// only if asked. An error never stops the rest, because the raw snapshot
    /// holds sign-ins whole.
    async fn delete_capture_for(
        &self,
        placement: &Placement,
        kind: CaptureKind,
        capture_id: &str,
        kept: KeptSnapshot,
        timeout: Duration,
    ) -> anyhow::Result<()>;

    /// Delete what a snapshot capture made (`CaptureKind::Snapshot`).
    async fn delete_capture(
        &self,
        placement: &Placement,
        snapshot_id: &str,
        kept: KeptSnapshot,
        timeout: Duration,
    ) -> anyhow::Result<()> {
        self.delete_capture_for(placement, CaptureKind::Snapshot, snapshot_id, kept, timeout)
            .await
    }

    /// Return the originating worker node name holding the kept capture, when
    /// the driver tracks node-local captures (`metal-v2`, #8109).
    async fn capture_storage_node(
        &self,
        _placement: &Placement,
        _kind: CaptureKind,
        _capture_id: &str,
    ) -> anyhow::Result<Option<String>> {
        Ok(None)
    }

    /// Ask the originating `metal-v2` worker to seal and upload a kept
    /// capture's sparse disk (`state.raw`) to R2 using an orchestration-minted
    /// presigned URL and ephemeral DEK (#8109).
    async fn upload_capture_disk_to_r2(
        &self,
        _placement: &Placement,
        _kind: CaptureKind,
        _capture_id: &str,
        _req: &codewire_metal_types::types::UploadCaptureDiskR2Request,
    ) -> anyhow::Result<Option<codewire_metal_types::types::UploadCaptureDiskR2Response>> {
        Ok(None)
    }

    /// Return `true` when a healthy, uncordoned worker node with sufficient
    /// capacity currently holds the local kept capture for an immediate local
    /// CoW restore (used to avoid waiting on an in-flight R2 upload when the
    /// originating node can serve a fresh snapshot immediately, #8109).
    #[allow(clippy::too_many_arguments)]
    async fn can_serve_local_capture_restore(
        &self,
        _placement: &Placement,
        _kind: CaptureKind,
        _capture_id: &str,
        _org_id: &str,
        _cpu_millicores: i64,
        _memory_mib: i64,
        _disk_gib: i64,
        _nested_kvm: bool,
        _dedicated_cpu: bool,
    ) -> anyhow::Result<bool> {
        Ok(false)
    }
}

/// What a member shows of where and how it runs, for the trust report. Each
/// fact is the driver's own reading, absent when it is unknown; what the
/// runtime means is decided by the report, never here.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MemberEvidence {
    /// The runtime it runs under, as the driver names it.
    pub runtime: Option<String>,
    /// The host it was placed on.
    pub host: Option<String>,
    pub address: Option<String>,
    pub zone: Option<String>,
    pub region: Option<String>,
    pub workspace_image: Option<String>,
    pub workspace_image_id: Option<String>,
    pub dind_image: Option<String>,
    pub dind_image_id: Option<String>,
    pub daemon_init_image: Option<String>,
    pub daemon_init_image_id: Option<String>,
}

/// How a client reaches a running environment.
#[async_trait]
pub trait RuntimeAccess: Send + Sync {
    /// The member's evidence for the trust report; `None` when the member
    /// can't be read. A host that can't be read leaves only its facts absent.
    async fn member_evidence(
        &self,
        placement: &Placement,
        member_name: &str,
    ) -> Option<MemberEvidence>;

    /// The address of the environment's current member.
    async fn member_address(
        &self,
        placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<String>;

    /// The address of the member bound to one exact `SandboxClaim` name
    /// (avoiding dual-claim ambiguity during staged checkpoint restores, #6819).
    async fn claim_member_address(
        &self,
        placement: &Placement,
        claim_name: &str,
    ) -> anyhow::Result<String> {
        let _ = (placement, claim_name);
        anyhow::bail!("claim_member_address is not implemented by this driver")
    }

    async fn ensure_access(
        &self,
        placement: &Placement,
        intent: &RenderingIntent,
    ) -> anyhow::Result<()>;

    /// Ensures the access stack for a direct Pod (`cw-dpool-*`) carrying
    /// `codewire.sh/direct-warm-pool`: skips creating per-environment
    /// `cw-daemon-net-<env>` when the static cluster-owned
    /// `cw-direct-warm-claimed` NetworkPolicy is verified current and selects
    /// the Pod's runtime profile, failing closed to `cw-daemon-net-<env>`
    /// otherwise.
    async fn ensure_direct_access(
        &self,
        placement: &Placement,
        intent: &RenderingIntent,
    ) -> anyhow::Result<()> {
        self.ensure_access(placement, intent).await
    }

    /// Fast path for a freshly created claim where no pre-existing Sandbox is
    /// bound yet: renders directly as a create and uses the warm-pool cache's
    /// direct-UDP port table when fresh (#6790).
    async fn ensure_access_for_create(
        &self,
        placement: &Placement,
        intent: &RenderingIntent,
    ) -> anyhow::Result<()> {
        self.ensure_access(placement, intent).await
    }

    /// Pre-bind direct warm access: creates the direct-UDP Service before bind,
    /// or returns [`PreBindAccess::DirectUdpDeferred`] when broker-mode
    /// `standard` defers `cw-tailnet-udp-<env>` creation asynchronously
    /// post-`running`.
    async fn ensure_pre_bind_access_for_create(
        &self,
        placement: &Placement,
        intent: &RenderingIntent,
    ) -> anyhow::Result<PreBindAccess> {
        self.ensure_access_for_create(placement, intent).await?;
        Ok(PreBindAccess::Complete)
    }

    /// Post-bind access before `running`, or `DaemonServiceDeferred` when
    /// `cw-direct-warm-claimed` is verified exact.
    async fn ensure_daemon_service_for_create(
        &self,
        _placement: &Placement,
        _intent: &RenderingIntent,
    ) -> anyhow::Result<PostBindAccess> {
        Ok(PostBindAccess::Complete)
    }

    /// Applies a deferred post-running `cw-daemon-<env>` Service operation.
    async fn apply_deferred_daemon_service(
        &self,
        _placement: &Placement,
        _intent: &RenderingIntent,
        _op: DeferredDaemonServiceOp,
    ) -> anyhow::Result<()> {
        Ok(())
    }

    /// Applies a deferred post-running `cw-tailnet-udp-<env>` Service
    /// operation.
    async fn apply_deferred_direct_udp_service(
        &self,
        _placement: &Placement,
        _intent: &RenderingIntent,
        _op: DeferredDaemonServiceOp,
    ) -> anyhow::Result<()> {
        Ok(())
    }

    async fn delete_access(
        &self,
        placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<()>;

    /// Apply the environment's own NetworkPolicy again, as its access stack
    /// renders it, when its bound Sandbox is whole broker and the policy
    /// exists (#6070, the startup re-apply, `egress::reapply`). It never
    /// makes a policy, and writes only one that differs.
    async fn reapply_broker_policy(
        &self,
        placement: &Placement,
        intent: &RenderingIntent,
    ) -> anyhow::Result<crate::egress::reapply::PolicyReapply>;

    /// Wait until the environment answers a connection with a host key the
    /// store accepts.
    async fn wait_access_ready(
        &self,
        placement: &Placement,
        environment_id: &str,
        timeout: Duration,
        host_keys: &dyn HostKeyStore,
    ) -> anyhow::Result<()>;

    /// [`wait_access_ready`](Self::wait_access_ready), then in the same
    /// connection a login and an SFTP exchange, retried until it all succeeds.
    /// Returns the incarnation it proved, as [`Incarnation::uid`].
    async fn prove_access(
        &self,
        placement: &Placement,
        environment_id: &str,
        timeout: Duration,
        host_keys: &dyn HostKeyStore,
    ) -> anyhow::Result<String>;

    /// Like [`Self::prove_access`], woken immediately by
    /// `host_key_notifications` and dialing `bound_pod_hint` directly when
    /// available (#6790).
    async fn prove_access_fast(
        &self,
        placement: &Placement,
        environment_id: &str,
        timeout: Duration,
        host_keys: &dyn HostKeyStore,
        _host_key_notifications: Option<
            std::sync::Arc<crate::workspace_binding::HostKeyNotifications>,
        >,
        _bound_pod_hint: Option<tokio::sync::watch::Receiver<Option<BoundPodHint>>>,
    ) -> anyhow::Result<String> {
        self.prove_access(placement, environment_id, timeout, host_keys)
            .await
    }

    /// One attempt at what a client does first: connect, check the host key
    /// against the store, log in and exchange SFTP.
    async fn ssh_ready(
        &self,
        placement: &Placement,
        environment_id: &str,
        host_keys: &dyn HostKeyStore,
    ) -> anyhow::Result<()>;

    async fn claim_readiness(
        &self,
        placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<ClaimReadiness>;

    /// Start a command in the workspace of this exact member, without waiting
    /// for it to exit. Once this returns, the command may already be running.
    async fn start_exec(
        &self,
        placement: &Placement,
        target: &ExecTarget<'_>,
        command: &[String],
        work_dir: &str,
        env: &BTreeMap<String, String>,
    ) -> anyhow::Result<RuntimeExec>;

    /// The last `tail_lines` of the workspace's output, with timestamps.
    async fn workspace_logs(
        &self,
        placement: &Placement,
        member_name: &str,
        tail_lines: i64,
    ) -> anyhow::Result<Vec<u8>>;

    /// A `standard` member's runtime container log from the last `since`,
    /// with timestamps and at most `limit_bytes`: where the runtime's pause
    /// records are (#5529, [`crate::pause_records`]). On `standard` the
    /// workspace container is the runtime's.
    async fn runtime_log_since(
        &self,
        placement: &Placement,
        member_name: &str,
        since: Duration,
        limit_bytes: i64,
    ) -> anyhow::Result<Vec<u8>> {
        let _ = (placement, member_name, since, limit_bytes);
        anyhow::bail!("this runtime keeps no pause records")
    }

    /// Stages a host-only one-shot encrypted RAM blob upload grant into
    /// `/codewire/run/ram-blob-upload.json` inside the `workspace` container
    /// right before SIGTERM hibernate on a raw Block PVC Pod (#8320).
    async fn stage_ram_blob_upload_grant(
        &self,
        placement: &Placement,
        member_name: &str,
        grant_json: &[u8],
    ) -> anyhow::Result<()> {
        let _ = (placement, member_name, grant_json);
        anyhow::bail!("this runtime does not support staging RAM blob upload grants")
    }

    /// Stages a host-only one-shot target live-migration mTLS bundle into
    /// `/codewire/run/live-migration-receive.json` inside the `workspace`
    /// container of a `receive-migration` Pod (#8023).
    async fn stage_live_migration_receive(
        &self,
        placement: &Placement,
        member_name: &str,
        payload_json: &[u8],
    ) -> anyhow::Result<()> {
        let _ = (placement, member_name, payload_json);
        anyhow::bail!("this runtime does not support staging live-migration receive bundles")
    }

    /// Stages a host-only one-shot source live-migration send request into
    /// `/codewire/run/live-migration-send.json` inside the `workspace`
    /// container of a running source Pod (#8023).
    async fn stage_live_migration_send(
        &self,
        placement: &Placement,
        member_name: &str,
        payload_json: &[u8],
    ) -> anyhow::Result<()> {
        let _ = (placement, member_name, payload_json);
        anyhow::bail!("this runtime does not support staging live-migration send requests")
    }

    /// A stream to the SSH server of the environment's current runtime, proven
    /// to be the one its bound claim controls.
    async fn ssh_stream(
        &self,
        placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<RuntimeStream>;

    /// A stream to the environment's daemon, unauthenticated: the caller
    /// brings the credential. The runtime is found by name alone, so unlike
    /// [`ssh_stream`](Self::ssh_stream) this can reach a replacement that has
    /// taken the name since the caller last looked.
    async fn daemon_stream(
        &self,
        placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<RuntimeStream>;

    /// A stream to the environment's daemon for direct control-plane `ExecService`
    /// RPCs (`Exec`, `StreamExec`, `Run`) on standard non-confidential VMs (#8838).
    /// Drivers enforcing confidential SEV-SNP boundaries (such as `MetalDriver`)
    /// open the dedicated non-confidential `exec` tunnel target and refuse
    /// confidential VMs fail-closed.
    async fn exec_daemon_stream(
        &self,
        placement: &Placement,
        environment_id: &str,
    ) -> anyhow::Result<RuntimeStream> {
        self.daemon_stream(placement, environment_id).await
    }
}

/// Everything orchestration needs from a runtime.
pub trait RuntimeDriver:
    RuntimePools
    + RuntimeClaims
    + RuntimeObservations
    + RuntimeAttestation
    + RuntimeLifecycle
    + RuntimeResize
    + RuntimeStorage
    + RuntimeSnapshots
    + RuntimeAccess
{
}

impl<
    T: RuntimePools
        + RuntimeClaims
        + RuntimeObservations
        + RuntimeAttestation
        + RuntimeLifecycle
        + RuntimeResize
        + RuntimeStorage
        + RuntimeSnapshots
        + RuntimeAccess,
> RuntimeDriver for T
{
}

pub async fn within_workspace_deadline<T>(
    deadline: tokio::time::Instant,
    future: impl std::future::Future<Output = anyhow::Result<T>>,
) -> anyhow::Result<T> {
    anyhow::ensure!(
        tokio::time::Instant::now() < deadline,
        "workspace lifecycle observation timed out"
    );
    let result = tokio::time::timeout_at(deadline, future)
        .await
        .map_err(|_| anyhow::anyhow!("workspace lifecycle observation timed out"))??;
    // A future that becomes ready after monopolizing its poll cannot turn a
    // late observation into timely completion.
    anyhow::ensure!(
        tokio::time::Instant::now() < deadline,
        "workspace lifecycle observation timed out"
    );
    Ok(result)
}
