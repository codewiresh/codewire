//! Wire protocol and domain types for `cw-metal-worker` and `MetalDriver` (#8109).

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use codewire_vmm_guest_probe::hosted_control::SignedInlineBinding;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

/// UTC-normalized RFC 3339 serde and formatting helpers for worker timestamps.
pub mod utc_rfc3339 {
    use serde::{Deserializer, Serializer};
    use time::format_description::well_known::Rfc3339;
    use time::{OffsetDateTime, UtcOffset};

    pub fn format(value: OffsetDateTime) -> String {
        value
            .to_offset(UtcOffset::UTC)
            .format(&Rfc3339)
            .unwrap_or_default()
    }

    pub fn serialize<S: Serializer>(
        value: &OffsetDateTime,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let utc = value.to_offset(UtcOffset::UTC);
        time::serde::rfc3339::serialize(&utc, serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<OffsetDateTime, D::Error> {
        let dt = time::serde::rfc3339::deserialize(deserializer)?;
        Ok(dt.to_offset(UtcOffset::UTC))
    }

    pub mod option {
        use serde::{Deserializer, Serializer};
        use time::{OffsetDateTime, UtcOffset};

        pub fn serialize<S: Serializer>(
            value: &Option<OffsetDateTime>,
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            let utc = value.map(|dt| dt.to_offset(UtcOffset::UTC));
            time::serde::rfc3339::option::serialize(&utc, serializer)
        }

        pub fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<Option<OffsetDateTime>, D::Error> {
            let dt = time::serde::rfc3339::option::deserialize(deserializer)?;
            Ok(dt.map(|dt| dt.to_offset(UtcOffset::UTC)))
        }
    }
}

use crate::confidential::ConfidentialLaunchSpec;
use crate::migration::INITIAL_MIGRATION_EPOCH;
use crate::uffd_r2::R2WakeSource;

/// Lifecycle phase of a VM supervised by `cw-metal-worker`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VmPhase {
    Creating,
    Running,
    Paused,
    Snapshotting,
    Migrating,
    Fenced,
    Stopped,
    Terminated,
}

impl VmPhase {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Creating => "creating",
            Self::Running => "running",
            Self::Paused => "paused",
            Self::Snapshotting => "snapshotting",
            Self::Migrating => "migrating",
            Self::Fenced => "fenced",
            Self::Stopped => "stopped",
            Self::Terminated => "terminated",
        }
    }
}

/// Resource limits enforced via Cloud Hypervisor flags and per-VM cgroup v2.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmResources {
    pub vcpus: u32,
    pub memory_mib: u32,
    pub disk_gib: u32,
}

impl VmResources {
    pub fn validate(self) -> Result<(), String> {
        if self.vcpus == 0 || self.vcpus > 256 {
            return Err(format!("vcpus {} must be in 1..=256", self.vcpus));
        }
        if self.memory_mib < 128 || self.memory_mib > 524_288 {
            return Err(format!(
                "memory_mib {} must be in 128..=524288",
                self.memory_mib
            ));
        }
        if self.disk_gib == 0 || self.disk_gib > 16_384 {
            return Err(format!("disk_gib {} must be in 1..=16384", self.disk_gib));
        }
        Ok(())
    }
}

/// How the VMM boots: cold boot, `MAP_PRIVATE` CoW fork from a golden
/// snapshot (`shared=off` unconditionally), a confined live-migration
/// receiver awaiting `PUT /api/v1/vm.receive-migration`, or a `userfaultfd`
/// lazy cross-node fork / cold R2 wake (#8109 Milestone 3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LaunchMode {
    ColdBoot,
    GoldenSnapshotFork {
        snapshot_id: String,
    },
    ReceiveMigration,
    UffdLazyWake {
        snapshot_id: String,
        #[serde(default)]
        peer_worker_url: Option<String>,
        #[serde(default)]
        r2_source: Option<Box<R2WakeSource>>,
    },
    /// Restore a new VM from a kept capture (`cw-snap-*`, `cw-ckpt-*`,
    /// `cw-fork-*`) staged into the VM's persistent volume root (#8549).
    CaptureRestore {
        capture_name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        restore_generation: Option<u64>,
    },
}

/// Host VMM backend selected for a Metal V2 sandbox.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VmmBackend {
    #[default]
    CloudHypervisor,
    Wirevm,
}

impl VmmBackend {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CloudHypervisor => "cloud-hypervisor",
            Self::Wirevm => "wirevm",
        }
    }

    pub fn parse_opt(raw: Option<&str>) -> Result<Self, String> {
        match raw.map(str::trim).filter(|s| !s.is_empty()) {
            None | Some("cloud-hypervisor") => Ok(Self::CloudHypervisor),
            Some("wirevm") => Ok(Self::Wirevm),
            Some(other) => Err(format!(
                "unsupported vmm backend '{other}'; expected 'cloud-hypervisor' or 'wirevm'"
            )),
        }
    }
}

/// Request sent by `MetalDriver` to create or CoW-fork a VM on a metal worker.
#[derive(Clone, Serialize, Deserialize)]
pub struct CreateVmRequest {
    /// Deterministic or caller-supplied VM identifier (e.g. `sandbox-<env_id>`).
    pub vm_id: String,
    pub environment_id: String,
    pub organization_id: String,
    pub claim_uid: String,
    pub operation_generation: i64,
    pub resources: VmResources,
    pub launch_mode: LaunchMode,
    /// Per-VM scoped daemon authentication token (never shared across VMs).
    pub daemon_token: String,
    /// Per-VM scoped `cw-egress` authentication token (never shared across VMs).
    pub egress_token: String,
    /// Optional host-only per-VM token used exclusively by `cw-metal-worker`'s
    /// host-side `vsock:7785` Sandbox API proxy to call
    /// `WorkspaceBindingService/IssueSandboxApiToken` (#8587). Never passed
    /// into the guest VM or unprivileged supervisor subprocess.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_api_token: Option<String>,
    /// Optional workspace image digest pinned for trust evidence.
    #[serde(default)]
    pub image_digest: Option<String>,
    /// Optional arbitrary OCI image reference (e.g. `ubuntu:24.04`). When
    /// `None`, `cw-metal-worker` boots the node's baked `systemd` workspace image.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_ref: Option<String>,
    /// Optional stable tenant-scoped virtual IP assigned on the overlay.
    #[serde(default)]
    pub virtual_ip: Option<Ipv4Addr>,
    /// Optional 24-bit Geneve tenant VNI; derived from `organization_id` if omitted.
    #[serde(default)]
    pub tenant_vni: Option<u32>,
    /// Optional initial migration epoch; defaults to `1`.
    #[serde(default)]
    pub migration_epoch: Option<u64>,
    /// When `true`, the VM requested dedicated 1:1 CPU allocation and must not
    /// receive burstable vCPU headroom above `resources.vcpus`.
    #[serde(default)]
    pub dedicated_cpu: bool,
    /// Optional control-plane signed inline workspace binding carried over
    /// `HostedMessage::Tokens` on warm claims (#8109).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inline_binding: Option<SignedInlineBinding>,
    /// Optional confidential AMD SEV-SNP launch contract (#8399). When set,
    /// `cw-metal-worker` requires a `sev_snp_capable` host, `ColdBoot`,
    /// measured IGVM firmware, and stages a read-only `CWINITD1` disk.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidential: Option<ConfidentialLaunchSpec>,
    /// When `true`, enable opt-in nested KVM (`--cpus ...,nested=on` and
    /// `codewire.nested_kvm=1`) for an explicitly opted-in organization on
    /// non-confidential `metal-v2` sandboxes. Strictly `false` by default and
    /// forbidden when `confidential` is `Some(_)`.
    #[serde(default)]
    pub nested_kvm: bool,
    /// Optional persistent block volumes attached to this VM (`CWVOL0..CWVOL3`).
    /// Forbidden when `confidential` is `Some(_)`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub volumes: Vec<VmVolumeAttachment>,
    /// Host VMM backend to launch for this VM (`cloud-hypervisor` default or
    /// `wirevm`). Forbidden when `confidential` is `Some(_)`.
    #[serde(default)]
    pub vmm_backend: VmmBackend,
}

/// Persistent volume mount specification passed in [`CreateVmRequest`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmVolumeAttachment {
    pub volume_id: String,
    pub serial: String,
    pub mount_path: String,
    #[serde(default)]
    pub read_only: bool,
    pub size_gib: u32,
}

/// Optional JSON request body for `POST /v1/vms/{vm_id}/start` (#8399).
///
/// Empty bodies remain valid for non-confidential restarts. Confidential
/// SEV-SNP restarts supply a freshly RVPS-authorized [`ConfidentialLaunchSpec`]
/// so the worker re-stages `CWINITD1` (`init_data.raw`) with the new
/// `host_data_hex` before booting the guest.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct StartVmRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidential: Option<ConfidentialLaunchSpec>,
}

impl std::fmt::Debug for CreateVmRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CreateVmRequest")
            .field("vm_id", &self.vm_id)
            .field("environment_id", &self.environment_id)
            .field("organization_id", &self.organization_id)
            .field("claim_uid", &self.claim_uid)
            .field("operation_generation", &self.operation_generation)
            .field("resources", &self.resources)
            .field("launch_mode", &self.launch_mode)
            .field("daemon_token", &"[REDACTED]")
            .field("egress_token", &"[REDACTED]")
            .field(
                "sandbox_api_token",
                &self.sandbox_api_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("image_digest", &self.image_digest)
            .field("image_ref", &self.image_ref)
            .field("virtual_ip", &self.virtual_ip)
            .field("tenant_vni", &self.tenant_vni)
            .field("migration_epoch", &self.migration_epoch)
            .field("dedicated_cpu", &self.dedicated_cpu)
            .field("inline_binding", &self.inline_binding)
            .field("confidential", &self.confidential)
            .field("nested_kvm", &self.nested_kvm)
            .field("volumes", &self.volumes)
            .finish()
    }
}

/// Authoritative record of a VM supervised on this metal worker node.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmRecord {
    pub vm_id: String,
    pub environment_id: String,
    pub organization_id: String,
    pub claim_uid: String,
    /// Per-boot incarnation UID presented as `pod_uid` to workspace binding
    /// and `cw-egress` attestation. Defaults to `claim_uid` on initial
    /// `create_vm` and rotates to a fresh UUID on every `stop_vm -> start_vm`
    /// while `claim_uid` remains constant as the persistent sandbox/claim UID
    /// (#8109).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incarnation_uid: Option<String>,
    pub operation_generation: i64,
    pub node_name: String,
    pub phase: VmPhase,
    pub resources: VmResources,
    /// Effective bounded burst vCPU ceiling when CPU burst is enabled for a
    /// non-dedicated VM (`Some(n)` with `n > resources.vcpus`), or `None` when
    /// strictly pinned 1:1 to `resources.vcpus`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub burst_vcpus: Option<u32>,
    /// Unique unprivileged UID assigned exclusively to this VM's VMM process.
    pub uid: u32,
    /// Unique unprivileged GID assigned exclusively to this VM's VMM process.
    pub gid: u32,
    pub cgroup_path: String,
    pub netns_name: String,
    pub guest_ip: String,
    /// Stable tenant-scoped virtual IP on the eBPF/Geneve overlay that never
    /// changes across live migrations.
    pub virtual_ip: Ipv4Addr,
    /// Optional pod/host IP of the owning `cw-metal-worker` instance so
    /// control-plane `workspace_binding` and `cw-egress` peer checks admit
    /// attested connections originating from this worker.
    #[serde(default)]
    pub worker_ip: Option<Ipv4Addr>,
    /// 24-bit Geneve Virtual Network Identifier scoped to `organization_id`.
    pub tenant_vni: u32,
    /// Monotonically increasing cryptographic migration epoch (`1` on create).
    #[serde(default = "default_migration_epoch")]
    pub migration_epoch: u64,
    pub daemon_addr: String,
    pub ssh_addr: String,
    /// Unconditionally `true`: `cw-metal-worker` standardizes on `shared=off`.
    pub shared_memory_disabled: bool,
    /// Whether `/proc/self/pagemap` readability under non-root + Landlock was
    /// verified on this node so sparse `shared=off` migration is guaranteed.
    pub pagemap_verified: bool,
    pub image_digest: Option<String>,
    /// Optional arbitrary OCI image reference requested for this VM (`None` for
    /// the node's baked default `systemd` workspace image).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_ref: Option<String>,
    #[serde(with = "utc_rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(default, with = "utc_rfc3339::option")]
    pub stopped_at: Option<OffsetDateTime>,
    /// True when the guest verified and applied the signed inline workspace
    /// binding over `HostedMessage::Tokens` and acknowledged via `TokensAck`
    /// (#8109).
    #[serde(default)]
    pub inline_bound: bool,
    /// Interception decision from the worker-verified control-plane
    /// `SignedInlineBinding` when `inline_bound == true` (#8109). Carried on
    /// `VmRecord` so any orchestration replica handling `EgressService::Admit`
    /// before TX3 commits sees the exact non-intercepting inline decision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inline_interception: Option<bool>,
    /// Guest daemon's Ed25519 SSH host public key returned in `TokensAck`
    /// during inline vsock workspace binding (#8109).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_public_key_openssh: Option<String>,
    /// Workspace defaults generation reported by the guest in `TokensAck`
    /// during inline binding (`POST /v1/vms` inline ready metadata, #8109).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub defaults_generation: Option<i64>,
    /// True when the guest daemon reported ready in `TokensAck` during inline
    /// binding (`POST /v1/vms` inline ready metadata, #8109).
    #[serde(default)]
    pub daemon_ready: bool,
    /// Hibernate restore generation active for an in-flight `start_vm` restore
    /// (`VmPhase::Creating`), cleared once the VM transitions to `Running`
    /// (#8109).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restore_generation: Option<u64>,
    /// True when this VM runs inside an AMD SEV-SNP confidential guest (#8399).
    #[serde(default)]
    pub confidential: bool,
    /// True when this VM was provisioned with reserved 1:1 physical CPU cores
    /// (`dedicated_cpu`). Defaults to `false` for rolling-upgrade compatibility.
    #[serde(default)]
    pub dedicated_cpu: bool,
    /// True when this VM was explicitly provisioned with opt-in nested KVM.
    #[serde(default)]
    pub nested_kvm: bool,
    /// Host VMM backend running this VM (`cloud-hypervisor` or `wirevm`).
    #[serde(default)]
    pub vmm_backend: VmmBackend,
    /// Pending desired resources staged via `POST /v1/vms/{vm_id}/desired-size`
    /// or `POST /v1/vms/{vm_id}/grow-disk` to be applied on the next start or
    /// member replacement (#8550).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub desired_resources: Option<VmResources>,
    /// Runtime transport zone reported by the hosting `cw-metal-worker` node
    /// (e.g. `example-zone`), matching `node.codewire.sh/transport-zone` (#8109).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport_zone: Option<String>,
    /// Advertised host-terminated direct-UDP endpoint (`<ip>:<port>`) bound
    /// exclusively for this non-confidential VM (#8109). Always `None` for
    /// confidential SEV-SNP VMs or when direct UDP is unconfigured on the worker.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct_udp_endpoint: Option<String>,
}

impl VmRecord {
    /// Returns the per-boot incarnation UID (`pod_uid`) for workspace binding
    /// and egress attestation, falling back to `claim_uid` on the initial boot.
    pub fn pod_uid(&self) -> &str {
        self.incarnation_uid.as_deref().unwrap_or(&self.claim_uid)
    }
}

fn default_migration_epoch() -> u64 {
    INITIAL_MIGRATION_EPOCH
}

/// Ready pre-booted warm-pool standby count for a single
/// `(shape, image_ref, nested_kvm)` key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WarmPoolSlotHint {
    pub vcpus: u32,
    pub memory_mib: u32,
    pub disk_gib: u32,
    /// Maximum vCPUs this warm standby can scale up to in-place on claim via
    /// Cloud Hypervisor CPU hotplug (`None` means exact-shape match only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_vcpus: Option<u32>,
    /// Maximum guest RAM (MiB) this warm standby can scale up to in-place on
    /// claim via `virtio-mem` hotplug (`None` means exact-shape match only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_memory_mib: Option<u32>,
    /// Maximum workspace disk size (GiB) this warm standby can expand to
    /// in-place on claim via `vm.resize-disk` + guest online `resize2fs`
    /// (`None` means exact-disk match only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_disk_gib: Option<u32>,
    /// `None` for the baked default workspace image; `Some(ref)` for a cached
    /// custom OCI image reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_ref: Option<String>,
    /// `true` when this warm standby was booted with nested KVM enabled
    /// (`nested=on`, `codewire.nested_kvm=1`). Kept strictly disjoint from
    /// default (`nested_kvm: false`) standbys.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub nested_kvm: bool,
    pub ready_count: u32,
}

impl WarmPoolSlotHint {
    /// Returns `true` when this warm slot's resource envelope and `nested_kvm`
    /// isolation bit can satisfy a VM request for `(vcpus, memory_mib, disk_gib)`.
    ///
    /// Slots advertising `max_vcpus`/`max_memory_mib` (universal `virtio-mem`
    /// standbys) match any request in `[vcpus..=max_vcpus]` and
    /// `[memory_mib..=max_memory_mib]` with matching `disk_gib`; legacy slots
    /// omitting those ceilings require exact `(vcpus, memory_mib, disk_gib)`
    /// equality.
    pub fn matches_shape(
        &self,
        vcpus: u32,
        memory_mib: u32,
        disk_gib: u32,
        nested_kvm: bool,
    ) -> bool {
        if self.ready_count == 0 || self.nested_kvm != nested_kvm {
            return false;
        }
        let disk_ok = match self.max_disk_gib {
            Some(max_disk_gib) => disk_gib >= self.disk_gib && disk_gib <= max_disk_gib,
            None => self.disk_gib == disk_gib,
        };
        let vcpu_ok = match self.max_vcpus {
            Some(max_vcpus) => vcpus >= self.vcpus && vcpus <= max_vcpus,
            None => self.vcpus == vcpus,
        };
        let mem_ok = match self.max_memory_mib {
            Some(max_memory_mib) => memory_mib >= self.memory_mib && memory_mib <= max_memory_mib,
            None => self.memory_mib == memory_mib,
        };
        disk_ok && vcpu_ok && mem_ok
    }
}

/// Node capacity and security posture reported by `GET /v1/capacity`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeCapacity {
    pub node_name: String,
    pub total_vcpus: u32,
    pub used_vcpus: u32,
    /// Active vCPUs pinned 1:1 to physical cores by `dedicated_cpu` or AMD
    /// SEV-SNP confidential VMs (subset of `used_vcpus`).
    ///
    /// Legacy workers omit this field (defaults to `0`).
    #[serde(default)]
    pub reserved_vcpus: u32,
    /// Effective schedulable vCPU ceiling for shared-CPU (non-dedicated,
    /// non-confidential) VMs after reserving 1:1 physical cores for
    /// `reserved_vcpus` and applying the worker's fail-closed
    /// `CW_METAL_CPU_OVERCOMMIT_RATIO`:
    /// `reserved_vcpus + floor((total_vcpus - reserved_vcpus) * ratio)`.
    ///
    /// `None` on legacy workers or when CPU overcommit is `1.0x`. Reserved-CPU
    /// (`dedicated_cpu`) and AMD SEV-SNP confidential VMs never exceed physical
    /// `total_vcpus`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedulable_vcpus: Option<u32>,
    /// Configured shared-CPU overcommit ratio in basis points (`10_000 = 1.00x`,
    /// `40_000 = 4.00x`) when CPU overcommit is enabled (`> 1.0x`).
    ///
    /// Enables schedulers and drain planners to recompute exact
    /// `floor((total_vcpus - reserved_vcpus) * ratio)` as in-flight reserved
    /// VMs are placed before the next capacity refresh.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_overcommit_ratio_bps: Option<u32>,
    pub total_memory_mib: u32,
    pub used_memory_mib: u32,
    /// Effective schedulable memory ceiling (MiB) for standard (non-confidential)
    /// VMs after applying the worker's fail-closed `CW_METAL_MEMORY_OVERCOMMIT_RATIO`
    /// and live cgroup RSS/PSI guardrails (#9046).
    ///
    /// `None` on legacy workers or when effective overcommit is `1.0x`; `Some(0)`
    /// when live cgroup RSS has breached admission headroom. AMD SEV-SNP
    /// confidential VMs never exceed physical `total_memory_mib`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedulable_memory_mib: Option<u32>,
    pub max_vms: u32,
    pub active_vms: u32,
    pub pagemap_verified: bool,
    #[serde(default)]
    pub uffd_available: bool,
    /// True when this node exposes accessible `/dev/kvm` and `/dev/sev`
    /// character devices and can host AMD SEV-SNP confidential VMs (#8399).
    #[serde(default)]
    pub sev_snp_capable: bool,
    /// True when this worker's staged guest `cw` binary supports async
    /// `WorkspaceAccess` fetch after inline vsock binding (#8721). Older
    /// workers omit this field, so orchestration defaults it to `false` and
    /// skips `SignedInlineBinding` during rolling upgrades or version skew.
    #[serde(default)]
    pub inline_async_access: bool,
    pub shared_memory_disabled: bool,
    pub custom_kernel_modules: bool,
    /// Ready pre-booted warm-pool standby counts on this node.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warm_pool: Vec<WarmPoolSlotHint>,
    /// CoW-accounted idle warm-pool memory footprint (MiB, including per-VM VMM
    /// overhead) already included in `used_memory_mib`. `Some(_)` signals a
    /// CoW-aware worker that evicts idle warm standbys before rejecting active
    /// VMs; `None` signals a legacy worker charging 100% nominal RAM per slot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warm_pool_memory_mib: Option<u32>,
    /// Per-slot CoW idle memory footprint (MiB, including per-VM overhead)
    /// accounted for each ready warm-pool standby on this worker.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warm_pool_slot_memory_mib: Option<u32>,
    /// OCI image references currently cached locally on this node for warm
    /// standby or fast restore affinity.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cached_oci_images: Vec<String>,
    /// Active VM counts per `organization_id` currently running or launching on
    /// this node, used by `MetalScheduler` for org-scoped host spreading (#8536).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub active_vms_by_org: BTreeMap<String, u32>,
    /// True when this worker has been cordoned for maintenance/drain (`POST /v1/node/cordon`),
    /// refusing new non-migration VM placement (#8109 M2).
    #[serde(default)]
    pub cordoned: bool,
    /// True when real NVMe filesystem usage remains above the fail-closed
    /// admission gate (>85% after cache eviction), refusing new VM placement
    /// and signaling `MetalScheduler` to route creates to healthier nodes (#9109).
    #[serde(default)]
    pub disk_pressured: bool,
    /// Highest real NVMe filesystem used percentage (`0..=100`) observed across
    /// monitored worker roots via `statvfs`, when available (#9109).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nvme_used_percent: Option<u8>,
    /// Available NVMe bytes on the most-pressured monitored worker root, when
    /// available (#9109).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nvme_available_bytes: Option<u64>,
    /// Runtime transport zone configured on this worker node (e.g. `example-zone`)
    /// so `MetalDriver::member_transport_zone` resolves regional UDP relay peers
    /// without Kubernetes API calls (#8109).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport_zone: Option<String>,
}

impl NodeCapacity {
    /// Effective shared-CPU pool vCPU ceiling after reserving 1:1 physical
    /// cores for active `reserved_vcpus` plus `extra_reserved_vcpus` in-flight
    /// reserved-CPU / confidential placements:
    /// `floor((total_vcpus - (reserved_vcpus + extra_reserved_vcpus)) * ratio)`.
    ///
    /// Shared burstable VMs are bounded strictly to this shared pool so they
    /// never oversubscribe cores pinned 1:1 by `dedicated_cpu` or SEV-SNP VMs.
    pub const fn effective_shared_pool_vcpus(&self, extra_reserved_vcpus: u32) -> u32 {
        let total_reserved = self.reserved_vcpus.saturating_add(extra_reserved_vcpus);
        let unreserved_phys = self.total_vcpus.saturating_sub(total_reserved);
        if unreserved_phys == 0 {
            return 0;
        }
        if let Some(bps) = self.cpu_overcommit_ratio_bps {
            let clamped_bps = if bps < 10_000 {
                10_000
            } else if bps > 80_000 {
                80_000
            } else {
                bps
            };
            let scaled = (unreserved_phys as u64).saturating_mul(clamped_bps as u64) / 10_000;
            return if scaled > u32::MAX as u64 {
                u32::MAX
            } else {
                scaled as u32
            };
        }
        match self.schedulable_vcpus {
            Some(schedulable) => {
                let base_unreserved = self.total_vcpus.saturating_sub(self.reserved_vcpus);
                if base_unreserved == 0 {
                    return 0;
                }
                let base_shared_pool = schedulable.saturating_sub(self.reserved_vcpus);
                if extra_reserved_vcpus == 0 {
                    base_shared_pool
                } else {
                    let scaled = (unreserved_phys as u64).saturating_mul(base_shared_pool as u64)
                        / (base_unreserved as u64);
                    if scaled > u32::MAX as u64 {
                        u32::MAX
                    } else {
                        scaled as u32
                    }
                }
            }
            None => unreserved_phys,
        }
    }

    /// Effective schedulable vCPU ceiling for placing a VM on this node.
    ///
    /// Reserved-CPU (`dedicated_cpu`) and AMD SEV-SNP confidential VMs are
    /// strictly bounded to physical `total_vcpus` (`1.0x`), never oversubscribing
    /// physical cores even when shared-CPU overcommit is enabled. Shared-CPU
    /// VMs are bounded to `reserved_vcpus + floor((total_vcpus - reserved_vcpus) * ratio)`.
    pub const fn effective_schedulable_vcpus(
        &self,
        dedicated_cpu: bool,
        is_confidential: bool,
    ) -> u32 {
        if dedicated_cpu || is_confidential {
            self.total_vcpus
        } else {
            let clamped_reserved = if self.reserved_vcpus < self.total_vcpus {
                self.reserved_vcpus
            } else {
                self.total_vcpus
            };
            clamped_reserved.saturating_add(self.effective_shared_pool_vcpus(0))
        }
    }

    /// Effective schedulable memory ceiling (MiB) for placing a VM on this node.
    ///
    /// AMD SEV-SNP confidential VMs pin 100% of guest RAM in hardware and never
    /// exceed physical `total_memory_mib`, while still respecting real-RSS
    /// admission clamps when `schedulable_memory_mib < total_memory_mib`.
    pub const fn effective_schedulable_memory_mib(&self, is_confidential: bool) -> u32 {
        match self.schedulable_memory_mib {
            Some(schedulable) if is_confidential => {
                if schedulable < self.total_memory_mib {
                    schedulable
                } else {
                    self.total_memory_mib
                }
            }
            Some(schedulable) => schedulable,
            None => self.total_memory_mib,
        }
    }
}

/// Response returned by `POST /v1/node/cordon` and `POST /v1/node/uncordon`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeCordonResponse {
    pub node_name: String,
    pub cordoned: bool,
    pub active_vms: u32,
}

/// HTTP Upgrade protocol token used for authenticated `MetalDriver` <->
/// `cw-metal-worker` guest vsock stream tunnels (`daemon` and `ssh`).
pub const METAL_TUNNEL_PROTOCOL: &str = "cw-metal-tunnel";
/// Guest vsock port accepting hosted `cw-daemon` gRPC ingress connections
/// (matches `codewire_vmm_guest_probe::hosted_control::HOSTED_DAEMON_INGRESS_VSOCK_PORT`).
pub const HOSTED_DAEMON_INGRESS_VSOCK_PORT: u32 = 7_781;
/// Guest vsock port accepting hosted `sshd` ingress connections
/// (matches `codewire_vmm_guest_probe::hosted_control::HOSTED_SSH_INGRESS_VSOCK_PORT`).
pub const HOSTED_SSH_INGRESS_VSOCK_PORT: u32 = 7_782;
/// Host-side hybrid-vsock port serving the Sandbox API L7 proxy
/// (`<vsock_socket>_7785`, matches
/// `codewire_vmm_guest_probe::hosted_control::HOSTED_API_PROXY_VSOCK_PORT`).
pub const HOSTED_API_PROXY_VSOCK_PORT: u32 = 7_785;

/// Which per-VM scoped credential is being attested on `POST /v1/attest`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttestTokenKind {
    #[default]
    Daemon,
    Egress,
    /// Host-only Sandbox API proxy credential (`cwmv2.sandbox-api.<vm_id>.<secret>`, #8587).
    SandboxApiProxy,
}

/// Request to set or clear the hibernate restore generation for a stopped VM's
/// next `start_vm` (`POST /v1/vms/{vm_id}/restore-generation`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetRestoreGenerationRequest {
    pub restore_generation: Option<u64>,
}

/// Request to attest a VM's scoped daemon or egress token (`POST /v1/attest`).
#[derive(Clone, Serialize, Deserialize)]
pub struct AttestRequest {
    pub vm_id: String,
    pub daemon_token: String,
    #[serde(default)]
    pub token_kind: AttestTokenKind,
    /// Optional caller-presented migration epoch. When present, the worker
    /// rejects the request fail-closed with `StaleEpoch` if it lags the VM's
    /// active `migration_epoch` or a locally fenced epoch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub presented_epoch: Option<u64>,
}

impl std::fmt::Debug for AttestRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AttestRequest")
            .field("vm_id", &self.vm_id)
            .field("token_kind", &self.token_kind)
            .field("presented_epoch", &self.presented_epoch)
            .field("daemon_token", &"[REDACTED]")
            .finish()
    }
}

/// Response from `POST /v1/attest` when the scoped token matches.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestResponse {
    pub record: VmRecord,
}

/// Request sent to `POST /v1/vms/{vm_id}/snapshot` to capture a sparse
/// `shared=off` Cloud Hypervisor snapshot of a paused VM.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotVmRequest {
    pub snapshot_id: String,
}

/// Telemetry returned by `POST /v1/vms/{vm_id}/snapshot`, including the
/// nominal guest RAM size vs actual disk-allocated sparse bytes produced by
/// `/proc/self/pagemap`-backed `vm.snapshot`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotVmResponse {
    pub vm_id: String,
    pub snapshot_id: String,
    pub snapshot_dir: String,
    pub memory_nominal_bytes: u64,
    pub memory_allocated_bytes: u64,
    pub sparse: bool,
    #[serde(default)]
    pub uffd_present_chunks: Option<usize>,
}

/// Lifecycle stage of a worker-hosted capture directory (`cw-snap-*`,
/// `cw-ckpt-*`, `cw-fork-*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureStageKind {
    Raw,
    Clearing,
    Kept,
}

/// Clearing mode recorded on a raw capture.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CaptureVolumeMode {
    StandardVm,
    StandardVmLiveCheckpoint,
}

/// Asynchronous clearing status of a `*-clear` capture workspace.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum CaptureClearingState {
    NotStarted,
    Pending,
    Succeeded {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        report: Option<String>,
    },
    Failed {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
}

/// Request sent by `MetalDriver` to create a raw or direct-kept capture from
/// a metal-v2 VM's persistent volume (`POST /v1/captures`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateCaptureRequest {
    pub source_vm_id: String,
    pub capture_name: String,
    pub organization_id: String,
    pub stage: CaptureStageKind,
    pub volume_mode: CaptureVolumeMode,
}

/// Request sent by `MetalDriver` to clear a raw capture into `*-clear`
/// (`POST /v1/captures/{kept_name}/clear`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClearCaptureRequest {
    pub volume_mode: CaptureVolumeMode,
}

/// Persisted metadata and HTTP response for a worker-hosted capture.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureRecord {
    pub capture_name: String,
    pub source_vm_id: String,
    pub organization_id: String,
    pub node_name: String,
    pub stage: CaptureStageKind,
    pub volume_mode: CaptureVolumeMode,
    pub size_bytes: u64,
    pub clearing_state: CaptureClearingState,
    #[serde(default)]
    pub already_exists: bool,
    /// True when the capture's workspace disk is backed by an O(1) LVM2
    /// `dm-thin` CoW snapshot logical volume (`cw-snap-<capture_name>`).
    #[serde(default)]
    pub dm_thin_snapshot: bool,
}

/// Optional S3 Multipart Upload presigned grant for large compressed disk
/// snapshots exceeding 4 GiB (`POST /v1/captures/{capture_name}/upload-r2`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureDiskR2MultipartGrant {
    pub upload_id: String,
    pub part_size_bytes: u64,
    pub part_urls: Vec<String>,
    pub complete_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub abort_url: Option<String>,
}

impl std::fmt::Debug for CaptureDiskR2MultipartGrant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CaptureDiskR2MultipartGrant")
            .field("upload_id", &self.upload_id)
            .field("part_size_bytes", &self.part_size_bytes)
            .field("part_count", &self.part_urls.len())
            .field("complete_url", &"[REDACTED]")
            .field("abort_url", &self.abort_url.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

/// Wire format selector for portable R2 disk snapshot uploads (#9047).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiskSnapshotFormat {
    /// Legacy single-stream sparse snapshot format (`CWDS01\0\0`).
    Cwds01,
    /// Chunked content-addressed parent-delta format (`CWDS02\0\0`).
    #[default]
    Cwds02,
}

/// Request sent by `MetalDriver` to seal and upload a kept capture's sparse
/// disk (`state.raw`) to Cloudflare R2 (`POST /v1/captures/{capture_name}/upload-r2`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadCaptureDiskR2Request {
    pub organization_id: String,
    pub presigned_put_url: String,
    /// 64-character hex-encoded 256-bit AES-GCM DEK (redacted in `Debug`, zeroized on drop).
    pub dek_hex: zeroize::Zeroizing<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multipart: Option<CaptureDiskR2MultipartGrant>,
    /// Wire format to emit; defaults to `Cwds02` when omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<DiskSnapshotFormat>,
    /// Optional local kept parent capture name on the same node used for XFS
    /// FIEMAP parent-delta extent skipping in `CWDS02` mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_capture_name: Option<String>,
}

impl std::fmt::Debug for UploadCaptureDiskR2Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UploadCaptureDiskR2Request")
            .field("organization_id", &self.organization_id)
            .field("presigned_put_url", &"[REDACTED]")
            .field("dek_hex", &"[REDACTED]")
            .field("multipart", &self.multipart)
            .field("format", &self.format)
            .field("parent_capture_name", &self.parent_capture_name)
            .finish()
    }
}

/// Receipt returned by `POST /v1/captures/{capture_name}/upload-r2`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadCaptureDiskR2Response {
    pub capture_name: String,
    pub organization_id: String,
    pub node_name: String,
    pub logical_size_bytes: u64,
    pub ciphertext_bytes: u64,
    pub sha256_hex: String,
    pub chunk_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<DiskSnapshotFormat>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_capture_name: Option<String>,
    #[serde(default)]
    pub parent_ref_chunk_count: u32,
    #[serde(default)]
    pub delta_bytes_skipped: u64,
}

/// Request sent by `MetalDriver` to download, authenticate, decrypt, and
/// hydrate a portable R2 disk snapshot into local XFS storage
/// (`POST /v1/captures/{capture_name}/hydrate-r2`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HydrateCaptureDiskR2Request {
    pub organization_id: String,
    pub presigned_get_url: String,
    /// 64-character hex-encoded 256-bit AES-GCM DEK (redacted in `Debug`, zeroized on drop).
    pub dek_hex: zeroize::Zeroizing<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_sha256_hex: Option<String>,
    /// Optional local kept parent capture name supplying unchanged extents for
    /// `CWDS02` parent-delta snapshots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_capture_name: Option<String>,
}

impl std::fmt::Debug for HydrateCaptureDiskR2Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HydrateCaptureDiskR2Request")
            .field("organization_id", &self.organization_id)
            .field("presigned_get_url", &"[REDACTED]")
            .field("dek_hex", &"[REDACTED]")
            .field("expected_sha256_hex", &self.expected_sha256_hex)
            .field("parent_capture_name", &self.parent_capture_name)
            .finish()
    }
}

/// Request sent to `POST /v1/vms/{vm_id}/desired-size` to record desired
/// resources for the next start or replacement (#8550).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetDesiredSizeRequest {
    pub vcpus: u32,
    pub memory_mib: u32,
    pub disk_gib: u32,
}

/// Request sent to `POST /v1/vms/{vm_id}/resize` for live in-place CPU/RAM
/// resize on a running VM (#8550).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResizeVmRequest {
    pub vcpus: u32,
    pub memory_mib: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_incarnation_uid: Option<String>,
}

/// Request sent to `POST /v1/vms/{vm_id}/grow-disk` to expand a VM's
/// persistent workspace disk (#8550).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrowDiskRequest {
    pub disk_gib: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_claim_uid: Option<String>,
}

/// Response returned by `POST /v1/vms/{vm_id}/grow-disk`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrowDiskResponse {
    pub record: VmRecord,
    /// `true` when the disk grew online immediately; `false` when a member
    /// replacement/restart is required to finish offline ext4 expansion.
    pub applied_online: bool,
}

/// Request sent to `POST /v1/vms/{vm_id}/replace` to replace one exact
/// incarnation of a VM (#8550).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplaceVmRequest {
    pub expected_incarnation_uid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub support_image: Option<String>,
}

/// Outcome of `POST /v1/vms/{vm_id}/replace`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplaceVmStatus {
    Replaced,
    AlreadyReplaced,
}

/// Response returned by `POST /v1/vms/{vm_id}/replace`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplaceVmResponse {
    pub status: ReplaceVmStatus,
    pub record: VmRecord,
}

/// Default bounded timeout (ms) for same-node in-place Cloud Hypervisor VMM
/// upgrades (`POST /v1/vms/{vm_id}/upgrade-vmm`, #8109 Pillar 3).
pub const DEFAULT_VMM_UPGRADE_TIMEOUT_MS: u64 = 30_000;

/// Minimum allowed timeout (ms) for same-node in-place VMM upgrades.
pub const MIN_VMM_UPGRADE_TIMEOUT_MS: u64 = 500;

/// Maximum allowed timeout (ms) for same-node in-place VMM upgrades.
pub const MAX_VMM_UPGRADE_TIMEOUT_MS: u64 = 120_000;

/// Default maximum concurrent same-node in-place VMM upgrades permitted per
/// worker node so active RAM headroom stays bounded to 1–2 VMs.
pub const DEFAULT_MAX_CONCURRENT_VMM_UPGRADES: usize = 2;

/// Request sent to `POST /v1/vms/{vm_id}/upgrade-vmm` to upgrade a running
/// Cloud Hypervisor VMM binary in place on the same node (#8109 Pillar 3).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpgradeVmmRequest {
    /// Target `cloud-hypervisor` binary path (for example under
    /// `runtime-cache/<sha256>/cloud-hypervisor`). When omitted, uses the
    /// worker's currently staged `cloud-hypervisor` binary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_vmm_binary: Option<std::path::PathBuf>,
    /// Optional SHA-256 hex digest of the target VMM binary for post-upgrade
    /// checkpoint/hibernate and holder metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_vmm_sha256: Option<String>,
    /// Bounded timeout in milliseconds for transfer + cutover before automatic
    /// rollback to CH v1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    /// Optional expected incarnation / pod UID fence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_incarnation_uid: Option<String>,
}

/// Response returned by `POST /v1/vms/{vm_id}/upgrade-vmm`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpgradeVmmResponse {
    pub vm_id: String,
    pub old_pid: u32,
    pub new_pid: u32,
    pub transfer_ms: u64,
    pub cutover_ms: u64,
    pub network_reattach_ms: u64,
    pub total_ms: u64,
    pub network_worker_respawned: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vmm_sha256: Option<String>,
    pub record: VmRecord,
}

/// Validate a VM identifier so it is safe in cgroup, netns, and state paths.
pub fn validate_vm_id(vm_id: &str) -> Result<(), String> {
    if vm_id.is_empty() || vm_id.len() > 64 {
        return Err("vm_id must be 1..=64 ASCII characters".into());
    }
    if !vm_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(format!(
            "vm_id {vm_id:?} contains disallowed path characters"
        ));
    }
    if vm_id.starts_with('-') || vm_id.starts_with('_') {
        return Err(format!(
            "vm_id {vm_id:?} must start with an alphanumeric character"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_redacts_tokens_in_create_and_attest_requests() {
        let create = CreateVmRequest {
            vm_id: "sandbox-1".into(),
            environment_id: "env-1".into(),
            organization_id: "org-1".into(),
            claim_uid: "claim-1".into(),
            operation_generation: 1,
            resources: VmResources {
                vcpus: 2,
                memory_mib: 2048,
                disk_gib: 20,
            },
            launch_mode: LaunchMode::ColdBoot,
            daemon_token: "super-secret-daemon-token".into(),
            egress_token: "super-secret-egress-token".into(),
            sandbox_api_token: Some("super-secret-sandbox-api-token".into()),
            image_digest: None,
            image_ref: None,
            virtual_ip: None,
            tenant_vni: None,
            migration_epoch: None,
            dedicated_cpu: false,
            inline_binding: None,
            confidential: None,
            nested_kvm: false,
            volumes: Vec::new(),
            vmm_backend: Default::default(),
        };
        let create_dbg = format!("{create:?}");
        assert!(!create_dbg.contains("super-secret-daemon-token"));
        assert!(!create_dbg.contains("super-secret-egress-token"));
        assert!(!create_dbg.contains("super-secret-sandbox-api-token"));
        assert!(create_dbg.contains("[REDACTED]"));

        let attest = AttestRequest {
            vm_id: "sandbox-1".into(),
            daemon_token: "super-secret-attest-token".into(),
            token_kind: AttestTokenKind::Daemon,
            presented_epoch: None,
        };
        let attest_dbg = format!("{attest:?}");
        assert!(!attest_dbg.contains("super-secret-attest-token"));
        assert!(attest_dbg.contains("[REDACTED]"));
    }

    #[test]
    fn utc_rfc3339_serde_preserves_wire_parity() {
        #[derive(Debug, PartialEq, Serialize, Deserialize)]
        struct Sample {
            #[serde(with = "utc_rfc3339")]
            required: OffsetDateTime,
            #[serde(default, with = "utc_rfc3339::option")]
            optional: Option<OffsetDateTime>,
        }

        let from_missing: Sample =
            serde_json::from_str(r#"{"required":"2026-06-19T14:00:00.5+02:00"}"#).unwrap();
        assert_eq!(from_missing.optional, None);
        assert_eq!(
            utc_rfc3339::format(from_missing.required),
            "2026-06-19T12:00:00.5Z"
        );
        assert_eq!(
            serde_json::to_string(&from_missing).unwrap(),
            r#"{"required":"2026-06-19T12:00:00.5Z","optional":null}"#
        );

        let from_null: Sample =
            serde_json::from_str(r#"{"required":"2026-06-19T12:00:00Z","optional":null}"#).unwrap();
        assert_eq!(from_null.optional, None);

        let from_some: Sample = serde_json::from_str(
            r#"{"required":"2026-06-19T12:00:00Z","optional":"2026-06-19T12:30:00Z"}"#,
        )
        .unwrap();
        assert_eq!(
            serde_json::to_string(&from_some).unwrap(),
            r#"{"required":"2026-06-19T12:00:00Z","optional":"2026-06-19T12:30:00Z"}"#
        );
    }

    #[test]
    fn vmm_backend_round_trips_and_parses_strictly() {
        assert_eq!(VmmBackend::default(), VmmBackend::CloudHypervisor);
        assert_eq!(
            VmmBackend::parse_opt(None).unwrap(),
            VmmBackend::CloudHypervisor
        );
        assert_eq!(
            VmmBackend::parse_opt(Some("cloud-hypervisor")).unwrap(),
            VmmBackend::CloudHypervisor
        );
        assert_eq!(
            VmmBackend::parse_opt(Some("wirevm")).unwrap(),
            VmmBackend::Wirevm
        );
        assert!(VmmBackend::parse_opt(Some("unknown")).is_err());

        let json = serde_json::to_string(&VmmBackend::Wirevm).unwrap();
        assert_eq!(json, r#""wirevm""#);
        let parsed: VmmBackend = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, VmmBackend::Wirevm);
    }
}
