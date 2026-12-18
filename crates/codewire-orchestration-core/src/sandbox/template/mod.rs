//! Per-environment SandboxTemplate and zero-replica SandboxWarmPool rendering facade.
//!
//! Runtime decisions, deterministic encoding, names/selectors, workspace
//! objects, and network objects live in one-way internal modules. This facade
//! owns their stable internal API.

use std::fmt;
use std::time::Duration;

use serde_json::{Value, json};

use super::{EXTENSIONS_API_VERSION, LABEL_ENV_ID, LABEL_TYPE};

mod confidential;
pub(crate) use confidential::SEV_SNP_DEVICE_RESOURCE;
pub use confidential::{
    CONFIDENTIAL_INIT_DATA_ANNOTATION_KEY, CONFIDENTIAL_WORKSPACE_BLOCK_DEVICE_PATH,
};
#[cfg(test)]
mod confidential_tests;
mod credentials;
mod dind;
mod encoding;
mod gvisor;
#[cfg(test)]
mod gvisor_tests;
mod hosted_egress;
mod identity;
mod kbs;
/// The hosted-egress TUN init container, which runs as root from the support
/// image, and its device volume; the bind's isolation check admits them only
/// while hosted egress is on.
pub(crate) use gvisor::{
    EGRESS_TRUST_VOLUME as GVISOR_EGRESS_TRUST_VOLUME,
    EGRESS_TUNNEL_COMMAND as GVISOR_EGRESS_TUNNEL_COMMAND,
    EGRESS_TUNNEL_CONTAINER as GVISOR_EGRESS_TUNNEL_CONTAINER,
    egress_trust_mount as gvisor_egress_trust_mount,
    egress_trust_volume as gvisor_egress_trust_volume,
};
#[cfg(test)]
pub(crate) use hosted_egress::EGRESS_TOKEN_VOLUME as HOSTED_EGRESS_TOKEN_VOLUME;
pub use hosted_egress::{
    DEVNET_VOLUME as HOSTED_EGRESS_DEVNET_VOLUME,
    FENCE_REVISION_ANNOTATION as HOSTED_EGRESS_FENCE_REVISION_ANNOTATION,
    TUN_INIT_COMMAND as HOSTED_EGRESS_TUN_COMMAND,
    TUN_INIT_CONTAINER as HOSTED_EGRESS_TUN_CONTAINER,
};
pub(crate) use hosted_egress::{
    devnet_mount as hosted_egress_devnet_mount, devnet_volume as hosted_egress_devnet_volume,
    egress_token_mount as hosted_egress_token_mount,
};
mod naming;
mod network;
mod runtime_policy;
mod standard;
pub use standard::TERMINATION_GRACE_SECONDS as STANDARD_TERMINATION_GRACE_SECONDS;
#[cfg(test)]
use standard::workspace_pvc_target_gib;
pub use standard::workspace_pvc_target_gib_for_image_source;
mod workspace;
mod workspace_flush;

pub use credentials::{CredentialRuntimeTemplateConfig, MANAGED_CREDENTIAL_CLIENTS_ENV};
pub use kbs::{KbsPeer, KbsSettings};

#[cfg(test)]
use encoding::gzip_base64;
pub use naming::{
    SANDBOX_UID_LABEL, direct_udp_service_name, warm_member_daemon_bridge_name,
    workspace_daemon_network_policy_name, workspace_daemon_service_addr,
    workspace_daemon_service_name,
};
pub use network::{
    NON_WORLD_IPV4, NON_WORLD_IPV6, render_direct_udp_service,
    render_direct_warm_claimed_network_policy, render_direct_warm_pool_network_policy,
    render_live_migration_network_policy, render_template_network_policy,
    render_warm_member_bridge, render_workspace_daemon_network_policy,
};
pub(crate) use network::{legacy_world_peers, world_peers};
pub use runtime_policy::{
    DOCKER_MODE_GUEST_DIND, DOCKER_MODE_LOCAL_DIND_DIRECT, DOCKER_MODE_NONE,
    DOCKER_MODE_PROFILE_DEFAULT, METAL_V2_ALLOWED_ORG_IDS_ENV, MetalV2OrgGate,
    RUNTIME_CLASS_COMMODITY, RUNTIME_CLASS_COMMODITY_32G, RUNTIME_CLASS_CONFIDENTIAL,
    RUNTIME_CLASS_GVISOR, RUNTIME_CLASS_METAL_V2, RUNTIME_CLASS_RUNC, RUNTIME_CLASS_STANDARD,
    RUNTIME_PROFILE_COMMODITY, RUNTIME_PROFILE_CONFIDENTIAL, RUNTIME_PROFILE_GVISOR,
    RUNTIME_PROFILE_METAL_V2, RUNTIME_PROFILE_NONE, RUNTIME_PROFILE_RUNC, RUNTIME_PROFILE_STANDARD,
    RuntimeProfileSpec, STANDARD_BLOCK_STORAGE_CLASS_ENV, STANDARD_STORAGE_LAYOUT_ENV,
    STANDARD_VMM_CPU_MILLICORES, STANDARD_VMM_MEMORY_MIB, StandardStorageLayout,
    commodity_runtime_class, confidential_workspace_storage_class,
    configured_standard_storage_layout, is_commodity_runtime_class,
    required_workspace_storage_class, runtime_profile_spec, standard_block_storage_class,
    validate_managed_runtime_profile,
};
pub(crate) use runtime_policy::{dind_image, docker_data_size_gib};
pub use standard::validate_sizing as validate_standard_sizing;
pub(crate) use standard::{
    KVM_DEVICE_RESOURCE, StandardSizing, apply_sizing_to_runtime_object, grow_disk_gib_annotation,
    is_standard_oci_pull_object, is_standard_runtime_object, vm_restore_generation,
    vm_state_existing,
};
#[cfg(test)]
pub(crate) use standard::{
    OCI_PULL_IMAGE_HEADROOM_GIB, standard_pvc_gib, standard_pvc_gib_for_image_source,
};
pub use standard::{
    STANDARD_ARBITRARY_IMAGES_ENV, STANDARD_IMAGE_DISK_ENV, STANDARD_RUNTIME_IMAGE_ENV,
    StandardRuntime, StandardWorkspaceDisk, default_workspace_image, is_valid_oci_pull_image_ref,
    pool_runtime_profile_of, runtime_profile_of,
    vcpus_for_millicores as standard_vcpus_for_millicores,
};
#[cfg(test)]
#[cfg(test)]
pub(crate) fn custom_workspace_supervisor_command(
    ensure_user: &str,
    wait_daemon: &str,
    daemon_command: &str,
    entrypoint: &str,
) -> String {
    workspace::custom_workspace_supervisor_command(
        ensure_user,
        wait_daemon,
        daemon_command,
        entrypoint,
    )
}
#[cfg(test)]
pub(crate) use workspace::docker_data_image_prepare_script;
pub(crate) use workspace::{
    DAEMON_INIT_CONTAINER, DAEMON_VOLUME, DOCKER_DATA_INIT_CONTAINER, DOCKER_DATA_INIT_ENV,
    LEGACY_DIND_BOOTSTRAP_SCRIPT, LEGACY_WORKSPACE_MOUNT_VOLUME, MOUNT_WORKSPACE_CONTAINER,
    WORKSPACE_MOUNT_VOLUME, WorkspaceVolume, commodity_dind_bootstrap_script,
    dind_bootstrap_script, docker_data_init_container, eager_mkfs_dind_bootstrap_script,
    growth_in_dind_bootstrap_script, pre_growth_dind_bootstrap_script,
};
#[cfg(test)]
pub(crate) use workspace::{
    DIND_WORKSPACE_ROOT, MOUNT_WORKSPACE_DEVICE_PATH, MOUNT_WORKSPACE_SCRIPT, WORKSPACE_DIR_VOLUME,
};
pub use workspace::{
    ORCHESTRATION_INTERNAL_ROOTS_CONFIGMAP, orchestration_internal_tls_host,
    render_sandbox_template, render_workspace_daemon_service,
};
#[cfg(test)]
pub(crate) use workspace_flush::{WORKSPACE_FLUSH_CONTAINER, WORKSPACE_FLUSH_SCRIPT};

/// Return the exact raw TOML bytes whose SHA-256 the AMD SEV-SNP verifier
/// binds into `HOST_DATA`. Callers use this single source of truth when
/// preauthorizing a confidential environment in Trustee.
pub(crate) fn confidential_init_data(opts: &TemplateOpts) -> anyhow::Result<String> {
    let runtime_spec = opts.runtime_profile_spec();
    anyhow::ensure!(
        runtime_spec.profile == RUNTIME_PROFILE_CONFIDENTIAL && opts.disk_gib > 0,
        "init-data authorization requires confidential persistent storage"
    );
    let Some((runtime, _egress, catalog_sha)) = opts.confidential_pod() else {
        anyhow::bail!(
            "confidential init-data requires Cloud Hypervisor SEV-SNP pod-runtime configuration"
        );
    };
    opts.validate_confidential_storage_manifest()?;
    crate::confidential_storage::validate_environment_id(&opts.environment_id)?;
    anyhow::ensure!(
        opts.measured_workspace_environment().is_some(),
        "confidential init-data requires a binding URL and measured binding roots"
    );
    confidential::build_init_data_toml(opts, runtime, catalog_sha)
}

/// How long one create or start waits for a workspace to become ready. The
/// workspace's daemon-ready startup probe uses the same budget, so Kubernetes
/// never restarts it during a start that can still succeed.
pub const WORKSPACE_READY_TIMEOUT: Duration = Duration::from_secs(600);
/// `standard` workspaces using Phase 1 isolated in-Pod OCI pull have up to
/// 10 min for pull+unpack plus 2 min headroom for Phase 2 workspace VM boot.
pub const OCI_PULL_WORKSPACE_READY_TIMEOUT: Duration = Duration::from_secs(720);
/// Confidential guests initialize encrypted storage before the daemon listens.
pub const CONFIDENTIAL_WORKSPACE_READY_TIMEOUT: Duration = Duration::from_secs(1_800);

// Canonical sandbox and daemon contract constants.
/// A digest-pinned support image for unit tests. A deployment names its own
/// (`SANDBOX_DAEMON_IMAGE`, docs/CONFIGURATION.md); there is no default.
#[cfg(any(test, feature = "test-support"))]
pub const TEST_SUPPORT_IMAGE: &str = "registry.example.invalid/codewire/daemon@sha256:adaba1f8e5ca50ed7aaeaf1b15d0588e441cadd1830e508a83108f798f66e029";
pub const DEFAULT_DIND_IMAGE: &str = "docker.io/library/docker:29.9.2-dind@sha256:9e79b879b177fbd72c34376a3dd3d91747da5db49e1f560f76aea59561471977";
pub const WORKSPACE_DAEMON_PORT: i64 = codewire_daemon_proto::WORKSPACE_DAEMON_PORT as i64;
pub const WORKSPACE_DAEMON_LISTEN_ADDR: &str = "0.0.0.0:7777";
pub const SANDBOX_SERVICE_ACCOUNT: &str = codewire_daemon_proto::SANDBOX_SERVICE_ACCOUNT;
/// PriorityClass assigned to every Sandbox Pod (and warm-pool member Pod).
/// Matches the cluster-scoped `PriorityClass/codewire-sandbox` manifest.
pub const SANDBOX_PRIORITY_CLASS_NAME: &str = "codewire-sandbox";
pub const DIND_SOCKET_PATH: &str = "/var/run/docker/docker.sock";
pub const KATA_COCO_INIT_DATA_ANNOTATION_KEY: &str =
    "io.katacontainers.config.hypervisor.cc_init_data";
pub const DEFAULT_KATA_COCO_TEST_RESOURCE_PATH: &str =
    "/run/confidential-containers/cdh/kbs/codewire/runtime-test-resource";
/// The StorageClass commodity workspace volumes use. It has no default; see
/// [`required_workspace_storage_class`].
pub const WORKSPACE_STORAGE_CLASS_ENV: &str = "SANDBOX_WORKSPACE_STORAGE_CLASS";
/// The StorageClass confidential workspaces claim as a raw Block,
/// ReadWriteOncePod volume. It has no default; a confidential environment is
/// refused without one (see [`confidential_workspace_storage_class`]).
pub const CONFIDENTIAL_WORKSPACE_STORAGE_CLASS_ENV: &str =
    "SANDBOX_CONFIDENTIAL_WORKSPACE_STORAGE_CLASS";
pub(super) const WORKSPACE_EPHEMERAL_STORAGE_GI: i64 = 8;
const HOME_ROOT: &str = "/home/codewire";
const WORKSPACE_ANNOTATION_KEY: &str = "codewire.sh/workspace";
pub(crate) const WORKSPACE_DISK_GIB_ANNOTATION_KEY: &str = "codewire.sh/disk-gib";
/// The Pod annotation Cilium's bandwidth manager enforces as an egress rate.
pub const EGRESS_BANDWIDTH_ANNOTATION_KEY: &str = "kubernetes.io/egress-bandwidth";
/// The egress rate cap on every workspace Pod (`SANDBOX_EGRESS_BANDWIDTH`), as
/// a decimal count of bits per second with an optional `K`, `M` or `G`
/// suffix. A cluster without an enforcing CNI ignores the annotation.
pub const EGRESS_BANDWIDTH_ENV: &str = "SANDBOX_EGRESS_BANDWIDTH";
pub const DEFAULT_EGRESS_BANDWIDTH: &str = "250M";

/// [`EGRESS_BANDWIDTH_ENV`], or [`DEFAULT_EGRESS_BANDWIDTH`] when unset or
/// empty. Anything else than digits with an optional `K`, `M` or `G` suffix,
/// or zero, is refused, so a typo stops orchestration instead of rendering a
/// value the CNI would ignore.
pub fn sandbox_egress_bandwidth(value: Option<&str>) -> Result<String, String> {
    let value = match value.map(str::trim) {
        None | Some("") => return Ok(DEFAULT_EGRESS_BANDWIDTH.to_string()),
        Some(value) => value,
    };
    let digits = value.strip_suffix(['K', 'M', 'G']).unwrap_or(value);
    let valid = !digits.is_empty()
        && digits.len() <= 12
        && digits.bytes().all(|b| b.is_ascii_digit())
        && !digits.starts_with('0');
    if valid {
        Ok(value.to_string())
    } else {
        Err(format!(
            "{EGRESS_BANDWIDTH_ENV} must be a positive whole number of bits per second with an optional K, M or G suffix, such as {DEFAULT_EGRESS_BANDWIDTH}; got {value:?}"
        ))
    }
}

/// How many of a workspace's vCPUs share one CPU reserved on its node. A
/// whole number from 1 to [`MAX_CPU_SHARING_RATIO`]; unset, empty or 1 is off.
pub const CPU_SHARING_RATIO_ENV: &str = "CODEWIRE_SANDBOX_CPU_SHARING_RATIO";
const MAX_CPU_SHARING_RATIO: i64 = 8;

/// CPU sharing (#3635): the workspace container's CPU request is its vCPUs
/// divided by this ratio. Its limit stays the full vCPUs, which is what the VM
/// is sized from and what quota, billing and the shape users see count. Only
/// the workspace shares: DinD and the Kata overhead keep their requests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CpuSharingRatio(i64);

impl Default for CpuSharingRatio {
    fn default() -> Self {
        Self::NONE
    }
}

impl CpuSharingRatio {
    /// One reserved CPU per vCPU.
    pub const NONE: Self = Self(1);

    /// [`CPU_SHARING_RATIO_ENV`]. Anything else than a whole number in range
    /// is refused, so a typo stops orchestration instead of overcommitting
    /// every new sandbox's CPU.
    pub fn parse(value: Option<&str>) -> Result<Self, String> {
        let value = match value.map(str::trim) {
            None | Some("") => return Ok(Self::NONE),
            Some(value) => value,
        };
        value
            .parse()
            .ok()
            .filter(|ratio| (1..=MAX_CPU_SHARING_RATIO).contains(ratio))
            .map(Self)
            .ok_or_else(|| {
                format!(
                    "{CPU_SHARING_RATIO_ENV} must be a whole number from 1 (off) to {MAX_CPU_SHARING_RATIO}; got {value:?}"
                )
            })
    }

    /// The ratio a live workspace runs at, from its CPU request and limit: the
    /// nearest whole number, because the request was rounded up. Without a
    /// positive request and limit there is nothing to share.
    pub fn observed(request_millicores: i64, limit_millicores: i64) -> Self {
        if request_millicores <= 0 || limit_millicores <= 0 {
            return Self::NONE;
        }
        Self(((limit_millicores + request_millicores / 2) / request_millicores).max(1))
    }

    /// The CPU request of `vcpu_millicores`, rounded up.
    pub fn request_millicores(self, vcpu_millicores: i64) -> i64 {
        (vcpu_millicores + self.0 - 1) / self.0
    }
}

/// How many MiB of a `standard` workspace's guest memory share one MiB
/// reserved on its node (#8073). A whole number from 1 to
/// [`MAX_MEMORY_SHARING_RATIO`]; unset, empty or 1 is off.
pub const MEMORY_SHARING_RATIO_ENV: &str = "CODEWIRE_SANDBOX_MEMORY_SHARING_RATIO";
/// Phase 1 caps memory sharing strictly at 2:1 until Dev mixed-workload
/// benchmarks prove zero OOM kills and bounded build/browser/canary p95
/// latency (#8073).
pub const MAX_MEMORY_SHARING_RATIO: i64 = 2;
/// Minimum per-Pod memory request (MiB) when memory sharing is active, so
/// small or idle Pods never under-reserve below real kernel + daemon RSS.
pub const MIN_MEMORY_REQUEST_MIB: i64 = 512;

/// Memory sharing (#8073): on non-confidential `standard` workspaces, the
/// workspace container's memory request is `max(MIN_MEMORY_REQUEST_MIB,
/// ceil(guest_memory / ratio))` (clamped to `guest_memory`). Its limit stays
/// the full guest memory plus VMM overhead. Confidential SEV-SNP sandboxes
/// never use memory sharing and stay strictly 1:1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemorySharingRatio(i64);

impl Default for MemorySharingRatio {
    fn default() -> Self {
        Self::NONE
    }
}

impl MemorySharingRatio {
    /// One reserved MiB per guest MiB (1:1).
    pub const NONE: Self = Self(1);

    /// [`MEMORY_SHARING_RATIO_ENV`]. Anything else than a whole number in
    /// `1..=MAX_MEMORY_SHARING_RATIO` is refused so a typo or unvetted ratio
    /// stops orchestration instead of overcommitting host RAM.
    pub fn parse(value: Option<&str>) -> Result<Self, String> {
        let value = match value.map(str::trim) {
            None | Some("") => return Ok(Self::NONE),
            Some(value) => value,
        };
        value
            .parse()
            .ok()
            .filter(|ratio| (1..=MAX_MEMORY_SHARING_RATIO).contains(ratio))
            .map(Self)
            .ok_or_else(|| {
                format!(
                    "{MEMORY_SHARING_RATIO_ENV} must be a whole number from 1 (off) to {MAX_MEMORY_SHARING_RATIO}; got {value:?}"
                )
            })
    }

    /// The configured integer sharing ratio (`1` = off, `2` = 2:1).
    pub fn ratio(self) -> i64 {
        self.0
    }

    /// The ratio a live `standard` workspace runs at, from its memory request
    /// and guest memory (limit minus VMM overhead).
    pub fn observed(request_mib: i64, guest_memory_mib: i64) -> Self {
        if request_mib <= 0 || guest_memory_mib <= 0 || request_mib >= guest_memory_mib {
            return Self::NONE;
        }
        Self(
            ((guest_memory_mib + request_mib / 2) / request_mib).clamp(1, MAX_MEMORY_SHARING_RATIO),
        )
    }

    /// The memory request (MiB) for `guest_memory_mib`, floored at
    /// [`MIN_MEMORY_REQUEST_MIB`] when sharing is active and never exceeding
    /// `guest_memory_mib`.
    pub fn request_mib(self, guest_memory_mib: i64) -> i64 {
        if self.0 <= 1 {
            return guest_memory_mib;
        }
        let divided = (guest_memory_mib + self.0 - 1) / self.0;
        divided.max(MIN_MEMORY_REQUEST_MIB).min(guest_memory_mib)
    }
}

const APP_PREVIEW_MIN_PORT: i64 = 1;
const APP_PREVIEW_MAX_PORT: i64 = 65535;

/// The workload a non-first-party image runs beside the managed daemon: a
/// keepalive, never the image's own entrypoint.
pub const WORKSPACE_KEEPALIVE_COMMAND: [&str; 2] = ["sleep", "infinity"];

/// Inputs for rendering one environment-scoped sandbox template.
#[derive(Clone, Default)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq))]
pub struct TemplateOpts {
    pub name: String,
    pub image: String,
    pub image_command: Vec<String>,
    /// The image boots systemd as its first process, with the daemon as one
    /// of its units (docs/dev/SYSTEMD-WORKSPACE.md). Only an image from the
    /// deployment's configured systemd workspace repository sets it.
    pub systemd_workspace: bool,
    /// Emit `CODEWIRE_PREWARM_BROWSER=true` on `standard` warm-pool Pods to
    /// pre-warm headless Chromium before `WARM_IDLE_PAUSE_GRACE` pauses (#7566).
    pub prewarm_browser: bool,
    pub support_image: String,
    pub dind_image: String,
    pub runtime_profile: String,
    pub docker_mode: String,
    pub environment_id: String,
    pub organization_id: String,
    /// Captured existing environment operation authority, not a new generation.
    pub operation_generation: i64,
    pub credential_runtime: Option<CredentialRuntimeTemplateConfig>,
    /// Shared metadata-only selection captured for this operation, never values.
    pub projection_selection_sha256: Option<[u8; 32]>,
    /// Exact clients selected by the captured immutable profile revision.
    pub managed_credential_clients: codewire_access::ManagedCredentialClients,
    pub confidential_storage_manifest_uri: String,
    /// The binding listener's public roots (PEM) that a confidential
    /// workspace measures: orchestration's own issuing CA, never the
    /// tenant-namespace ConfigMap. Empty for every other runtime.
    pub measured_binding_roots: String,
    /// The workspace-binding listener every hosted workspace binds through
    /// (Program #2238 B2, B2c). The Pod carries only a Pod-bound projected
    /// token for the binding audience, its own UID from the downward API and
    /// this URL; everything environment-specific comes from the bind
    /// response.
    pub workspace_binding_url: String,
    pub api_base_url: String,
    pub coordinator_url: String,
    pub server_namespace: String,
    /// Mount `COORDINATOR_EXTRA_ROOTS_CONFIGMAP` for the daemon's coordinator
    /// trust (local clusters only).
    pub coordinator_extra_roots: bool,
    /// The workspace daemon's Codex login check period, rendered only when the
    /// Kind test deployment selects one; `None` keeps its production period.
    pub codex_login_check_period_seconds: Option<u64>,
    /// The ingress controller workspace egress may reach on 80/443; empty
    /// fields keep RKE2's `kube-system`/`rke2-ingress-nginx`.
    pub ingress_namespace: String,
    pub ingress_pod_name: String,
    /// The workspace Pod's [`EGRESS_BANDWIDTH_ANNOTATION_KEY`] value; empty
    /// renders no cap.
    pub egress_bandwidth: String,
    pub derp_host: String,
    pub derp_port: i64,
    pub stun_host: String,
    pub stun_port: i64,
    pub stun_servers: String,
    pub direct_udp_lb_enabled: bool,
    pub direct_udp_lb_ip: String,
    pub direct_udp_lb_port: i64,
    pub direct_udp_lb_port_start: i64,
    pub direct_udp_lb_port_end: i64,
    pub direct_udp_lb_class: String,
    pub direct_udp_lb_sharing_key: String,
    pub direct_udp_transport_zone: String,
    pub udp_relay_allocator_url: String,
    pub udp_relay_bind_addrs: String,
    pub udp_relay_allocator_egress_enabled: bool,
    pub cpu_millicores: i64,
    /// What `cpu_millicores` is divided by for the CPU request.
    pub cpu_sharing: CpuSharingRatio,
    pub memory_mib: i64,
    /// What `memory_mib` is divided by for the memory request on
    /// non-confidential `standard` workspaces (#8073). Always `NONE` on
    /// confidential SEV-SNP workspaces.
    pub memory_sharing: MemorySharingRatio,
    pub disk_gib: i64,
    pub workspace_storage_class: String,
    /// Storage layout for `standard` Sandboxes (`filesystem` default for
    /// existing Sandboxes, or `block` for raw Block PVCs; #8023).
    pub standard_storage_layout: StandardStorageLayout,
    /// The `VolumeSnapshot` a new workspace PVC restores from. Only a create
    /// from a hosted snapshot has one; such a claim never comes from a pool.
    pub workspace_source_snapshot: Option<String>,
    /// Minimum physical PVC storage (in GiB) required by the source
    /// `VolumeSnapshot`'s `status.restoreSize` (#7157). Floors the PVC request
    /// without inflating billed `disk_gib` or guest sparse disk budgets.
    pub workspace_source_snapshot_min_gib: Option<i64>,
    /// Positive `CODEWIRE_VM_RESTORE_GENERATION` injected into a `standard`
    /// template when creating a fork from a compatible live snapshot
    /// checkpoint (#7242). Cleared from the Sandbox CR once bound and running.
    pub vm_restore_generation: Option<u64>,
    pub network_policy_management: String,
    pub dind_enabled: bool,
    pub kata_agent_policy_enabled: bool,
    pub kata_coco_init_data_enabled: bool,
    pub kata_coco_kbs_url: String,
    pub kata_coco_kbs_ca_pem: String,
    /// The key broker's Pods (`SANDBOX_KATA_COCO_KBS_PEER`). Set, a
    /// confidential workspace's KBS rule names them instead of a namespace
    /// read from the URL; an address URL requires it (#4000).
    pub kata_coco_kbs_peer: Option<KbsPeer>,
    pub kata_coco_image_registry_auth_uri: String,
    pub kata_coco_test_resource_uri: String,
    pub kata_coco_test_resource_path: String,
    pub debug_tailnet: bool,
    /// Set when hosted egress is on (#4000): the workspace's traffic leaves
    /// through a TUN to the cw-egress on its node, and the template renders
    /// the broker label, the egress token, the TUN init container and the
    /// netstack resolver.
    pub hosted_egress: Option<HostedEgressTemplate>,
    /// The runtime image and the published workspace image disk a `standard`
    /// or confidential `pod-runtime` workspace runs (#5602, #76).
    pub standard_runtime: Option<StandardRuntime>,
    /// Measured 64-hex `CWRUNTM1` catalog SHA-256 required for confidential
    /// SEV-SNP `pod-runtime` sandboxes (`For #76`).
    pub confidential_cw_runtime_catalog_sha256: Option<String>,
}

/// What a broker-mode workspace needs to reach cw-egress and its binding
/// without cluster DNS, which the infra#1822 fence denies from the first
/// packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostedEgressTemplate {
    /// `codewire-egress`'s ClusterIP and port.
    pub stream_addr: String,
    /// The workspace-binding Service's ClusterIP and port; the binding URL
    /// keeps its name for TLS.
    pub binding_addr: String,
    /// The infra#1822 fence revision the cluster runs, from deployment
    /// configuration, stamped on the Pod as `codewire.sh/egress-fence-revision`.
    pub fence_revision: String,
    /// The platform's public gateway, which serves the control plane, the
    /// tailnet coordinator and Mesh. A broker-mode workspace reaches it inside
    /// the cluster, never through the broker (#4000, 2026-11-15).
    pub gateway: GatewayPeer,
    /// The DERP Pods' TLS port; the coordinator's DERP map carries the
    /// in-cluster address.
    pub derp_tls_port: u16,
    /// The public gateway's pinned ClusterIP and port, `<ip>:443`: the
    /// daemon's API and Mesh address (`CODEWIRE_API_ADDR`,
    /// `CODEWIRE_MESH_ADDR`; the coordinator falls back to the API's).
    pub gateway_addr: String,
    /// `<derp hostname>=<codewire-derp ClusterIP>:<TLS port>`
    /// (`CODEWIRE_DERP_ADDR`): the relay the daemon dials by address, with
    /// the hostname as its TLS name.
    pub derp_addr: String,
    /// The cluster DNS Service's IPv4 address (`CODEWIRE_CLUSTER_DNS_IP`),
    /// for the self-check's DNS probe; the Pod itself resolves nothing.
    pub cluster_dns_ip: String,
    /// Explicit literal `IPv4:port` tailnet UDP relay endpoints
    /// (`CODEWIRE_POD_UDP_PEERS`, #6637). Empty leaves the host UDP `:31000`
    /// bridge off on `standard` Pods.
    pub udp_relay_peers: Vec<String>,
    /// Optional literal `IPv4:port` of the in-cluster pull-through OCI mirror
    /// (`CODEWIRE_OCI_MIRROR_ADDR`), rendered strictly on `OciPull` `standard`
    /// Pods (never on pre-built image-disk or confidential Pods).
    pub oci_mirror_addr: Option<String>,
}

/// The public gateway's proxy Pods: selected by the gateway that owns them,
/// on the port they listen on, so the policy names the gateway and nothing
/// behind it. The two selector keys are the labels the cluster's gateway
/// controller puts on the proxy Pods it creates
/// (`gateway.envoyproxy.io/owning-gateway-name` and `-namespace`); another
/// controller needs its own keys here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GatewayPeer {
    /// The proxy Pods' namespace.
    pub namespace: String,
    /// The owning Gateway's name and namespace.
    pub gateway_name: String,
    pub gateway_namespace: String,
    /// The proxies' listener port, after Service translation.
    pub port: u16,
}

impl fmt::Debug for TemplateOpts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TemplateOpts")
            .field("name", &self.name)
            .field("image", &self.image)
            .field("image_command", &self.image_command)
            .field("systemd_workspace", &self.systemd_workspace)
            .field("support_image", &self.support_image)
            .field("dind_image", &self.dind_image)
            .field("runtime_profile", &self.runtime_profile)
            .field("docker_mode", &self.docker_mode)
            .field("environment_id", &self.environment_id)
            .field("organization_id", &self.organization_id)
            .field("operation_generation", &self.operation_generation)
            .field("credential_runtime", &self.credential_runtime)
            .field(
                "managed_credential_clients",
                &self.managed_credential_clients,
            )
            .field(
                "projection_selection_sha256",
                &self.projection_selection_sha256,
            )
            .field(
                "confidential_storage_manifest_uri",
                &self.confidential_storage_manifest_uri,
            )
            .field(
                "measured_binding_roots_bytes",
                &self.measured_binding_roots.len(),
            )
            .field("workspace_binding_url", &self.workspace_binding_url)
            .field("api_base_url", &self.api_base_url)
            .field("coordinator_url", &self.coordinator_url)
            .field("server_namespace", &self.server_namespace)
            .field("derp_host", &self.derp_host)
            .field("derp_port", &self.derp_port)
            .field("stun_host", &self.stun_host)
            .field("stun_port", &self.stun_port)
            .field("stun_servers", &self.stun_servers)
            .field("direct_udp_lb_enabled", &self.direct_udp_lb_enabled)
            .field("direct_udp_lb_ip", &self.direct_udp_lb_ip)
            .field("direct_udp_lb_port", &self.direct_udp_lb_port)
            .field("direct_udp_lb_port_start", &self.direct_udp_lb_port_start)
            .field("direct_udp_lb_port_end", &self.direct_udp_lb_port_end)
            .field("direct_udp_lb_class", &self.direct_udp_lb_class)
            .field("direct_udp_lb_sharing_key", &self.direct_udp_lb_sharing_key)
            .field("direct_udp_transport_zone", &self.direct_udp_transport_zone)
            .field("udp_relay_allocator_url", &self.udp_relay_allocator_url)
            .field("udp_relay_bind_addrs", &self.udp_relay_bind_addrs)
            .field(
                "udp_relay_allocator_egress_enabled",
                &self.udp_relay_allocator_egress_enabled,
            )
            .field("cpu_millicores", &self.cpu_millicores)
            .field("cpu_sharing", &self.cpu_sharing)
            .field("memory_mib", &self.memory_mib)
            .field("memory_sharing", &self.memory_sharing)
            .field("disk_gib", &self.disk_gib)
            .field("workspace_source_snapshot", &self.workspace_source_snapshot)
            .field(
                "workspace_source_snapshot_min_gib",
                &self.workspace_source_snapshot_min_gib,
            )
            .field("vm_restore_generation", &self.vm_restore_generation)
            .field("workspace_storage_class", &self.workspace_storage_class)
            .field("network_policy_management", &self.network_policy_management)
            .field("dind_enabled", &self.dind_enabled)
            .field("kata_agent_policy_enabled", &self.kata_agent_policy_enabled)
            .field(
                "kata_coco_init_data_enabled",
                &self.kata_coco_init_data_enabled,
            )
            .field("kata_coco_kbs_url", &self.kata_coco_kbs_url)
            .field("kata_coco_kbs_peer", &self.kata_coco_kbs_peer)
            .field(
                "kata_coco_kbs_ca_pem",
                &if self.kata_coco_kbs_ca_pem.is_empty() {
                    "<unset>"
                } else {
                    "<configured>"
                },
            )
            .field(
                "kata_coco_image_registry_auth_uri",
                &self.kata_coco_image_registry_auth_uri,
            )
            .field(
                "kata_coco_test_resource_uri",
                &self.kata_coco_test_resource_uri,
            )
            .field(
                "kata_coco_test_resource_path",
                &self.kata_coco_test_resource_path,
            )
            .field("debug_tailnet", &self.debug_tailnet)
            .field("standard_runtime", &self.standard_runtime)
            .field(
                "confidential_cw_runtime_catalog_sha256",
                &self.confidential_cw_runtime_catalog_sha256,
            )
            .finish()
    }
}

impl TemplateOpts {
    /// The runtime this workspace renders: a commodity workspace takes the
    /// class of its memory tier.
    pub fn runtime_profile_spec(&self) -> RuntimeProfileSpec {
        let mut spec =
            runtime_profile_spec(&self.runtime_profile, &self.docker_mode, self.dind_enabled);
        if spec.runtime_class_name == RUNTIME_CLASS_COMMODITY {
            spec.runtime_class_name = commodity_runtime_class(self.memory_mib).to_string();
        }
        spec
    }

    /// The measured trust anchors of a confidential workspace (B2c), as the
    /// exact env entries its workspace container carries and its measured
    /// Kata policy pins: the binding listener URL, its public roots and the
    /// only environment the Pod may bind as. `None` for any other runtime,
    /// and for a confidential rendering without a binding URL or measured
    /// roots, which never renders init-data.
    pub fn measured_workspace_environment(&self) -> Option<[(&'static str, &str); 3]> {
        if self.runtime_profile_spec().profile != RUNTIME_PROFILE_CONFIDENTIAL
            || self.measured_binding_roots.trim().is_empty()
            || self.workspace_binding_url.trim().is_empty()
        {
            return None;
        }
        Some([
            (
                codewire_daemon_proto::WORKSPACE_BINDING_URL_ENV,
                &self.workspace_binding_url,
            ),
            (
                codewire_daemon_proto::WORKSPACE_MEASURED_BINDING_ROOTS_ENV,
                &self.measured_binding_roots,
            ),
            (
                codewire_daemon_proto::WORKSPACE_MEASURED_ENVIRONMENT_ID_ENV,
                &self.environment_id,
            ),
        ])
    }

    /// The support image this rendering mounts or copies the daemon from. A
    /// resume re-pins a Sandbox's daemon image volume to this same value.
    pub fn effective_support_image(&self) -> &str {
        &self.support_image
    }

    /// The StorageClass the workspace volume claim template names.
    pub fn effective_workspace_storage_class(&self) -> &str {
        runtime_policy::workspace_storage_class(self)
    }

    /// Hosted egress renders a privileged TUN init container, which is root
    /// only inside a guest VM, so it is refused on any other runtime.
    pub fn validate_hosted_egress(&self) -> anyhow::Result<()> {
        if let Some(egress) = &self.hosted_egress {
            // An address left empty is a Service orchestration's Pod has no
            // link to: the Pod could only fail, so nothing renders.
            for (value, service) in [
                (&egress.stream_addr, "codewire-egress"),
                (
                    &egress.binding_addr,
                    "codewire-orchestration-workspace-binding",
                ),
                (&egress.derp_addr, "codewire-derp"),
                (&egress.gateway_addr, "the public gateway"),
            ] {
                anyhow::ensure!(
                    !value.is_empty(),
                    "hosted egress is on but {service} has no address: deploy it, then roll orchestration out again"
                );
            }
            anyhow::ensure!(
                !egress.fence_revision.is_empty() && !egress.cluster_dns_ip.is_empty(),
                "hosted egress is on without its fence revision or cluster DNS address"
            );
            let profile = self.runtime_profile_spec().profile;
            anyhow::ensure!(
                matches!(
                    profile.as_str(),
                    RUNTIME_PROFILE_COMMODITY
                        | RUNTIME_PROFILE_CONFIDENTIAL
                        | RUNTIME_PROFILE_STANDARD
                        | RUNTIME_PROFILE_GVISOR
                ),
                "hosted egress runs only on an isolated runtime profile, not {profile:?}"
            );
            // The gateway Service is where deployment says, read recently.
            crate::egress::gateway_check::verified()?;
        }
        Ok(())
    }

    /// A `standard` workspace's runtime and hosted egress, `None` on any
    /// other profile. A `standard` rendering without both is refused by
    /// [`Self::validate_standard_runtime`] before anything is written.
    pub(crate) fn standard_pod(&self) -> Option<(&StandardRuntime, &HostedEgressTemplate)> {
        if self.runtime_profile_spec().profile != RUNTIME_PROFILE_STANDARD {
            return None;
        }
        Some((
            self.standard_runtime.as_ref()?,
            self.hosted_egress.as_ref()?,
        ))
    }

    /// A confidential SEV-SNP `pod-runtime` workspace's runtime, hosted
    /// egress, and measured `CWRUNTM1` catalog SHA-256 (`For #76`).
    pub(crate) fn confidential_pod(
        &self,
    ) -> Option<(&StandardRuntime, &HostedEgressTemplate, &str)> {
        if self.runtime_profile_spec().profile != RUNTIME_PROFILE_CONFIDENTIAL {
            return None;
        }
        let catalog_sha = self
            .confidential_cw_runtime_catalog_sha256
            .as_deref()
            .map(str::trim)
            .filter(|sha| !sha.is_empty())?;
        Some((
            self.standard_runtime.as_ref()?,
            self.hosted_egress.as_ref()?,
            catalog_sha,
        ))
    }

    /// A `gvisor` workspace's hosted egress configuration, `None` on any other
    /// profile (#6935).
    pub(crate) fn gvisor_pod(&self) -> Option<&HostedEgressTemplate> {
        if self.runtime_profile_spec().profile != RUNTIME_PROFILE_GVISOR {
            return None;
        }
        self.hosted_egress.as_ref()
    }

    /// Every check an environment's template passes before it is written.
    pub fn validate_environment_template(&self) -> anyhow::Result<()> {
        self.validate_confidential_storage_manifest()?;
        self.validate_hosted_egress()?;
        self.validate_standard_runtime()?;
        self.validate_confidential_pod_runtime()?;
        self.validate_gvisor_runtime()
    }

    /// A confidential SEV-SNP `pod-runtime` workspace validates its measured
    /// catalog hash, published workspace disk, literal KBS peer, and VM size.
    pub fn validate_confidential_pod_runtime(&self) -> anyhow::Result<()> {
        if self.runtime_profile_spec().profile != RUNTIME_PROFILE_CONFIDENTIAL {
            return Ok(());
        }
        confidential::validate(self)
    }

    /// A `gvisor` workspace requires hosted egress and forbids Docker and systemd (#6935).
    pub fn validate_gvisor_runtime(&self) -> anyhow::Result<()> {
        if self.runtime_profile_spec().profile != RUNTIME_PROFILE_GVISOR {
            return Ok(());
        }
        gvisor::validate(self)
    }

    /// A `standard` workspace renders only with its runtime, with hosted
    /// egress, its VM's only network, and at a size its VM can take.
    pub fn validate_standard_runtime(&self) -> anyhow::Result<()> {
        if self.runtime_profile_spec().profile != RUNTIME_PROFILE_STANDARD {
            return Ok(());
        }
        standard::validate(self)
    }

    pub fn validate_confidential_storage_manifest(&self) -> anyhow::Result<()> {
        let needs_manifest = self.runtime_profile_spec().profile == RUNTIME_PROFILE_CONFIDENTIAL
            && self.disk_gib > 0;
        if needs_manifest {
            anyhow::ensure!(
                crate::confidential_storage::validate_manifest_uri(
                    &self.confidential_storage_manifest_uri
                ),
                "confidential runtime requires a canonical content-addressed storage manifest URI"
            );
        } else {
            anyhow::ensure!(
                self.confidential_storage_manifest_uri.is_empty(),
                "non-confidential runtime must not carry a confidential storage manifest URI"
            );
        }
        Ok(())
    }
}

/// Render the zero-replica shadow pool required by the SandboxClaim contract.
pub fn render_sandbox_shadow_pool(
    namespace: &str,
    name: &str,
    template_ref: &str,
    environment_id: &str,
) -> Value {
    json!({
        "apiVersion": EXTENSIONS_API_VERSION,
        "kind": "SandboxWarmPool",
        "metadata": {
            "name": name,
            "namespace": namespace,
            "labels": {
                LABEL_ENV_ID: environment_id,
                LABEL_TYPE: "sandbox-claim-shadow",
            },
        },
        "spec": {
            "replicas": 0,
            "sandboxTemplateRef": { "name": template_ref },
        },
    })
}

include!("tests.rs");

#[cfg(test)]
mod bridge_tests;
#[cfg(test)]
mod docker_data_tests;
#[cfg(test)]
mod hosted_egress_tests;
#[cfg(test)]
mod mount_workspace_tests;
#[cfg(test)]
mod standard_tests;
#[cfg(test)]
mod systemd_workspace_tests;
