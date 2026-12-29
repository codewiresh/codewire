//! Fail-closed VM admission gate and structured Kyverno-parity audit telemetry
//! for `cw-metal-worker` (#8109).
//!
//! Invoked before every Cloud Hypervisor launch (`ColdBoot`,
//! `GoldenSnapshotFork`, `UffdLazyWake`, and `ReceiveMigration`) to enforce:
//! 1. Pinned/canonical kernel, rootfs disk, VM state directory, and snapshot
//!    paths (refusing relative paths, `..`/`.` traversal, symlink escapes, and
//!    untrusted roots).
//! 2. Unprivileged per-VM UID/GID bounds (`>= MIN_UID_BASE`, `uid == gid`,
//!    within the worker's configured UID pool range).
//! 3. Mandatory Landlock, seccomp, `shared=off`, and `mergeable=off`
//!    confinement posture.
//! 4. Bounded cgroup v2 CPU, memory, PID, and Cloud Hypervisor disk IO limits.
//!
//! Every decision emits:
//! - A structured JSON audit log (`target = "codewire_metal_worker::admission_audit"`)
//!   consumed by stdout -> Alloy -> Loki.
//! - A bounded Prometheus counter increment on
//!   `metal_worker_admission_decisions_total{result,reason}`.

use std::fs;
use std::io::Read as _;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use prometheus::{Encoder as _, IntCounterVec, Opts, Registry, TextEncoder};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use time::OffsetDateTime;

use crate::cgroup::{
    CgroupHandle, DEFAULT_CPU_PERIOD_US, DEFAULT_VMM_PIDS_MAX, VMM_MEMORY_OVERHEAD_MIB,
};
use crate::confidential::{
    ConfidentialVmmSpec, is_valid_host_data_hex, validate_sev_snp_resources,
};
use crate::error::WorkerError;
use crate::manager::WorkerConfig;
use crate::types::{LaunchMode, VmResources, validate_vm_id};
use crate::uid_pool::{MIN_UID_BASE, UidSlot};
use crate::vmm::{CloudHypervisorArgs, DiskIoLimits, VmmLaunchSpec};

/// Prometheus exposition media type served by `GET /metrics`.
pub const PROMETHEUS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// Prometheus counter name tracking every VM admission decision.
pub const ADMISSION_DECISIONS_METRIC: &str = "metal_worker_admission_decisions_total";

/// Audit policy name recorded in structured JSON admission logs.
pub const ADMISSION_POLICY_NAME: &str = "cw-metal-worker-vm-admission";

/// Tracing target for structured JSON VM admission audit events.
pub const ADMISSION_AUDIT_TARGET: &str = "codewire_metal_worker::admission_audit";

/// Outcome of an admission gate evaluation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdmissionResult {
    Allow,
    Deny,
}

impl AdmissionResult {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
        }
    }
}

/// Finite, low-cardinality denial reasons for Prometheus labels and audit logs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdmissionDenyReason {
    InvalidVmId,
    PathTraversal,
    UntrustedKernelPath,
    UntrustedStateDir,
    UntrustedRootfsPath,
    UntrustedSnapshotPath,
    UidGidOutOfBounds,
    LandlockDisabled,
    SeccompDisabled,
    SharedMemoryForbidden,
    MergeableMemoryForbidden,
    ResourcesInvalid,
    CgroupCpuLimitInvalid,
    CgroupMemoryLimitInvalid,
    CgroupPidsLimitInvalid,
    CgroupPathInvalid,
    IoLimitInvalid,
    ConfidentialUnsupportedOnNode,
    ConfidentialForbiddenMode,
    ConfidentialInvalidHostData,
    UntrustedIgvmPath,
    ConfidentialInvalidResources,
}

impl AdmissionDenyReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidVmId => "invalid_vm_id",
            Self::PathTraversal => "path_traversal",
            Self::UntrustedKernelPath => "untrusted_kernel_path",
            Self::UntrustedStateDir => "untrusted_state_dir",
            Self::UntrustedRootfsPath => "untrusted_rootfs_path",
            Self::UntrustedSnapshotPath => "untrusted_snapshot_path",
            Self::UidGidOutOfBounds => "uid_gid_out_of_bounds",
            Self::LandlockDisabled => "landlock_disabled",
            Self::SeccompDisabled => "seccomp_disabled",
            Self::SharedMemoryForbidden => "shared_memory_forbidden",
            Self::MergeableMemoryForbidden => "mergeable_memory_forbidden",
            Self::ResourcesInvalid => "resources_invalid",
            Self::CgroupCpuLimitInvalid => "cgroup_cpu_limit_invalid",
            Self::CgroupMemoryLimitInvalid => "cgroup_memory_limit_invalid",
            Self::CgroupPidsLimitInvalid => "cgroup_pids_limit_invalid",
            Self::CgroupPathInvalid => "cgroup_path_invalid",
            Self::IoLimitInvalid => "io_limit_invalid",
            Self::ConfidentialUnsupportedOnNode => "confidential_unsupported_on_node",
            Self::ConfidentialForbiddenMode => "confidential_forbidden_mode",
            Self::ConfidentialInvalidHostData => "confidential_invalid_host_data",
            Self::UntrustedIgvmPath => "untrusted_igvm_path",
            Self::ConfidentialInvalidResources => "confidential_invalid_resources",
        }
    }
}

/// Structured JSON audit event matching Codewire's Kyverno admission audit
/// contract (stdout -> Alloy -> Loki).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdmissionAuditEvent {
    pub event: String,
    pub policy: String,
    pub action: String,
    pub result: AdmissionResult,
    pub reason: String,
    pub detail: String,
    pub node_name: String,
    pub vm_id: String,
    pub organization_id: String,
    pub launch_mode: String,
    pub uid: u32,
    pub gid: u32,
    pub vcpus: u32,
    pub memory_mib: u32,
    pub disk_gib: u32,
    #[serde(with = "crate::types::utc_rfc3339")]
    pub timestamp: OffsetDateTime,
}

/// Sink for structured admission audit events.
pub trait AdmissionAuditSink: Send + Sync {
    fn record(&self, event: &AdmissionAuditEvent);
}

/// Default production sink emitting structured JSON events via `tracing`
/// (captured from stdout by Alloy and shipped to Loki).
#[derive(Debug, Default)]
pub struct TracingAuditSink;

impl AdmissionAuditSink for TracingAuditSink {
    fn record(&self, event: &AdmissionAuditEvent) {
        match event.result {
            AdmissionResult::Allow => {
                tracing::info!(
                    target: ADMISSION_AUDIT_TARGET,
                    event = %event.event,
                    policy = %event.policy,
                    action = %event.action,
                    result = event.result.as_str(),
                    reason = %event.reason,
                    detail = %event.detail,
                    node_name = %event.node_name,
                    vm_id = %event.vm_id,
                    organization_id = %event.organization_id,
                    launch_mode = %event.launch_mode,
                    uid = event.uid,
                    gid = event.gid,
                    vcpus = event.vcpus,
                    memory_mib = event.memory_mib,
                    disk_gib = event.disk_gib,
                    timestamp = %crate::types::utc_rfc3339::format(event.timestamp),
                    "vm admission allowed"
                );
            }
            AdmissionResult::Deny => {
                tracing::warn!(
                    target: ADMISSION_AUDIT_TARGET,
                    event = %event.event,
                    policy = %event.policy,
                    action = %event.action,
                    result = event.result.as_str(),
                    reason = %event.reason,
                    detail = %event.detail,
                    node_name = %event.node_name,
                    vm_id = %event.vm_id,
                    organization_id = %event.organization_id,
                    launch_mode = %event.launch_mode,
                    uid = event.uid,
                    gid = event.gid,
                    vcpus = event.vcpus,
                    memory_mib = event.memory_mib,
                    disk_gib = event.disk_gib,
                    timestamp = %crate::types::utc_rfc3339::format(event.timestamp),
                    "vm admission denied"
                );
            }
        }
    }
}

/// In-memory audit sink for deterministic unit and contract tests.
#[derive(Debug, Default)]
pub struct InMemoryAuditSink {
    events: Mutex<Vec<AdmissionAuditEvent>>,
}

impl InMemoryAuditSink {
    pub fn events(&self) -> Vec<AdmissionAuditEvent> {
        self.events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl AdmissionAuditSink for InMemoryAuditSink {
    fn record(&self, event: &AdmissionAuditEvent) {
        self.events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(event.clone());
    }
}

/// Prometheus metrics registry for `cw-metal-worker` admission telemetry.
#[derive(Debug)]
pub struct AdmissionMetrics {
    registry: Registry,
    decisions_total: IntCounterVec,
}

impl AdmissionMetrics {
    /// Create a fresh Prometheus registry with
    /// `metal_worker_admission_decisions_total{result,reason}`.
    pub fn new() -> Result<Self, WorkerError> {
        let registry = Registry::new();
        let decisions_total = IntCounterVec::new(
            Opts::new(
                ADMISSION_DECISIONS_METRIC,
                "Total VM admission gate decisions in cw-metal-worker by result and reason.",
            ),
            &["result", "reason"],
        )
        .map_err(|err| WorkerError::Vmm(format!("create admission metric: {err}")))?;
        registry
            .register(Box::new(decisions_total.clone()))
            .map_err(|err| WorkerError::Vmm(format!("register admission metric: {err}")))?;
        Ok(Self {
            registry,
            decisions_total,
        })
    }

    pub fn record(&self, result: AdmissionResult, reason: &str) {
        self.decisions_total
            .with_label_values(&[result.as_str(), reason])
            .inc();
    }

    pub fn count(&self, result: AdmissionResult, reason: &str) -> u64 {
        self.decisions_total
            .with_label_values(&[result.as_str(), reason])
            .get()
    }

    /// Encode all registered metrics in Prometheus text exposition format.
    pub fn render_prometheus(&self) -> Result<String, WorkerError> {
        let encoder = TextEncoder::new();
        let mut buf = Vec::new();
        encoder
            .encode(&self.registry.gather(), &mut buf)
            .map_err(|err| WorkerError::Vmm(format!("encode prometheus metrics: {err}")))?;
        String::from_utf8(buf)
            .map_err(|err| WorkerError::Vmm(format!("utf8 encode prometheus metrics: {err}")))
    }
}

/// Static node-level policy enforced by [`VmAdmissionGate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VmAdmissionPolicy {
    pub pinned_kernel_path: PathBuf,
    pub trusted_state_root: PathBuf,
    pub trusted_snapshot_root: PathBuf,
    pub uid_range_start: u32,
    pub uid_range_end: u32,
    /// When `true` (real Linux KVM `CloudHypervisorBackend`), kernel, rootfs
    /// disk (for `ColdBoot`), and snapshot paths must exist on disk and
    /// canonicalize cleanly within their trusted roots.
    pub require_existing_paths: bool,
    /// When `true`, `ColdBoot` admission requires `req.disk_path` to exist on
    /// disk (in addition to containment inside `vm_state_dir`). Set to `false`
    /// for backends that manage guest disks under their own `engine_root`
    /// (`HostedGuestVmmBackend`) and skip creating `<vm_state_dir>/disk.raw`.
    pub require_host_disk_artifact: bool,
    /// Whether this node advertises verified AMD SEV-SNP hardware support.
    pub sev_snp_capable: bool,
    /// Node-pinned IGVM firmware path (`stage0.igvm`) for AMD SEV-SNP
    /// confidential VMs. Confidential launches fail closed when `None` or when
    /// `confidential.igvm_path` diverges from this exact file.
    pub pinned_igvm_path: Option<PathBuf>,
    /// Optional lowercase 64-hex SHA-256 digest from `artifacts.lock` pinning
    /// the exact bytes of `pinned_igvm_path`.
    pub pinned_igvm_sha256: Option<String>,
    /// Optional trusted `/dev/<vg>` directory when `dm-thin` block storage is
    /// enabled on this node (#8109 Lever L2). When `None`, every VM disk must
    /// reside strictly inside `vm_state_dir`.
    pub trusted_dm_thin_vg_dir: Option<PathBuf>,
}

impl VmAdmissionPolicy {
    pub fn from_worker_config(config: &WorkerConfig, require_existing_paths: bool) -> Self {
        Self::from_worker_config_with_uid_capacity(config, config.max_vms, require_existing_paths)
    }

    pub fn from_worker_config_with_uid_capacity(
        config: &WorkerConfig,
        uid_pool_capacity: u32,
        require_existing_paths: bool,
    ) -> Self {
        Self {
            pinned_kernel_path: config.kernel_path.clone(),
            trusted_state_root: config.state_root.clone(),
            trusted_snapshot_root: config.snapshot_root.clone(),
            uid_range_start: config.uid_base,
            uid_range_end: config.uid_base.saturating_add(uid_pool_capacity),
            require_existing_paths,
            require_host_disk_artifact: true,
            sev_snp_capable: false,
            pinned_igvm_path: None,
            pinned_igvm_sha256: None,
            trusted_dm_thin_vg_dir: None,
        }
    }

    pub fn with_trusted_dm_thin_vg_dir(mut self, dir: PathBuf) -> Self {
        self.trusted_dm_thin_vg_dir = Some(dir);
        self
    }

    pub fn with_require_host_disk_artifact(mut self, require: bool) -> Self {
        self.require_host_disk_artifact = require;
        self
    }

    pub fn with_sev_snp_capable(mut self, capable: bool) -> Self {
        self.sev_snp_capable = capable;
        self
    }

    pub fn with_pinned_igvm_path(mut self, path: PathBuf) -> Self {
        self.pinned_igvm_path = Some(path);
        self
    }

    pub fn with_pinned_igvm_sha256(mut self, sha256: String) -> Self {
        self.pinned_igvm_sha256 = Some(sha256);
        self
    }
}

/// Mandatory VMM confinement posture verified before launch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VmmConfinementPosture {
    pub landlock_enabled: bool,
    pub seccomp_enabled: bool,
    pub shared_memory_disabled: bool,
    pub mergeable_memory_disabled: bool,
}

impl VmmConfinementPosture {
    pub const fn enforced() -> Self {
        Self {
            landlock_enabled: true,
            seccomp_enabled: true,
            shared_memory_disabled: true,
            mergeable_memory_disabled: true,
        }
    }

    /// Derive the actual VMM confinement posture by inspecting built
    /// [`CloudHypervisorArgs`] rather than self-attesting.
    pub fn from_cloud_hypervisor_args(cmd: &CloudHypervisorArgs) -> Self {
        let landlock_enabled = cmd.args.iter().any(|a| a == "--landlock");
        let seccomp_enabled = cmd
            .args
            .windows(2)
            .any(|w| w[0] == "--seccomp" && w[1] == "true")
            || cmd.args.iter().any(|a| a == "--seccomp=true");

        let mut shared_memory_disabled = !cmd.args.iter().any(|a| a.contains("shared=on"));
        let mut mergeable_memory_disabled = !cmd.args.iter().any(|a| a.contains("mergeable=on"));

        for (idx, arg) in cmd.args.iter().enumerate() {
            let mem_val = if arg == "--memory" {
                cmd.args.get(idx + 1).map(String::as_str)
            } else {
                arg.strip_prefix("--memory=")
            };
            if let Some(val) = mem_val {
                let mut has_shared_off = false;
                let mut has_mergeable_off = false;
                for part in val.split(',') {
                    if part == "shared=off" {
                        has_shared_off = true;
                    } else if part == "mergeable=off" {
                        has_mergeable_off = true;
                    }
                }
                if !has_shared_off {
                    shared_memory_disabled = false;
                }
                if !has_mergeable_off {
                    mergeable_memory_disabled = false;
                }
            }
        }

        Self {
            landlock_enabled,
            seccomp_enabled,
            shared_memory_disabled,
            mergeable_memory_disabled,
        }
    }
}

/// Complete launch request evaluated by [`VmAdmissionGate`].
#[derive(Clone, Debug)]
pub struct VmAdmissionRequest {
    pub node_name: String,
    pub vm_id: String,
    pub organization_id: String,
    pub vm_state_dir: PathBuf,
    pub uid_slot: UidSlot,
    pub resources: VmResources,
    pub launch_mode: LaunchMode,
    pub kernel_path: PathBuf,
    pub disk_path: PathBuf,
    pub snapshot_dir: Option<PathBuf>,
    pub cgroup: CgroupHandle,
    pub io_limits: DiskIoLimits,
    pub confinement: VmmConfinementPosture,
    pub confidential: Option<ConfidentialVmmSpec>,
}

impl VmAdmissionRequest {
    /// Construct an admission request from a [`VmmLaunchSpec`], its provisioned
    /// per-VM [`CgroupHandle`], and the backend-derived [`VmmConfinementPosture`].
    pub fn for_launch(
        node_name: &str,
        organization_id: &str,
        spec: &VmmLaunchSpec,
        cgroup: &CgroupHandle,
        io_limits: DiskIoLimits,
        confinement: VmmConfinementPosture,
    ) -> Self {
        Self {
            node_name: node_name.to_owned(),
            vm_id: spec.vm_id.clone(),
            organization_id: organization_id.to_owned(),
            vm_state_dir: spec.vm_state_dir.clone(),
            uid_slot: spec.uid_slot,
            resources: spec.resources,
            launch_mode: spec.launch_mode.clone(),
            kernel_path: spec.kernel_path.clone(),
            disk_path: spec.disk_path.clone(),
            snapshot_dir: spec.snapshot_dir.clone(),
            cgroup: cgroup.clone(),
            io_limits,
            confinement,
            confidential: spec.confidential.clone(),
        }
    }
}

/// Fail-closed VM admission gate enforcing path pinning, unprivileged UID/GID
/// bounds, Landlock/seccomp confinement, and cgroup v2 CPU/RAM/PID/IO limits.
pub struct VmAdmissionGate {
    policy: VmAdmissionPolicy,
    metrics: Arc<AdmissionMetrics>,
    audit_sink: Arc<dyn AdmissionAuditSink>,
}

impl VmAdmissionGate {
    pub fn new(policy: VmAdmissionPolicy) -> Result<Self, WorkerError> {
        Ok(Self {
            policy,
            metrics: Arc::new(AdmissionMetrics::new()?),
            audit_sink: Arc::new(TracingAuditSink),
        })
    }

    pub fn with_sink(
        policy: VmAdmissionPolicy,
        metrics: Arc<AdmissionMetrics>,
        audit_sink: Arc<dyn AdmissionAuditSink>,
    ) -> Self {
        Self {
            policy,
            metrics,
            audit_sink,
        }
    }

    pub fn policy(&self) -> &VmAdmissionPolicy {
        &self.policy
    }

    pub fn with_updated_policy(&self, policy: VmAdmissionPolicy) -> Self {
        Self {
            policy,
            metrics: Arc::clone(&self.metrics),
            audit_sink: Arc::clone(&self.audit_sink),
        }
    }

    pub fn metrics(&self) -> &Arc<AdmissionMetrics> {
        &self.metrics
    }

    /// Evaluate `req` fail-closed, recording both Prometheus counters and a
    /// structured JSON audit event. Returns `Err(WorkerError::AdmissionDenied)`
    /// on any policy violation.
    pub fn admit(&self, req: &VmAdmissionRequest) -> Result<(), WorkerError> {
        match self.evaluate_rules(req) {
            Ok(()) => {
                let event = build_audit_event(
                    req,
                    AdmissionResult::Allow,
                    "admitted",
                    "all admission checks passed".to_owned(),
                );
                self.metrics.record(AdmissionResult::Allow, "admitted");
                self.audit_sink.record(&event);
                Ok(())
            }
            Err((reason, detail)) => {
                let event =
                    build_audit_event(req, AdmissionResult::Deny, reason.as_str(), detail.clone());
                self.metrics.record(AdmissionResult::Deny, reason.as_str());
                self.audit_sink.record(&event);
                Err(WorkerError::AdmissionDenied {
                    reason: reason.as_str(),
                    detail,
                })
            }
        }
    }

    fn evaluate_rules(
        &self,
        req: &VmAdmissionRequest,
    ) -> Result<(), (AdmissionDenyReason, String)> {
        if let Err(err) = validate_vm_id(&req.vm_id) {
            return Err((AdmissionDenyReason::InvalidVmId, err));
        }

        self.validate_confinement(req.confinement)?;
        self.validate_uid_gid(req.uid_slot)?;
        self.validate_limits(req.resources, &req.cgroup, req.io_limits)?;
        self.validate_paths(req)?;
        if let Some(conf) = &req.confidential {
            self.validate_confidential(req, conf)?;
        }
        Ok(())
    }

    fn validate_confidential(
        &self,
        req: &VmAdmissionRequest,
        conf: &ConfidentialVmmSpec,
    ) -> Result<(), (AdmissionDenyReason, String)> {
        if !self.policy.sev_snp_capable {
            return Err((
                AdmissionDenyReason::ConfidentialUnsupportedOnNode,
                "node does not advertise verified AMD SEV-SNP hardware capability".into(),
            ));
        }
        if !matches!(req.launch_mode, LaunchMode::ColdBoot) {
            return Err((
                AdmissionDenyReason::ConfidentialForbiddenMode,
                "confidential SEV-SNP VMs only permit ColdBoot".into(),
            ));
        }
        if let Err(err) = validate_sev_snp_resources(req.resources) {
            return Err((AdmissionDenyReason::ConfidentialInvalidResources, err));
        }
        if !is_valid_host_data_hex(&conf.host_data_hex) {
            return Err((
                AdmissionDenyReason::ConfidentialInvalidHostData,
                "confidential host_data_hex must be 64 lowercase hexadecimal characters".into(),
            ));
        }
        let Some(pinned_igvm) = &self.policy.pinned_igvm_path else {
            return Err((
                AdmissionDenyReason::UntrustedIgvmPath,
                "confidential launch denied: no pinned IGVM firmware path configured on node"
                    .into(),
            ));
        };
        validate_pinned_file(
            &conf.igvm_path,
            pinned_igvm,
            self.policy.require_existing_paths,
            AdmissionDenyReason::UntrustedIgvmPath,
            "igvm",
        )?;
        if self.policy.require_existing_paths
            || conf.igvm_path.exists()
            || conf.igvm_path.symlink_metadata().is_ok()
        {
            let meta = fs::symlink_metadata(&conf.igvm_path).map_err(|err| {
                (
                    AdmissionDenyReason::UntrustedIgvmPath,
                    format!("igvm_path {} missing: {err}", conf.igvm_path.display()),
                )
            })?;
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err((
                    AdmissionDenyReason::UntrustedIgvmPath,
                    format!(
                        "igvm_path {} must be a regular non-symlink file",
                        conf.igvm_path.display()
                    ),
                ));
            }
            if let Some(expected_sha256) = &self.policy.pinned_igvm_sha256 {
                verify_file_sha256(
                    &conf.igvm_path,
                    expected_sha256,
                    AdmissionDenyReason::UntrustedIgvmPath,
                    "igvm",
                )?;
            }
        } else if let Some(expected_sha256) = &self.policy.pinned_igvm_sha256
            && !is_valid_host_data_hex(expected_sha256)
        {
            return Err((
                AdmissionDenyReason::UntrustedIgvmPath,
                "pinned IGVM sha256 digest must be 64 lowercase hexadecimal characters".into(),
            ));
        }
        validate_exact_or_contained_path(
            &conf.init_data_disk_path,
            &req.vm_state_dir,
            None,
            self.policy.require_existing_paths,
            PathKind::RegularFile,
            AdmissionDenyReason::UntrustedStateDir,
            "init_data_disk",
        )?;
        Ok(())
    }

    fn validate_confinement(
        &self,
        confinement: VmmConfinementPosture,
    ) -> Result<(), (AdmissionDenyReason, String)> {
        if !confinement.landlock_enabled {
            return Err((
                AdmissionDenyReason::LandlockDisabled,
                "Landlock filesystem confinement is mandatory for all VMM launches".into(),
            ));
        }
        if !confinement.seccomp_enabled {
            return Err((
                AdmissionDenyReason::SeccompDisabled,
                "seccomp syscall filtering is mandatory for all VMM launches".into(),
            ));
        }
        if !confinement.shared_memory_disabled {
            return Err((
                AdmissionDenyReason::SharedMemoryForbidden,
                "shared=on guest memory is unconditionally forbidden".into(),
            ));
        }
        if !confinement.mergeable_memory_disabled {
            return Err((
                AdmissionDenyReason::MergeableMemoryForbidden,
                "mergeable=on (KSM) is forbidden for multi-tenant isolation".into(),
            ));
        }
        Ok(())
    }

    fn validate_uid_gid(&self, slot: UidSlot) -> Result<(), (AdmissionDenyReason, String)> {
        if slot.uid < MIN_UID_BASE || slot.gid < MIN_UID_BASE {
            return Err((
                AdmissionDenyReason::UidGidOutOfBounds,
                format!(
                    "VMM identity uid={} gid={} must be unprivileged (>= {MIN_UID_BASE})",
                    slot.uid, slot.gid
                ),
            ));
        }
        if slot.uid != slot.gid {
            return Err((
                AdmissionDenyReason::UidGidOutOfBounds,
                format!("VMM uid {} must equal gid {}", slot.uid, slot.gid),
            ));
        }
        if slot.uid < self.policy.uid_range_start || slot.uid >= self.policy.uid_range_end {
            return Err((
                AdmissionDenyReason::UidGidOutOfBounds,
                format!(
                    "VMM uid {} outside configured pool range {}..{}",
                    slot.uid, self.policy.uid_range_start, self.policy.uid_range_end
                ),
            ));
        }
        let expected_uid = self.policy.uid_range_start.checked_add(slot.slot_index);
        if expected_uid != Some(slot.uid) {
            return Err((
                AdmissionDenyReason::UidGidOutOfBounds,
                format!(
                    "VMM uid {} does not match pool slot_index {} (base {})",
                    slot.uid, slot.slot_index, self.policy.uid_range_start
                ),
            ));
        }
        Ok(())
    }

    fn validate_limits(
        &self,
        resources: VmResources,
        cgroup: &CgroupHandle,
        io_limits: DiskIoLimits,
    ) -> Result<(), (AdmissionDenyReason, String)> {
        if let Err(err) = resources.validate() {
            return Err((AdmissionDenyReason::ResourcesInvalid, err));
        }
        if !cgroup.path.is_absolute() || has_disallowed_components(&cgroup.path) {
            return Err((
                AdmissionDenyReason::CgroupPathInvalid,
                format!(
                    "cgroup path {} must be absolute without traversal components",
                    cgroup.path.display()
                ),
            ));
        }
        let expected_quota = u64::from(resources.vcpus).saturating_mul(DEFAULT_CPU_PERIOD_US);
        if cgroup.cpu_period_us != DEFAULT_CPU_PERIOD_US || cgroup.cpu_quota_us != expected_quota {
            return Err((
                AdmissionDenyReason::CgroupCpuLimitInvalid,
                format!(
                    "cgroup cpu.max mismatch: got {} {}, expected {expected_quota} {DEFAULT_CPU_PERIOD_US}",
                    cgroup.cpu_quota_us, cgroup.cpu_period_us
                ),
            ));
        }
        let expected_mem =
            (u64::from(resources.memory_mib) + VMM_MEMORY_OVERHEAD_MIB).saturating_mul(1024 * 1024);
        if cgroup.memory_max_bytes != expected_mem {
            return Err((
                AdmissionDenyReason::CgroupMemoryLimitInvalid,
                format!(
                    "cgroup memory.max mismatch: got {}, expected {expected_mem}",
                    cgroup.memory_max_bytes
                ),
            ));
        }
        if cgroup.pids_max == 0 || cgroup.pids_max > DEFAULT_VMM_PIDS_MAX {
            return Err((
                AdmissionDenyReason::CgroupPidsLimitInvalid,
                format!(
                    "cgroup pids.max {} outside allowed 1..={DEFAULT_VMM_PIDS_MAX}",
                    cgroup.pids_max
                ),
            ));
        }
        if let Err(err) = io_limits.validate() {
            return Err((AdmissionDenyReason::IoLimitInvalid, err.to_string()));
        }
        Ok(())
    }

    fn validate_paths(
        &self,
        req: &VmAdmissionRequest,
    ) -> Result<(), (AdmissionDenyReason, String)> {
        validate_pinned_file(
            &req.kernel_path,
            &self.policy.pinned_kernel_path,
            self.policy.require_existing_paths,
            AdmissionDenyReason::UntrustedKernelPath,
            "kernel",
        )?;

        let vms_root = self.policy.trusted_state_root.join("vms");
        let expected_state_dir = vms_root.join(&req.vm_id);
        validate_exact_or_contained_path(
            &req.vm_state_dir,
            &vms_root,
            Some(&expected_state_dir),
            self.policy.require_existing_paths,
            PathKind::Directory,
            AdmissionDenyReason::UntrustedStateDir,
            "vm_state_dir",
        )?;

        let require_disk_exists = self.policy.require_existing_paths
            && self.policy.require_host_disk_artifact
            && matches!(req.launch_mode, LaunchMode::ColdBoot);
        if let Some(vg_dir) = self
            .policy
            .trusted_dm_thin_vg_dir
            .as_deref()
            .filter(|vg_dir| req.disk_path.starts_with(vg_dir))
        {
            validate_dm_thin_block_device(
                &req.disk_path,
                vg_dir,
                require_disk_exists,
                AdmissionDenyReason::UntrustedRootfsPath,
            )?;
        } else {
            validate_exact_or_contained_path(
                &req.disk_path,
                &req.vm_state_dir,
                None,
                require_disk_exists,
                PathKind::RegularFile,
                AdmissionDenyReason::UntrustedRootfsPath,
                "rootfs/disk",
            )?;
        }

        match &req.launch_mode {
            LaunchMode::ColdBoot
            | LaunchMode::ReceiveMigration
            | LaunchMode::CaptureRestore { .. } => {
                if let Some(unexpected) = &req.snapshot_dir {
                    return Err((
                        AdmissionDenyReason::UntrustedSnapshotPath,
                        format!(
                            "unexpected snapshot_dir {} for launch mode {}",
                            unexpected.display(),
                            launch_mode_str(&req.launch_mode)
                        ),
                    ));
                }
            }
            LaunchMode::GoldenSnapshotFork { .. } | LaunchMode::UffdLazyWake { .. } => {
                let Some(snap_dir) = &req.snapshot_dir else {
                    return Err((
                        AdmissionDenyReason::UntrustedSnapshotPath,
                        format!(
                            "launch mode {} requires a trusted snapshot_dir",
                            launch_mode_str(&req.launch_mode)
                        ),
                    ));
                };
                let restore_dir = req.vm_state_dir.join("restore");
                let in_restore = snap_dir == &restore_dir;
                if in_restore {
                    validate_exact_or_contained_path(
                        snap_dir,
                        &req.vm_state_dir,
                        Some(&restore_dir),
                        self.policy.require_existing_paths,
                        PathKind::Directory,
                        AdmissionDenyReason::UntrustedSnapshotPath,
                        "snapshot restore_dir",
                    )?;
                    validate_restore_config_if_present(
                        snap_dir,
                        &req.vm_state_dir,
                        self.policy.require_existing_paths,
                    )?;
                } else {
                    validate_exact_or_contained_path(
                        snap_dir,
                        &self.policy.trusted_snapshot_root,
                        None,
                        self.policy.require_existing_paths,
                        PathKind::Directory,
                        AdmissionDenyReason::UntrustedSnapshotPath,
                        "snapshot_dir",
                    )?;
                }
            }
        }

        Ok(())
    }
}

fn validate_dm_thin_block_device(
    candidate: &Path,
    vg_dir: &Path,
    require_exists: bool,
    untrusted_reason: AdmissionDenyReason,
) -> Result<(), (AdmissionDenyReason, String)> {
    if has_disallowed_components(candidate) || has_disallowed_components(vg_dir) {
        return Err((
            AdmissionDenyReason::PathTraversal,
            format!(
                "dm-thin disk path {} contains traversal or relative components",
                candidate.display()
            ),
        ));
    }
    if !candidate.is_absolute() || !vg_dir.is_absolute() {
        return Err((
            untrusted_reason,
            format!("dm-thin disk path {} must be absolute", candidate.display()),
        ));
    }
    if candidate.parent() != Some(vg_dir) {
        return Err((
            untrusted_reason,
            format!(
                "dm-thin disk path {} must be a direct child of {}",
                candidate.display(),
                vg_dir.display()
            ),
        ));
    }
    let lv_name = candidate
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| {
            (
                untrusted_reason,
                format!(
                    "dm-thin disk path {} has non-UTF-8 LV name",
                    candidate.display()
                ),
            )
        })?;
    crate::dm_thin::validate_lvm_name(lv_name, "logical volume")
        .map_err(|err| (untrusted_reason, err.to_string()))?;

    if require_exists {
        let dev_root = vg_dir.parent().unwrap_or(vg_dir);
        let canon_dev_root = fs::canonicalize(dev_root).map_err(|err| {
            (
                untrusted_reason,
                format!(
                    "canonicalize dm-thin dev root {}: {err}",
                    dev_root.display()
                ),
            )
        })?;
        let canon_candidate = fs::canonicalize(candidate).map_err(|err| {
            (
                untrusted_reason,
                format!("canonicalize dm-thin disk {}: {err}", candidate.display()),
            )
        })?;
        if !canon_candidate.starts_with(&canon_dev_root) || canon_candidate == canon_dev_root {
            return Err((
                AdmissionDenyReason::PathTraversal,
                format!(
                    "dm-thin disk {} resolves to {}, escaping {}",
                    candidate.display(),
                    canon_candidate.display(),
                    canon_dev_root.display()
                ),
            ));
        }
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::FileTypeExt as _;
            let meta = fs::metadata(&canon_candidate).map_err(|err| {
                (
                    untrusted_reason,
                    format!("stat dm-thin disk {}: {err}", canon_candidate.display()),
                )
            })?;
            if !meta.file_type().is_block_device() {
                return Err((
                    untrusted_reason,
                    format!(
                        "dm-thin disk {} ({}) must resolve to a block device",
                        candidate.display(),
                        canon_candidate.display()
                    ),
                ));
            }
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum PathKind {
    RegularFile,
    Directory,
}

fn has_disallowed_components(path: &Path) -> bool {
    if path.as_os_str().to_string_lossy().contains('\0') {
        return true;
    }
    path.components()
        .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
}

fn validate_pinned_file(
    candidate: &Path,
    pinned: &Path,
    require_exists: bool,
    untrusted_reason: AdmissionDenyReason,
    label: &str,
) -> Result<(), (AdmissionDenyReason, String)> {
    if has_disallowed_components(candidate) || has_disallowed_components(pinned) {
        return Err((
            AdmissionDenyReason::PathTraversal,
            format!(
                "{label} path {} contains traversal or relative components",
                candidate.display()
            ),
        ));
    }
    if !candidate.is_absolute() || !pinned.is_absolute() {
        return Err((
            untrusted_reason,
            format!("{label} path {} must be absolute", candidate.display()),
        ));
    }
    if candidate != pinned {
        return Err((
            untrusted_reason,
            format!(
                "{label} path {} does not match pinned path {}",
                candidate.display(),
                pinned.display()
            ),
        ));
    }
    if require_exists || candidate.exists() || candidate.symlink_metadata().is_ok() {
        let canon_pinned = fs::canonicalize(pinned).map_err(|err| {
            (
                untrusted_reason,
                format!(
                    "canonicalize pinned {label} path {}: {err}",
                    pinned.display()
                ),
            )
        })?;
        let canon_candidate = fs::canonicalize(candidate).map_err(|err| {
            (
                untrusted_reason,
                format!("canonicalize {label} path {}: {err}", candidate.display()),
            )
        })?;
        if canon_candidate != canon_pinned {
            return Err((
                AdmissionDenyReason::PathTraversal,
                format!(
                    "{label} path {} resolves to {}, diverging from pinned {}",
                    candidate.display(),
                    canon_candidate.display(),
                    canon_pinned.display()
                ),
            ));
        }
        if !canon_candidate.is_file() {
            return Err((
                untrusted_reason,
                format!(
                    "{label} path {} must resolve to a regular file",
                    candidate.display()
                ),
            ));
        }
    }
    Ok(())
}

fn verify_file_sha256(
    path: &Path,
    expected_sha256: &str,
    untrusted_reason: AdmissionDenyReason,
    label: &str,
) -> Result<(), (AdmissionDenyReason, String)> {
    if !is_valid_host_data_hex(expected_sha256) {
        return Err((
            untrusted_reason,
            format!("pinned {label} sha256 digest must be 64 lowercase hexadecimal characters"),
        ));
    }
    let mut file = fs::File::open(path).map_err(|err| {
        (
            untrusted_reason,
            format!(
                "open {label} path {} for digest check: {err}",
                path.display()
            ),
        )
    })?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).map_err(|err| {
            (
                untrusted_reason,
                format!(
                    "read {label} path {} for digest check: {err}",
                    path.display()
                ),
            )
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut actual_hex = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut actual_hex, "{byte:02x}");
    }
    if !bool::from(actual_hex.as_bytes().ct_eq(expected_sha256.as_bytes())) {
        return Err((
            untrusted_reason,
            format!(
                "{label} path {} SHA-256 digest mismatch against pinned lockfile digest",
                path.display()
            ),
        ));
    }
    Ok(())
}

fn validate_exact_or_contained_path(
    candidate: &Path,
    allowed_root: &Path,
    exact_expected: Option<&Path>,
    require_exists: bool,
    kind: PathKind,
    untrusted_reason: AdmissionDenyReason,
    label: &str,
) -> Result<(), (AdmissionDenyReason, String)> {
    if has_disallowed_components(candidate) || has_disallowed_components(allowed_root) {
        return Err((
            AdmissionDenyReason::PathTraversal,
            format!(
                "{label} path {} contains traversal or relative components",
                candidate.display()
            ),
        ));
    }
    if !candidate.is_absolute() || !allowed_root.is_absolute() {
        return Err((
            untrusted_reason,
            format!("{label} path {} must be absolute", candidate.display()),
        ));
    }
    if let Some(expected) = exact_expected
        && candidate != expected
    {
        return Err((
            untrusted_reason,
            format!(
                "{label} path {} must equal {}",
                candidate.display(),
                expected.display()
            ),
        ));
    }
    if !candidate.starts_with(allowed_root) || candidate == allowed_root {
        return Err((
            untrusted_reason,
            format!(
                "{label} path {} escapes trusted root {}",
                candidate.display(),
                allowed_root.display()
            ),
        ));
    }

    if require_exists {
        let canon_root = fs::canonicalize(allowed_root).map_err(|err| {
            (
                untrusted_reason,
                format!(
                    "canonicalize trusted root {} for {label}: {err}",
                    allowed_root.display()
                ),
            )
        })?;
        let canon_candidate = fs::canonicalize(candidate).map_err(|err| {
            (
                untrusted_reason,
                format!("canonicalize {label} path {}: {err}", candidate.display()),
            )
        })?;
        if !canon_candidate.starts_with(&canon_root) || canon_candidate == canon_root {
            return Err((
                AdmissionDenyReason::PathTraversal,
                format!(
                    "{label} path {} resolves to {}, escaping canonical root {}",
                    candidate.display(),
                    canon_candidate.display(),
                    canon_root.display()
                ),
            ));
        }
        check_path_kind(&canon_candidate, kind, untrusted_reason, label)?;
    } else if allowed_root.exists() {
        // Even in in-process mode, verify no existing path or ancestor inside
        // `allowed_root` is a symlink escaping outside `allowed_root`.
        if let Some(existing) = deepest_existing_path(candidate)
            && existing.starts_with(allowed_root)
        {
            let canon_root = fs::canonicalize(allowed_root).map_err(|err| {
                (
                    untrusted_reason,
                    format!(
                        "canonicalize trusted root {} for {label}: {err}",
                        allowed_root.display()
                    ),
                )
            })?;
            let canon_existing = fs::canonicalize(&existing).map_err(|err| {
                (
                    AdmissionDenyReason::PathTraversal,
                    format!(
                        "canonicalize existing {label} path {}: {err}",
                        existing.display()
                    ),
                )
            })?;
            if !canon_existing.starts_with(&canon_root) {
                return Err((
                    AdmissionDenyReason::PathTraversal,
                    format!(
                        "{label} path {} resolves via symlink to {}, escaping canonical root {}",
                        candidate.display(),
                        canon_existing.display(),
                        canon_root.display()
                    ),
                ));
            }
            if existing == candidate {
                check_path_kind(&canon_existing, kind, untrusted_reason, label)?;
            }
        }
    }

    Ok(())
}

fn check_path_kind(
    path: &Path,
    kind: PathKind,
    reason: AdmissionDenyReason,
    label: &str,
) -> Result<(), (AdmissionDenyReason, String)> {
    match kind {
        PathKind::RegularFile if !path.is_file() => Err((
            reason,
            format!("{label} path {} must be a regular file", path.display()),
        )),
        PathKind::Directory if !path.is_dir() => Err((
            reason,
            format!("{label} path {} must be a directory", path.display()),
        )),
        _ => Ok(()),
    }
}

fn deepest_existing_path(path: &Path) -> Option<PathBuf> {
    let mut cur = path;
    loop {
        if cur.exists() || cur.symlink_metadata().is_ok() {
            return Some(cur.to_path_buf());
        }
        cur = cur.parent()?;
    }
}

/// When a per-VM CoW restore directory contains `config.json`, verify that its
/// embedded disk paths stay within `vm_state_dir`, `landlock_enable` is not
/// disabled, and any `landlock_rules` stay scoped to `vm_state_dir`.
fn validate_restore_config_if_present(
    restore_dir: &Path,
    vm_state_dir: &Path,
    require_existing_paths: bool,
) -> Result<(), (AdmissionDenyReason, String)> {
    let config_path = restore_dir.join("config.json");
    if !config_path.exists() {
        return Ok(());
    }
    let raw = fs::read(&config_path).map_err(|err| {
        (
            AdmissionDenyReason::UntrustedSnapshotPath,
            format!("read restore config.json {}: {err}", config_path.display()),
        )
    })?;
    let value: serde_json::Value = serde_json::from_slice(&raw).map_err(|err| {
        (
            AdmissionDenyReason::UntrustedSnapshotPath,
            format!("parse restore config.json {}: {err}", config_path.display()),
        )
    })?;
    if value
        .get("landlock_enable")
        .and_then(serde_json::Value::as_bool)
        == Some(false)
    {
        return Err((
            AdmissionDenyReason::LandlockDisabled,
            "restore config.json sets landlock_enable=false".into(),
        ));
    }
    if let Some(disks) = value.get("disks").and_then(serde_json::Value::as_array) {
        for disk in disks {
            let Some(path_str) = disk.get("path").and_then(serde_json::Value::as_str) else {
                continue;
            };
            validate_exact_or_contained_path(
                Path::new(path_str),
                vm_state_dir,
                None,
                require_existing_paths,
                PathKind::RegularFile,
                AdmissionDenyReason::UntrustedRootfsPath,
                "restore config disk",
            )?;
        }
    }
    if let Some(rules) = value
        .get("landlock_rules")
        .and_then(serde_json::Value::as_array)
    {
        for rule in rules {
            let Some(path_str) = rule.get("path").and_then(serde_json::Value::as_str) else {
                continue;
            };
            let rule_path = Path::new(path_str);
            if has_disallowed_components(rule_path) {
                return Err((
                    AdmissionDenyReason::PathTraversal,
                    format!(
                        "restore config landlock_rules path {} contains traversal",
                        rule_path.display()
                    ),
                ));
            }
            if !rule_path.is_absolute() || !rule_path.starts_with(vm_state_dir) {
                return Err((
                    AdmissionDenyReason::UntrustedStateDir,
                    format!(
                        "restore config landlock_rules path {} escapes vm_state_dir {}",
                        rule_path.display(),
                        vm_state_dir.display()
                    ),
                ));
            }
        }
    }
    Ok(())
}

fn launch_mode_str(mode: &LaunchMode) -> &'static str {
    match mode {
        LaunchMode::ColdBoot => "cold_boot",
        LaunchMode::GoldenSnapshotFork { .. } => "golden_snapshot_fork",
        LaunchMode::ReceiveMigration => "receive_migration",
        LaunchMode::UffdLazyWake { .. } => "uffd_lazy_wake",
        LaunchMode::CaptureRestore { .. } => "capture_restore",
    }
}

fn build_audit_event(
    req: &VmAdmissionRequest,
    result: AdmissionResult,
    reason: &str,
    detail: String,
) -> AdmissionAuditEvent {
    AdmissionAuditEvent {
        event: "vm_admission".to_owned(),
        policy: ADMISSION_POLICY_NAME.to_owned(),
        action: "enforce".to_owned(),
        result,
        reason: reason.to_owned(),
        detail,
        node_name: req.node_name.clone(),
        vm_id: req.vm_id.clone(),
        organization_id: req.organization_id.clone(),
        launch_mode: launch_mode_str(&req.launch_mode).to_owned(),
        uid: req.uid_slot.uid,
        gid: req.uid_slot.gid,
        vcpus: req.resources.vcpus,
        memory_mib: req.resources.memory_mib,
        disk_gib: req.resources.disk_gib,
        timestamp: OffsetDateTime::now_utc(),
    }
}
