//! Cloud Hypervisor `v55.0` VMM supervision for `cw-metal-worker` (#8109).
//!
//! Unconditionally enforces:
//! - `--memory size=<N>M,shared=off,mergeable=off` (per Milestone 0 pagemap
//!   sparse-migration finding; `shared=on` is refused);
//! - `--seccomp true` and native `--landlock` scoped to the VM's own directory;
//! - pre-exec per-VM unprivileged UID/GID drop, Landlock v3 (with read-only
//!   `/proc/self/pagemap` access), and seccomp deny list via
//!   `codewire_confinement::metal_vmm`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::Instant;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::ch_api::{self, DEFAULT_CH_MIGRATION_TIMEOUT, MigrationTransportUrl};
use crate::confidential::{
    CONFIDENTIAL_WORKSPACE_DISK_SERIAL, ConfidentialVmmSpec, INIT_DATA_DISK_SERIAL,
    SEV_SNP_FW_CFG_VALUE, SEV_SNP_PLATFORM_VALUE, is_valid_host_data_hex,
    validate_sev_snp_resources,
};
use crate::error::WorkerError;
use crate::types::{LaunchMode, VmResources, WarmPoolSlotHint};
use crate::uid_pool::UidSlot;

/// Default Cloud Hypervisor disk bandwidth ceiling per VM (600 MiB/s),
/// aligned with [`DEFAULT_DISK_RATE_LIMITER_ARGS`] (#8109 Lever L2).
pub const DEFAULT_DISK_MAX_BW_BYTES_PER_SEC: u64 = 600 * 1024 * 1024;
/// Default Cloud Hypervisor disk IOPS ceiling per VM, aligned with
/// [`DEFAULT_DISK_RATE_LIMITER_ARGS`].
pub const DEFAULT_DISK_MAX_IOPS: u64 = 3_000;
/// Default token-bucket refill period for Cloud Hypervisor rate-limit groups (ms).
pub const DEFAULT_DISK_REFILL_TIME_MS: u64 = 1_000;
/// Minimum allowed disk bandwidth cap (1 MiB/s).
pub const MIN_DISK_MAX_BW_BYTES_PER_SEC: u64 = 1024 * 1024;
/// Maximum allowed disk bandwidth cap (4 GiB/s).
pub const MAX_DISK_MAX_BW_BYTES_PER_SEC: u64 = 4 * 1024 * 1024 * 1024;
/// Minimum allowed disk IOPS cap.
pub const MIN_DISK_MAX_IOPS: u64 = 100;
/// Maximum allowed disk IOPS cap.
pub const MAX_DISK_MAX_IOPS: u64 = 200_000;
/// Minimum allowed token-bucket refill period (ms).
pub const MIN_DISK_REFILL_TIME_MS: u64 = 10;
/// Maximum allowed token-bucket refill period (ms).
pub const MAX_DISK_REFILL_TIME_MS: u64 = 10_000;

/// Validated Cloud Hypervisor `--rate-limit-group` disk IOPS and bandwidth
/// caps preventing noisy-neighbor NVMe starvation (#8109 M4 prep).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskIoLimits {
    pub max_bw_bytes_per_sec: u64,
    pub max_iops: u64,
    pub refill_time_ms: u64,
}

impl Default for DiskIoLimits {
    fn default() -> Self {
        Self {
            max_bw_bytes_per_sec: DEFAULT_DISK_MAX_BW_BYTES_PER_SEC,
            max_iops: DEFAULT_DISK_MAX_IOPS,
            refill_time_ms: DEFAULT_DISK_REFILL_TIME_MS,
        }
    }
}

impl DiskIoLimits {
    pub fn validate(self) -> Result<(), WorkerError> {
        if !(MIN_DISK_MAX_BW_BYTES_PER_SEC..=MAX_DISK_MAX_BW_BYTES_PER_SEC)
            .contains(&self.max_bw_bytes_per_sec)
        {
            return Err(WorkerError::InvalidRequest(format!(
                "max_bw_bytes_per_sec {} must be in {MIN_DISK_MAX_BW_BYTES_PER_SEC}..={MAX_DISK_MAX_BW_BYTES_PER_SEC}",
                self.max_bw_bytes_per_sec
            )));
        }
        if !(MIN_DISK_MAX_IOPS..=MAX_DISK_MAX_IOPS).contains(&self.max_iops) {
            return Err(WorkerError::InvalidRequest(format!(
                "max_iops {} must be in {MIN_DISK_MAX_IOPS}..={MAX_DISK_MAX_IOPS}",
                self.max_iops
            )));
        }
        if !(MIN_DISK_REFILL_TIME_MS..=MAX_DISK_REFILL_TIME_MS).contains(&self.refill_time_ms) {
            return Err(WorkerError::InvalidRequest(format!(
                "refill_time_ms {} must be in {MIN_DISK_REFILL_TIME_MS}..={MAX_DISK_REFILL_TIME_MS}",
                self.refill_time_ms
            )));
        }
        Ok(())
    }

    /// Scale IOPS and bandwidth proportionally with vCPU tier (`<=2 vCPU`
    /// keeps the configured baseline; larger tiers scale linearly up to the
    /// validated ceilings) so larger VMs are not pinned to a flat 3,000 IOPS
    /// cap while small VMs stay bounded.
    pub fn tier_scaled(self, resources: VmResources) -> Self {
        let scale = u64::from(resources.vcpus.max(2)) / 2;
        Self {
            max_bw_bytes_per_sec: self
                .max_bw_bytes_per_sec
                .saturating_mul(scale)
                .clamp(MIN_DISK_MAX_BW_BYTES_PER_SEC, MAX_DISK_MAX_BW_BYTES_PER_SEC),
            max_iops: self
                .max_iops
                .saturating_mul(scale)
                .clamp(MIN_DISK_MAX_IOPS, MAX_DISK_MAX_IOPS),
            refill_time_ms: self.refill_time_ms,
        }
    }

    pub fn to_ch_rate_limit_group_arg(self, group_id: &str) -> Result<String, WorkerError> {
        self.validate()?;
        if group_id.is_empty()
            || !group_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(WorkerError::InvalidRequest(format!(
                "invalid rate_limit_group id {group_id:?}"
            )));
        }
        Ok(format!(
            "id={group_id},bw_size={},bw_refill_time={},ops_size={},ops_refill_time={}",
            self.max_bw_bytes_per_sec, self.refill_time_ms, self.max_iops, self.refill_time_ms
        ))
    }
}

/// Parameters required to launch one confined Cloud Hypervisor `v55.0` VMM.
#[derive(Clone, Debug)]
pub struct VmmLaunchSpec {
    pub vm_id: String,
    pub vm_state_dir: PathBuf,
    pub uid_slot: UidSlot,
    pub resources: VmResources,
    pub launch_mode: LaunchMode,
    pub kernel_path: PathBuf,
    pub disk_path: PathBuf,
    pub snapshot_dir: Option<PathBuf>,
    /// Per-VM Linux network namespace path entered via `setns(CLONE_NEWNET)` in
    /// `pre_exec` before dropping privileges. Mandatory for real KVM launches.
    pub netns_path: Option<PathBuf>,
    /// Per-VM cgroup v2 leaf directory entered via `cgroup.procs` in `pre_exec`
    /// before dropping privileges so the supervisor, VMM, and all helper
    /// descendants are born inside the VM's CPU/memory/PID cap.
    pub cgroup_path: Option<PathBuf>,
    /// Optional arbitrary OCI image reference (`None` boots the baked default
    /// `systemd` workspace image).
    pub image_ref: Option<String>,
    /// Optional hibernate restore generation for `stop_vm -> start_vm` restore.
    pub restore_generation: Option<u64>,
    /// Optional control-plane signed inline workspace binding carried over
    /// `HostedMessage::Tokens` (#8109).
    pub inline_binding: Option<codewire_vmm_guest_probe::hosted_control::SignedInlineBinding>,
    /// Optional staged confidential AMD SEV-SNP parameters (#8399).
    pub confidential: Option<ConfidentialVmmSpec>,
    /// When `true`, pass `nested=on` in `--cpus` and `codewire.nested_kvm=1`
    /// on the guest kernel command line. Strictly `false` by default and
    /// forbidden when `confidential` is `Some(_)`.
    pub nested_kvm: bool,
    /// Optional persistent volume disks attached as extra `virtio-blk` devices
    /// (`CWVOL0..CWVOL3`). Forbidden when `confidential` is `Some(_)`.
    pub extra_volumes: Vec<VmmExtraVolume>,
    /// Host VMM backend to launch (`cloud-hypervisor` default or `wirevm`).
    pub vmm_backend: crate::types::VmmBackend,
}

/// Extra persistent volume disk attached to Cloud Hypervisor (`CWVOL0..CWVOL3`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmmExtraVolume {
    pub volume_id: String,
    pub host_path: PathBuf,
    pub serial: String,
    pub mount_path: String,
    pub read_only: bool,
    pub direct_io: bool,
}

/// Validated Cloud Hypervisor `v55.0` command line.
/// Fixed `virtio-balloon` configuration attached to non-confidential metal-v2
/// VMs (#8073, #8539): zero static inflation, deflate on OOM, and guest
/// free-page reporting while keeping KSM (`mergeable=off`) disabled.
pub const STANDARD_BALLOON_VALUE: &str = "size=0,deflate_on_oom=on,free_page_reporting=on";
/// Default virtio-blk token-bucket rate limiter applied to cold-booted disks so
/// one noisy sandbox cannot saturate host NVMe IO for co-located tenants
/// (600 MiB/s sustained, 1,200 MiB burst, 3,000 IOPS sustained; #8109 Lever L2).
pub const DEFAULT_DISK_RATE_LIMITER_ARGS: &str = "bw_size=629145600,bw_one_time_burst=1258291200,bw_refill_time=1000,ops_size=3000,ops_one_time_burst=6000,ops_refill_time=1000";

/// Maximum `virtio-blk` queue count per writable disk (`num_queues`).
/// Cloud Hypervisor v55 enforces `num_queues <= boot_vcpus`, so callers derive
/// this from `spec.resources.vcpus` (the `--cpus boot=` count) clamped to
/// `1..=MAX_VIRTIO_BLK_QUEUES`.
pub const MAX_VIRTIO_BLK_QUEUES: u32 = 4;

/// Compute the Cloud Hypervisor `virtio-blk` `num_queues` value for a VM
/// booting with `boot_vcpus`: `boot_vcpus.clamp(1, 4)`.
pub const fn virtio_blk_num_queues(boot_vcpus: u32) -> u32 {
    if boot_vcpus < 1 {
        1
    } else if boot_vcpus > MAX_VIRTIO_BLK_QUEUES {
        MAX_VIRTIO_BLK_QUEUES
    } else {
        boot_vcpus
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CloudHypervisorArgs {
    pub binary: PathBuf,
    pub args: Vec<String>,
    pub api_socket: PathBuf,
}

impl CloudHypervisorArgs {
    /// Build and validate a `cloud-hypervisor` `v55.0` invocation using the
    /// default inline virtio-blk rate limiter ([`DEFAULT_DISK_RATE_LIMITER_ARGS`]).
    ///
    /// Standardizes unconditionally on `shared=off,mergeable=off` and enables
    /// `--seccomp true`, native `--landlock`, and bounded disk IOPS/bandwidth
    /// rate limiting.
    pub fn build(binary: &Path, spec: &VmmLaunchSpec) -> Result<Self, WorkerError> {
        Self::build_inner(binary, spec, None)
    }

    /// Build and validate a `cloud-hypervisor` `v55.0` invocation with explicit
    /// [`DiskIoLimits`] enforced via `--rate-limit-group`.
    pub fn build_with_io_limits(
        binary: &Path,
        spec: &VmmLaunchSpec,
        io_limits: DiskIoLimits,
    ) -> Result<Self, WorkerError> {
        Self::build_inner(binary, spec, Some(io_limits))
    }

    /// Attach an inherited direct readiness descriptor (`ready_fd=<fd>`) to
    /// the `--restore` parameter list and re-validate all guardrails.
    pub fn with_restore_ready_fd(mut self, fd: i32) -> Result<Self, WorkerError> {
        if fd < 3 {
            return Err(WorkerError::InvalidRequest(format!(
                "restore ready_fd must be >= 3, got {fd}"
            )));
        }
        let mut updated = false;
        let mut idx = 0;
        while idx < self.args.len() {
            if self.args[idx] == "--restore"
                && let Some(val) = self.args.get_mut(idx + 1)
            {
                val.push_str(&format!(",ready_fd={fd}"));
                updated = true;
                break;
            }
            idx += 1;
        }
        if !updated {
            return Err(WorkerError::InvalidRequest(
                "with_restore_ready_fd requires a --restore invocation".into(),
            ));
        }
        self.validate_guardrails()?;
        Ok(self)
    }

    /// Derive the actual [`crate::admission::VmmConfinementPosture`] from the
    /// Cloud Hypervisor CLI arguments constructed for `spec`.
    pub fn derive_confinement_posture(
        binary: &Path,
        spec: &VmmLaunchSpec,
        io_limits: Option<DiskIoLimits>,
    ) -> crate::admission::VmmConfinementPosture {
        match Self::build_raw(binary, spec, io_limits) {
            Ok(raw) => crate::admission::VmmConfinementPosture::from_cloud_hypervisor_args(&raw),
            Err(_) => {
                // Non-confinement spec validation failures (e.g. invalid
                // resources, missing snapshot_dir, or confidential non-ColdBoot)
                // still have the mandatory base confinement prefix; let
                // VmAdmissionGate report the specific non-confinement deny
                // reason rather than masking it.
                let base = Self {
                    binary: binary.to_path_buf(),
                    args: vec![
                        "--seccomp".to_owned(),
                        "true".to_owned(),
                        "--landlock".to_owned(),
                    ],
                    api_socket: spec.vm_state_dir.join("ch.sock"),
                };
                crate::admission::VmmConfinementPosture::from_cloud_hypervisor_args(&base)
            }
        }
    }

    fn build_inner(
        binary: &Path,
        spec: &VmmLaunchSpec,
        io_limits: Option<DiskIoLimits>,
    ) -> Result<Self, WorkerError> {
        let built = Self::build_raw(binary, spec, io_limits)?;
        built.validate_guardrails()?;
        Ok(built)
    }

    fn build_raw(
        binary: &Path,
        spec: &VmmLaunchSpec,
        io_limits: Option<DiskIoLimits>,
    ) -> Result<Self, WorkerError> {
        spec.resources
            .validate()
            .map_err(WorkerError::InvalidRequest)?;
        let rate_limit_arg = match io_limits {
            Some(limits) => Some(limits.to_ch_rate_limit_group_arg("disk0")?),
            None if !spec.extra_volumes.is_empty() => Some(
                DiskIoLimits::default()
                    .tier_scaled(spec.resources)
                    .to_ch_rate_limit_group_arg("disk0")?,
            ),
            None => None,
        };
        let api_socket = spec.vm_state_dir.join("ch.sock");
        let mut args = vec![
            "--api-socket".to_owned(),
            api_socket.display().to_string(),
            "--seccomp".to_owned(),
            "true".to_owned(),
            "--landlock".to_owned(),
        ];

        if spec.nested_kvm && spec.confidential.is_some() {
            return Err(WorkerError::InvalidRequest(
                "nested KVM is forbidden for confidential SEV-SNP VMs".into(),
            ));
        }
        if spec.nested_kvm
            && !matches!(
                spec.launch_mode,
                LaunchMode::ColdBoot | LaunchMode::CaptureRestore { .. }
            )
        {
            return Err(WorkerError::InvalidRequest(
                "nested KVM VMs only support ColdBoot or CaptureRestore; golden snapshot fork, UFFD wake, and live migration are forbidden"
                    .into(),
            ));
        }

        match (&spec.launch_mode, &spec.confidential) {
            (LaunchMode::ColdBoot, Some(conf)) => {
                if !spec.extra_volumes.is_empty() {
                    return Err(WorkerError::Vmm(
                        "persistent volumes are forbidden for confidential SEV-SNP VMs".into(),
                    ));
                }
                validate_sev_snp_resources(spec.resources).map_err(WorkerError::InvalidRequest)?;
                if !is_valid_host_data_hex(&conf.host_data_hex) {
                    return Err(WorkerError::InvalidRequest(
                        "confidential host_data_hex must be 64 lowercase hexadecimal characters"
                            .into(),
                    ));
                }
                // Cloud Hypervisor v55.0 SEV-SNP forbids `--landlock-rules`;
                // pre_exec Landlock + native `--landlock` remain enforced.
                args.extend([
                    "--platform".to_owned(),
                    SEV_SNP_PLATFORM_VALUE.to_owned(),
                    "--igvm".to_owned(),
                    conf.igvm_path.display().to_string(),
                    "--fw-cfg-config".to_owned(),
                    SEV_SNP_FW_CFG_VALUE.to_owned(),
                    "--host-data".to_owned(),
                    conf.host_data_hex.clone(),
                    "--cpus".to_owned(),
                    format!("boot={0},max={0}", spec.resources.vcpus),
                    "--memory".to_owned(),
                    format!(
                        "size={}M,shared=off,mergeable=off",
                        spec.resources.memory_mib
                    ),
                    "--kernel".to_owned(),
                    spec.kernel_path.display().to_string(),
                ]);
                let disk_queues = virtio_blk_num_queues(spec.resources.vcpus);
                if let Some(group_arg) = rate_limit_arg {
                    args.extend([
                        "--rate-limit-group".to_owned(),
                        group_arg,
                        "--disk".to_owned(),
                        format!(
                            "path={},readonly=off,direct=on,num_queues={disk_queues},serial={},image_type=raw,rate_limit_group=disk0",
                            spec.disk_path.display(),
                            CONFIDENTIAL_WORKSPACE_DISK_SERIAL,
                        ),
                    ]);
                } else {
                    args.extend([
                        "--disk".to_owned(),
                        format!(
                            "path={},readonly=off,direct=on,num_queues={disk_queues},serial={},image_type=raw,{}",
                            spec.disk_path.display(),
                            CONFIDENTIAL_WORKSPACE_DISK_SERIAL,
                            DEFAULT_DISK_RATE_LIMITER_ARGS,
                        ),
                    ]);
                }
                args.extend([
                    "--disk".to_owned(),
                    format!(
                        "path={},readonly=on,direct=off,serial={},image_type=raw",
                        conf.init_data_disk_path.display(),
                        INIT_DATA_DISK_SERIAL,
                    ),
                ]);
            }
            (_, Some(_)) => {
                return Err(WorkerError::Vmm(
                    "confidential SEV-SNP VMs only support ColdBoot; snapshot fork, UFFD wake, and live migration are forbidden"
                        .into(),
                ));
            }
            (LaunchMode::ColdBoot | LaunchMode::CaptureRestore { .. }, None) => {
                // Cloud Hypervisor's `--landlock-rules` belongs to the
                // `vm-config` CLI group (which requires `--kernel`/payload).
                // Restore modes carry rewritten per-VM `landlock_rules` in
                // `restore/config.json`, and all modes also apply `pre_exec`
                // Landlock confinement before exec.
                let max_vcpus = spec.resources.vcpus.clamp(32, 256);
                let memory_arg = if spec.resources.memory_mib < 32_768 {
                    let hotplug_mib = (32_768 - spec.resources.memory_mib).div_ceil(128) * 128;
                    format!(
                        "size={}M,hotplug_method=virtio-mem,hotplug_size={}M,shared=off,mergeable=off",
                        spec.resources.memory_mib, hotplug_mib
                    )
                } else {
                    format!(
                        "size={}M,shared=off,mergeable=off",
                        spec.resources.memory_mib
                    )
                };
                let cpus_arg = if spec.nested_kvm {
                    format!("boot={},max={max_vcpus},nested=on", spec.resources.vcpus)
                } else {
                    format!("boot={},max={max_vcpus}", spec.resources.vcpus)
                };
                args.extend([
                    "--landlock-rules".to_owned(),
                    format!("path={},access=rw", spec.vm_state_dir.display()),
                    "--cpus".to_owned(),
                    cpus_arg,
                    "--memory".to_owned(),
                    memory_arg,
                    "--balloon".to_owned(),
                    STANDARD_BALLOON_VALUE.to_owned(),
                    "--kernel".to_owned(),
                    spec.kernel_path.display().to_string(),
                ]);
                let direct_opts =
                    crate::disk_io::cloud_hypervisor_disk_direct_opts(&spec.disk_path);
                // Always pass `sparse=on` so guest `FITRIM` / `VIRTIO_BLK_T_DISCARD`
                // punches holes in `state.raw` even when buffered I/O is used.
                let disk_opts = if direct_opts.is_empty() {
                    "sparse=on,"
                } else {
                    direct_opts
                };
                let disk_queues = virtio_blk_num_queues(spec.resources.vcpus);
                if let Some(group_arg) = rate_limit_arg {
                    args.extend([
                        "--rate-limit-group".to_owned(),
                        group_arg,
                        "--disk".to_owned(),
                        format!(
                            "path={},{}num_queues={disk_queues},image_type=raw,rate_limit_group=disk0",
                            spec.disk_path.display(),
                            disk_opts
                        ),
                    ]);
                } else {
                    args.extend([
                        "--disk".to_owned(),
                        format!(
                            "path={},{}num_queues={disk_queues},image_type=raw,{}",
                            spec.disk_path.display(),
                            disk_opts,
                            DEFAULT_DISK_RATE_LIMITER_ARGS
                        ),
                    ]);
                }
                for vol in &spec.extra_volumes {
                    let readonly = if vol.read_only { "on" } else { "off" };
                    let direct = if vol.direct_io { "on" } else { "off" };
                    // Share the VM's single tier-scaled `disk0` rate-limit group
                    // across root and extra volumes so attaching extra disks
                    // cannot multiply aggregate IOPS/bandwidth ceilings.
                    args.extend([
                        "--disk".to_owned(),
                        format!(
                            "path={},readonly={readonly},direct={direct},num_queues={disk_queues},serial={},image_type=raw,sparse=on,rate_limit_group=disk0",
                            vol.host_path.display(),
                            vol.serial,
                        ),
                    ]);
                }
            }
            (LaunchMode::GoldenSnapshotFork { .. }, None) => {
                let snapshot_dir = spec.snapshot_dir.as_ref().ok_or_else(|| {
                    WorkerError::Vmm("golden snapshot fork requires snapshot_dir".into())
                })?;
                // MAP_PRIVATE CoW fork (`prefault=off,memory_restore_mode=copyonwrite,resume=true`)
                // from a `shared=off` golden snapshot: zero full-RAM copy,
                // sparse `pagemap` migration support, and immediate resume.
                args.extend([
                    "--restore".to_owned(),
                    format!(
                        "source_url=file://{},prefault=off,memory_restore_mode=copyonwrite,resume=true",
                        snapshot_dir.display()
                    ),
                ]);
            }
            (LaunchMode::ReceiveMigration, None) => {
                // Confined bare VMM waiting for `PUT /api/v1/vm.receive-migration`
                // on `api_socket`; memory and device topology arrive over the
                // sparse `shared=off` migration stream.
            }
            (LaunchMode::UffdLazyWake { .. }, None) => {
                if spec.snapshot_dir.is_none() {
                    return Err(WorkerError::Vmm(
                        "UFFD lazy wake requires snapshot_dir".into(),
                    ));
                }
                // Bare confined VMM awaiting `PUT /api/v1/vm.restore` with
                // `memory_restore_mode=ExternalUffd` and `uffd_socket` over
                // `api_socket`. Spawning bare lets `cw-metal-worker` overlap
                // Cloud Hypervisor process setup with manifest validation and
                // initial hot-chunk fetch while keeping `SYS_userfaultfd`
                // strictly denied inside the VMM.
            }
        }

        Ok(Self {
            binary: binary.to_path_buf(),
            args,
            api_socket,
        })
    }

    /// Enforce mandatory Milestone 1 VMM guardrails before spawn.
    pub fn validate_guardrails(&self) -> Result<(), WorkerError> {
        for arg in &self.args {
            if arg.contains("shared=on") {
                return Err(WorkerError::Vmm(
                    "shared=on is unconditionally forbidden; cw-metal-worker standardizes on shared=off"
                        .into(),
                ));
            }
            if arg.contains("mergeable=on") {
                return Err(WorkerError::Vmm(
                    "mergeable=on (KSM) is forbidden for multi-tenant isolation".into(),
                ));
            }
        }
        if !self.args.iter().any(|a| a == "--landlock") {
            return Err(WorkerError::Vmm("native --landlock is mandatory".into()));
        }
        if !self
            .args
            .windows(2)
            .any(|w| w[0] == "--seccomp" && w[1] == "true")
        {
            return Err(WorkerError::Vmm("--seccomp true is mandatory".into()));
        }
        // Any CLI `--restore` (golden snapshot fork) must request lazy
        // `MAP_PRIVATE` CoW (`prefault=off`, `memory_restore_mode=copyonwrite`)
        // and never downgrade to eager full-RAM `copy` (#8109).
        for (idx, arg) in self.args.iter().enumerate() {
            let restore_val = if arg == "--restore" {
                self.args.get(idx + 1).map(String::as_str)
            } else {
                arg.strip_prefix("--restore=")
            };
            if let Some(value) = restore_val {
                let parts: Vec<&str> = value.split(',').collect();
                if !parts.contains(&"memory_restore_mode=copyonwrite")
                    || !parts.contains(&"prefault=off")
                {
                    return Err(WorkerError::Vmm(format!(
                        "--restore must enforce prefault=off and memory_restore_mode=copyonwrite, got {value:?}"
                    )));
                }
            }
        }
        // Any `--balloon` flag must match the exact fixed free-page-reporting
        // configuration (zero static inflation, deflate on OOM, free-page
        // reporting enabled). Confidential SEV-SNP forbids `--balloon` below.
        for (idx, arg) in self.args.iter().enumerate() {
            if arg == "--balloon" {
                let value = self.args.get(idx + 1).map(String::as_str).unwrap_or("");
                if value != STANDARD_BALLOON_VALUE {
                    return Err(WorkerError::Vmm(format!(
                        "--balloon must be {STANDARD_BALLOON_VALUE:?}, got {value:?}"
                    )));
                }
            } else if arg.starts_with("--balloon=") {
                let value = arg.strip_prefix("--balloon=").unwrap_or("");
                if value != STANDARD_BALLOON_VALUE {
                    return Err(WorkerError::Vmm(format!(
                        "--balloon must be {STANDARD_BALLOON_VALUE:?}, got {value:?}"
                    )));
                }
            }
        }
        // Whenever a writable disk is attached on the CLI, require either an
        // inline bounded virtio-blk rate limiter (`bw_size=` + `ops_size=`) or
        // a matching bounded `--rate-limit-group` to prevent noisy-neighbor
        // NVMe starvation. The read-only measured `CWINITDT` init_data disk is
        // small and static so it does not require a rate limiter.
        for pair in self.args.windows(2) {
            if pair[0] == "--disk" {
                let is_readonly_init_data = pair[1].split(',').any(|p| p == "readonly=on")
                    && pair[1]
                        .split(',')
                        .any(|p| p == format!("serial={INIT_DATA_DISK_SERIAL}"));
                if is_readonly_init_data {
                    continue;
                }
                let has_inline_limiter =
                    pair[1].contains("bw_size=") && pair[1].contains("ops_size=");
                if has_inline_limiter {
                    continue;
                }
                let group_id = pair[1]
                    .split(',')
                    .find_map(|part| part.strip_prefix("rate_limit_group="))
                    .ok_or_else(|| {
                        WorkerError::Vmm(
                            "attached --disk must specify an inline rate limiter or a bounded rate_limit_group".into(),
                        )
                    })?;
                let has_matching_group = self.args.windows(2).any(|w| {
                    w[0] == "--rate-limit-group"
                        && w[1].split(',').any(|p| p == format!("id={group_id}"))
                        && w[1].contains("bw_size=")
                        && w[1].contains("ops_size=")
                });
                if !has_matching_group {
                    return Err(WorkerError::Vmm(format!(
                        "missing bounded --rate-limit-group definition for {group_id:?}"
                    )));
                }
            }
        }

        // Additional mandatory guardrails for AMD SEV-SNP confidential VMs.
        if self
            .args
            .windows(2)
            .any(|w| w[0] == "--platform" && w[1] == SEV_SNP_PLATFORM_VALUE)
        {
            for forbidden in ["--restore", "--fs", "--balloon", "--landlock-rules"] {
                if self.args.iter().any(|a| a == forbidden) {
                    return Err(WorkerError::Vmm(format!(
                        "{forbidden} is forbidden for confidential SEV-SNP VMs"
                    )));
                }
            }
            if self
                .args
                .windows(2)
                .any(|w| w[0] == "--cpus" && w[1].split(',').any(|tok| tok == "nested=on"))
            {
                return Err(WorkerError::Vmm(
                    "nested=on is forbidden for confidential SEV-SNP VMs".into(),
                ));
            }
            if !self
                .args
                .windows(2)
                .any(|w| w[0] == "--igvm" && !w[1].is_empty())
            {
                return Err(WorkerError::Vmm(
                    "confidential SEV-SNP VMs require --igvm".into(),
                ));
            }
            if !self
                .args
                .windows(2)
                .any(|w| w[0] == "--fw-cfg-config" && w[1] == SEV_SNP_FW_CFG_VALUE)
            {
                return Err(WorkerError::Vmm(
                    "confidential SEV-SNP VMs require --fw-cfg-config".into(),
                ));
            }
            if !self
                .args
                .windows(2)
                .any(|w| w[0] == "--host-data" && is_valid_host_data_hex(&w[1]))
            {
                return Err(WorkerError::Vmm(
                    "confidential SEV-SNP VMs require a 64-lowercase-hex --host-data".into(),
                ));
            }
            let has_workspace_disk = self.args.windows(2).any(|w| {
                w[0] == "--disk"
                    && w[1].split(',').any(|p| p == "direct=on")
                    && w[1]
                        .split(',')
                        .any(|p| p == format!("serial={CONFIDENTIAL_WORKSPACE_DISK_SERIAL}"))
            });
            let has_init_data_disk = self.args.windows(2).any(|w| {
                w[0] == "--disk"
                    && w[1].split(',').any(|p| p == "readonly=on")
                    && w[1]
                        .split(',')
                        .any(|p| p == format!("serial={INIT_DATA_DISK_SERIAL}"))
            });
            if !has_workspace_disk || !has_init_data_disk {
                return Err(WorkerError::Vmm(
                    "confidential SEV-SNP VMs require both CWCONFWS (direct=on) and CWINITDT (readonly=on) disks".into(),
                ));
            }
        }
        Ok(())
    }
}

/// Kernel network interface target exposed by a [`VmmBackend`] for per-VM TC
/// egress bandwidth shaping (`net_egress::attach_vm_kernel_tap*`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VmTapInterface {
    /// Dedicated per-VM TAP device identified by kernel `ifindex`.
    /// Shapes TAP **ingress** (`TC_H_CLSACT_INGRESS`, i.e., `guest -> host` VM
    /// egress) rather than `TC_H_ROOT` (`host -> guest` VM ingress).
    IfIndex(u32),
    /// Dedicated per-VM TAP device identified by interface name.
    IfName(String),
    /// Shared host/Pod outbound netdev (e.g. `eth0`) used by hosted-guest VMs
    /// whose per-VM `__network-worker` runs in the Pod netns under `owner_uid`.
    /// Shapes outbound **egress** (`TC_H_CLSACT_EGRESS`) filtered to
    /// `owner_uid`.
    HostEgressUid { ifname: String, owner_uid: u32 },
    /// Same as [`Self::HostEgressUid`] with a pre-resolved kernel `ifindex`.
    HostEgressUidIfIndex { ifindex: u32, owner_uid: u32 },
}

/// Handle to a running VMM process managed by a [`VmmBackend`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VmmHandle {
    pub pid: u32,
    pub api_socket: PathBuf,
}

/// Telemetry returned when a source VMM finishes `vm.send-migration`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationTransferStats {
    pub bytes_transferred: u64,
    pub transfer_duration_ms: u64,
    pub sparse_pagemap_enabled: bool,
}

/// Parameters for upgrading a running VM's VMM binary in place on the same
/// node (`CH v1 -> CH v2` over local `unix:`, or pluggable `wirevm` `memfd` +
/// `virtio-vsock` FD-passing, #8109 Pillar 3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VmmUpgradeSpec {
    pub vmm_backend: crate::types::VmmBackend,
    pub target_vmm_binary: PathBuf,
    pub target_vmm_sha256: String,
    pub timeout: std::time::Duration,
}

/// Outcome returned by [`VmmBackend::upgrade_vmm`] after a same-node in-place
/// VMM binary upgrade.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VmmUpgradeOutcome {
    pub old_pid: u32,
    pub new_pid: u32,
    pub api_socket: PathBuf,
    pub vsock_socket: PathBuf,
    pub transfer_ms: u64,
    pub cutover_ms: u64,
    pub network_reattach_ms: u64,
    pub total_ms: u64,
    pub network_worker_respawned: bool,
    pub vmm_sha256: Option<String>,
    /// Set when CH v2 committed and replaced CH v1 as the live VMM process,
    /// but a post-commit step (such as state-file write or network worker
    /// reattach) failed. Callers MUST still update `ManagedVm`,
    /// `ControlManifest`, and holder leases to CH v2 before returning the error.
    pub post_commit_error: Option<String>,
}

/// Abstract VMM supervisor backend (real Cloud Hypervisor on Linux KVM or
/// in-process backend for unit/integration tests and control-plane benchmarks).
/// Callback invoked by a [`VmmBackend`] once a pre-booted standby's fresh
/// `claim_uid` is adopted (strictly before tenant tokens enter the guest).
pub type ClaimUidSelectedCallback = std::sync::Arc<dyn Fn(&str) + Send + Sync>;

/// Outcome returned by [`VmmBackend::launch_with_claim_uid`].
#[derive(Clone, Debug)]
pub struct VmmLaunchOutcome {
    pub handle: VmmHandle,
    pub claim_uid_override: Option<String>,
    pub tokens_ack: codewire_vmm_guest_probe::hosted_control::TokensAck,
    /// When the backend intentionally skipped sending `inline_binding` (for
    /// example on cold boot or when the staged `pod-runtime` guest binary
    /// lacks async `WorkspaceAccess` fetch capability), records the exact
    /// fallback reason so `MetalVmManager` does not misreport `guest_ack_false`.
    pub inline_binding_fallback: Option<crate::manager::InlineBindingFallbackReason>,
    /// When a claimed warm standby's existing cgroup was updated and adopted
    /// in-place instead of migrating PIDs into a newly provisioned cgroup,
    /// carries the adopted [`crate::cgroup::CgroupHandle`] so `MetalVmManager`
    /// tracks it as the VM's cgroup and removes the unused pre-provisioned one.
    pub adopted_cgroup: Option<crate::cgroup::CgroupHandle>,
}

/// Outcome of [`VmmBackend::resize_disk`] on a running VM (#8550).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiskResizeOutcome {
    /// The backing file and virtio-blk device grew online immediately.
    AppliedOnline,
    /// A VM restart/replacement is required so offline `e2fsck` + `resize2fs`
    /// can safely expand the persistent workspace filesystem.
    RequiresRestart,
}

/// Shape + image key to preserve (at least 1 ready slot) when evicting idle
/// warm-pool standbys to reclaim headroom for an incoming VM creation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WarmStandbyEvictionPreserve {
    pub vcpus: u32,
    pub memory_mib: u32,
    pub disk_gib: u32,
    pub image_ref: Option<String>,
    pub nested_kvm: bool,
}

/// Summary of idle warm-pool standbys evicted to reclaim host memory.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WarmStandbyEvictionOutcome {
    pub evicted_count: u32,
    pub reclaimed_mib: u32,
}

/// Metadata passed to [`VmmBackend::register_adopted_vm`] when a live VM is
/// re-adopted from `cw-metal-holder` after a `cw-metal-worker` restart.
#[derive(Debug)]
pub struct AdoptedVmmRegistration {
    pub metadata: crate::holder_client::HolderVmMetadata,
    pub vmm_pid: u32,
    pub vsock_socket: PathBuf,
    pub owner_uid: u32,
    pub engine_root: Option<PathBuf>,
    /// Re-attached holder-owned supervisor stdin pipe (`SCM_RIGHTS`) used to
    /// rebuild `SupervisorLiveBridge` for live control commands (such as
    /// `UpgradeVmm`) on adopted hosted VMs after a worker restart.
    #[cfg(target_os = "linux")]
    pub supervisor_stdin: Option<std::os::fd::OwnedFd>,
    /// Re-attached holder-owned supervisor stdout pipe (`SCM_RIGHTS`) paired
    /// with `supervisor_stdin` to rebuild `SupervisorLiveBridge`.
    #[cfg(target_os = "linux")]
    pub supervisor_stdout: Option<std::os::fd::OwnedFd>,
}

#[async_trait]
pub trait VmmBackend: Send + Sync {
    async fn launch(&self, spec: &VmmLaunchSpec) -> Result<VmmHandle, WorkerError>;

    /// Like [`Self::launch`], allowing a pre-booted warm standby backend to
    /// adopt its fresh standby `claim_uid` atomically before releasing tenant
    /// tokens into the guest, and returning the guest's [`TokensAck`] (#8109).
    async fn launch_with_claim_uid(
        &self,
        spec: &VmmLaunchSpec,
        _on_claim_uid_selected: Option<ClaimUidSelectedCallback>,
    ) -> Result<VmmLaunchOutcome, WorkerError> {
        Ok(VmmLaunchOutcome {
            handle: self.launch(spec).await?,
            claim_uid_override: None,
            tokens_ack: codewire_vmm_guest_probe::hosted_control::TokensAck::default(),
            inline_binding_fallback: None,
            adopted_cgroup: None,
        })
    }
    async fn pause(&self, vm_id: &str, handle: &VmmHandle) -> Result<(), WorkerError>;
    /// Best-effort bounded guest `syncfs` + `FITRIM` pass before sparse
    /// snapshot capture or direct suspend (#9045). Defaults to a no-op for
    /// backends without a guest trim channel.
    async fn trim_guest_filesystems(
        &self,
        _vm_id: &str,
        _budget: std::time::Duration,
    ) -> Result<(), WorkerError> {
        Ok(())
    }
    async fn resume(&self, vm_id: &str, handle: &VmmHandle) -> Result<(), WorkerError>;
    /// Resize a running VMM's vCPUs and/or RAM in place via Cloud Hypervisor's
    /// `PUT /api/v1/vm.resize` API (#8550). Only changed dimensions are sent so
    /// a CPU-only resize never triggers memory hotplug and vice versa.
    async fn resize(
        &self,
        _vm_id: &str,
        handle: &VmmHandle,
        desired_vcpus: Option<u32>,
        desired_memory_mib: Option<u32>,
    ) -> Result<(), WorkerError> {
        let desired_vcpus = match desired_vcpus {
            Some(vcpus) => {
                if vcpus == 0 || vcpus > 256 {
                    return Err(WorkerError::InvalidRequest(format!(
                        "vcpus {vcpus} must be in 1..=256"
                    )));
                }
                Some(u8::try_from(vcpus).map_err(|_| {
                    WorkerError::InvalidRequest(format!("vcpus {vcpus} exceeds u8 range"))
                })?)
            }
            None => None,
        };
        let desired_ram = match desired_memory_mib {
            Some(mib) => {
                if !(128..=1_048_576).contains(&mib) {
                    return Err(WorkerError::InvalidRequest(format!(
                        "memory_mib {mib} must be in 128..=1048576"
                    )));
                }
                Some(u64::from(mib).saturating_mul(1024 * 1024))
            }
            None => None,
        };
        if desired_vcpus.is_none() && desired_ram.is_none() {
            return Ok(());
        }
        ch_api::vm_resize(
            &handle.api_socket,
            desired_vcpus,
            desired_ram,
            ch_api::DEFAULT_CH_API_TIMEOUT,
        )
        .await
    }
    /// Adjust a running non-confidential VMM's `virtio-balloon` target size
    /// (`PUT /api/v1/vm.resize` with `desired_balloon`) for closed-loop host
    /// memory reclaim.
    async fn resize_balloon(
        &self,
        _vm_id: &str,
        handle: &VmmHandle,
        desired_balloon_bytes: u64,
    ) -> Result<(), WorkerError> {
        ch_api::vm_resize_balloon(
            &handle.api_socket,
            desired_balloon_bytes,
            ch_api::DEFAULT_CH_API_TIMEOUT,
        )
        .await
    }
    /// Request persistent workspace disk growth for a running VMM (#8550).
    /// Defaults to [`DiskResizeOutcome::RequiresRestart`] so offline `e2fsck`
    /// + `resize2fs` expands `state.raw` safely before the replacement boots.
    async fn resize_disk(
        &self,
        _vm_id: &str,
        _handle: &VmmHandle,
        _disk_gib: u32,
    ) -> Result<DiskResizeOutcome, WorkerError> {
        Ok(DiskResizeOutcome::RequiresRestart)
    }
    async fn snapshot(
        &self,
        vm_id: &str,
        handle: &VmmHandle,
        destination_dir: &Path,
    ) -> Result<(), WorkerError>;
    async fn receive_migration(
        &self,
        vm_id: &str,
        handle: &VmmHandle,
        receiver_url: &MigrationTransportUrl,
    ) -> Result<(), WorkerError>;
    async fn send_migration(
        &self,
        vm_id: &str,
        handle: &VmmHandle,
        destination_url: &MigrationTransportUrl,
    ) -> Result<MigrationTransferStats, WorkerError>;
    /// Upgrade a running Cloud Hypervisor VMM binary in place on the same node
    /// (`CH v1 -> CH v2`) via sparse `MAP_PRIVATE` local `unix:` migration
    /// (#8109 Pillar 3).
    async fn upgrade_vmm(
        &self,
        _vm_id: &str,
        _handle: &VmmHandle,
        _spec: &VmmUpgradeSpec,
    ) -> Result<VmmUpgradeOutcome, WorkerError> {
        Err(WorkerError::InvalidRequest(
            "in-place VMM upgrade is not supported by this backend".into(),
        ))
    }
    /// Whether this backend implements same-node in-place VMM upgrades for
    /// `backend` (defaulting to `CloudHypervisor` so `wirevm` plugs in cleanly
    /// behind the same control-plane seam without changing `MetalVmManager`).
    fn supports_in_place_vmm_upgrade(&self, backend: crate::types::VmmBackend) -> bool {
        backend == crate::types::VmmBackend::CloudHypervisor
    }
    /// Default target VMM binary path for `backend` used when an `upgrade-vmm`
    /// request omits `target_vmm_binary`.
    fn default_vmm_upgrade_binary_for(&self, backend: crate::types::VmmBackend) -> Option<PathBuf> {
        if backend == crate::types::VmmBackend::CloudHypervisor {
            self.default_vmm_upgrade_binary()
        } else {
            None
        }
    }
    /// Default target `cloud-hypervisor` binary path used when an `upgrade-vmm`
    /// request omits `target_vmm_binary`.
    fn default_vmm_upgrade_binary(&self) -> Option<PathBuf> {
        None
    }
    /// Trusted runtime roots (`runtime_root`, `runtime-cache`) under which
    /// `target_vmm_binary` must reside for same-node in-place VMM upgrades.
    fn allowed_vmm_upgrade_roots(&self) -> Vec<PathBuf> {
        Vec::new()
    }
    async fn stop(&self, vm_id: &str, handle: &VmmHandle) -> Result<(), WorkerError>;
    async fn destroy(&self, vm_id: &str, handle: &VmmHandle) -> Result<(), WorkerError>;
    /// Poll Cloud Hypervisor `GET /api/v1/vm.counters` (virtio-net/block counters).
    async fn counters(
        &self,
        _vm_id: &str,
        _handle: &VmmHandle,
    ) -> Result<ch_api::VmCounters, WorkerError> {
        Ok(ch_api::VmCounters::default())
    }
    /// Return `true` only when the VMM process identified by `(vm_id, handle)`
    /// is proven to have exited while its manager slot still awaits cleanup.
    ///
    /// Fails closed to `false` so genuine errors or handle drift on still-live
    /// VMs remain visible to telemetry alerting.
    fn is_vmm_exited(&self, _vm_id: &str, _handle: &VmmHandle) -> bool {
        false
    }
    fn verify_pagemap(&self) -> Result<bool, WorkerError>;
    fn verify_uffd(&self) -> Result<bool, WorkerError> {
        Ok(crate::uffd::probe_uffd_capability().supported)
    }
    /// Whether this node can launch AMD SEV-SNP confidential VMs (`/dev/kvm`
    /// and `/dev/sev` accessible character devices). Fails closed to `false`.
    fn verify_sev_snp(&self) -> bool {
        false
    }
    /// Whether this backend spawns a real VMM requiring kernel, disk, and
    /// snapshot paths to exist on disk during fail-closed admission.
    fn requires_existing_artifact_paths(&self) -> bool {
        true
    }
    /// Whether this backend uses the sparse `<vm_state_dir>/disk.raw` file
    /// provisioned by `MetalVmManager::provision_vm`. Backends that manage
    /// their own guest disks internally (such as `HostedGuestVmmBackend`)
    /// return `false` to skip creating an unused file on every launch.
    fn uses_host_disk_artifact(&self) -> bool {
        true
    }
    /// Whether this backend uses a host-persisted Linux network namespace
    /// created by `NetnsManager::create`. Backends that isolate every VMM in
    /// its own netns via `unshare(CLONE_NEWNET)` return `false` to avoid
    /// per-VM `unshare`/`MS_BIND`/`umount2` overhead on `provision_vm`.
    fn uses_host_netns(&self) -> bool {
        true
    }
    /// Derive the actual VMM confinement posture for `spec` from the backend's
    /// built launch arguments/configuration before calling `VmAdmissionGate`.
    fn confinement_posture(
        &self,
        spec: &VmmLaunchSpec,
        io_limits: DiskIoLimits,
    ) -> crate::admission::VmmConfinementPosture {
        CloudHypervisorArgs::derive_confinement_posture(
            Path::new("/usr/bin/cloud-hypervisor"),
            spec,
            Some(io_limits),
        )
    }
    /// Optional kernel TAP interface for `vm_id` once launched, used to wire
    /// per-VM TC egress shaping (`net_egress::attach_vm_kernel_tap*`) on the
    /// live VM network path.
    fn tap_interface(&self, _vm_id: &str) -> Option<VmTapInterface> {
        None
    }

    /// Optional per-VM supervisor process PID (e.g. `__metal-hosted-supervisor`)
    /// that owns the VMM and helper children (`__network-worker`) so cgroup
    /// attachment covers the entire per-VM process tree.
    fn supervisor_pid(&self, _vm_id: &str) -> Option<u32> {
        None
    }
    /// Optional holder metadata recorded when this backend spawned `vm_id`
    /// through `cw-metal-holder`, persisted in `control/vms/<vm_id>.json` for
    /// startup re-adoption (#8109).
    fn holder_vm_metadata(&self, _vm_id: &str) -> Option<crate::holder_client::HolderVmMetadata> {
        None
    }
    /// Reserve `uid` in the backend's warm-pool standby UID allocator for an
    /// adopted live VM before committing it into the manager registry.
    /// Returns `Err` (fail-closed) when `uid` falls inside the warm-pool range
    /// and is already in use or quarantined.
    fn reserve_adopted_standby_uid(&self, _vm_id: &str, _uid: u32) -> Result<(), WorkerError> {
        Ok(())
    }
    /// Undo a prior [`Self::reserve_adopted_standby_uid`] reservation and
    /// quarantine `uid` when adoption fails after reserving the standby UID.
    fn quarantine_adopted_standby_uid(&self, _vm_id: &str, uid: u32) {
        self.quarantine_standby_uid(uid);
    }
    /// Register a live VM adopted from `cw-metal-holder` during worker startup
    /// so subsequent `vsock_socket`, `holder_vm_metadata`, `stop`, and `destroy`
    /// calls resolve the adopted process cleanly.
    fn register_adopted_vm(&self, _vm_id: &str, _adopted: AdoptedVmmRegistration) {}
    /// Undo a prior [`Self::register_adopted_vm`] registration when a
    /// post-commit adoption step (such as fail-closed kernel TC egress attach)
    /// fails.
    fn unregister_adopted_vm(&self, _vm_id: &str) {}
    /// Quarantine a warm-pool standby UID (if it belongs to the backend's
    /// warm-pool UID range) during holder adoption so newly spawned standbys
    /// never collide with live or draining holder processes.
    fn quarantine_standby_uid(&self, _uid: u32) {}
    /// Delegate a non-confidential VM's Direct-UDP WireGuard peer into its
    /// `__metal-hosted-supervisor` process so active `cw shell` sessions
    /// survive `cw-metal-worker` restarts (#8109). Returns `Ok(true)` if the
    /// supervisor started the peer, or `Ok(false)` when this backend does not
    /// host a supervisor process (caller falls back to in-worker direct UDP).
    #[cfg(feature = "hosted-guest")]
    async fn start_supervisor_direct_udp(
        &self,
        _vm_id: &str,
        _spec: crate::direct_udp::SupervisorDirectUdpSpec,
    ) -> Result<bool, WorkerError> {
        Ok(false)
    }
    /// Optional auxiliary per-VM supervisor PIDs (e.g. the companion
    /// `__metal-vmm-launcher` process running in the VM's isolated netns) that
    /// are not descendants of [`Self::supervisor_pid`] and must also be
    /// attached to the per-VM cgroup on warm-pool claim.
    fn auxiliary_supervisor_pids(&self, _vm_id: &str) -> Vec<u32> {
        Vec::new()
    }
    /// Whether `receive_migration`/`send_migration` speak a real socket stream
    /// (blocking until EOF) and therefore must be bridged across nodes via the
    /// encrypted `cwmig://` tunnel with an asynchronous target receive task.
    fn uses_stream_transport(&self) -> bool {
        true
    }
    /// Whether this backend expects an external `userfaultfd` `SCM_RIGHTS`
    /// handover over `uffd_socket` during `PUT /api/v1/vm.restore` (real Cloud
    /// Hypervisor VMMs) rather than an in-process UFFD bridge.
    fn supports_external_uffd_restore(&self) -> bool {
        false
    }
    /// Execute `PUT /api/v1/vm.restore` with external UFFD memory backing over
    /// `uffd_socket` on an already-spawned bare confined VMM.
    async fn restore_uffd(
        &self,
        _vm_id: &str,
        _handle: &VmmHandle,
        _source_dir: &Path,
        _uffd_socket: &Path,
    ) -> Result<(), WorkerError> {
        Ok(())
    }
    /// Optional confined `(root_dir, socket_path, owner_uid)` override for
    /// backends whose hybrid-vsock socket lives inside a backend-managed root
    /// rather than `<vm_state_dir>/vsock.sock`.
    fn vsock_socket(&self, _vm_id: &str) -> Option<(PathBuf, PathBuf, u32)> {
        None
    }
    /// Return the effective unprivileged UID owning the VM's VMM process and
    /// persistent `engine_root` (including across `stop_vm` -> `start_vm` when
    /// no live `vsock_socket` is currently active).
    fn vmm_owner_uid(&self, vm_id: &str) -> Option<u32> {
        self.vsock_socket(vm_id).map(|(_, _, uid)| uid)
    }
    /// Optional override returning the live writable disk path (`state.raw` or
    /// `dm-thin` LV) for `vm_id` during two-pass local-NVMe live migration.
    fn writable_disk_path(&self, _vm_id: &str) -> Option<PathBuf> {
        None
    }
    /// Fast-path wake of a paused VM before opening an inbound vsock tunnel.
    async fn wake_if_paused(&self, _vm_id: &str) -> Result<(), WorkerError> {
        Ok(())
    }
    /// Unconditional wake fallback when a tunnel dial fails during a racing
    /// pause transition.
    async fn wake_force(&self, _vm_id: &str) -> Result<(), WorkerError> {
        Ok(())
    }
    /// Host-observed runtime record log (`vm-pause-record`, `vm-pause-state`,
    /// `vm-hibernate-record`) for `vm_id` from the last `since` duration.
    fn runtime_logs_since(
        &self,
        _vm_id: &str,
        _since: std::time::Duration,
        _limit_bytes: usize,
    ) -> Vec<u8> {
        Vec::new()
    }
    /// Bounded, UTF-8 safe tail of the VM's serial/supervisor log stream.
    fn vm_logs_tail(&self, _vm_id: &str, _tail_lines: usize, _max_bytes: usize) -> Vec<u8> {
        Vec::new()
    }
    /// Persistent volume root directory (`engine_root`) for `vm_id`, when the
    /// backend manages guest disks outside `vm_state_dir`.
    fn vm_volume_root(&self, _vm_id: &str) -> Option<PathBuf> {
        None
    }
    /// Prepare and claim a persistent volume root for a newly created VM that
    /// will boot from a staged capture (`LaunchMode::CaptureRestore`).
    fn prepare_restored_volume_root(
        &self,
        _vm_id: &str,
        _uid_slot: &UidSlot,
    ) -> Result<Option<PathBuf>, WorkerError> {
        Ok(None)
    }
    /// Roll back a volume root prepared by [`Self::prepare_restored_volume_root`]
    /// if VM launch fails before reaching `Running`.
    fn cleanup_restored_volume_root(&self, _vm_id: &str) {}
    /// Optional `cw` binary path used to run `cw __snapshot-clear` on raw
    /// captures before promotion.
    fn clearing_binary(&self) -> Option<PathBuf> {
        None
    }
    /// Cheap in-memory snapshot of ready warm-pool standby slots and cached
    /// OCI image references for scheduler affinity (`GET /v1/capacity`).
    fn scheduler_hints(&self) -> (Vec<WarmPoolSlotHint>, Vec<String>) {
        (Vec::new(), Vec::new())
    }
    /// Directories holding sealed OCI image records (`<image_key>/record.json`)
    /// and content-addressed `.erofs` layer blobs (`<digest>.erofs`), when this
    /// backend maintains a node-local EROFS layer cache.
    fn erofs_cache_roots(&self) -> Option<(PathBuf, PathBuf)> {
        None
    }
    /// Whether this backend's staged guest `cw` binary supports async
    /// `WorkspaceAccess` fetch after inline vsock binding (#8721).
    /// Fails closed to `false` by default so orchestration never sends
    /// `SignedInlineBinding` to a backend that has not proven support.
    async fn supports_inline_async_access(&self) -> bool {
        false
    }
    /// Synchronous snapshot of [`Self::supports_inline_async_access`] once
    /// probed; returns `false` if not yet probed or unsupported.
    fn cached_inline_async_access(&self) -> bool {
        false
    }
    /// Assumed per-slot CoW guest working set (MiB) for idle warm-pool standbys.
    fn warm_pool_cow_working_set_mib(&self) -> u32 {
        crate::memory_budget::DEFAULT_WARM_STANDBY_COW_WORKING_SET_MIB
    }
    /// CoW-aware idle memory footprint (MiB, including proportional per-VM VMM
    /// overhead) accounted for one unclaimed warm-pool standby of
    /// `guest_memory_mib`.
    fn warm_pool_slot_memory_mib(&self, guest_memory_mib: u32, _per_vm_overhead_mib: u32) -> u32 {
        crate::memory_budget::idle_warm_slot_footprint_mib(
            guest_memory_mib,
            crate::memory_budget::proportional_vmm_overhead_mib(guest_memory_mib),
            self.warm_pool_cow_working_set_mib(),
        )
    }
    /// Total CoW-aware host memory (in MiB, including proportional per-VM VMM
    /// overhead) currently accounted for resident or booting warm-pool standby VMs.
    fn warm_pool_memory_mib(&self, _per_vm_overhead_mib: u32) -> u32 {
        let (hints, _) = self.scheduler_hints();
        crate::memory_budget::warm_pool_hints_proportional_cow_memory_mib(
            &hints,
            self.warm_pool_cow_working_set_mib(),
        )
    }
    /// Synchronously evict idle warm-pool standbys (non-matching shapes first,
    /// preserving at least 1 slot matching `preserve` if set) until at least
    /// `target_reclaim_mib` is reclaimed or no evictable idle slots remain.
    async fn evict_idle_warm_standbys(
        &self,
        _target_reclaim_mib: u32,
        _preserve: Option<&WarmStandbyEvictionPreserve>,
        _per_vm_overhead_mib: u32,
    ) -> WarmStandbyEvictionOutcome {
        WarmStandbyEvictionOutcome::default()
    }
    /// Notify the backend that active VM capacity was released so any
    /// budget-deferred warm-pool refill can resume.
    fn notify_capacity_available(&self) {}
    /// Pause or resume background warm-pool standby replenishment (used when a
    /// worker is cordoned for maintenance drain and uncordoned after reboot).
    fn set_warm_pool_paused(&self, _paused: bool) {}
    /// Notify the backend after a VM's per-VM cgroup teardown finishes so any
    /// backend-owned UID slot (such as a claimed warm-pool standby slot) is
    /// released only when cgroup teardown succeeded and quarantined otherwise.
    fn on_vm_cgroup_destroyed(&self, _vm_id: &str, _cgroup_destroyed: bool) {}

    /// Take any async teardown completion handles registered when an
    /// uncommitted `launch()` for `vm_id` was cancelled before returning a
    /// `VmmHandle`. `ProvisioningGuard::drop` awaits these and only releases
    /// `VolumeStore` locks or recycles UID slots when every receiver confirms
    /// `Ok(())`, preventing a live VMM from colliding with another VM on the
    /// same volume or UID.
    fn take_aborted_launch_teardown(
        &self,
        _vm_id: &str,
    ) -> Vec<tokio::sync::oneshot::Receiver<AbortedLaunchTeardownResult>> {
        Vec::new()
    }

    /// Wait up to `timeout` for an in-flight warm-pool standby boot matching
    /// `(vcpus, memory_mib, disk_gib, image_ref)` to finish (or return `true`
    /// immediately if a matching standby is already ready).
    ///
    /// Returns `false` immediately when no matching standby is in flight or
    /// ready, or if `timeout` elapses before completion.
    async fn wait_for_in_flight_warm_standby(
        &self,
        _vcpus: u32,
        _memory_mib: u32,
        _disk_gib: u32,
        _image_ref: Option<&str>,
        _nested_kvm: bool,
        _timeout: std::time::Duration,
    ) -> bool {
        false
    }
}

/// Outcome of an uncommitted VMM teardown triggered by mid-`launch()` future
/// cancellation.
///
/// Callers (`ProvisioningGuard::drop`) must only release the VM's UID slot and
/// detach its persistent `VolumeStore` locks once every registered teardown
/// confirms `Ok(())`. Any error, timeout, or dropped sender leaves VMM liveness
/// unproven and must quarantine the UID slot and retain the volume lock.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AbortedLaunchTeardownError {
    #[error("holder TeardownVm failed for {holder_vm_id}: {reason}")]
    HolderTeardownFailed {
        holder_vm_id: String,
        reason: String,
    },
    #[error("direct VMM child reap failed: {reason}")]
    DirectChildReapFailed { reason: String },
    #[error("standby cgroup teardown failed for {cgroup_path}: {reason}")]
    StandbyCgroupFailed { cgroup_path: String, reason: String },
}

/// Result delivered over the aborted-launch teardown completion channel.
pub type AbortedLaunchTeardownResult = Result<(), AbortedLaunchTeardownError>;

/// Real Linux Cloud Hypervisor `v55.0` backend using `codewire-confinement`.
#[derive(Debug)]
pub struct CloudHypervisorBackend {
    binary: PathBuf,
    children: Mutex<HashMap<String, std::process::Child>>,
}

impl CloudHypervisorBackend {
    pub fn new(binary: PathBuf) -> Self {
        Self {
            binary,
            children: Mutex::new(HashMap::new()),
        }
    }
}

#[async_trait]
impl VmmBackend for CloudHypervisorBackend {
    async fn launch(&self, spec: &VmmLaunchSpec) -> Result<VmmHandle, WorkerError> {
        #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
        let mut cmd_spec = CloudHypervisorArgs::build(&self.binary, spec)?;
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd as _;
            use std::os::unix::fs::OpenOptionsExt as _;
            use std::os::unix::process::CommandExt as _;

            use codewire_confinement::metal_vmm::{
                MetalVmmFilesystemSpec, MetalVmmIdentity, drop_to_unprivileged_identity,
                prepare_metal_vmm_filesystem_domain, prepare_metal_vmm_syscall_filter,
            };

            let netns_path = spec.netns_path.as_ref().ok_or_else(|| {
                WorkerError::Vmm(format!(
                    "VmmLaunchSpec for VM {} missing mandatory per-VM netns_path",
                    spec.vm_id
                ))
            })?;
            // Open the per-VM network namespace with O_CLOEXEC before fork so
            // `pre_exec` can enter it via `setns(CLONE_NEWNET)` without leaking
            // the descriptor into the exec'd Cloud Hypervisor process.
            let netns_file = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_CLOEXEC)
                .open(netns_path)
                .map_err(|err| {
                    WorkerError::Vmm(format!(
                        "open per-VM netns {} for VM {}: {err}",
                        netns_path.display(),
                        spec.vm_id
                    ))
                })?;
            let netns_raw_fd = netns_file.as_raw_fd();
            let cgroup_procs_file = match spec.cgroup_path.as_deref() {
                Some(cg_dir) => crate::cgroup::open_cgroup_procs_for_pre_exec(cg_dir)?,
                None => None,
            };
            let cgroup_procs_raw_fd = cgroup_procs_file.as_ref().map(|f| f.as_raw_fd());

            let identity = MetalVmmIdentity::new(spec.uid_slot.uid, spec.uid_slot.gid)
                .map_err(|err| WorkerError::Vmm(format!("invalid VMM UID/GID: {err}")))?;
            // Admit `/dev/urandom` read-only for Cloud Hypervisor's default
            // `virtio-rng` entropy device.
            let mut read_only_files = vec![spec.kernel_path.clone(), PathBuf::from("/dev/urandom")];
            if let Some(snap) = &spec.snapshot_dir {
                if !snap.exists() {
                    return Err(WorkerError::NotFound(format!(
                        "snapshot directory {}",
                        snap.display()
                    )));
                }
                read_only_files.push(snap.clone());
            }
            let mut read_write_files = vec![spec.disk_path.clone()];
            if let Some(conf) = &spec.confidential {
                read_only_files.push(conf.igvm_path.clone());
                read_only_files.push(conf.init_data_disk_path.clone());
                read_write_files.push(PathBuf::from("/dev/sev"));
            }
            let fs_domain = prepare_metal_vmm_filesystem_domain(&MetalVmmFilesystemSpec {
                vm_state_dir: spec.vm_state_dir.clone(),
                executable: cmd_spec.binary.clone(),
                read_only_files,
                read_write_files,
                allow_kvm: true,
                allow_tun: Path::new("/dev/net/tun").exists(),
            })
            .map_err(|err| WorkerError::Vmm(format!("prepare Landlock domain: {err}")))?;
            let mut seccomp = prepare_metal_vmm_syscall_filter();

            let stderr_path = spec.vm_state_dir.join("ch.stderr.log");
            let stderr_file =
                crate::fs_guard::open_create_regular_no_follow(&stderr_path, 0o600, true)
                    .map_err(WorkerError::Io)?;
            crate::fs_guard::fchown_if_root(
                stderr_file.as_raw_fd(),
                spec.uid_slot.uid,
                spec.uid_slot.gid,
            )
            .map_err(WorkerError::Io)?;

            let mut ready_pipe =
                if matches!(spec.launch_mode, LaunchMode::GoldenSnapshotFork { .. })
                    && ch_api::binary_supports_restore_ready_fd(&cmd_spec.binary)
                {
                    let (read_fd, write_fd) = ch_api::create_restore_ready_pipe()?;
                    let write_raw = write_fd.as_raw_fd();
                    cmd_spec = cmd_spec.with_restore_ready_fd(write_raw)?;
                    Some((read_fd, write_fd, write_raw))
                } else {
                    None
                };
            let ready_write_raw_fd = ready_pipe.as_ref().map(|(_, _, raw)| *raw);

            let mut command = build_vmm_command(&cmd_spec, stderr_file);

            // SAFETY: `pre_exec` runs between `fork` and `exec` and invokes
            // only async-signal-safe syscalls on pre-built values (`netns_raw_fd`,
            // `cgroup_procs_raw_fd`, `ready_write_raw_fd`, `identity`, `fs_domain`,
            // `seccomp`) without allocating or taking any locks.
            unsafe {
                command.pre_exec(move || {
                    if let Some(cg_fd) = cgroup_procs_raw_fd {
                        crate::cgroup::write_self_to_cgroup_procs_fd(cg_fd)?;
                        let _ = libc::close(cg_fd);
                    }
                    if libc::setns(netns_raw_fd, libc::CLONE_NEWNET) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    let _ = libc::close(netns_raw_fd);
                    if let Some(rfd) = ready_write_raw_fd
                        && libc::fcntl(rfd, libc::F_SETFD, 0) == -1
                    {
                        return Err(std::io::Error::last_os_error());
                    }
                    drop_to_unprivileged_identity(identity)?;
                    fs_domain.restrict_self()?;
                    seccomp.install()?;
                    Ok(())
                });
            }

            let child = command
                .spawn()
                .map_err(|err| WorkerError::Vmm(format!("spawn cloud-hypervisor: {err}")))?;
            drop(cgroup_procs_file);
            drop(netns_file);
            let ready_read_fd = ready_pipe.take().map(|(read_fd, write_fd, _)| {
                drop(write_fd);
                read_fd
            });
            let pid = child.id();
            self.children
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(spec.vm_id.clone(), child);

            let handle = VmmHandle {
                pid,
                api_socket: cmd_spec.api_socket,
            };
            if let Some(read_fd) = ready_read_fd {
                if let Err(err) =
                    ch_api::wait_for_ready_fd(read_fd, std::time::Duration::from_secs(5)).await
                {
                    let _ = self.destroy(&spec.vm_id, &handle).await;
                    return Err(err);
                }
            } else if matches!(
                spec.launch_mode,
                LaunchMode::UffdLazyWake { .. } | LaunchMode::ReceiveMigration
            ) && let Err(err) =
                ch_api::wait_for_api_socket(&handle.api_socket, std::time::Duration::from_secs(5))
                    .await
            {
                let _ = self.destroy(&spec.vm_id, &handle).await;
                return Err(err);
            }

            Ok(handle)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = cmd_spec;
            Err(WorkerError::Vmm(
                "CloudHypervisorBackend requires Linux KVM".into(),
            ))
        }
    }

    async fn pause(&self, _vm_id: &str, handle: &VmmHandle) -> Result<(), WorkerError> {
        ch_api::vm_pause(&handle.api_socket).await
    }

    async fn resume(&self, _vm_id: &str, handle: &VmmHandle) -> Result<(), WorkerError> {
        ch_api::vm_resume(&handle.api_socket).await
    }

    async fn snapshot(
        &self,
        _vm_id: &str,
        handle: &VmmHandle,
        destination_dir: &Path,
    ) -> Result<(), WorkerError> {
        ch_api::vm_snapshot(
            &handle.api_socket,
            destination_dir,
            DEFAULT_CH_MIGRATION_TIMEOUT,
        )
        .await
    }

    async fn receive_migration(
        &self,
        _vm_id: &str,
        handle: &VmmHandle,
        receiver_url: &MigrationTransportUrl,
    ) -> Result<(), WorkerError> {
        ch_api::vm_receive_migration(
            &handle.api_socket,
            receiver_url,
            DEFAULT_CH_MIGRATION_TIMEOUT,
        )
        .await
    }

    async fn send_migration(
        &self,
        _vm_id: &str,
        handle: &VmmHandle,
        destination_url: &MigrationTransportUrl,
    ) -> Result<MigrationTransferStats, WorkerError> {
        let started = Instant::now();
        let sparse_pagemap_enabled = self.verify_pagemap().unwrap_or(false);
        ch_api::vm_send_migration(
            &handle.api_socket,
            destination_url,
            false,
            DEFAULT_CH_MIGRATION_TIMEOUT,
        )
        .await?;
        let transfer_duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        Ok(MigrationTransferStats {
            bytes_transferred: 0,
            transfer_duration_ms,
            sparse_pagemap_enabled,
        })
    }

    async fn stop(&self, vm_id: &str, handle: &VmmHandle) -> Result<(), WorkerError> {
        let child = self
            .children
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(vm_id);
        match child {
            Some(mut child) => {
                let outcome = crate::vmm_teardown::teardown_ch_child(
                    &handle.api_socket,
                    &mut child,
                    crate::vmm_teardown::CleanTeardownTimeouts::default(),
                )
                .await;
                if matches!(
                    outcome,
                    crate::vmm_teardown::TeardownOutcome::KilledWithSigkill
                        | crate::vmm_teardown::TeardownOutcome::TimedOutAfterSigkill
                ) {
                    tracing::warn!(
                        vm_id = %vm_id,
                        ?outcome,
                        "Cloud Hypervisor did not exit cleanly after vm.shutdown + SIGTERM; escalated to SIGKILL"
                    );
                }
            }
            None => {
                crate::vmm_teardown::shutdown_ch_api_cleanly(
                    &handle.api_socket,
                    crate::vmm_teardown::CH_SHUTDOWN_API_TIMEOUT,
                )
                .await;
            }
        }
        Ok(())
    }

    async fn destroy(&self, vm_id: &str, handle: &VmmHandle) -> Result<(), WorkerError> {
        self.stop(vm_id, handle).await
    }

    async fn counters(
        &self,
        _vm_id: &str,
        handle: &VmmHandle,
    ) -> Result<ch_api::VmCounters, WorkerError> {
        ch_api::vm_counters(&handle.api_socket).await
    }

    fn is_vmm_exited(&self, vm_id: &str, handle: &VmmHandle) -> bool {
        let mut children = self.children.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(child) = children.get_mut(vm_id) else {
            return false;
        };
        child.id() == handle.pid && matches!(child.try_wait(), Ok(Some(_)))
    }

    fn verify_pagemap(&self) -> Result<bool, WorkerError> {
        #[cfg(target_os = "linux")]
        {
            codewire_confinement::metal_vmm::verify_pagemap_present_bit()
                .map(|_| true)
                .map_err(|err| WorkerError::Vmm(format!("pagemap self-check failed: {err}")))
        }
        #[cfg(not(target_os = "linux"))]
        {
            Ok(false)
        }
    }

    fn verify_sev_snp(&self) -> bool {
        crate::confidential::probe_host_sev_snp()
    }

    fn confinement_posture(
        &self,
        spec: &VmmLaunchSpec,
        _io_limits: DiskIoLimits,
    ) -> crate::admission::VmmConfinementPosture {
        CloudHypervisorArgs::derive_confinement_posture(&self.binary, spec, None)
    }

    fn supports_external_uffd_restore(&self) -> bool {
        true
    }

    async fn restore_uffd(
        &self,
        _vm_id: &str,
        handle: &VmmHandle,
        source_dir: &Path,
        uffd_socket: &Path,
    ) -> Result<(), WorkerError> {
        ch_api::vm_restore_with_uffd(
            &handle.api_socket,
            source_dir,
            uffd_socket,
            true,
            DEFAULT_CH_MIGRATION_TIMEOUT,
        )
        .await
    }
}

/// Fast in-process VMM backend that validates every [`CloudHypervisorArgs`]
/// guardrail (`shared=off`, `--seccomp true`, `--landlock`) without spawning
/// a KVM guest, enabling deterministic CI tests and `>500 creates/sec`
/// worker-plane throughput benchmarks.
#[derive(Debug, Default)]
pub struct InProcessVmmBackend {
    next_pid: AtomicU32,
    fail_send_migration: AtomicBool,
    fail_receive_migration: AtomicBool,
    fail_resize: AtomicBool,
    fail_balloon: AtomicBool,
    fail_upgrade_vmm: AtomicBool,
    wirevm_upgrade_supported: AtomicBool,
    upgrade_vmm_delay_ms: std::sync::atomic::AtomicU64,
    online_disk_resize: AtomicBool,
    sev_snp_capable: AtomicBool,
    inline_async_access: AtomicBool,
    warm_pool_hints: Mutex<Vec<WarmPoolSlotHint>>,
    in_flight_warm_standby: Mutex<Option<WarmPoolSlotHint>>,
    in_flight_warm_done: tokio::sync::Notify,
    evicted_warm_standby_count: AtomicU32,
    cached_oci_images: Mutex<Vec<String>>,
    synthetic_counters: Mutex<HashMap<String, ch_api::VmCounters>>,
    confinement_override: Mutex<Option<crate::admission::VmmConfinementPosture>>,
    supervisor_pids: Mutex<HashMap<String, u32>>,
    auxiliary_supervisor_pids: Mutex<HashMap<String, Vec<u32>>>,
    balloon_bytes: Mutex<HashMap<String, u64>>,
    balloon_calls: Mutex<Vec<(String, u64)>>,
    cgroup_destroyed_calls: Mutex<Vec<(String, bool)>>,
    tap_interfaces: Mutex<HashMap<String, VmTapInterface>>,
    next_auto_tap_ifindex: AtomicU32,
}

impl InProcessVmmBackend {
    pub fn new() -> Self {
        Self {
            next_pid: AtomicU32::new(10_000),
            fail_send_migration: AtomicBool::new(false),
            fail_receive_migration: AtomicBool::new(false),
            fail_resize: AtomicBool::new(false),
            fail_balloon: AtomicBool::new(false),
            fail_upgrade_vmm: AtomicBool::new(false),
            wirevm_upgrade_supported: AtomicBool::new(false),
            upgrade_vmm_delay_ms: std::sync::atomic::AtomicU64::new(0),
            online_disk_resize: AtomicBool::new(false),
            sev_snp_capable: AtomicBool::new(false),
            inline_async_access: AtomicBool::new(false),
            warm_pool_hints: Mutex::new(Vec::new()),
            in_flight_warm_standby: Mutex::new(None),
            in_flight_warm_done: tokio::sync::Notify::new(),
            evicted_warm_standby_count: AtomicU32::new(0),
            cached_oci_images: Mutex::new(Vec::new()),
            synthetic_counters: Mutex::new(HashMap::new()),
            confinement_override: Mutex::new(None),
            supervisor_pids: Mutex::new(HashMap::new()),
            auxiliary_supervisor_pids: Mutex::new(HashMap::new()),
            balloon_bytes: Mutex::new(HashMap::new()),
            balloon_calls: Mutex::new(Vec::new()),
            cgroup_destroyed_calls: Mutex::new(Vec::new()),
            tap_interfaces: Mutex::new(HashMap::new()),
            next_auto_tap_ifindex: AtomicU32::new(0),
        }
    }

    /// Inject a failure on [`VmmBackend::upgrade_vmm`] for rollback tests.
    pub fn set_fail_upgrade_vmm(&self, fail: bool) {
        self.fail_upgrade_vmm.store(fail, Ordering::Release);
    }

    /// Enable or disable pluggable in-place upgrade support for
    /// [`crate::types::VmmBackend::Wirevm`] in contract tests.
    pub fn set_wirevm_upgrade_supported(&self, supported: bool) {
        self.wirevm_upgrade_supported
            .store(supported, Ordering::Release);
    }

    /// Inject an artificial delay on [`VmmBackend::upgrade_vmm`] for
    /// concurrency-limit and timeout-rollback tests.
    pub fn set_upgrade_vmm_delay(&self, delay: std::time::Duration) {
        let ms = u64::try_from(delay.as_millis()).unwrap_or(u64::MAX);
        self.upgrade_vmm_delay_ms.store(ms, Ordering::Release);
    }

    /// Return recorded `(vm_id, cgroup_destroyed)` calls to `on_vm_cgroup_destroyed`.
    pub fn cgroup_destroyed_calls(&self) -> Vec<(String, bool)> {
        self.cgroup_destroyed_calls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Register a kernel TAP interface for `vm_id` so live VM launch path tests
    /// exercise `net_egress::attach_vm_kernel_tap*`.
    pub fn set_tap_interface(&self, vm_id: &str, tap: VmTapInterface) {
        self.tap_interfaces
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(vm_id.to_owned(), tap);
    }

    /// Enable automatic sequential TAP `ifindex` assignment starting at
    /// `base_ifindex` (must be > 0) whenever `launch()` runs for a VM without
    /// an explicit [`Self::set_tap_interface`] entry.
    pub fn enable_auto_tap_ifindex(&self, base_ifindex: u32) {
        self.next_auto_tap_ifindex
            .store(base_ifindex, Ordering::Release);
    }

    /// Inject synthetic `GET /api/v1/vm.counters` values for `vm_id` in tests.
    pub fn set_vm_counters(&self, vm_id: &str, counters: ch_api::VmCounters) {
        self.synthetic_counters
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(vm_id.to_owned(), counters);
    }

    /// Override the confinement posture returned by [`VmmBackend::confinement_posture`]
    /// for negative admission tests.
    pub fn set_confinement_posture(
        &self,
        posture: Option<crate::admission::VmmConfinementPosture>,
    ) {
        *self
            .confinement_override
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = posture;
    }

    /// Register a synthetic supervisor PID for `vm_id` so cgroup attachment
    /// tests can verify both supervisor and VMM PIDs are attached.
    pub fn set_supervisor_pid(&self, vm_id: &str, pid: u32) {
        self.supervisor_pids
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(vm_id.to_owned(), pid);
    }

    /// Register synthetic auxiliary supervisor PIDs (e.g. the companion VMM
    /// netns launcher) for `vm_id` so cgroup attachment tests verify they are
    /// attached alongside the primary supervisor and VMM PIDs.
    pub fn set_auxiliary_supervisor_pids(&self, vm_id: &str, pids: Vec<u32>) {
        self.auxiliary_supervisor_pids
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(vm_id.to_owned(), pids);
    }

    /// Inject a synthetic `vm.resize` failure to verify cgroup and capacity
    /// rollback behavior on failed in-place resize (#8550).
    pub fn set_fail_resize(&self, fail: bool) {
        self.fail_resize.store(fail, Ordering::Release);
    }

    /// Inject a synthetic `vm.resize` (`desired_balloon`) failure for tests.
    pub fn set_fail_balloon(&self, fail: bool) {
        self.fail_balloon.store(fail, Ordering::Release);
    }

    /// Last recorded `desired_balloon` target (bytes) applied to `vm_id`.
    pub fn balloon_bytes(&self, vm_id: &str) -> u64 {
        self.balloon_bytes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(vm_id)
            .copied()
            .unwrap_or(0)
    }

    /// Drain all recorded `(vm_id, desired_balloon_bytes)` calls.
    pub fn take_balloon_calls(&self) -> Vec<(String, u64)> {
        std::mem::take(
            &mut *self
                .balloon_calls
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        )
    }

    /// Configure whether `resize_disk` simulates online completion or
    /// restart-required completion for deterministic storage tests (#8550).
    pub fn set_online_disk_resize(&self, online: bool) {
        self.online_disk_resize.store(online, Ordering::Release);
    }

    /// Configure synthetic AMD SEV-SNP capability reported by
    /// `GET /v1/capacity` for deterministic confidential placement tests.
    pub fn set_sev_snp_capable(&self, capable: bool) {
        self.sev_snp_capable.store(capable, Ordering::Release);
    }

    /// Configure synthetic `inline_async_access` capability reported by
    /// `GET /v1/capacity` for deterministic skew-guard tests.
    pub fn set_inline_async_access(&self, capable: bool) {
        self.inline_async_access.store(capable, Ordering::Release);
    }

    /// Configure synthetic warm-pool and cached-OCI hints reported by
    /// `GET /v1/capacity` for deterministic multi-node scheduler tests.
    pub fn set_scheduler_hints(
        &self,
        warm_pool: Vec<WarmPoolSlotHint>,
        cached_oci_images: Vec<String>,
    ) {
        *self
            .warm_pool_hints
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = warm_pool;
        *self
            .cached_oci_images
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = cached_oci_images;
    }

    /// Record a synthetic in-flight warm-pool standby boot (accounting its
    /// memory in [`VmmBackend::warm_pool_memory_mib`] without yet publishing it
    /// in [`VmmBackend::scheduler_hints`]) for deterministic refill-race tests.
    pub fn start_in_flight_warm_standby(&self, slot: WarmPoolSlotHint) {
        *self
            .in_flight_warm_standby
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(slot);
    }

    /// Complete the synthetic in-flight warm-pool standby boot, optionally
    /// promoting it into `warm_pool_hints` as a ready standby, and wake any
    /// waiters blocked in [`VmmBackend::wait_for_in_flight_warm_standby`].
    pub fn finish_in_flight_warm_standby(&self, promote_to_ready: bool) {
        let mut hints = self
            .warm_pool_hints
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let completed = self
            .in_flight_warm_standby
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if promote_to_ready && let Some(slot) = completed {
            if let Some(existing) = hints.iter_mut().find(|h| {
                h.vcpus == slot.vcpus
                    && h.memory_mib == slot.memory_mib
                    && h.disk_gib == slot.disk_gib
                    && h.image_ref == slot.image_ref
                    && h.nested_kvm == slot.nested_kvm
            }) {
                existing.ready_count = existing.ready_count.saturating_add(slot.ready_count.max(1));
            } else {
                hints.push(WarmPoolSlotHint {
                    ready_count: slot.ready_count.max(1),
                    ..slot
                });
            }
        }
        drop(hints);
        self.in_flight_warm_done.notify_waiters();
    }

    /// Return total synthetic warm-pool standbys evicted so far in tests.
    pub fn evicted_warm_standby_count(&self) -> u32 {
        self.evicted_warm_standby_count.load(Ordering::Acquire)
    }

    /// Inject a synthetic `vm.send-migration` failure to verify pre-cutover
    /// rollback behavior without fencing the source VM.
    pub fn set_fail_send_migration(&self, fail: bool) {
        self.fail_send_migration.store(fail, Ordering::Release);
    }

    /// Inject a synthetic `vm.receive-migration` failure to verify staged
    /// target cleanup on prepare failure.
    pub fn set_fail_receive_migration(&self, fail: bool) {
        self.fail_receive_migration.store(fail, Ordering::Release);
    }
}

#[async_trait]
impl VmmBackend for InProcessVmmBackend {
    async fn launch(&self, spec: &VmmLaunchSpec) -> Result<VmmHandle, WorkerError> {
        let built = CloudHypervisorArgs::build(Path::new("/usr/bin/cloud-hypervisor"), spec)?;
        let pid = self.next_pid.fetch_add(1, Ordering::Relaxed);
        let mut hints = self
            .warm_pool_hints
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if spec.confidential.is_none()
            && let Some(slot) = hints.iter_mut().find(|slot| {
                slot.ready_count > 0
                    && slot.vcpus == spec.resources.vcpus
                    && slot.memory_mib == spec.resources.memory_mib
                    && slot.disk_gib == spec.resources.disk_gib
                    && slot.image_ref.as_deref() == spec.image_ref.as_deref()
            })
        {
            slot.ready_count -= 1;
        }
        let auto_base = self.next_auto_tap_ifindex.load(Ordering::Acquire);
        if auto_base > 0 {
            let mut taps = self
                .tap_interfaces
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            taps.entry(spec.vm_id.clone()).or_insert_with(|| {
                let idx = self.next_auto_tap_ifindex.fetch_add(1, Ordering::Relaxed);
                VmTapInterface::IfIndex(idx.max(1))
            });
        }
        Ok(VmmHandle {
            pid,
            api_socket: built.api_socket,
        })
    }

    async fn pause(&self, _vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
        Ok(())
    }

    async fn resume(&self, _vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
        Ok(())
    }

    async fn counters(
        &self,
        vm_id: &str,
        _handle: &VmmHandle,
    ) -> Result<ch_api::VmCounters, WorkerError> {
        Ok(self
            .synthetic_counters
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(vm_id)
            .copied()
            .unwrap_or_default())
    }

    async fn resize(
        &self,
        vm_id: &str,
        _handle: &VmmHandle,
        desired_vcpus: Option<u32>,
        desired_memory_mib: Option<u32>,
    ) -> Result<(), WorkerError> {
        if let Some(vcpus) = desired_vcpus
            && (vcpus == 0 || vcpus > 256)
        {
            return Err(WorkerError::InvalidRequest(format!(
                "vcpus {vcpus} must be in 1..=256"
            )));
        }
        if let Some(mib) = desired_memory_mib
            && !(128..=1_048_576).contains(&mib)
        {
            return Err(WorkerError::InvalidRequest(format!(
                "memory_mib {mib} must be in 128..=1048576"
            )));
        }
        if self.fail_resize.load(Ordering::Acquire) {
            return Err(WorkerError::Vmm(format!(
                "injected vm.resize failure for VM {vm_id}"
            )));
        }
        Ok(())
    }

    async fn resize_balloon(
        &self,
        vm_id: &str,
        _handle: &VmmHandle,
        desired_balloon_bytes: u64,
    ) -> Result<(), WorkerError> {
        self.balloon_calls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((vm_id.to_owned(), desired_balloon_bytes));
        if self.fail_balloon.load(Ordering::Acquire) {
            return Err(WorkerError::Vmm(format!(
                "injected vm.resize balloon failure for VM {vm_id}"
            )));
        }
        self.balloon_bytes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(vm_id.to_owned(), desired_balloon_bytes);
        Ok(())
    }

    async fn resize_disk(
        &self,
        _vm_id: &str,
        _handle: &VmmHandle,
        _disk_gib: u32,
    ) -> Result<DiskResizeOutcome, WorkerError> {
        if self.online_disk_resize.load(Ordering::Acquire) {
            Ok(DiskResizeOutcome::AppliedOnline)
        } else {
            Ok(DiskResizeOutcome::RequiresRestart)
        }
    }

    async fn snapshot(
        &self,
        _vm_id: &str,
        handle: &VmmHandle,
        destination_dir: &Path,
    ) -> Result<(), WorkerError> {
        std::fs::create_dir_all(destination_dir).map_err(WorkerError::Io)?;
        let vm_state_dir = handle.api_socket.parent().unwrap_or(destination_dir);
        let disk_path = vm_state_dir.join("disk.raw");
        let config = serde_json::json!({
            "disks": [{ "path": disk_path.display().to_string() }],
            "landlock_enable": true,
            "landlock_rules": [{ "path": vm_state_dir.display().to_string(), "access": "rw" }]
        });
        std::fs::write(
            destination_dir.join("config.json"),
            serde_json::to_vec(&config)
                .map_err(|err| WorkerError::Vmm(format!("encode mock config.json: {err}")))?,
        )
        .map_err(WorkerError::Io)?;
        std::fs::write(destination_dir.join("state.json"), b"{}").map_err(WorkerError::Io)?;
        // Write a 256 MiB sparse memory-ranges file with only a single 4 KiB
        // populated page at offset 0 so sparse-byte assertions exercise real
        // filesystem block accounting.
        let mem_path = destination_dir.join("memory-ranges");
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&mem_path)
            .map_err(WorkerError::Io)?;
        std::io::Write::write_all(&mut &file, &[0xA5_u8; 4096]).map_err(WorkerError::Io)?;
        file.set_len(256 * 1024 * 1024).map_err(WorkerError::Io)?;
        Ok(())
    }

    async fn receive_migration(
        &self,
        vm_id: &str,
        _handle: &VmmHandle,
        _receiver_url: &MigrationTransportUrl,
    ) -> Result<(), WorkerError> {
        if self.fail_receive_migration.load(Ordering::Acquire) {
            return Err(WorkerError::Migration(format!(
                "injected vm.receive-migration failure for VM {vm_id}"
            )));
        }
        Ok(())
    }

    async fn send_migration(
        &self,
        vm_id: &str,
        _handle: &VmmHandle,
        _destination_url: &MigrationTransportUrl,
    ) -> Result<MigrationTransferStats, WorkerError> {
        if self.fail_send_migration.load(Ordering::Acquire) {
            return Err(WorkerError::Migration(format!(
                "injected vm.send-migration failure for VM {vm_id}"
            )));
        }
        let sparse_pagemap_enabled = self.verify_pagemap().unwrap_or(true);
        Ok(MigrationTransferStats {
            // Deterministic representative sparse transfer size for tests.
            bytes_transferred: 416 * 1024 * 1024,
            transfer_duration_ms: 1,
            sparse_pagemap_enabled,
        })
    }

    async fn upgrade_vmm(
        &self,
        vm_id: &str,
        handle: &VmmHandle,
        spec: &VmmUpgradeSpec,
    ) -> Result<VmmUpgradeOutcome, WorkerError> {
        let delay_ms = self.upgrade_vmm_delay_ms.load(Ordering::Acquire);
        if delay_ms > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
        }
        if self.fail_upgrade_vmm.load(Ordering::Acquire) {
            return Err(WorkerError::Vmm(format!(
                "injected upgrade_vmm failure for VM {vm_id} (rolled back to CH v1)"
            )));
        }
        let new_pid = self.next_pid.fetch_add(1, Ordering::Relaxed);
        let vsock_socket = handle
            .api_socket
            .parent()
            .unwrap_or_else(|| Path::new("/tmp"))
            .join("vsock.sock");
        Ok(VmmUpgradeOutcome {
            old_pid: handle.pid,
            new_pid,
            api_socket: handle.api_socket.clone(),
            vsock_socket,
            transfer_ms: delay_ms.max(12),
            cutover_ms: 4,
            network_reattach_ms: 6,
            total_ms: delay_ms.saturating_add(22),
            network_worker_respawned: true,
            vmm_sha256: Some(spec.target_vmm_sha256.clone()),
            post_commit_error: None,
        })
    }

    fn supports_in_place_vmm_upgrade(&self, backend: crate::types::VmmBackend) -> bool {
        match backend {
            crate::types::VmmBackend::CloudHypervisor => true,
            crate::types::VmmBackend::Wirevm => {
                self.wirevm_upgrade_supported.load(Ordering::Acquire)
            }
        }
    }

    fn default_vmm_upgrade_binary(&self) -> Option<PathBuf> {
        Some(PathBuf::from("/usr/bin/cloud-hypervisor"))
    }

    async fn stop(&self, _vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
        Ok(())
    }

    async fn destroy(&self, _vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
        Ok(())
    }

    fn verify_pagemap(&self) -> Result<bool, WorkerError> {
        #[cfg(target_os = "linux")]
        {
            codewire_confinement::metal_vmm::verify_pagemap_present_bit()
                .map(|_| true)
                .map_err(|err| WorkerError::Vmm(format!("pagemap self-check failed: {err}")))
        }
        #[cfg(not(target_os = "linux"))]
        {
            Ok(true)
        }
    }

    fn requires_existing_artifact_paths(&self) -> bool {
        false
    }

    fn verify_sev_snp(&self) -> bool {
        self.sev_snp_capable.load(Ordering::Acquire)
    }

    fn confinement_posture(
        &self,
        spec: &VmmLaunchSpec,
        io_limits: DiskIoLimits,
    ) -> crate::admission::VmmConfinementPosture {
        if let Some(posture) = *self
            .confinement_override
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
        {
            return posture;
        }
        CloudHypervisorArgs::derive_confinement_posture(
            Path::new("/usr/bin/cloud-hypervisor"),
            spec,
            Some(io_limits),
        )
    }

    fn supervisor_pid(&self, vm_id: &str) -> Option<u32> {
        self.supervisor_pids
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(vm_id)
            .copied()
    }

    fn tap_interface(&self, vm_id: &str) -> Option<VmTapInterface> {
        self.tap_interfaces
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(vm_id)
            .cloned()
    }

    fn auxiliary_supervisor_pids(&self, vm_id: &str) -> Vec<u32> {
        self.auxiliary_supervisor_pids
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(vm_id)
            .cloned()
            .unwrap_or_default()
    }

    fn uses_stream_transport(&self) -> bool {
        false
    }

    fn scheduler_hints(&self) -> (Vec<WarmPoolSlotHint>, Vec<String>) {
        let warm = self
            .warm_pool_hints
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let oci = self
            .cached_oci_images
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        (warm, oci)
    }

    fn warm_pool_memory_mib(&self, _per_vm_overhead_mib: u32) -> u32 {
        let cow_mib = self.warm_pool_cow_working_set_mib();
        let hints = self
            .warm_pool_hints
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let ready_mib =
            crate::memory_budget::warm_pool_hints_proportional_cow_memory_mib(&hints, cow_mib);
        let in_flight_mib = self
            .in_flight_warm_standby
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map_or(0, |slot| {
                let per_vm = crate::memory_budget::idle_warm_slot_footprint_mib(
                    slot.memory_mib,
                    crate::memory_budget::proportional_vmm_overhead_mib(slot.memory_mib),
                    cow_mib,
                );
                slot.ready_count.max(1).saturating_mul(per_vm)
            });
        ready_mib.saturating_add(in_flight_mib)
    }

    fn on_vm_cgroup_destroyed(&self, vm_id: &str, cgroup_destroyed: bool) {
        self.cgroup_destroyed_calls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((vm_id.to_owned(), cgroup_destroyed));
    }

    async fn evict_idle_warm_standbys(
        &self,
        target_reclaim_mib: u32,
        preserve: Option<&WarmStandbyEvictionPreserve>,
        _per_vm_overhead_mib: u32,
    ) -> WarmStandbyEvictionOutcome {
        if target_reclaim_mib == 0 {
            return WarmStandbyEvictionOutcome::default();
        }
        let cow_mib = self.warm_pool_cow_working_set_mib();
        let mut hints = self
            .warm_pool_hints
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut order: Vec<usize> = (0..hints.len())
            .filter(|&idx| hints[idx].ready_count > 0)
            .collect();
        order.sort_by_key(|&idx| {
            let h = &hints[idx];
            let is_preserved = preserve.is_some_and(|p| {
                h.vcpus == p.vcpus
                    && h.memory_mib == p.memory_mib
                    && h.disk_gib == p.disk_gib
                    && h.image_ref == p.image_ref
                    && h.nested_kvm == p.nested_kvm
            });
            (
                is_preserved,
                h.image_ref.is_none(),
                std::cmp::Reverse(h.memory_mib),
                std::cmp::Reverse(h.vcpus),
            )
        });

        let mut evicted_count = 0_u32;
        let mut reclaimed_mib = 0_u32;
        for idx in order {
            let h = &mut hints[idx];
            let is_preserved = preserve.is_some_and(|p| {
                h.vcpus == p.vcpus
                    && h.memory_mib == p.memory_mib
                    && h.disk_gib == p.disk_gib
                    && h.image_ref == p.image_ref
                    && h.nested_kvm == p.nested_kvm
            });
            let evictable = if is_preserved {
                h.ready_count.saturating_sub(1)
            } else {
                h.ready_count
            };
            if evictable == 0 {
                continue;
            }
            let slot_mib = crate::memory_budget::idle_warm_slot_footprint_mib(
                h.memory_mib,
                crate::memory_budget::proportional_vmm_overhead_mib(h.memory_mib),
                cow_mib,
            );
            for _ in 0..evictable {
                h.ready_count = h.ready_count.saturating_sub(1);
                evicted_count = evicted_count.saturating_add(1);
                reclaimed_mib = reclaimed_mib.saturating_add(slot_mib);
                if reclaimed_mib >= target_reclaim_mib {
                    break;
                }
            }
            if reclaimed_mib >= target_reclaim_mib {
                break;
            }
        }
        hints.retain(|h| h.ready_count > 0);
        drop(hints);
        if evicted_count > 0 {
            self.evicted_warm_standby_count
                .fetch_add(evicted_count, Ordering::AcqRel);
        }
        WarmStandbyEvictionOutcome {
            evicted_count,
            reclaimed_mib,
        }
    }

    async fn wait_for_in_flight_warm_standby(
        &self,
        vcpus: u32,
        memory_mib: u32,
        disk_gib: u32,
        image_ref: Option<&str>,
        nested_kvm: bool,
        timeout: std::time::Duration,
    ) -> bool {
        let notified = self.in_flight_warm_done.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        {
            let hints = self
                .warm_pool_hints
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let already_ready = hints.iter().any(|slot| {
                slot.ready_count > 0
                    && slot.vcpus == vcpus
                    && slot.memory_mib == memory_mib
                    && slot.disk_gib == disk_gib
                    && slot.image_ref.as_deref() == image_ref
                    && slot.nested_kvm == nested_kvm
            });
            if already_ready {
                return true;
            }
            let in_flight = self
                .in_flight_warm_standby
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let matches_in_flight = in_flight.as_ref().is_some_and(|slot| {
                slot.vcpus == vcpus
                    && slot.memory_mib == memory_mib
                    && slot.disk_gib == disk_gib
                    && slot.image_ref.as_deref() == image_ref
                    && slot.nested_kvm == nested_kvm
            });
            if !matches_in_flight {
                return false;
            }
        }
        tokio::time::timeout(timeout, notified).await.is_ok()
    }

    async fn supports_inline_async_access(&self) -> bool {
        self.inline_async_access.load(Ordering::Acquire)
    }

    fn cached_inline_async_access(&self) -> bool {
        self.inline_async_access.load(Ordering::Acquire)
    }
}

/// Build the `cloud-hypervisor` child `Command` with a completely cleared
/// environment (`env_clear()`) so supervisor secrets such as
/// `CW_METAL_AUTH_TOKEN` are never inherited by any tenant VMM process.
#[cfg(target_os = "linux")]
fn build_vmm_command(
    cmd_spec: &CloudHypervisorArgs,
    stderr_file: std::fs::File,
) -> std::process::Command {
    use std::process::{Command, Stdio};

    let mut command = Command::new(&cmd_spec.binary);
    command
        .env_clear()
        .args(&cmd_spec.args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(stderr_file));
    command
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_spec(launch_mode: LaunchMode) -> VmmLaunchSpec {
        VmmLaunchSpec {
            vm_id: "sandbox-test-1".into(),
            vm_state_dir: PathBuf::from("/var/lib/cw-metal-worker/vms/sandbox-test-1"),
            uid_slot: UidSlot {
                slot_index: 0,
                uid: 200_000,
                gid: 200_000,
            },
            resources: VmResources {
                vcpus: 2,
                memory_mib: 4096,
                disk_gib: 20,
            },
            launch_mode,
            kernel_path: PathBuf::from("/opt/codewire/vmlinux"),
            disk_path: PathBuf::from("/dev/vg0/vm-1"),
            snapshot_dir: Some(PathBuf::from("/var/lib/cw-metal-worker/golden/std-v1")),
            netns_path: Some(PathBuf::from(
                "/var/lib/cw-metal-worker/netns/cw-vm-sandbox-test-1",
            )),
            cgroup_path: None,
            image_ref: None,
            restore_generation: None,
            inline_binding: None,
            confidential: None,
            nested_kvm: false,
            extra_volumes: Vec::new(),
            vmm_backend: Default::default(),
        }
    }

    #[test]
    fn cold_boot_args_unconditionally_enforce_shared_off_seccomp_and_landlock() {
        let built = CloudHypervisorArgs::build(
            Path::new("/usr/bin/cloud-hypervisor"),
            &sample_spec(LaunchMode::ColdBoot),
        )
        .expect("build cold boot args");

        assert!(
            built
                .args
                .windows(2)
                .any(|w| w[0] == "--cpus" && w[1] == "boot=2,max=32")
        );
        assert!(built.args.iter().any(|a| a
            == "size=4096M,hotplug_method=virtio-mem,hotplug_size=28672M,shared=off,mergeable=off"));
        assert!(!built.args.iter().any(|a| a.contains("shared=on")));
        assert!(built.args.iter().any(|a| a == "--seccomp"));
        assert!(built.args.iter().any(|a| a == "--landlock"));
        assert!(
            built
                .args
                .iter()
                .any(|a| a.starts_with("path=/dev/vg0/vm-1,")
                    && a.contains(DEFAULT_DISK_RATE_LIMITER_ARGS))
        );
        assert!(
            built
                .args
                .windows(2)
                .any(|w| w[0] == "--balloon" && w[1] == STANDARD_BALLOON_VALUE)
        );
    }

    #[test]
    fn balloon_free_page_reporting_guardrails_reject_unsafe_variants() {
        let mut built = CloudHypervisorArgs::build(
            Path::new("/usr/bin/cloud-hypervisor"),
            &sample_spec(LaunchMode::ColdBoot),
        )
        .expect("build cold boot args");
        for arg in &mut built.args {
            if arg == STANDARD_BALLOON_VALUE {
                *arg = "size=512M,deflate_on_oom=on,free_page_reporting=on".into();
            }
        }
        assert!(built.validate_guardrails().is_err());

        let mut no_fpr = CloudHypervisorArgs::build(
            Path::new("/usr/bin/cloud-hypervisor"),
            &sample_spec(LaunchMode::ColdBoot),
        )
        .expect("build cold boot args");
        for arg in &mut no_fpr.args {
            if arg == STANDARD_BALLOON_VALUE {
                *arg = "size=0,deflate_on_oom=on,free_page_reporting=off".into();
            }
        }
        assert!(no_fpr.validate_guardrails().is_err());
    }

    #[test]
    fn golden_snapshot_fork_uses_prefault_off_cow_restore() {
        let built = CloudHypervisorArgs::build(
            Path::new("/usr/bin/cloud-hypervisor"),
            &sample_spec(LaunchMode::GoldenSnapshotFork {
                snapshot_id: "std-v1".into(),
            }),
        )
        .expect("build fork args");

        assert!(built.args.iter().any(|a| a == "--landlock"));
        assert!(!built.args.iter().any(|a| a == "--landlock-rules"));
        assert!(built.args.iter().any(|a| a
            == "source_url=file:///var/lib/cw-metal-worker/golden/std-v1,prefault=off,memory_restore_mode=copyonwrite,resume=true"));

        // Downgrading --restore to eager Copy or prefault=on must fail guardrails.
        let mut downgraded_copy = built.clone();
        for arg in &mut downgraded_copy.args {
            if arg.contains("memory_restore_mode=copyonwrite") {
                *arg = arg.replace(
                    "memory_restore_mode=copyonwrite",
                    "memory_restore_mode=copy",
                );
            }
        }
        assert!(downgraded_copy.validate_guardrails().is_err());

        let mut downgraded_prefault = built;
        for arg in &mut downgraded_prefault.args {
            if arg.contains("prefault=off") {
                *arg = arg.replace("prefault=off", "prefault=on");
            }
        }
        assert!(downgraded_prefault.validate_guardrails().is_err());
    }

    #[test]
    fn landlock_rules_cli_arg_is_cold_boot_only() {
        let cold = CloudHypervisorArgs::build(
            Path::new("/usr/bin/cloud-hypervisor"),
            &sample_spec(LaunchMode::ColdBoot),
        )
        .expect("build cold-boot args");
        assert!(cold.args.iter().any(|a| a == "--landlock"));
        assert!(cold.args.iter().any(|a| a == "--landlock-rules"));

        for mode in [
            LaunchMode::GoldenSnapshotFork {
                snapshot_id: "std-v1".into(),
            },
            LaunchMode::UffdLazyWake {
                snapshot_id: "std-v1".into(),
                peer_worker_url: None,
                r2_source: None,
            },
            LaunchMode::ReceiveMigration,
        ] {
            let built = CloudHypervisorArgs::build(
                Path::new("/usr/bin/cloud-hypervisor"),
                &sample_spec(mode),
            )
            .expect("build non-cold-boot args");
            assert!(built.args.iter().any(|a| a == "--landlock"));
            assert!(!built.args.iter().any(|a| a == "--landlock-rules"));
        }
    }

    #[test]
    fn receive_migration_mode_builds_confined_bare_vmm_args() {
        let built = CloudHypervisorArgs::build(
            Path::new("/usr/bin/cloud-hypervisor"),
            &sample_spec(LaunchMode::ReceiveMigration),
        )
        .expect("build receive-migration args");

        assert!(built.args.iter().any(|a| a == "--api-socket"));
        assert!(built.args.iter().any(|a| a == "--seccomp"));
        assert!(built.args.iter().any(|a| a == "--landlock"));
        assert!(!built.args.iter().any(|a| a == "--kernel"));
        assert!(!built.args.iter().any(|a| a.contains("shared=on")));
    }

    #[test]
    fn uffd_lazy_wake_builds_bare_confined_vmm_args_and_refuses_missing_snapshot() {
        let mode = LaunchMode::UffdLazyWake {
            snapshot_id: "std-v1".into(),
            peer_worker_url: Some("http://10.0.0.2:9443".into()),
            r2_source: None,
        };
        let built = CloudHypervisorArgs::build(
            Path::new("/usr/bin/cloud-hypervisor"),
            &sample_spec(mode.clone()),
        )
        .expect("build uffd lazy wake args");

        assert!(built.args.iter().any(|a| a == "--api-socket"));
        assert!(built.args.windows(2).any(|w| w == ["--seccomp", "true"]));
        assert!(built.args.iter().any(|a| a == "--landlock"));
        assert!(!built.args.iter().any(|a| a == "--restore"));
        assert!(!built.args.iter().any(|a| a == "--kernel"));
        assert!(!built.args.iter().any(|a| a.contains("shared=on")));

        let mut missing_snap = sample_spec(mode);
        missing_snap.snapshot_dir = None;
        assert!(
            CloudHypervisorArgs::build(Path::new("/usr/bin/cloud-hypervisor"), &missing_snap)
                .is_err()
        );
    }

    #[test]
    fn tampered_shared_on_is_unconditionally_refused() {
        let mut built = CloudHypervisorArgs::build(
            Path::new("/usr/bin/cloud-hypervisor"),
            &sample_spec(LaunchMode::ColdBoot),
        )
        .expect("build args");
        for arg in &mut built.args {
            if arg.contains("shared=off") {
                *arg = "size=4096M,shared=on,mergeable=off".into();
            }
        }
        assert!(built.validate_guardrails().is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn vmm_command_clears_all_inherited_environment_variables() {
        let dir = tempfile::tempdir().expect("tempdir");
        let stderr_file = std::fs::File::create(dir.path().join("stderr.log")).expect("stderr");
        let args = CloudHypervisorArgs {
            binary: PathBuf::from("/usr/bin/env"),
            args: Vec::new(),
            api_socket: dir.path().join("ch.sock"),
        };
        let mut cmd = build_vmm_command(&args, stderr_file);
        // Verify `get_envs()` is empty and executing `/usr/bin/env` outputs
        // zero inherited variables (even though PATH/HOME/etc. exist in parent).
        assert_eq!(cmd.get_envs().count(), 0);
        let output = cmd.output().expect("spawn /usr/bin/env");
        assert!(output.status.success());
        assert!(
            output.stdout.is_empty(),
            "VMM child must inherit zero parent env vars, got: {:?}",
            String::from_utf8_lossy(&output.stdout)
        );
    }

    #[test]
    fn nested_kvm_sets_cpus_flag_only_when_enabled_and_refuses_confidential_and_snapshot_modes() {
        // Default off: ColdBoot omits `nested=on`.
        let default_built = CloudHypervisorArgs::build(
            Path::new("/usr/bin/cloud-hypervisor"),
            &sample_spec(LaunchMode::ColdBoot),
        )
        .expect("default cold boot");
        let default_cpus = default_built
            .args
            .windows(2)
            .find(|w| w[0] == "--cpus")
            .unwrap()[1]
            .as_str();
        assert_eq!(default_cpus, "boot=2,max=32");
        assert!(!default_cpus.contains("nested=on"));

        // Opted-in ColdBoot emits `nested=on`.
        let mut nested_spec = sample_spec(LaunchMode::ColdBoot);
        nested_spec.nested_kvm = true;
        let nested_built =
            CloudHypervisorArgs::build(Path::new("/usr/bin/cloud-hypervisor"), &nested_spec)
                .expect("opted-in nested KVM cold boot");
        let nested_cpus = nested_built
            .args
            .windows(2)
            .find(|w| w[0] == "--cpus")
            .unwrap()[1]
            .as_str();
        assert_eq!(nested_cpus, "boot=2,max=32,nested=on");

        // Confidential SEV-SNP explicitly forbids nested KVM.
        let mut conf_nested = sample_spec(LaunchMode::ColdBoot);
        conf_nested.nested_kvm = true;
        conf_nested.confidential = Some(ConfidentialVmmSpec {
            igvm_path: PathBuf::from("/opt/codewire/runtime/artifacts/stage0.igvm"),
            host_data_hex: "a".repeat(64),
            init_data_disk_path: PathBuf::from("/var/lib/cw-metal-worker/vms/vm-1/init_data.raw"),
        });
        let err = CloudHypervisorArgs::build(Path::new("/usr/bin/cloud-hypervisor"), &conf_nested)
            .expect_err("confidential SEV-SNP must refuse nested KVM");
        assert!(err.to_string().contains("confidential SEV-SNP"));

        // Tampering `--cpus` on a confidential SEV-SNP command with `nested=on` fails guardrails.
        let mut conf_ok = sample_spec(LaunchMode::ColdBoot);
        conf_ok.resources = VmResources {
            vcpus: 2,
            memory_mib: 2048,
            disk_gib: 20,
        };
        conf_ok.confidential = Some(ConfidentialVmmSpec {
            igvm_path: PathBuf::from("/opt/codewire/runtime/artifacts/stage0.igvm"),
            host_data_hex: "a".repeat(64),
            init_data_disk_path: PathBuf::from("/var/lib/cw-metal-worker/vms/vm-1/init_data.raw"),
        });
        let mut conf_built =
            CloudHypervisorArgs::build(Path::new("/usr/bin/cloud-hypervisor"), &conf_ok)
                .expect("valid confidential args");
        for w in conf_built.args.chunks_mut(1) {
            if w[0] == "boot=2,max=2" {
                w[0] = "boot=2,max=2,nested=on".into();
            }
        }
        assert!(
            conf_built.validate_guardrails().is_err(),
            "tampered nested=on on confidential SEV-SNP must fail guardrails"
        );

        // Snapshot fork, UFFD wake, and live migration refuse nested KVM.
        for forbidden_mode in [
            LaunchMode::GoldenSnapshotFork {
                snapshot_id: "golden-default".into(),
            },
            LaunchMode::UffdLazyWake {
                snapshot_id: "snap-1".into(),
                peer_worker_url: None,
                r2_source: None,
            },
            LaunchMode::ReceiveMigration,
        ] {
            let mut spec = sample_spec(forbidden_mode);
            spec.nested_kvm = true;
            assert!(
                CloudHypervisorArgs::build(Path::new("/usr/bin/cloud-hypervisor"), &spec).is_err(),
                "nested KVM must refuse non-ColdBoot/CaptureRestore launch modes"
            );
        }
    }

    #[test]
    fn restore_ready_fd_appends_to_restore_arg_and_preserves_cow_guardrails() {
        let spec = sample_spec(LaunchMode::GoldenSnapshotFork {
            snapshot_id: "golden-default".into(),
        });
        let built = CloudHypervisorArgs::build(Path::new("/usr/bin/cloud-hypervisor"), &spec)
            .expect("golden snapshot fork args");
        assert!(
            built.clone().with_restore_ready_fd(2).is_err(),
            "ready_fd < 3 must be rejected"
        );
        let with_fd = built
            .with_restore_ready_fd(9)
            .expect("valid ready_fd must pass guardrails");
        let restore_val = with_fd
            .args
            .windows(2)
            .find_map(|w| (w[0] == "--restore").then_some(w[1].as_str()))
            .expect("--restore arg");
        assert!(restore_val.contains("prefault=off"));
        assert!(restore_val.contains("memory_restore_mode=copyonwrite"));
        assert!(restore_val.ends_with(",ready_fd=9"));

        let cold = CloudHypervisorArgs::build(
            Path::new("/usr/bin/cloud-hypervisor"),
            &sample_spec(LaunchMode::ColdBoot),
        )
        .expect("cold boot args");
        assert!(
            cold.with_restore_ready_fd(9).is_err(),
            "ready_fd must be rejected without --restore"
        );
    }

    #[test]
    fn tier_scaled_disk_io_limits_scale_with_vcpu_and_clamp_bounds() {
        let base = DiskIoLimits::default();
        let small = base.tier_scaled(VmResources {
            vcpus: 1,
            memory_mib: 1024,
            disk_gib: 10,
        });
        assert_eq!(small.max_iops, DEFAULT_DISK_MAX_IOPS);
        assert_eq!(
            small.max_bw_bytes_per_sec,
            DEFAULT_DISK_MAX_BW_BYTES_PER_SEC
        );

        let medium = base.tier_scaled(VmResources {
            vcpus: 8,
            memory_mib: 8192,
            disk_gib: 20,
        });
        assert_eq!(medium.max_iops, DEFAULT_DISK_MAX_IOPS * 4);
        assert_eq!(
            medium.max_bw_bytes_per_sec,
            DEFAULT_DISK_MAX_BW_BYTES_PER_SEC * 4
        );

        let huge = base.tier_scaled(VmResources {
            vcpus: 64,
            memory_mib: 65536,
            disk_gib: 100,
        });
        assert_eq!(huge.max_bw_bytes_per_sec, MAX_DISK_MAX_BW_BYTES_PER_SEC);
        assert!(huge.max_iops <= MAX_DISK_MAX_IOPS);
    }

    #[test]
    fn extra_volumes_share_single_tier_scaled_rate_limit_group() {
        let mut spec = sample_spec(LaunchMode::ColdBoot);
        spec.resources.vcpus = 4;
        spec.extra_volumes = vec![
            VmmExtraVolume {
                volume_id: "vol-1".into(),
                host_path: PathBuf::from("/var/lib/cw/vol-1.raw"),
                serial: "CWVOL0".into(),
                mount_path: "/mnt/data".into(),
                read_only: false,
                direct_io: true,
            },
            VmmExtraVolume {
                volume_id: "vol-2".into(),
                host_path: PathBuf::from("/var/lib/cw/vol-2.raw"),
                serial: "CWVOL1".into(),
                mount_path: "/mnt/cache".into(),
                read_only: true,
                direct_io: false,
            },
        ];

        let built =
            CloudHypervisorArgs::build(Path::new("/usr/bin/cloud-hypervisor"), &spec).unwrap();
        let groups: Vec<&str> = built
            .args
            .windows(2)
            .filter_map(|w| (w[0] == "--rate-limit-group").then_some(w[1].as_str()))
            .collect();
        assert_eq!(
            groups.len(),
            1,
            "must define exactly one shared rate-limit group"
        );
        assert!(groups[0].contains("id=disk0"));
        assert!(groups[0].contains(&format!("ops_size={}", DEFAULT_DISK_MAX_IOPS * 2)));

        let disks: Vec<&str> = built
            .args
            .windows(2)
            .filter_map(|w| (w[0] == "--disk").then_some(w[1].as_str()))
            .collect();
        assert_eq!(disks.len(), 3);
        for disk in disks {
            assert!(
                disk.contains("sparse=on"),
                "disk must enable sparse=on: {disk}"
            );
            assert!(
                disk.contains("rate_limit_group=disk0"),
                "disk must share rate_limit_group=disk0: {disk}"
            );
            assert!(
                !disk.contains("ops_size=10000"),
                "extra volumes must not stack independent 10k IOPS limiters: {disk}"
            );
        }
    }
}
