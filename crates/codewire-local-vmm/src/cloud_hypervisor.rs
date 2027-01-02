use std::ffi::OsString;
use std::fmt;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

use codewire_vmm_guest_probe::{
    DOCKER_DISK_SERIAL, MAX_DIRECT_SHARES, ROOT_DISK_SERIAL, SEED_DISK_SERIAL, SETUP_DISK_SERIAL,
    STATE_DISK_SERIAL,
};

use crate::artifact::{AdmittedArtifacts, ArtifactError, validate_parameter_path};
use codewire_vmm_guest_probe::cw_runtime::CW_RUNTIME_DISK_SERIAL;
use codewire_vmm_guest_probe::hosted_control::{
    HostedDiskLayout, HostedEgressMode, HostedWorkspaceInit,
};
use codewire_vmm_guest_probe::image_disk::IMAGE_DISK_SERIAL;

pub mod cli_contract;
mod export_capture;
mod image_build;
mod oci_pull;
pub mod sev_snp;
pub use export_capture::{EXPORT_CAPTURE_MEMORY_MIB, EXPORT_CAPTURE_VCPUS, ExportCaptureVmConfig};
pub use image_build::ImageBuildVmConfig;
pub use oci_pull::OciPullVmConfig;
pub use sev_snp::ConfidentialSnpVmConfig;

pub const DEFAULT_VCPUS: u8 = 1;
pub const DEFAULT_MEMORY_MIB: u32 = 512;
/// Base Linux guest kernel command line for non-confidential Cloud Hypervisor
/// VMs: `psi=1` enables `/proc/pressure/{cpu,io,memory}` on kernels built with
/// `CONFIG_PSI_DEFAULT_DISABLED=y` (#8532).
pub const GUEST_KERNEL_CMDLINE: &str = "console=ttyS0 rdinit=/init panic=-1 psi=1";
/// Default kernel command line when Cloud Hypervisor discards serial output
/// (`--serial null`): `quiet` suppresses ~367 lines of boot logging to a
/// discarded emulated UART (~0.4 s saved per boot; #4648).
pub const GUEST_KERNEL_CMDLINE_QUIET: &str = "console=ttyS0 rdinit=/init panic=-1 psi=1 quiet";
/// Opt-in debug switch (`1` or `true`) that omits `quiet` from the Linux guest
/// kernel command line to restore the full kernel boot log (#4648).
pub const VERBOSE_KERNEL_BOOT_ENV: &str = "CODEWIRE_VM_VERBOSE_KERNEL_BOOT";

pub fn parse_verbose_kernel_boot(value: Option<&str>) -> bool {
    matches!(value, Some("1" | "true"))
}

pub fn verbose_kernel_boot_from_env() -> bool {
    parse_verbose_kernel_boot(std::env::var(VERBOSE_KERNEL_BOOT_ENV).ok().as_deref())
}

pub fn guest_kernel_cmdline(verbose: bool) -> &'static str {
    if verbose {
        GUEST_KERNEL_CMDLINE
    } else {
        GUEST_KERNEL_CMDLINE_QUIET
    }
}
const LINUX_SUN_PATH_BYTES: usize = 108;

/// Narrow fixed `virtio-balloon` configuration admitted for hosted
/// non-confidential `standard` VMs (#8073): zero static balloon inflation,
/// deflate on guest OOM, and guest free-page reporting so freed guest page
/// cache is reclaimed via `madvise(MADV_DONTNEED)` while keeping KSM off.
pub const STANDARD_BALLOON_VALUE: &str = "size=0,deflate_on_oom=on,free_page_reporting=on";

/// Default virtio-blk token-bucket rate limiter applied to guest-writable
/// disks so one noisy sandbox cannot saturate host NVMe queue depth,
/// `dm-crypt` workers, or `dm-thin` metadata locks for co-located tenants.
///
/// Baseline: 150 MiB/s sustained (300 MiB burst) and 3,000 IOPS sustained
/// (6,000 IOPS burst) over 1,000 ms refill windows (above Cloud Hypervisor's
/// 100 ms cool-down floor).
pub const DEFAULT_DISK_RATE_LIMITER_ARGS: &str = "bw_size=157286400,bw_one_time_burst=314572800,bw_refill_time=1000,ops_size=3000,ops_one_time_burst=6000,ops_refill_time=1000";

/// Default `metal-v2` per-VM disk bandwidth ceiling (600 MiB/s) for direct
/// local NVMe / `dm-thin` workspace disks (#8109 Lever L2).
pub const METAL_DEFAULT_DISK_MAX_BW_BYTES_PER_SEC: u64 = 600 * 1024 * 1024;
/// Default `metal-v2` per-VM disk IOPS ceiling.
pub const METAL_DEFAULT_DISK_MAX_IOPS: u64 = 3_000;
/// Default token-bucket refill window (ms) for Cloud Hypervisor rate limiters.
pub const DEFAULT_DISK_REFILL_TIME_MS: u64 = 1_000;
/// Maximum `virtio-blk` queue count per writable disk (`num_queues`).
/// Cloud Hypervisor v55 enforces `num_queues <= boot_vcpus`, so callers derive
/// this from the VM's boot vCPU count clamped to `1..=MAX_VIRTIO_BLK_QUEUES`.
pub const MAX_VIRTIO_BLK_QUEUES: u8 = 4;

/// Compute the Cloud Hypervisor `virtio-blk` `num_queues` value for a VM
/// booting with `boot_vcpus`: `boot_vcpus.clamp(1, 4)`.
///
/// Using `boot_vcpus` (never `max_vcpus`) keeps 1-vCPU warm standbys
/// compatible with Cloud Hypervisor's `num_queues <= boot_vcpus` check while
/// enabling multi-queue I/O on multi-vCPU cold boots and non-1-vCPU standbys.
pub const fn virtio_blk_num_queues(boot_vcpus: u8) -> u8 {
    if boot_vcpus < 1 {
        1
    } else if boot_vcpus > MAX_VIRTIO_BLK_QUEUES {
        MAX_VIRTIO_BLK_QUEUES
    } else {
        boot_vcpus
    }
}
const MIN_DISK_BW_BYTES_PER_SEC: u64 = 1024 * 1024;
const MAX_DISK_BW_BYTES_PER_SEC: u64 = 4 * 1024 * 1024 * 1024;
const MIN_DISK_IOPS: u64 = 100;
const MAX_DISK_IOPS: u64 = 200_000;
const MIN_DISK_REFILL_TIME_MS: u64 = 100;
const MAX_DISK_REFILL_TIME_MS: u64 = 10_000;

/// Validated Cloud Hypervisor inline `--disk` token-bucket rate limiter.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DiskRateLimiter {
    pub bw_bytes_per_sec: u64,
    pub bw_one_time_burst: u64,
    pub ops_per_sec: u64,
    pub ops_one_time_burst: u64,
    pub refill_time_ms: u64,
}

impl DiskRateLimiter {
    /// Default `metal-v2` rate limiter: 600 MiB/s sustained (1,200 MiB burst),
    /// 3,000 IOPS sustained (6,000 IOPS burst), 1,000 ms refill window.
    pub const fn metal_default() -> Self {
        Self {
            bw_bytes_per_sec: METAL_DEFAULT_DISK_MAX_BW_BYTES_PER_SEC,
            bw_one_time_burst: METAL_DEFAULT_DISK_MAX_BW_BYTES_PER_SEC * 2,
            ops_per_sec: METAL_DEFAULT_DISK_MAX_IOPS,
            ops_one_time_burst: METAL_DEFAULT_DISK_MAX_IOPS * 2,
            refill_time_ms: DEFAULT_DISK_REFILL_TIME_MS,
        }
    }

    /// Build a validated rate limiter from sustained bandwidth (bytes/s),
    /// sustained IOPS, and refill window (ms), with 2x one-time burst headroom.
    pub fn new(
        bw_bytes_per_sec: u64,
        ops_per_sec: u64,
        refill_time_ms: u64,
    ) -> Result<Self, CloudHypervisorConfigError> {
        let limiter = Self {
            bw_bytes_per_sec,
            bw_one_time_burst: bw_bytes_per_sec.saturating_mul(2),
            ops_per_sec,
            ops_one_time_burst: ops_per_sec.saturating_mul(2),
            refill_time_ms,
        };
        limiter.validate()?;
        Ok(limiter)
    }

    pub fn validate(&self) -> Result<(), CloudHypervisorConfigError> {
        if !(MIN_DISK_BW_BYTES_PER_SEC..=MAX_DISK_BW_BYTES_PER_SEC).contains(&self.bw_bytes_per_sec)
            || self.bw_one_time_burst < self.bw_bytes_per_sec
            || self.bw_one_time_burst > MAX_DISK_BW_BYTES_PER_SEC.saturating_mul(2)
            || !(MIN_DISK_IOPS..=MAX_DISK_IOPS).contains(&self.ops_per_sec)
            || self.ops_one_time_burst < self.ops_per_sec
            || self.ops_one_time_burst > MAX_DISK_IOPS.saturating_mul(2)
            || !(MIN_DISK_REFILL_TIME_MS..=MAX_DISK_REFILL_TIME_MS).contains(&self.refill_time_ms)
        {
            return Err(CloudHypervisorConfigError::InvalidFlagValue { flag: "--disk" });
        }
        Ok(())
    }

    pub fn to_ch_args(&self) -> String {
        format!(
            "bw_size={},bw_one_time_burst={},bw_refill_time={},ops_size={},ops_one_time_burst={},ops_refill_time={}",
            self.bw_bytes_per_sec,
            self.bw_one_time_burst,
            self.refill_time_ms,
            self.ops_per_sec,
            self.ops_one_time_burst,
            self.refill_time_ms,
        )
    }
}

const FORBIDDEN_FLAGS: &[&str] = &[
    "--device",
    "--firmware",
    "--generic-vhost-user",
    "--memory-zone",
    "--net",
    "--numa",
    "--pci-segment",
    "--pmem",
    "--restore",
    "--tpm",
    "--user-device",
    "--vdpa",
];

const ALLOWED_FLAG_COUNTS: &[(&str, usize)] = &[
    ("--api-socket", 1),
    ("--kernel", 1),
    ("--initramfs", 1),
    ("--cmdline", 1),
    ("--cpus", 1),
    ("--memory", 1),
    // Fixed free-page reporting balloon, hosted non-confidential standard VMs only (#8073).
    ("--balloon", 0),
    ("--disk", 3),
    ("--fs", 0),
    ("--vsock", 1),
    ("--serial", 1),
    ("--console", 1),
    ("--rng", 1),
    ("--seccomp", 1),
    ("--landlock", 1),
    // Exactly the VM's own checkpoint directory, when it has one (#3046 R4).
    ("--landlock-rules", 1),
];

#[derive(Clone, PartialEq, Eq)]
pub struct CloudHypervisorConfig {
    pub executable: PathBuf,
    pub kernel: PathBuf,
    pub initramfs: PathBuf,
    pub state_disk: PathBuf,
    /// True when `state_disk` is a raw Block PVC device (e.g.
    /// `/dev/codewire-workspace`) attached directly with `direct=on,sparse=on`
    /// in unified single-disk layout (#8023). `sparse=on` keeps
    /// `VIRTIO_BLK_F_DISCARD` enabled so guest `FITRIM` reclaims underlying
    /// thin-pool extents.
    pub state_disk_is_block: bool,
    /// When `true`, attach `state_disk` with `direct=on` even when it is a
    /// regular file (e.g. 4 KiB-aligned `state.raw` on XFS/ext4/btrfs; #8109).
    pub state_disk_direct: bool,
    /// Retained for compatibility; Cloud Hypervisor v55 enables Linux `io_uring`
    /// by default and rejects `disable_io_uring` as an unknown `--disk` option
    /// (#8109 Lever L2).
    pub state_disk_io_uring: bool,
    /// Optional custom inline token-bucket rate limiter overriding
    /// [`DEFAULT_DISK_RATE_LIMITER_ARGS`] on hosted guest-writable disks.
    pub disk_rate_limiter: Option<DiskRateLimiter>,
    pub docker_disk: Option<PathBuf>,
    /// Separate root generation disk (`CWROOT1` / `root.raw`). Always `Some`
    /// for legacy 3-disk and local VMs; always `None` for unified 1-disk
    /// hosted `standard` VMs (#7265).
    pub root_disk: Option<PathBuf>,
    pub seed_disk: PathBuf,
    pub setup_disk: Option<PathBuf>,
    pub cw_runtime_disk: Option<PathBuf>,
    /// The shared read-only image disk the guest's overlay takes its lower
    /// from (#4646). None for a VM on the old combined root disk.
    pub image_disk: Option<PathBuf>,
    /// A standard Pod's guest: the kernel command line names its egress
    /// mode's one parameter
    /// ([`codewire_vmm_guest_probe::hosted_control::HostedEgressMode`]).
    pub hosted_egress: Option<HostedEgressMode>,
    /// A standard Pod's workspace container init mode
    /// ([`codewire_vmm_guest_probe::hosted_control::HostedWorkspaceInit`]).
    pub hosted_workspace_init: Option<HostedWorkspaceInit>,
    /// Legacy 3-disk vs unified 1-disk layout for a `standard` Pod's VM (#7265).
    pub hosted_disk_layout: HostedDiskLayout,
    pub api_socket: PathBuf,
    pub event_monitor: PathBuf,
    pub vsock_socket: PathBuf,
    pub serial_log: PathBuf,
    pub vmm_log: PathBuf,
    pub vsock_cid: u32,
    pub vcpus: u8,
    /// Optional upper vCPU ceiling (`--cpus boot=B,max=M`) for live CPU
    /// hotplug via `PUT /api/v1/vm.resize` (#8550). Defaults to `None` (`max=B`).
    pub max_vcpus: Option<u8>,
    pub memory_mib: u32,
    /// Optional `virtio-mem` hotplug headroom in MiB (`hotplug_method=virtio-mem,
    /// hotplug_size=HM`) for live RAM growth via `PUT /api/v1/vm.resize` (#8550).
    /// Must be a positive multiple of 128 MiB when set.
    pub memory_hotplug_mib: Option<u32>,
    pub virtiofs: Vec<VirtioFsConfig>,
    /// `vms/<id>/checkpoints`, the one directory Landlock lets the VMM write
    /// into, where it writes VM checkpoints (#3046 R4).
    pub checkpoint_dir: Option<PathBuf>,
    /// Optional host persistent-volumes directory (`<state_root>/volumes`,
    /// mode `0711` non-listable, per-file DAC owned by the VM's unique UID
    /// while attached) pre-allowed via `--landlock-rules` so Cloud Hypervisor
    /// can hotplug persistent volumes via `PUT /api/v1/vm.add-disk` on warm
    /// standbys and restored golden VMs (#8109). Never set for local or
    /// confidential SEV-SNP VMs.
    pub hotplug_volumes_dir: Option<PathBuf>,
    /// When `true`, omit `quiet` from the guest kernel command line to restore
    /// the full kernel boot log for debugging (#4648). Defaults to `false`
    /// because `--serial null` discards serial output.
    pub verbose_kernel_boot: bool,
    /// When `true`, pass `nested=on` in `--cpus` so Cloud Hypervisor exposes
    /// Intel VMX / AMD SVM nested virtualization to the guest (opt-in for
    /// local Linux VMs; default `false`).
    pub nested_kvm: bool,
    /// Optional persistent volumes attached as extra `virtio-blk` devices
    /// (`CWVOL0..CWVOL3`).
    pub extra_volumes: Vec<ExtraVolumeDisk>,
    /// Optional read-only per-layer `.erofs` disks (`CWLAYER0..CWLAYER7`,
    /// capped at `<= 8`) shared zero-copy via the host page cache
    /// (`readonly=on,direct=off`) for guest overlayfs mounting (`For #8109`).
    pub erofs_layer_disks: Vec<PathBuf>,
}

pub use crate::runner::ExtraVolumeDisk;

/// Default per-volume inline rate limiter (1200 MiB/s, 10,000 IOPS) so
/// attached volumes sustain NVMe sequential reads without uncapped starvation.
const DEFAULT_VOLUME_DISK_RATE_LIMITER: DiskRateLimiter = DiskRateLimiter {
    bw_bytes_per_sec: 1_200 * 1024 * 1024,
    bw_one_time_burst: 1_200 * 1024 * 1024,
    ops_per_sec: 10_000,
    ops_one_time_burst: 10_000,
    refill_time_ms: 1_000,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VirtioFsConfig {
    pub tag: String,
    pub socket: PathBuf,
}

impl fmt::Debug for CloudHypervisorConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CloudHypervisorConfig")
            .field("executable", &self.executable)
            .field("kernel", &self.kernel)
            .field("initramfs", &self.initramfs)
            .field("state_disk", &self.state_disk)
            .field("state_disk_is_block", &self.state_disk_is_block)
            .field("docker_disk", &self.docker_disk)
            .field("root_disk", &self.root_disk)
            .field("seed_disk", &self.seed_disk)
            .field("setup_disk", &self.setup_disk)
            .field("cw_runtime_disk", &self.cw_runtime_disk)
            .field("image_disk", &self.image_disk)
            .field("hosted_egress", &self.hosted_egress)
            .field("hosted_workspace_init", &self.hosted_workspace_init)
            .field("hosted_disk_layout", &self.hosted_disk_layout)
            .field("api_socket", &self.api_socket)
            .field("event_monitor", &self.event_monitor)
            .field("vsock_socket", &self.vsock_socket)
            .field("serial_log", &self.serial_log)
            .field("vmm_log", &self.vmm_log)
            .field("vsock_cid", &self.vsock_cid)
            .field("vcpus", &self.vcpus)
            .field("memory_mib", &self.memory_mib)
            .field("virtiofs_count", &self.virtiofs.len())
            .field("checkpoint_dir", &self.checkpoint_dir)
            .field("verbose_kernel_boot", &self.verbose_kernel_boot)
            .field("nested_kvm", &self.nested_kvm)
            .field("extra_volumes_count", &self.extra_volumes.len())
            .field("erofs_layer_disks_count", &self.erofs_layer_disks.len())
            .finish()
    }
}

impl CloudHypervisorConfig {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        artifacts: &AdmittedArtifacts,
        state_disk: PathBuf,
        root_disk: PathBuf,
        seed_disk: PathBuf,
        api_socket: PathBuf,
        event_monitor: PathBuf,
        vsock_socket: PathBuf,
        serial_log: PathBuf,
        vmm_log: PathBuf,
        vsock_cid: u32,
        vcpus: u8,
        memory_mib: u32,
    ) -> Result<Self, CloudHypervisorConfigError> {
        Self::new_inner(
            artifacts,
            state_disk,
            Some(root_disk),
            seed_disk,
            None,
            HostedDiskLayout::Legacy,
            api_socket,
            event_monitor,
            vsock_socket,
            serial_log,
            vmm_log,
            vsock_cid,
            vcpus,
            memory_mib,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_with_setup(
        artifacts: &AdmittedArtifacts,
        state_disk: PathBuf,
        root_disk: PathBuf,
        seed_disk: PathBuf,
        setup_disk: PathBuf,
        api_socket: PathBuf,
        event_monitor: PathBuf,
        vsock_socket: PathBuf,
        serial_log: PathBuf,
        vmm_log: PathBuf,
        vsock_cid: u32,
        vcpus: u8,
        memory_mib: u32,
    ) -> Result<Self, CloudHypervisorConfigError> {
        Self::new_inner(
            artifacts,
            state_disk,
            Some(root_disk),
            seed_disk,
            Some(setup_disk),
            HostedDiskLayout::Legacy,
            api_socket,
            event_monitor,
            vsock_socket,
            serial_log,
            vmm_log,
            vsock_cid,
            vcpus,
            memory_mib,
        )
    }

    /// Unified single writable ext4 disk configuration for a `standard` Pod VM
    /// (#7265): attaches only `CWSTATE1` (`state.raw`) as writable, with no
    /// separate `cw-root` or `cw-docker` devices, and carries
    /// `codewire.disk_layout=unified:<root_generation>` on the kernel command line.
    #[allow(clippy::too_many_arguments)]
    pub fn new_unified(
        artifacts: &AdmittedArtifacts,
        state_disk: PathBuf,
        root_generation: String,
        seed_disk: PathBuf,
        setup_disk: Option<PathBuf>,
        api_socket: PathBuf,
        event_monitor: PathBuf,
        vsock_socket: PathBuf,
        serial_log: PathBuf,
        vmm_log: PathBuf,
        vsock_cid: u32,
        vcpus: u8,
        memory_mib: u32,
    ) -> Result<Self, CloudHypervisorConfigError> {
        let layout = HostedDiskLayout::unified(root_generation)
            .map_err(|_| CloudHypervisorConfigError::InvalidDiskLayout)?;
        Self::new_inner(
            artifacts,
            state_disk,
            None,
            seed_disk,
            setup_disk,
            layout,
            api_socket,
            event_monitor,
            vsock_socket,
            serial_log,
            vmm_log,
            vsock_cid,
            vcpus,
            memory_mib,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn new_inner(
        artifacts: &AdmittedArtifacts,
        state_disk: PathBuf,
        root_disk: Option<PathBuf>,
        seed_disk: PathBuf,
        setup_disk: Option<PathBuf>,
        hosted_disk_layout: HostedDiskLayout,
        api_socket: PathBuf,
        event_monitor: PathBuf,
        vsock_socket: PathBuf,
        serial_log: PathBuf,
        vmm_log: PathBuf,
        vsock_cid: u32,
        vcpus: u8,
        memory_mib: u32,
    ) -> Result<Self, CloudHypervisorConfigError> {
        let config = Self {
            executable: artifacts.cloud_hypervisor.path().to_owned(),
            kernel: artifacts.kernel.path().to_owned(),
            initramfs: artifacts.initramfs.path().to_owned(),
            state_disk,
            state_disk_is_block: false,
            state_disk_direct: false,
            state_disk_io_uring: false,
            disk_rate_limiter: None,
            docker_disk: None,
            root_disk,
            seed_disk,
            setup_disk,
            cw_runtime_disk: None,
            image_disk: None,
            hosted_egress: None,
            hosted_workspace_init: None,
            hosted_disk_layout,
            api_socket,
            event_monitor,
            vsock_socket,
            serial_log,
            vmm_log,
            vsock_cid,
            vcpus,
            max_vcpus: None,
            memory_mib,
            memory_hotplug_mib: None,
            virtiofs: Vec::new(),
            checkpoint_dir: None,
            hotplug_volumes_dir: None,
            verbose_kernel_boot: false,
            nested_kvm: false,
            extra_volumes: Vec::new(),
            erofs_layer_disks: Vec::new(),
        };
        config.validate()?;
        Ok(config)
    }

    /// Override the guest kernel path (for example with a verified PVH ELF64
    /// `vmlinux` extracted from the admitted `bzImage` for non-SNP boots).
    pub fn with_kernel(mut self, kernel: PathBuf) -> Result<Self, CloudHypervisorConfigError> {
        self.kernel = kernel;
        self.validate()?;
        Ok(self)
    }

    /// Mark `state_disk` as a raw Block PVC device (`direct=on,sparse=on`),
    /// admitted only in unified single-disk layout (#8023).
    pub fn with_state_disk_is_block(
        mut self,
        is_block: bool,
    ) -> Result<Self, CloudHypervisorConfigError> {
        self.state_disk_is_block = is_block;
        self.validate()?;
        Ok(self)
    }

    /// Enable `direct=on` on `state_disk` for file-backed disks on
    /// `O_DIRECT`-capable filesystems such as XFS (#8109).
    pub fn with_state_disk_direct(
        mut self,
        enabled: bool,
    ) -> Result<Self, CloudHypervisorConfigError> {
        self.state_disk_direct = enabled;
        self.validate()?;
        Ok(self)
    }

    /// Retained for compatibility; Cloud Hypervisor v55 enables Linux `io_uring`
    /// by default without a `--disk` option (#8109 Lever L2).
    pub fn with_state_disk_io_uring(
        mut self,
        enabled: bool,
    ) -> Result<Self, CloudHypervisorConfigError> {
        self.state_disk_io_uring = enabled;
        self.validate()?;
        Ok(self)
    }

    /// Override the inline virtio-blk rate limiter on hosted guest-writable disks.
    pub fn with_disk_rate_limiter(
        mut self,
        limiter: Option<DiskRateLimiter>,
    ) -> Result<Self, CloudHypervisorConfigError> {
        self.disk_rate_limiter = limiter;
        self.validate()?;
        Ok(self)
    }

    /// Let the VMM write VM checkpoints into `directory` and nothing else.
    pub fn with_checkpoint_dir(
        mut self,
        directory: Option<PathBuf>,
    ) -> Result<Self, CloudHypervisorConfigError> {
        self.checkpoint_dir = directory;
        self.validate()?;
        Ok(self)
    }

    /// Pre-allow `directory` (`<state_root>/volumes`, mode `0711`) in Landlock
    /// so warm/golden `metal-v2` VMs can hotplug persistent volumes via
    /// `PUT /api/v1/vm.add-disk` while Linux per-VM UID DAC prevents cross-VM
    /// volume access (#8109).
    pub fn with_hotplug_volumes_dir(
        mut self,
        directory: Option<PathBuf>,
    ) -> Result<Self, CloudHypervisorConfigError> {
        self.hotplug_volumes_dir = directory;
        self.validate()?;
        Ok(self)
    }

    /// Attach validated persistent volume block devices (`CWVOL0..CWVOL3`).
    pub fn with_extra_volumes(
        mut self,
        volumes: Vec<ExtraVolumeDisk>,
    ) -> Result<Self, CloudHypervisorConfigError> {
        let hosted_mounts: Vec<codewire_vmm_guest_probe::volumes::HostedVolumeMount> = volumes
            .iter()
            .map(|v| codewire_vmm_guest_probe::volumes::HostedVolumeMount {
                serial: v.serial.clone(),
                mount_path: v.mount_path.clone(),
                read_only: v.read_only,
            })
            .collect();
        codewire_vmm_guest_probe::volumes::validate_volume_mounts(&hosted_mounts)
            .map_err(|_| CloudHypervisorConfigError::InvalidFlagValue { flag: "--disk" })?;
        self.extra_volumes = volumes;
        self.validate()?;
        Ok(self)
    }

    /// The `--landlock-rules` values for the checkpoint directory and optional
    /// persistent-volumes hotplug directory.
    fn landlock_rules(&self) -> Result<Vec<String>, CloudHypervisorConfigError> {
        let mut rules = Vec::new();
        if let Some(directory) = self.checkpoint_dir.as_deref() {
            rules.push(format!("path={},access=rw", display(directory)?));
        }
        if let Some(directory) = self.hotplug_volumes_dir.as_deref() {
            rules.push(format!("path={},access=rw", display(directory)?));
        }
        Ok(rules)
    }

    pub fn with_virtiofs(
        mut self,
        virtiofs: Vec<VirtioFsConfig>,
    ) -> Result<Self, CloudHypervisorConfigError> {
        self.virtiofs = virtiofs;
        self.validate()?;
        Ok(self)
    }

    pub fn with_docker_disk(
        mut self,
        docker_disk: Option<PathBuf>,
    ) -> Result<Self, CloudHypervisorConfigError> {
        self.docker_disk = docker_disk;
        self.validate()?;
        Ok(self)
    }

    pub fn with_cw_runtime_disk(
        mut self,
        disk: Option<PathBuf>,
    ) -> Result<Self, CloudHypervisorConfigError> {
        self.cw_runtime_disk = disk;
        self.validate()?;
        Ok(self)
    }

    pub fn with_hosted_egress(mut self, hosted_egress: Option<HostedEgressMode>) -> Self {
        self.hosted_egress = hosted_egress;
        self
    }

    /// Whether guest RAM is backed by a `MAP_SHARED` anonymous `memfd`
    /// (`--memory ...,shared=on`). Only direct virtio-fs shares require shared
    /// memory; hosted VMs without virtio-fs use `shared=off` (`MAP_PRIVATE`)
    /// so snapshots stay sparse via our Cloud Hypervisor pagemap patch and
    /// `memory_restore_mode=copyonwrite` maps `memory-ranges` lazily without
    /// copying guest RAM (#8109).
    pub fn uses_shared_memory(&self) -> bool {
        !self.virtiofs.is_empty()
    }

    /// Whether this VM attaches the fixed `virtio-balloon` free-page reporting
    /// device (`--balloon size=0,deflate_on_oom=on,free_page_reporting=on`).
    /// Enabled for non-confidential standard VMs (both hosted and local,
    /// #8073, #8403); confidential SEV-SNP and single-purpose build/pull VMs
    /// never attach a balloon device.
    pub fn uses_free_page_reporting(&self) -> bool {
        true
    }

    pub fn with_hosted_workspace_init(
        mut self,
        hosted_workspace_init: Option<HostedWorkspaceInit>,
    ) -> Self {
        self.hosted_workspace_init = hosted_workspace_init;
        self
    }

    pub fn with_verbose_kernel_boot(mut self, verbose: bool) -> Self {
        self.verbose_kernel_boot = verbose;
        self
    }

    /// Enable or disable nested KVM virtualization (`--cpus ...,nested=on`) for
    /// opt-in local Linux VMs. Defaults to `false`.
    pub fn with_nested_kvm(mut self, enabled: bool) -> Self {
        self.nested_kvm = enabled;
        self
    }

    /// Configure Cloud Hypervisor CPU and `virtio-mem` hotplug ceilings so
    /// `PUT /api/v1/vm.resize` can grow CPU and RAM live in place (#8550).
    pub fn with_live_resize_headroom(
        mut self,
        max_vcpus: Option<u8>,
        memory_hotplug_mib: Option<u32>,
    ) -> Result<Self, CloudHypervisorConfigError> {
        self.max_vcpus = max_vcpus;
        self.memory_hotplug_mib = memory_hotplug_mib;
        self.validate()?;
        Ok(self)
    }

    /// Compute the default `metal-v2` live-resize hotplug headroom
    /// (`max_vcpus = 32`, `hotplug_size` up to 32 GiB aligned to 128 MiB).
    pub fn default_live_resize_headroom(vcpus: u8, memory_mib: u32) -> (Option<u8>, Option<u32>) {
        const MAX_VCPUS: u8 = 32;
        const MAX_MEMORY_MIB: u32 = 32_768;
        const ALIGN_MIB: u32 = 128;

        let max_vcpus = Some(vcpus.max(MAX_VCPUS));
        let memory_hotplug_mib = if memory_mib < MAX_MEMORY_MIB {
            let headroom = (MAX_MEMORY_MIB - memory_mib).div_ceil(ALIGN_MIB) * ALIGN_MIB;
            (headroom > 0).then_some(headroom)
        } else {
            None
        };
        (max_vcpus, memory_hotplug_mib)
    }

    pub fn with_image_disk(
        mut self,
        disk: Option<PathBuf>,
    ) -> Result<Self, CloudHypervisorConfigError> {
        self.image_disk = disk;
        self.validate()?;
        Ok(self)
    }

    pub fn with_erofs_layer_disks(
        mut self,
        disks: Vec<PathBuf>,
    ) -> Result<Self, CloudHypervisorConfigError> {
        self.erofs_layer_disks = disks;
        self.validate()?;
        Ok(self)
    }

    pub fn validate(&self) -> Result<(), CloudHypervisorConfigError> {
        if self.vsock_cid < 3 || self.vsock_cid == u32::MAX {
            return Err(CloudHypervisorConfigError::InvalidVsockCid);
        }
        if self.vcpus == 0 || self.vcpus > 32 {
            return Err(CloudHypervisorConfigError::InvalidCpuCount);
        }
        if let Some(max_vcpus) = self.max_vcpus
            && (max_vcpus < self.vcpus || max_vcpus > 32)
        {
            return Err(CloudHypervisorConfigError::InvalidCpuCount);
        }
        if !(128..=65_536).contains(&self.memory_mib) {
            return Err(CloudHypervisorConfigError::InvalidMemorySize);
        }
        if let Some(hotplug_mib) = self.memory_hotplug_mib
            && (hotplug_mib == 0
                || !hotplug_mib.is_multiple_of(128)
                || self.memory_mib.saturating_add(hotplug_mib) > 65_536)
        {
            return Err(CloudHypervisorConfigError::InvalidMemorySize);
        }
        if let Some(limiter) = &self.disk_rate_limiter {
            limiter.validate()?;
        }
        if self.virtiofs.len() > MAX_DIRECT_SHARES {
            return Err(CloudHypervisorConfigError::InvalidVirtioFsCount);
        }
        if self.erofs_layer_disks.len()
            > codewire_vmm_guest_probe::erofs_layer::MAX_EROFS_LAYER_DISKS
        {
            return Err(CloudHypervisorConfigError::InvalidDiskLayout);
        }
        if let Some(volumes_dir) = &self.hotplug_volumes_dir {
            let normal_components = volumes_dir
                .components()
                .filter(|c| matches!(c, Component::Normal(_)))
                .count();
            if normal_components < 2
                || self.checkpoint_dir.as_deref() == Some(volumes_dir.as_path())
            {
                return Err(CloudHypervisorConfigError::InvalidFlagValue {
                    flag: "--landlock-rules",
                });
            }
        }
        for path in self.paths() {
            if !is_normal_absolute_path(path) {
                return Err(CloudHypervisorConfigError::NonAbsolutePath(path.to_owned()));
            }
            validate_parameter_path(path).map_err(CloudHypervisorConfigError::UnsafePath)?;
        }
        match &self.hosted_disk_layout {
            HostedDiskLayout::Legacy => {
                if self.root_disk.is_none() || self.state_disk_is_block {
                    return Err(CloudHypervisorConfigError::InvalidDiskLayout);
                }
            }
            HostedDiskLayout::Unified { root_generation } => {
                if self.root_disk.is_some()
                    || self.docker_disk.is_some()
                    || HostedDiskLayout::unified(root_generation.clone()).is_err()
                {
                    return Err(CloudHypervisorConfigError::InvalidDiskLayout);
                }
            }
        }
        let mut disks = vec![&self.state_disk, &self.seed_disk];
        if let Some(root) = &self.root_disk {
            disks.push(root);
        }
        if let Some(docker) = &self.docker_disk {
            disks.push(docker);
        }
        if let Some(setup) = &self.setup_disk {
            disks.push(setup);
        }
        if let Some(runtime) = &self.cw_runtime_disk {
            disks.push(runtime);
        }
        if let Some(image) = &self.image_disk {
            disks.push(image);
        }
        for layer in &self.erofs_layer_disks {
            disks.push(layer);
        }
        disks.sort();
        if disks.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(CloudHypervisorConfigError::AliasedDiskPaths);
        }
        let shares: Vec<&Path> = self
            .virtiofs
            .iter()
            .map(|share| share.socket.as_path())
            .collect();
        validate_sockets(&self.api_socket, &self.vsock_socket, &shares)?;
        for (index, share) in self.virtiofs.iter().enumerate() {
            if share.tag != format!("cw-direct-{index:02}") {
                return Err(CloudHypervisorConfigError::InvalidVirtioFsTag);
            }
        }
        Ok(())
    }

    pub fn command(&self) -> Result<CommandSpec, CloudHypervisorConfigError> {
        self.validate()?;
        let mut arguments = Vec::<OsString>::new();
        push_option(
            &mut arguments,
            "--api-socket",
            format!("path={}", display(&self.api_socket)?),
        );
        push_option(&mut arguments, "--kernel", display(&self.kernel)?);
        push_option(&mut arguments, "--initramfs", display(&self.initramfs)?);
        let mut cmdline = guest_kernel_cmdline(self.verbose_kernel_boot).to_owned();
        if let Some(mode) = self.hosted_egress {
            cmdline.push(' ');
            cmdline.push_str(mode.parameter());
        }
        if let Some(init) = self.hosted_workspace_init {
            cmdline.push(' ');
            cmdline.push_str(init.parameter());
        }
        if let Some(layout) = self.hosted_disk_layout.parameter() {
            if self.hosted_egress.is_none() {
                return Err(CloudHypervisorConfigError::InvalidDiskLayout);
            }
            cmdline.push(' ');
            cmdline.push_str(&layout);
        }
        if self.nested_kvm {
            cmdline.push(' ');
            cmdline.push_str(codewire_vmm_guest_probe::hosted_control::NESTED_KVM_PARAMETER);
        }
        push_option(&mut arguments, "--cmdline", cmdline);
        let max_vcpus = self.max_vcpus.unwrap_or(self.vcpus);
        let cpus_arg = if self.nested_kvm {
            format!("boot={},max={max_vcpus},nested=on", self.vcpus)
        } else {
            format!("boot={},max={max_vcpus}", self.vcpus)
        };
        push_option(&mut arguments, "--cpus", cpus_arg);
        let shared = if self.uses_shared_memory() {
            "on"
        } else {
            "off"
        };
        let memory_arg = match self.memory_hotplug_mib {
            Some(hotplug_mib) => format!(
                "size={}M,hotplug_method=virtio-mem,hotplug_size={}M,shared={shared},mergeable=off",
                self.memory_mib, hotplug_mib
            ),
            None => format!("size={}M,shared={shared},mergeable=off", self.memory_mib),
        };
        push_option(&mut arguments, "--memory", memory_arg);
        if self.uses_free_page_reporting() {
            push_option(&mut arguments, "--balloon", STANDARD_BALLOON_VALUE);
        }
        // Keep `sparse=on` for both regular files and raw Block PVCs so Cloud
        // Hypervisor advertises `VIRTIO_BLK_F_DISCARD` and forwards guest
        // `FITRIM` as `fallocate(FALLOC_FL_PUNCH_HOLE)` / `BLKDISCARD` to
        // reclaim underlying LVM thin-pool extents.
        // Cloud Hypervisor v55 enables Linux `io_uring` by default (its
        // internal `_disable_io_uring` test knob defaults to `false`, and
        // `disable_io_uring` is rejected as an unknown `--disk` option).
        let state_direct = if self.state_disk_is_block || self.state_disk_direct {
            "on"
        } else {
            "off"
        };
        let disk_queues = virtio_blk_num_queues(self.vcpus);
        // Multi-tenant hosted VMs rate-limit guest-writable disks so one
        // noisy sandbox cannot saturate shared NVMe/dm-thin I/O (#7979).
        // Local single-user VMs omit the throttle.
        let disk_rate_limit = if self.hosted_egress.is_some() {
            match self.disk_rate_limiter {
                Some(limiter) => format!(",{}", limiter.to_ch_args()),
                None => format!(",{DEFAULT_DISK_RATE_LIMITER_ARGS}"),
            }
        } else {
            String::new()
        };
        push_option(
            &mut arguments,
            "--disk",
            format!(
                "path={},readonly=off,direct={state_direct},num_queues={disk_queues},id=cw-state,serial={},image_type=raw,backing_files=off,sparse=on,lock_granularity=full{disk_rate_limit}",
                display(&self.state_disk)?,
                STATE_DISK_SERIAL,
            ),
        );
        if let Some(docker_disk) = &self.docker_disk {
            push_option(
                &mut arguments,
                "--disk",
                format!(
                    "path={},readonly=off,direct=off,num_queues={disk_queues},id=cw-docker,serial={},image_type=raw,backing_files=off,sparse=on,lock_granularity=full{disk_rate_limit}",
                    display(docker_disk)?,
                    DOCKER_DISK_SERIAL,
                ),
            );
        }
        if let Some(root_disk) = &self.root_disk {
            push_option(
                &mut arguments,
                "--disk",
                format!(
                    "path={},readonly=off,direct=off,num_queues={disk_queues},id=cw-root,serial={},image_type=raw,backing_files=off,sparse=on,lock_granularity=full{disk_rate_limit}",
                    display(root_disk)?,
                    ROOT_DISK_SERIAL,
                ),
            );
        }
        push_option(
            &mut arguments,
            "--disk",
            format!(
                "path={},readonly=on,direct=off,id=cw-seed,serial={},image_type=raw,backing_files=off,sparse=off,lock_granularity=full",
                display(&self.seed_disk)?,
                SEED_DISK_SERIAL,
            ),
        );
        self.push_optional_read_only_disks(&mut arguments)?;
        for (index, volume) in self.extra_volumes.iter().enumerate() {
            let readonly = if volume.read_only { "on" } else { "off" };
            let direct = if volume.direct { "on" } else { "off" };
            let vol_rate_limit = if volume.read_only {
                String::new()
            } else {
                format!(",{}", DEFAULT_VOLUME_DISK_RATE_LIMITER.to_ch_args())
            };
            push_option(
                &mut arguments,
                "--disk",
                format!(
                    "path={},readonly={readonly},direct={direct},num_queues={disk_queues},id=cw-vol-{index},serial={},image_type=raw,backing_files=off,sparse=on,lock_granularity=full{vol_rate_limit}",
                    display(&volume.path)?,
                    volume.serial,
                ),
            );
        }
        for (index, share) in self.virtiofs.iter().enumerate() {
            push_option(
                &mut arguments,
                "--fs",
                format!(
                    "tag={},socket={},num_queues=1,queue_size=1024,id=cw-fs-{index:02}",
                    share.tag,
                    display(&share.socket)?,
                ),
            );
        }
        push_option(
            &mut arguments,
            "--vsock",
            format!(
                "cid={},socket={},id=cw-vsock",
                self.vsock_cid,
                display(&self.vsock_socket)?
            ),
        );
        // Guest serial bytes are hostile and potentially unbounded. Until a
        // separately bounded collector exists, discard them inside Cloud
        // Hypervisor instead of granting the guest a host-filesystem sink.
        // Cloud Hypervisor's log and event monitor are omitted for the same
        // reason; its inherited stderr is null and the private diagnostic
        // placeholders remain empty for a future bounded collector.
        push_option(&mut arguments, "--serial", "null");
        push_option(&mut arguments, "--console", "off");
        push_option(&mut arguments, "--rng", "src=/dev/urandom");
        push_option(&mut arguments, "--seccomp", "true");
        // Native v54 Landlock derives its allowlist from the already parsed VM
        // configuration. This command admits only the durable/seed disks, an
        // optional one-boot read-only setup disk, and exact
        // private virtio-fs sockets. The kernel/initramfs, bounded diagnostics,
        // API, dedicated vsock parent, and virtio-fs sockets need no explicit
        // `--landlock-rules` broadening is permitted. This is defense in depth;
        // same-UID host processes and the host kernel remain trusted.
        arguments.push(OsString::from("--landlock"));
        // The one broadening: the VMM may write VM checkpoints into its own
        // private checkpoint directory (#3046 R4). Everything it writes there
        // is input to the supervisor, never trusted.
        let landlock_rules = self.landlock_rules()?;
        for rule in &landlock_rules {
            push_option(&mut arguments, "--landlock-rules", rule);
        }

        let command = CommandSpec {
            program: self.executable.clone(),
            arguments,
            expected_disk_count: 2
                + usize::from(self.root_disk.is_some())
                + usize::from(self.docker_disk.is_some())
                + usize::from(self.setup_disk.is_some())
                + usize::from(self.cw_runtime_disk.is_some())
                + usize::from(self.image_disk.is_some())
                + self.erofs_layer_disks.len()
                + self.extra_volumes.len(),
            expected_fs_count: self.virtiofs.len(),
            expected_balloon: self.uses_free_page_reporting(),
            expected_nested_kvm: self.nested_kvm,
            landlock_rules,
            mode: CommandSpecMode::Standard,
        };
        command.validate_allowlist()?;
        Ok(command)
    }

    /// The optional read-only disks, in the order a VM checkpoint records
    /// them: the one-boot setup pack, the cw runtime, then the image disk.
    fn push_optional_read_only_disks(
        &self,
        arguments: &mut Vec<OsString>,
    ) -> Result<(), CloudHypervisorConfigError> {
        for (disk, id, serial) in [
            (&self.setup_disk, "cw-setup", SETUP_DISK_SERIAL),
            (&self.cw_runtime_disk, "cw-runtime", CW_RUNTIME_DISK_SERIAL),
            (&self.image_disk, "cw-image", IMAGE_DISK_SERIAL),
        ] {
            if let Some(disk) = disk {
                push_option(
                    arguments,
                    "--disk",
                    format!(
                        "path={},readonly=on,direct=off,id={id},serial={serial},image_type=raw,backing_files=off,sparse=off,lock_granularity=full",
                        display(disk)?,
                    ),
                );
            }
        }
        for (index, layer_disk) in self.erofs_layer_disks.iter().enumerate() {
            let id = codewire_vmm_guest_probe::erofs_layer::erofs_layer_disk_id(index)
                .ok_or(CloudHypervisorConfigError::InvalidDiskLayout)?;
            let serial = codewire_vmm_guest_probe::erofs_layer::erofs_layer_disk_serial(index)
                .ok_or(CloudHypervisorConfigError::InvalidDiskLayout)?;
            push_option(
                arguments,
                "--disk",
                format!(
                    "path={},readonly=on,direct=off,id={id},serial={serial},image_type=raw,backing_files=off,sparse=off,lock_granularity=full",
                    display(layer_disk)?,
                ),
            );
        }
        Ok(())
    }

    fn paths(&self) -> Vec<&Path> {
        let mut paths: Vec<&Path> = vec![
            self.executable.as_path(),
            self.kernel.as_path(),
            self.initramfs.as_path(),
            self.state_disk.as_path(),
            self.seed_disk.as_path(),
            self.api_socket.as_path(),
            self.event_monitor.as_path(),
            self.vsock_socket.as_path(),
            self.serial_log.as_path(),
            self.vmm_log.as_path(),
        ];
        if let Some(root) = &self.root_disk {
            paths.push(root.as_path());
        }
        if let Some(docker) = &self.docker_disk {
            paths.push(docker.as_path());
        }
        if let Some(setup) = &self.setup_disk {
            paths.push(setup.as_path());
        }
        if let Some(runtime) = &self.cw_runtime_disk {
            paths.push(runtime.as_path());
        }
        if let Some(image) = &self.image_disk {
            paths.push(image.as_path());
        }
        paths.extend(self.erofs_layer_disks.iter().map(PathBuf::as_path));
        paths.extend(self.extra_volumes.iter().map(|vol| vol.path.as_path()));
        paths.extend(self.virtiofs.iter().map(|share| share.socket.as_path()));
        if let Some(directory) = &self.checkpoint_dir {
            paths.push(directory.as_path());
        }
        if let Some(directory) = &self.hotplug_volumes_dir {
            paths.push(directory.as_path());
        }
        paths
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CommandSpecMode {
    Standard,
    Restore,
    ReceiveMigration,
    ConfidentialSevSnp,
}

#[derive(Clone, PartialEq, Eq)]
pub struct CommandSpec {
    program: PathBuf,
    arguments: Vec<OsString>,
    expected_disk_count: usize,
    expected_fs_count: usize,
    expected_balloon: bool,
    expected_nested_kvm: bool,
    landlock_rules: Vec<String>,
    mode: CommandSpecMode,
}

impl fmt::Debug for CommandSpec {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CommandSpec")
            .field("program", &self.program)
            .field("arguments", &self.arguments)
            .finish()
    }
}

impl CommandSpec {
    pub fn program(&self) -> &Path {
        &self.program
    }

    pub fn arguments(&self) -> &[OsString] {
        &self.arguments
    }

    /// `cloud-hypervisor --restore` of a VM checkpoint (#3046 R4): the
    /// device set comes from its admitted configuration, never from flags.
    pub(crate) fn restore(program: PathBuf, arguments: Vec<OsString>) -> Self {
        Self {
            program,
            arguments,
            expected_disk_count: 0,
            expected_fs_count: 0,
            expected_balloon: false,
            expected_nested_kvm: false,
            landlock_rules: Vec::new(),
            mode: CommandSpecMode::Restore,
        }
    }

    /// Bare `cloud-hypervisor --api-socket path=API --seccomp true --landlock`
    /// launcher for a live-migration or in-place VMM-upgrade receiver
    /// (`PUT /api/v1/vm.receive-migration`, #8023, #8109): the incoming VM
    /// state arrives over a local Unix socket under the Landlock-admitted
    /// `checkpoints/` directory, and Cloud Hypervisor applies Landlock using
    /// the incoming VM configuration's admitted paths.
    pub fn receive_migration(
        program: PathBuf,
        api_socket: &Path,
    ) -> Result<Self, CloudHypervisorConfigError> {
        if !is_normal_absolute_path(api_socket) {
            return Err(CloudHypervisorConfigError::NonAbsolutePath(
                api_socket.to_owned(),
            ));
        }
        validate_parameter_path(api_socket).map_err(CloudHypervisorConfigError::UnsafePath)?;
        if api_socket.as_os_str().as_bytes().len() >= LINUX_SUN_PATH_BYTES {
            return Err(CloudHypervisorConfigError::SocketPathTooLong(
                api_socket.to_owned(),
            ));
        }
        let api = display(api_socket)?;
        let command = Self {
            program,
            arguments: vec![
                OsString::from("--api-socket"),
                OsString::from(format!("path={api}")),
                OsString::from("--seccomp"),
                OsString::from("true"),
                OsString::from("--landlock"),
            ],
            expected_disk_count: 0,
            expected_fs_count: 0,
            expected_balloon: false,
            expected_nested_kvm: false,
            landlock_rules: Vec::new(),
            mode: CommandSpecMode::ReceiveMigration,
        };
        command.validate_allowlist()?;
        Ok(command)
    }

    #[cfg(test)]
    pub(crate) fn for_test(program: PathBuf) -> Self {
        Self {
            program,
            arguments: Vec::new(),
            expected_disk_count: 3,
            expected_fs_count: 0,
            expected_balloon: false,
            expected_nested_kvm: false,
            landlock_rules: Vec::new(),
            mode: CommandSpecMode::Standard,
        }
    }

    #[cfg(test)]
    pub(crate) fn for_test_with_arguments(program: PathBuf, arguments: Vec<OsString>) -> Self {
        Self {
            program,
            arguments,
            expected_disk_count: 3,
            expected_fs_count: 0,
            expected_balloon: false,
            expected_nested_kvm: false,
            landlock_rules: Vec::new(),
            mode: CommandSpecMode::Standard,
        }
    }

    pub fn validate_allowlist(&self) -> Result<(), CloudHypervisorConfigError> {
        match self.mode {
            CommandSpecMode::ConfidentialSevSnp => {
                sev_snp::validate_allowlist(self)?;
                cli_contract::validate_os_args(&self.arguments)?;
                return Ok(());
            }
            CommandSpecMode::Restore => {
                self.validate_restore_allowlist()?;
                cli_contract::validate_os_args(&self.arguments)?;
                return Ok(());
            }
            CommandSpecMode::ReceiveMigration => {
                self.validate_receive_migration_allowlist()?;
                cli_contract::validate_os_args(&self.arguments)?;
                return Ok(());
            }
            CommandSpecMode::Standard => {}
        }
        let mut counts = std::collections::BTreeMap::<&str, usize>::new();
        let mut index = 0;
        while index < self.arguments.len() {
            let flag = self.arguments[index]
                .to_str()
                .ok_or(CloudHypervisorConfigError::InvalidArgumentStructure)?;
            let Some((allowed, _)) = ALLOWED_FLAG_COUNTS
                .iter()
                .find(|(allowed, _)| *allowed == flag)
            else {
                if FORBIDDEN_FLAGS.contains(&flag) {
                    return Err(CloudHypervisorConfigError::ForbiddenDevice(flag.to_owned()));
                }
                return Err(CloudHypervisorConfigError::UnexpectedFlag(flag.to_owned()));
            };
            *counts.entry(*allowed).or_default() += 1;
            index += 1;
            if flag != "--landlock" {
                let value = self
                    .arguments
                    .get(index)
                    .and_then(|argument| argument.to_str())
                    .filter(|value| !value.starts_with("--"))
                    .ok_or(CloudHypervisorConfigError::InvalidArgumentStructure)?;
                if value.is_empty() {
                    return Err(CloudHypervisorConfigError::InvalidArgumentStructure);
                }
                if flag == "--cmdline" {
                    let has_nested =
                        codewire_vmm_guest_probe::hosted_control::nested_kvm_from_command_line(
                            value,
                        );
                    let raw_has_nested = value.split_whitespace().any(|token| {
                        token == codewire_vmm_guest_probe::hosted_control::NESTED_KVM_PARAMETER
                    });
                    if has_nested != self.expected_nested_kvm
                        || raw_has_nested != self.expected_nested_kvm
                    {
                        return Err(CloudHypervisorConfigError::InvalidFlagValue {
                            flag: "--cmdline",
                        });
                    }
                }
                if flag == "--cpus" {
                    let has_nested = value.split(',').any(|token| token == "nested=on");
                    if has_nested != self.expected_nested_kvm {
                        return Err(CloudHypervisorConfigError::InvalidFlagValue {
                            flag: "--cpus",
                        });
                    }
                }
                if flag == "--memory"
                    && (!value.contains("mergeable=off") || value.contains("mergeable=on"))
                {
                    return Err(CloudHypervisorConfigError::InvalidFlagValue { flag: "--memory" });
                }
                if flag == "--balloon"
                    && (!self.expected_balloon || value != STANDARD_BALLOON_VALUE)
                {
                    return Err(CloudHypervisorConfigError::ForbiddenDevice(flag.to_owned()));
                }
                if flag == "--seccomp" && value != "true" {
                    return Err(CloudHypervisorConfigError::InvalidSeccompValue);
                }
                if flag == "--landlock-rules" {
                    let rule_idx = counts.get("--landlock-rules").copied().unwrap_or(0) - 1;
                    if self.landlock_rules.get(rule_idx).map(String::as_str) != Some(value) {
                        return Err(CloudHypervisorConfigError::ForbiddenDevice(flag.to_owned()));
                    }
                }
                index += 1;
            }
        }
        for (required, expected_count) in ALLOWED_FLAG_COUNTS {
            let expected_count = match *required {
                "--balloon" => usize::from(self.expected_balloon),
                "--disk" => self.expected_disk_count,
                "--fs" => self.expected_fs_count,
                "--landlock-rules" => self.landlock_rules.len(),
                _ => *expected_count,
            };
            let actual_count = counts.get(required).copied().unwrap_or_default();
            if actual_count != expected_count {
                return Err(CloudHypervisorConfigError::FlagCount {
                    flag: required,
                    expected: expected_count,
                    actual: actual_count,
                });
            }
        }
        cli_contract::validate_os_args(&self.arguments)?;
        Ok(())
    }

    fn validate_restore_allowlist(&self) -> Result<(), CloudHypervisorConfigError> {
        const ALLOWED_RESTORE_FLAGS: &[&str] = &["--api-socket", "--restore", "--seccomp"];
        let mut counts = std::collections::BTreeMap::<&str, usize>::new();
        let mut index = 0;
        while index < self.arguments.len() {
            let flag = self.arguments[index]
                .to_str()
                .ok_or(CloudHypervisorConfigError::InvalidArgumentStructure)?;
            let Some(allowed) = ALLOWED_RESTORE_FLAGS
                .iter()
                .copied()
                .find(|allowed| *allowed == flag)
            else {
                if FORBIDDEN_FLAGS.contains(&flag) {
                    return Err(CloudHypervisorConfigError::ForbiddenDevice(flag.to_owned()));
                }
                return Err(CloudHypervisorConfigError::UnexpectedFlag(flag.to_owned()));
            };
            *counts.entry(allowed).or_default() += 1;
            index += 1;
            let value = self
                .arguments
                .get(index)
                .and_then(|argument| argument.to_str())
                .filter(|value| !value.starts_with("--"))
                .ok_or(CloudHypervisorConfigError::InvalidArgumentStructure)?;
            if value.is_empty() {
                return Err(CloudHypervisorConfigError::InvalidArgumentStructure);
            }
            if flag == "--seccomp" && value != "true" {
                return Err(CloudHypervisorConfigError::InvalidSeccompValue);
            }
            if flag == "--restore"
                && (!value.contains("source_url=file://") || !value.contains("prefault=off"))
            {
                return Err(CloudHypervisorConfigError::InvalidFlagValue { flag: "--restore" });
            }
            index += 1;
        }
        for required in ALLOWED_RESTORE_FLAGS {
            let actual_count = counts.get(required).copied().unwrap_or_default();
            if actual_count != 1 {
                return Err(CloudHypervisorConfigError::FlagCount {
                    flag: required,
                    expected: 1,
                    actual: actual_count,
                });
            }
        }
        Ok(())
    }

    fn validate_receive_migration_allowlist(&self) -> Result<(), CloudHypervisorConfigError> {
        const ALLOWED_RECEIVE_FLAGS: &[&str] = &["--api-socket", "--seccomp", "--landlock"];
        let mut counts = std::collections::BTreeMap::<&str, usize>::new();
        let mut index = 0;
        while index < self.arguments.len() {
            let flag = self.arguments[index]
                .to_str()
                .ok_or(CloudHypervisorConfigError::InvalidArgumentStructure)?;
            let Some(allowed) = ALLOWED_RECEIVE_FLAGS
                .iter()
                .copied()
                .find(|allowed| *allowed == flag)
            else {
                if FORBIDDEN_FLAGS.contains(&flag) {
                    return Err(CloudHypervisorConfigError::ForbiddenDevice(flag.to_owned()));
                }
                return Err(CloudHypervisorConfigError::UnexpectedFlag(flag.to_owned()));
            };
            *counts.entry(allowed).or_default() += 1;
            index += 1;
            if flag != "--landlock" {
                let value = self
                    .arguments
                    .get(index)
                    .and_then(|argument| argument.to_str())
                    .filter(|value| !value.starts_with("--"))
                    .ok_or(CloudHypervisorConfigError::InvalidArgumentStructure)?;
                if value.is_empty() {
                    return Err(CloudHypervisorConfigError::InvalidArgumentStructure);
                }
                if flag == "--seccomp" && value != "true" {
                    return Err(CloudHypervisorConfigError::InvalidSeccompValue);
                }
                if flag == "--api-socket" && !value.starts_with("path=") {
                    return Err(CloudHypervisorConfigError::InvalidFlagValue {
                        flag: "--api-socket",
                    });
                }
                index += 1;
            }
        }
        for required in ALLOWED_RECEIVE_FLAGS {
            let actual_count = counts.get(required).copied().unwrap_or_default();
            if actual_count != 1 {
                return Err(CloudHypervisorConfigError::FlagCount {
                    flag: required,
                    expected: 1,
                    actual: actual_count,
                });
            }
        }
        Ok(())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum CloudHypervisorConfigError {
    #[error("invalid guest vsock CID")]
    InvalidVsockCid,
    #[error("invalid guest CPU count")]
    InvalidCpuCount,
    #[error("invalid guest memory size")]
    InvalidMemorySize,
    #[error("invalid virtio-fs tag")]
    InvalidVirtioFsTag,
    #[error("invalid virtio-fs device count")]
    InvalidVirtioFsCount,
    #[error("Cloud Hypervisor path must be absolute: {0}")]
    NonAbsolutePath(PathBuf),
    #[error(transparent)]
    UnsafePath(ArtifactError),
    #[error("Cloud Hypervisor API and hybrid-vsock sockets must be distinct")]
    AliasedSocketPaths,
    #[error("Cloud Hypervisor disk paths must be distinct")]
    AliasedDiskPaths,
    #[error("Cloud Hypervisor Unix socket path is too long: {0}")]
    SocketPathTooLong(PathBuf),
    #[error("Cloud Hypervisor configuration contains forbidden device flag {0}")]
    ForbiddenDevice(String),
    #[error("Cloud Hypervisor configuration contains an unallowlisted flag {0}")]
    UnexpectedFlag(String),
    #[error("Cloud Hypervisor argument vector has an invalid flag/value structure")]
    InvalidArgumentStructure,
    #[error("Cloud Hypervisor seccomp mode must be exactly true")]
    InvalidSeccompValue,
    #[error(
        "Cloud Hypervisor flag {flag} occurred {actual} times; the v54 profile requires {expected}"
    )]
    FlagCount {
        flag: &'static str,
        expected: usize,
        actual: usize,
    },
    #[error("Cloud Hypervisor path is not valid UTF-8: {0}")]
    NonUtf8Path(PathBuf),
    #[error("Cloud Hypervisor disk layout configuration is invalid")]
    InvalidDiskLayout,
    #[error("invalid SEV-SNP host_data digest: expected 64 lowercase hexadecimal characters")]
    InvalidHostData,
    #[error("invalid Cloud Hypervisor value for {flag}")]
    InvalidFlagValue { flag: &'static str },
    #[error(transparent)]
    InvalidCliContract(#[from] cli_contract::CliContractError),
}

/// The API and hybrid-vsock sockets are distinct, in distinct directories
/// neither inside the other's, and every socket fits a Unix socket path.
fn validate_sockets(
    api_socket: &Path,
    vsock_socket: &Path,
    others: &[&Path],
) -> Result<(), CloudHypervisorConfigError> {
    if api_socket == vsock_socket
        || api_socket.parent().is_none()
        || vsock_socket.parent().is_none()
        || api_socket.parent() == vsock_socket.parent()
        || api_socket.file_name() == vsock_socket.file_name()
        || api_socket
            .parent()
            .is_some_and(|parent| vsock_socket.starts_with(parent))
        || vsock_socket
            .parent()
            .is_some_and(|parent| api_socket.starts_with(parent))
    {
        return Err(CloudHypervisorConfigError::AliasedSocketPaths);
    }
    let mut sockets = vec![api_socket, vsock_socket];
    sockets.extend_from_slice(others);
    sockets.sort();
    if sockets.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(CloudHypervisorConfigError::AliasedSocketPaths);
    }
    for socket in sockets {
        if socket.as_os_str().as_bytes().len() >= LINUX_SUN_PATH_BYTES {
            return Err(CloudHypervisorConfigError::SocketPathTooLong(
                socket.to_owned(),
            ));
        }
    }
    Ok(())
}

fn display(path: &Path) -> Result<&str, CloudHypervisorConfigError> {
    path.to_str()
        .ok_or_else(|| CloudHypervisorConfigError::NonUtf8Path(path.to_owned()))
}

fn is_normal_absolute_path(path: &Path) -> bool {
    let mut components = path.components();
    matches!(components.next(), Some(Component::RootDir))
        && components.clone().next().is_some()
        && components.all(|component| matches!(component, Component::Normal(_)))
}

fn push_option(arguments: &mut Vec<OsString>, flag: &'static str, value: impl Into<OsString>) {
    arguments.push(OsString::from(flag));
    arguments.push(value.into());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::artifact::{AdmittedArtifact, AdmittedArtifacts};

    fn artifact(path: &str) -> AdmittedArtifact {
        AdmittedArtifact::for_test(path)
    }

    fn config() -> CloudHypervisorConfig {
        let artifacts = AdmittedArtifacts {
            cloud_hypervisor: artifact("/artifacts/cloud-hypervisor"),
            virtiofsd: None,
            wirevm: None,
            kernel: artifact("/artifacts/kernel"),
            initramfs: artifact("/artifacts/initramfs"),
            igvm: None,
        };
        CloudHypervisorConfig::new(
            &artifacts,
            "/state/disks/state.raw".into(),
            "/state/generations/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/root.raw".into(),
            "/state/seed/seed.raw".into(),
            "/state/api/api.sock".into(),
            "/state/diagnostics/events.json".into(),
            "/state/vsock/hybrid.sock".into(),
            "/state/diagnostics/serial.log".into(),
            "/state/diagnostics/vmm.log".into(),
            7,
            DEFAULT_VCPUS,
            DEFAULT_MEMORY_MIB,
        )
        .unwrap()
    }

    #[test]
    fn v54_command_is_explicit_and_has_no_network_or_passthrough_devices() {
        let mut config = config();
        config.vcpus = 2;
        config.memory_mib = 16_384;
        let command = config.command().unwrap();
        command.validate_allowlist().unwrap();
        let args = command
            .arguments()
            .iter()
            .map(|argument| argument.to_str().unwrap())
            .collect::<Vec<_>>();
        for flag in FORBIDDEN_FLAGS {
            assert!(!args.contains(flag), "forbidden flag {flag}");
        }
        assert_eq!(args.iter().filter(|value| **value == "--disk").count(), 3);
        assert!(args.windows(2).any(|pair| pair == ["--seccomp", "true"]));
        assert!(args.windows(2).any(|pair| pair == ["--serial", "null"]));
        assert!(!args.contains(&"--log-file"));
        assert!(!args.contains(&"--event-monitor"));
        assert!(args.contains(&"--landlock"));
        assert!(args.contains(&"boot=2,max=2"));
        assert!(args.contains(&"size=16384M,shared=off,mergeable=off"));
        assert!(args.iter().any(|argument| {
            argument.contains("serial=CWSTATE1") && argument.contains("lock_granularity=full")
        }));
        assert!(args.iter().any(|argument| {
            argument.contains("serial=CWROOT1")
                && argument.contains("readonly=off")
                && argument.contains("lock_granularity=full")
        }));
        assert!(args.iter().any(|argument| {
            argument.contains("serial=CWSEED1")
                && argument.contains("readonly=on")
                && argument.contains("lock_granularity=full")
        }));
    }

    #[test]
    fn the_checkpoint_directory_is_the_one_landlock_rule() {
        let command = config().command().unwrap();
        assert!(
            !command
                .arguments()
                .iter()
                .any(|argument| argument == "--landlock-rules")
        );
        let with_rule = config()
            .with_checkpoint_dir(Some("/state/checkpoints".into()))
            .unwrap();
        let command = with_rule.command().unwrap();
        let args = command
            .arguments()
            .iter()
            .map(|argument| argument.to_str().unwrap())
            .collect::<Vec<_>>();
        assert!(
            args.windows(2)
                .any(|pair| pair == ["--landlock-rules", "path=/state/checkpoints,access=rw"])
        );
        assert_eq!(
            args.iter()
                .filter(|argument| **argument == "--landlock-rules")
                .count(),
            1
        );
        // Another rule, or a second one, is refused.
        let mut arguments = command.arguments().to_vec();
        let index = arguments
            .iter()
            .position(|argument| argument == "path=/state/checkpoints,access=rw")
            .unwrap();
        arguments[index] = "path=/,access=rw".into();
        let mut tampered = command.clone();
        tampered.arguments = arguments;
        assert!(tampered.validate_allowlist().is_err());
        let mut doubled = command.clone();
        doubled.arguments.extend([
            OsString::from("--landlock-rules"),
            OsString::from("path=/state/checkpoints,access=rw"),
        ]);
        assert!(doubled.validate_allowlist().is_err());
        assert!(
            config()
                .with_checkpoint_dir(Some("relative".into()))
                .is_err()
        );
    }

    #[test]
    fn resource_bounds_fail_closed() {
        let mut invalid_cpus = config();
        invalid_cpus.vcpus = 0;
        assert!(matches!(
            invalid_cpus.command(),
            Err(CloudHypervisorConfigError::InvalidCpuCount)
        ));

        let mut invalid_memory = config();
        invalid_memory.memory_mib = 65_537;
        assert!(matches!(
            invalid_memory.command(),
            Err(CloudHypervisorConfigError::InvalidMemorySize)
        ));
    }

    #[test]
    fn setup_pack_is_an_exact_optional_fourth_read_only_disk() {
        let mut with_setup = config();
        with_setup.setup_disk = Some(
            "/state/generations/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/setup.raw"
                .into(),
        );
        let command = with_setup.command().unwrap();
        let args = command
            .arguments()
            .iter()
            .map(|argument| argument.to_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(args.iter().filter(|value| **value == "--disk").count(), 4);
        assert!(args.iter().any(|argument| {
            argument.contains("id=cw-setup")
                && argument.contains("serial=CWSETUP1")
                && argument.contains("readonly=on")
                && argument.contains("sparse=off")
                && argument.contains("lock_granularity=full")
        }));
        command.validate_allowlist().unwrap();

        let mut unexpected = config().command().unwrap();
        unexpected.arguments.push(OsString::from("--disk"));
        unexpected.arguments.push(OsString::from(
            "path=/state/extra.raw,readonly=on,id=unexpected",
        ));
        assert!(matches!(
            unexpected.validate_allowlist(),
            Err(CloudHypervisorConfigError::FlagCount {
                flag: "--disk",
                expected: 3,
                actual: 4
            })
        ));
    }

    #[test]
    fn only_a_standard_pods_guest_boots_with_its_egress_modes_one_parameter() {
        let command_line = |config: CloudHypervisorConfig| {
            let command = config.command().unwrap();
            command.validate_allowlist().unwrap();
            command
                .arguments()
                .windows(2)
                .find(|pair| pair[0] == "--cmdline")
                .map(|pair| pair[1].to_str().unwrap().to_owned())
                .unwrap()
        };
        assert_eq!(command_line(config()), GUEST_KERNEL_CMDLINE_QUIET);
        assert_eq!(
            command_line(config().with_verbose_kernel_boot(true)),
            GUEST_KERNEL_CMDLINE
        );
        assert_eq!(
            HostedEgressMode::from_command_line(GUEST_KERNEL_CMDLINE_QUIET),
            Ok(None)
        );
        assert_eq!(
            HostedEgressMode::from_command_line(GUEST_KERNEL_CMDLINE),
            Ok(None)
        );
        for mode in [HostedEgressMode::GuestCarried, HostedEgressMode::Broker] {
            let line = command_line(config().with_hosted_egress(Some(mode)));
            assert_eq!(HostedEgressMode::from_command_line(&line), Ok(Some(mode)));
            assert!(line.starts_with(GUEST_KERNEL_CMDLINE_QUIET));
            for init in [HostedWorkspaceInit::Image, HostedWorkspaceInit::Systemd] {
                let with_init = command_line(
                    config()
                        .with_hosted_egress(Some(mode))
                        .with_hosted_workspace_init(Some(init)),
                );
                assert_eq!(
                    HostedEgressMode::from_command_line(&with_init),
                    Ok(Some(mode))
                );
                assert_eq!(
                    HostedWorkspaceInit::from_command_line(&with_init),
                    Ok(Some(init))
                );
            }
        }
    }

    #[test]
    fn kernel_cmdline_is_quiet_by_default_and_debug_switch_restores_full_boot_log() {
        assert!(!parse_verbose_kernel_boot(None));
        assert!(!parse_verbose_kernel_boot(Some("")));
        assert!(!parse_verbose_kernel_boot(Some("0")));
        assert!(!parse_verbose_kernel_boot(Some("false")));
        assert!(!parse_verbose_kernel_boot(Some("yes")));
        assert!(parse_verbose_kernel_boot(Some("1")));
        assert!(parse_verbose_kernel_boot(Some("true")));

        assert_eq!(guest_kernel_cmdline(false), GUEST_KERNEL_CMDLINE_QUIET);
        assert!(
            guest_kernel_cmdline(false)
                .split_whitespace()
                .any(|token| token == "quiet")
        );
        assert!(
            guest_kernel_cmdline(false)
                .split_whitespace()
                .any(|token| token == "psi=1")
        );
        assert_eq!(guest_kernel_cmdline(true), GUEST_KERNEL_CMDLINE);
        assert!(
            !guest_kernel_cmdline(true)
                .split_whitespace()
                .any(|token| token == "quiet")
        );
        assert!(
            guest_kernel_cmdline(true)
                .split_whitespace()
                .any(|token| token == "psi=1")
        );
    }

    #[test]
    fn image_disk_is_an_exact_readonly_disk_after_the_runtime_and_cannot_alias_storage() {
        let selected = config()
            .with_cw_runtime_disk(Some("/runtime/catalog/runtime.raw".into()))
            .unwrap()
            .with_image_disk(Some("/engine/image-disks/disks/a/image.raw".into()))
            .unwrap();
        let command = selected.command().unwrap();
        command.validate_allowlist().unwrap();
        let disks = command
            .arguments()
            .windows(2)
            .filter(|pair| pair[0] == "--disk")
            .map(|pair| pair[1].to_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(disks.len(), 5);
        // A checkpoint records the ordered disk list: cw-image comes last.
        assert!(disks[3].contains("id=cw-runtime,"));
        assert_eq!(
            disks[4],
            "path=/engine/image-disks/disks/a/image.raw,readonly=on,direct=off,id=cw-image,serial=CWIMAGE1,image_type=raw,backing_files=off,sparse=off,lock_granularity=full"
        );
        let original = config();
        for aliased in [
            original.root_disk.clone().unwrap(),
            original.state_disk.clone(),
        ] {
            assert!(matches!(
                original.clone().with_image_disk(Some(aliased)),
                Err(CloudHypervisorConfigError::AliasedDiskPaths)
            ));
        }
        assert!(matches!(
            original.clone().with_image_disk(Some("image.raw".into())),
            Err(CloudHypervisorConfigError::NonAbsolutePath(_))
        ));
    }

    #[test]
    fn runtime_catalog_is_an_exact_readonly_disk_and_cannot_alias_storage() {
        let selected = config()
            .with_cw_runtime_disk(Some("/runtime/catalog/runtime.raw".into()))
            .unwrap();
        let command = selected.command().unwrap();
        command.validate_allowlist().unwrap();
        let disks = command
            .arguments()
            .windows(2)
            .filter(|pair| pair[0] == "--disk")
            .map(|pair| pair[1].to_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(disks.len(), 4);
        assert_eq!(
            disks
                .iter()
                .filter(|disk| disk.contains("id=cw-runtime,"))
                .count(),
            1
        );
        assert!(disks.contains(&"path=/runtime/catalog/runtime.raw,readonly=on,direct=off,id=cw-runtime,serial=CWRUNTIME1,image_type=raw,backing_files=off,sparse=off,lock_granularity=full"));
        let original = config();
        assert!(matches!(
            original
                .clone()
                .with_cw_runtime_disk(Some(original.seed_disk.clone())),
            Err(CloudHypervisorConfigError::AliasedDiskPaths)
        ));
    }

    #[test]
    fn docker_data_is_an_exact_optional_writable_disk_without_network_devices() {
        let config = config()
            .with_docker_disk(Some("/state/disks/docker.raw".into()))
            .unwrap();
        let command = config.command().unwrap();
        command.validate_allowlist().unwrap();
        let args = command
            .arguments()
            .iter()
            .map(|argument| argument.to_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(args.iter().filter(|value| **value == "--disk").count(), 4);
        assert!(args.iter().any(|argument| {
            argument.contains("path=/state/disks/docker.raw")
                && argument.contains("id=cw-docker")
                && argument.contains("serial=CWDOCKER1")
                && argument.contains("readonly=off")
                && argument.contains("direct=off")
                && argument.contains("backing_files=off")
                && argument.contains("sparse=on")
                && argument.contains("lock_granularity=full")
        }));
        for flag in FORBIDDEN_FLAGS {
            assert!(!args.contains(flag), "forbidden flag {flag}");
        }
    }

    #[test]
    fn setup_pack_must_not_alias_another_disk() {
        let mut setup_alias = config();
        setup_alias.setup_disk = setup_alias.root_disk.clone();
        assert!(matches!(
            setup_alias.validate(),
            Err(CloudHypervisorConfigError::AliasedDiskPaths)
        ));

        let mut docker_alias = config();
        docker_alias.docker_disk = Some(docker_alias.state_disk.clone());
        assert!(matches!(
            docker_alias.validate(),
            Err(CloudHypervisorConfigError::AliasedDiskPaths)
        ));
    }

    #[test]
    fn direct_shares_enable_shared_memory_and_exact_virtiofs_devices() {
        let config = config()
            .with_virtiofs(vec![
                VirtioFsConfig {
                    tag: "cw-direct-00".to_owned(),
                    socket: "/state/virtiofs/share-00.sock".into(),
                },
                VirtioFsConfig {
                    tag: "cw-direct-01".to_owned(),
                    socket: "/state/virtiofs/share-01.sock".into(),
                },
            ])
            .unwrap();
        let command = config.command().unwrap();
        let args = command
            .arguments()
            .iter()
            .map(|argument| argument.to_str().unwrap())
            .collect::<Vec<_>>();
        assert!(args.contains(&"size=512M,shared=on,mergeable=off"));
        assert_eq!(
            args.iter().filter(|argument| **argument == "--fs").count(),
            2
        );
        assert!(args.iter().any(|argument| {
            *argument
                == "tag=cw-direct-00,socket=/state/virtiofs/share-00.sock,num_queues=1,queue_size=1024,id=cw-fs-00"
        }));
        command.validate_allowlist().unwrap();

        let mut aliased = config.clone();
        aliased.virtiofs[1].socket = aliased.virtiofs[0].socket.clone();
        assert!(matches!(
            aliased.validate(),
            Err(CloudHypervisorConfigError::AliasedSocketPaths)
        ));
    }

    #[test]
    fn hosted_standard_vm_uses_private_memory_and_fixed_free_page_reporting_balloon() {
        let local = config();
        assert!(!local.uses_shared_memory());
        assert!(local.uses_free_page_reporting());
        let local_args = local
            .command()
            .unwrap()
            .arguments()
            .iter()
            .map(|argument| argument.to_str().unwrap().to_owned())
            .collect::<Vec<_>>();
        assert!(
            local_args
                .iter()
                .any(|arg| arg == "size=512M,shared=off,mergeable=off")
        );
        let local_balloon_idx = local_args
            .iter()
            .position(|arg| arg == "--balloon")
            .expect("local standard VM must pass --balloon");
        assert_eq!(local_args[local_balloon_idx + 1], STANDARD_BALLOON_VALUE);

        for mode in [HostedEgressMode::Broker, HostedEgressMode::GuestCarried] {
            let mut hosted = config().with_hosted_egress(Some(mode));
            hosted.memory_mib = 8_192;
            assert!(!hosted.uses_shared_memory());
            assert!(hosted.uses_free_page_reporting());
            let command = hosted.command().unwrap();
            command.validate_allowlist().unwrap();
            let args = command
                .arguments()
                .iter()
                .map(|argument| argument.to_str().unwrap())
                .collect::<Vec<_>>();
            assert!(args.contains(&"size=8192M,shared=off,mergeable=off"));
            let balloon_idx = args
                .iter()
                .position(|arg| *arg == "--balloon")
                .expect("hosted standard VM must pass --balloon");
            assert_eq!(args[balloon_idx + 1], STANDARD_BALLOON_VALUE);
            assert!(!args.contains(&"--memory-zone"));
            assert!(!args.contains(&"--fs"));
        }
    }

    #[test]
    fn balloon_allowlist_enforces_narrow_fixed_value_and_forbids_ksm() {
        // Duplicate `--balloon` flags are refused even with the exact standard value.
        let mut local_cmd = config().command().unwrap();
        local_cmd.arguments.push(OsString::from("--balloon"));
        local_cmd
            .arguments
            .push(OsString::from(STANDARD_BALLOON_VALUE));
        assert!(matches!(
            local_cmd.validate_allowlist(),
            Err(CloudHypervisorConfigError::FlagCount {
                flag: "--balloon",
                expected: 1,
                actual: 2,
            })
        ));

        // Hosted standard VMs refuse any `--balloon` value other than STANDARD_BALLOON_VALUE.
        let hosted_cmd = config()
            .with_hosted_egress(Some(HostedEgressMode::Broker))
            .command()
            .unwrap();
        let balloon_val_idx = hosted_cmd
            .arguments
            .iter()
            .position(|arg| arg == "--balloon")
            .unwrap()
            + 1;
        for unsafe_balloon in [
            "size=0",
            "size=128M,deflate_on_oom=on,free_page_reporting=on",
            "size=0,deflate_on_oom=off,free_page_reporting=on",
            "size=0,deflate_on_oom=on,free_page_reporting=off",
            "size=0,deflate_on_oom=on,free_page_reporting=on,free_page_hinting=on",
        ] {
            let mut tampered = hosted_cmd.clone();
            tampered.arguments[balloon_val_idx] = OsString::from(unsafe_balloon);
            assert!(
                matches!(
                    tampered.validate_allowlist(),
                    Err(CloudHypervisorConfigError::ForbiddenDevice(ref flag)) if flag == "--balloon"
                ),
                "expected ForbiddenDevice for --balloon {unsafe_balloon}"
            );
        }

        // KSM (`mergeable=on`) is unconditionally refused.
        let mem_val_idx = hosted_cmd
            .arguments
            .iter()
            .position(|arg| arg == "--memory")
            .unwrap()
            + 1;
        let mut ksm_cmd = hosted_cmd.clone();
        ksm_cmd.arguments[mem_val_idx] = OsString::from("size=512M,shared=on,mergeable=on");
        assert!(matches!(
            ksm_cmd.validate_allowlist(),
            Err(CloudHypervisorConfigError::InvalidFlagValue { flag: "--memory" })
        ));
    }

    #[test]
    fn path_parameter_injection_fails_closed() {
        let mut config = config();
        config.state_disk = "/state/disks/state.raw,--net=tap0".into();
        assert!(matches!(
            config.command(),
            Err(CloudHypervisorConfigError::UnsafePath(_))
        ));
    }

    #[test]
    fn unix_socket_paths_reserve_the_required_nul_byte() {
        let mut accepted = config();
        accepted.api_socket = PathBuf::from(format!("/api/{}/a", "a".repeat(100)));
        assert_eq!(accepted.api_socket.as_os_str().as_bytes().len(), 107);
        assert!(accepted.validate().is_ok());

        accepted.api_socket = PathBuf::from(format!("/api/{}/a", "a".repeat(101)));
        assert_eq!(accepted.api_socket.as_os_str().as_bytes().len(), 108);
        assert!(matches!(
            accepted.validate(),
            Err(CloudHypervisorConfigError::SocketPathTooLong(path))
                if path == accepted.api_socket
        ));
    }

    #[test]
    fn command_rejects_every_unallowlisted_or_duplicate_flag() {
        let mut command = config().command().unwrap();
        command.arguments.push(OsString::from("--watchdog"));
        command.arguments.push(OsString::from("true"));
        assert!(matches!(
            command.validate_allowlist(),
            Err(CloudHypervisorConfigError::UnexpectedFlag(flag)) if flag == "--watchdog"
        ));

        let mut command = config().command().unwrap();
        command.arguments.push(OsString::from("--net"));
        command.arguments.push(OsString::from("tap=evil"));
        assert!(matches!(
            command.validate_allowlist(),
            Err(CloudHypervisorConfigError::ForbiddenDevice(flag)) if flag == "--net"
        ));
    }

    #[test]
    fn command_rejects_every_non_enforcing_seccomp_value() {
        for value in ["false", "log", "errno"] {
            let mut command = config().command().unwrap();
            let seccomp = command
                .arguments
                .iter()
                .position(|argument| argument == "--seccomp")
                .unwrap();
            command.arguments[seccomp + 1] = OsString::from(value);

            assert!(matches!(
                command.validate_allowlist(),
                Err(CloudHypervisorConfigError::InvalidSeccompValue)
            ));
        }
    }

    #[test]
    fn debug_contains_no_authentication_field() {
        let rendered = format!("{:?}", config().command().unwrap());
        assert!(!rendered.to_ascii_lowercase().contains("token"));
        assert!(!rendered.to_ascii_lowercase().contains("credential"));
    }

    #[test]
    fn unified_disk_config_attaches_only_sparse_state_disk_and_cmdline_layout() {
        let artifacts = AdmittedArtifacts {
            cloud_hypervisor: artifact("/artifacts/cloud-hypervisor"),
            virtiofsd: None,
            wirevm: None,
            kernel: artifact("/artifacts/kernel"),
            initramfs: artifact("/artifacts/initramfs"),
            igvm: None,
        };
        let generation = "b".repeat(64);
        let unified = CloudHypervisorConfig::new_unified(
            &artifacts,
            "/state/disks/state.raw".into(),
            generation.clone(),
            "/state/seed/seed.raw".into(),
            None,
            "/state/api/api.sock".into(),
            "/state/diagnostics/events.json".into(),
            "/state/vsock/hybrid.sock".into(),
            "/state/diagnostics/serial.log".into(),
            "/state/diagnostics/vmm.log".into(),
            7,
            DEFAULT_VCPUS,
            DEFAULT_MEMORY_MIB,
        )
        .unwrap()
        .with_hosted_egress(Some(HostedEgressMode::Broker))
        .with_hosted_workspace_init(Some(HostedWorkspaceInit::Systemd));

        assert!(!unified.uses_shared_memory());
        let command = unified.command().unwrap();
        command.validate_allowlist().unwrap();
        let memory = command
            .arguments()
            .windows(2)
            .find(|pair| pair[0] == "--memory")
            .map(|pair| pair[1].to_str().unwrap())
            .unwrap();
        assert_eq!(
            memory,
            format!("size={DEFAULT_MEMORY_MIB}M,shared=off,mergeable=off")
        );
        let disks = command
            .arguments()
            .windows(2)
            .filter(|pair| pair[0] == "--disk")
            .map(|pair| pair[1].to_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            disks.len(),
            2,
            "unified config attaches only cw-state and cw-seed"
        );
        assert!(
            disks[0].contains("id=cw-state,serial=CWSTATE1,") && disks[0].contains("sparse=on")
        );
        assert!(disks[1].contains("id=cw-seed,serial=CWSEED1,"));
        assert!(!disks.iter().any(|disk| disk.contains("id=cw-root,")));
        assert!(!disks.iter().any(|disk| disk.contains("id=cw-docker,")));

        let cmdline = command
            .arguments()
            .windows(2)
            .find(|pair| pair[0] == "--cmdline")
            .map(|pair| pair[1].to_str().unwrap())
            .unwrap();
        assert!(cmdline.contains(&format!("codewire.disk_layout=unified:{generation}")));

        // Unified layout requires hosted egress and refuses a separate Docker disk.
        let mut unhosted = unified.clone();
        unhosted.hosted_egress = None;
        assert!(matches!(
            unhosted.command(),
            Err(CloudHypervisorConfigError::InvalidDiskLayout)
        ));
        assert!(matches!(
            unified.with_docker_disk(Some("/state/disks/docker.raw".into())),
            Err(CloudHypervisorConfigError::InvalidDiskLayout)
        ));
    }

    #[test]
    fn unified_block_disk_config_uses_direct_io_and_rejects_legacy_layout() {
        let artifacts = AdmittedArtifacts {
            cloud_hypervisor: artifact("/artifacts/cloud-hypervisor"),
            virtiofsd: None,
            wirevm: None,
            kernel: artifact("/artifacts/kernel"),
            initramfs: artifact("/artifacts/initramfs"),
            igvm: None,
        };
        let generation = "c".repeat(64);
        let unified_block = CloudHypervisorConfig::new_unified(
            &artifacts,
            "/dev/codewire-workspace".into(),
            generation,
            "/state/seed/seed.raw".into(),
            None,
            "/state/api/api.sock".into(),
            "/state/diagnostics/events.json".into(),
            "/state/vsock/hybrid.sock".into(),
            "/state/diagnostics/serial.log".into(),
            "/state/diagnostics/vmm.log".into(),
            7,
            DEFAULT_VCPUS,
            DEFAULT_MEMORY_MIB,
        )
        .unwrap()
        .with_state_disk_is_block(true)
        .unwrap()
        .with_hosted_egress(Some(HostedEgressMode::Broker))
        .with_hosted_workspace_init(Some(HostedWorkspaceInit::Image));

        let command = unified_block.command().unwrap();
        command.validate_allowlist().unwrap();
        let disks = command
            .arguments()
            .windows(2)
            .filter(|pair| pair[0] == "--disk")
            .map(|pair| pair[1].to_str().unwrap())
            .collect::<Vec<_>>();
        assert!(
            disks[0].contains(
                "path=/dev/codewire-workspace,readonly=off,direct=on,num_queues=1,id=cw-state,serial=CWSTATE1,"
            ) && disks[0].contains("sparse=on")
                && !disks[0].contains("sparse=off")
                && disks[0].contains(DEFAULT_DISK_RATE_LIMITER_ARGS),
            "unexpected state disk arg: {}",
            disks[0]
        );

        let legacy = CloudHypervisorConfig::new(
            &artifacts,
            "/dev/codewire-workspace".into(),
            "/state/root.raw".into(),
            "/state/seed/seed.raw".into(),
            "/state/api/api.sock".into(),
            "/state/diagnostics/events.json".into(),
            "/state/vsock/hybrid.sock".into(),
            "/state/diagnostics/serial.log".into(),
            "/state/diagnostics/vmm.log".into(),
            7,
            DEFAULT_VCPUS,
            DEFAULT_MEMORY_MIB,
        )
        .unwrap();
        let local_command = legacy.command().unwrap();
        local_command.validate_allowlist().unwrap();
        let local_disks = local_command
            .arguments()
            .windows(2)
            .filter(|pair| pair[0] == "--disk")
            .map(|pair| pair[1].to_str().unwrap())
            .collect::<Vec<_>>();
        assert!(
            local_disks
                .iter()
                .all(|disk| !disk.contains(DEFAULT_DISK_RATE_LIMITER_ARGS)),
            "local VMs must not apply the hosted multi-tenant disk rate limiter: {local_disks:?}"
        );
        assert!(matches!(
            legacy.with_state_disk_is_block(true),
            Err(CloudHypervisorConfigError::InvalidDiskLayout)
        ));
    }

    #[test]
    fn live_resize_headroom_emits_max_vcpus_and_virtio_mem_hotplug_size() {
        let (max_vcpus, hotplug_mib) = CloudHypervisorConfig::default_live_resize_headroom(2, 2048);
        assert_eq!(max_vcpus, Some(32));
        assert_eq!(hotplug_mib, Some(30_720));

        let mut cfg = config();
        cfg.vcpus = 2;
        cfg.memory_mib = 2048;
        let cfg = cfg
            .with_hosted_egress(Some(HostedEgressMode::Broker))
            .with_live_resize_headroom(max_vcpus, hotplug_mib)
            .unwrap();
        let command = cfg.command().unwrap();
        command.validate_allowlist().unwrap();

        let cpus_val = command
            .arguments()
            .windows(2)
            .find(|pair| pair[0] == "--cpus")
            .map(|pair| pair[1].to_str().unwrap())
            .unwrap();
        assert_eq!(cpus_val, "boot=2,max=32");

        let mem_val = command
            .arguments()
            .windows(2)
            .find(|pair| pair[0] == "--memory")
            .map(|pair| pair[1].to_str().unwrap())
            .unwrap();
        assert_eq!(
            mem_val,
            "size=2048M,hotplug_method=virtio-mem,hotplug_size=30720M,shared=off,mergeable=off"
        );

        // Invalid headroom bounds must be refused by validation.
        let mut bad_cpu = config();
        bad_cpu.vcpus = 4;
        assert!(matches!(
            bad_cpu.with_live_resize_headroom(Some(2), None),
            Err(CloudHypervisorConfigError::InvalidCpuCount)
        ));
        assert!(matches!(
            config().with_live_resize_headroom(Some(64), None),
            Err(CloudHypervisorConfigError::InvalidCpuCount)
        ));
        assert!(matches!(
            config().with_live_resize_headroom(None, Some(100)),
            Err(CloudHypervisorConfigError::InvalidMemorySize)
        ));
    }

    #[test]
    fn dm_thin_block_disk_enables_direct_io_uring_and_configurable_600_mib_rate_limiter() {
        let artifacts = AdmittedArtifacts {
            cloud_hypervisor: artifact("/artifacts/cloud-hypervisor"),
            virtiofsd: None,
            wirevm: None,
            kernel: artifact("/artifacts/kernel"),
            initramfs: artifact("/artifacts/initramfs"),
            igvm: None,
        };
        let metal_default = DiskRateLimiter::metal_default();
        assert_eq!(
            metal_default.bw_bytes_per_sec,
            METAL_DEFAULT_DISK_MAX_BW_BYTES_PER_SEC
        );
        assert_eq!(metal_default.bw_bytes_per_sec, 600 * 1024 * 1024);

        let unified = CloudHypervisorConfig::new_unified(
            &artifacts,
            "/dev/cw-vg/cw-vm-sandbox-1".into(),
            "c".repeat(64),
            "/state/seed/seed.raw".into(),
            None,
            "/state/api/api.sock".into(),
            "/state/diagnostics/events.json".into(),
            "/state/vsock/hybrid.sock".into(),
            "/state/diagnostics/serial.log".into(),
            "/state/diagnostics/vmm.log".into(),
            7,
            DEFAULT_VCPUS,
            DEFAULT_MEMORY_MIB,
        )
        .unwrap()
        .with_state_disk_is_block(true)
        .unwrap()
        .with_state_disk_io_uring(true)
        .unwrap()
        .with_disk_rate_limiter(Some(metal_default))
        .unwrap()
        .with_hosted_egress(Some(HostedEgressMode::Broker));
        let command = unified.command().unwrap();
        command.validate_allowlist().unwrap();
        let disk_arg = command
            .arguments()
            .windows(2)
            .find(|pair| pair[0] == "--disk")
            .map(|pair| pair[1].to_str().unwrap())
            .unwrap();
        assert!(
            disk_arg.contains(
                "path=/dev/cw-vg/cw-vm-sandbox-1,readonly=off,direct=on,num_queues=1,id=cw-state,serial=CWSTATE1,"
            ) && disk_arg.contains("sparse=on")
                && disk_arg.contains("bw_size=629145600,bw_one_time_burst=1258291200,bw_refill_time=1000,ops_size=3000,ops_one_time_burst=6000,ops_refill_time=1000"),
            "unexpected dm-thin disk arg: {disk_arg}"
        );
        assert!(
            !disk_arg.contains("disable_io_uring"),
            "cloud-hypervisor v55 rejects disable_io_uring on --disk: {disk_arg}"
        );

        // Custom bandwidth override (1 GiB/s, 8000 IOPS).
        let custom = DiskRateLimiter::new(1024 * 1024 * 1024, 8_000, 1_000).unwrap();
        let custom_cmd = unified
            .with_disk_rate_limiter(Some(custom))
            .unwrap()
            .command()
            .unwrap();
        custom_cmd.validate_allowlist().unwrap();
        let custom_disk = custom_cmd
            .arguments()
            .windows(2)
            .find(|pair| pair[0] == "--disk")
            .map(|pair| pair[1].to_str().unwrap())
            .unwrap();
        assert!(custom_disk.contains("bw_size=1073741824"));
        assert!(custom_disk.contains("ops_size=8000"));

        // Invalid rate-limiter bounds fail closed.
        assert!(DiskRateLimiter::new(0, 3_000, 1_000).is_err());
        assert!(DiskRateLimiter::new(600 * 1024 * 1024, 10, 1_000).is_err());
        assert!(DiskRateLimiter::new(600 * 1024 * 1024, 3_000, 50).is_err());
    }

    #[test]
    fn file_backed_state_disk_enables_direct_io_uring_and_600_mib_rate_limiter() {
        let artifacts = AdmittedArtifacts {
            cloud_hypervisor: artifact("/artifacts/cloud-hypervisor"),
            virtiofsd: None,
            wirevm: None,
            kernel: artifact("/artifacts/kernel"),
            initramfs: artifact("/artifacts/initramfs"),
            igvm: None,
        };
        let metal_default = DiskRateLimiter::metal_default();
        let unified = CloudHypervisorConfig::new_unified(
            &artifacts,
            "/var/lib/cw-metal-worker/vms/sbx-xfs/disks/state.raw".into(),
            "c".repeat(64),
            "/state/seed/seed.raw".into(),
            None,
            "/state/api/api.sock".into(),
            "/state/diagnostics/events.json".into(),
            "/state/vsock/hybrid.sock".into(),
            "/state/diagnostics/serial.log".into(),
            "/state/diagnostics/vmm.log".into(),
            7,
            DEFAULT_VCPUS,
            DEFAULT_MEMORY_MIB,
        )
        .unwrap()
        .with_state_disk_direct(true)
        .unwrap()
        .with_state_disk_io_uring(true)
        .unwrap()
        .with_disk_rate_limiter(Some(metal_default))
        .unwrap()
        .with_hosted_egress(Some(HostedEgressMode::Broker));
        assert!(!unified.state_disk_is_block);
        let command = unified.command().unwrap();
        command.validate_allowlist().unwrap();
        let disk_arg = command
            .arguments()
            .windows(2)
            .find(|pair| pair[0] == "--disk")
            .map(|pair| pair[1].to_str().unwrap())
            .unwrap();
        assert!(
            disk_arg.contains(
                "path=/var/lib/cw-metal-worker/vms/sbx-xfs/disks/state.raw,readonly=off,direct=on,num_queues=1,id=cw-state,serial=CWSTATE1,"
            ) && disk_arg.contains("sparse=on")
                && disk_arg.contains("bw_size=629145600"),
            "unexpected file-backed direct disk arg: {disk_arg}"
        );
        for disk_value in command
            .arguments()
            .windows(2)
            .filter(|pair| pair[0] == "--disk")
            .map(|pair| pair[1].to_str().unwrap())
        {
            assert!(
                !disk_value.contains("disable_io_uring"),
                "cloud-hypervisor v55 rejects disable_io_uring on --disk: {disk_value}"
            );
        }
    }

    #[test]
    fn virtio_blk_num_queues_scales_with_boot_vcpus_clamped_to_4_and_keeps_standby_safe() {
        assert_eq!(virtio_blk_num_queues(0), 1);
        assert_eq!(virtio_blk_num_queues(1), 1);
        assert_eq!(virtio_blk_num_queues(2), 2);
        assert_eq!(virtio_blk_num_queues(3), 3);
        assert_eq!(virtio_blk_num_queues(4), 4);
        assert_eq!(virtio_blk_num_queues(8), 4);
        assert_eq!(virtio_blk_num_queues(32), 4);

        // Universal warm standby: boot=1, max=32 must emit num_queues=1 (never > boot_vcpus).
        let mut standby = config();
        standby.vcpus = 1;
        standby.max_vcpus = Some(32);
        standby.extra_volumes = vec![ExtraVolumeDisk {
            path: "/state/volumes/vol-0.raw".into(),
            serial: "CWVOL0".into(),
            mount_path: "/mnt/data".into(),
            read_only: false,
            direct: true,
        }];
        let standby_cmd = standby.command().unwrap();
        let standby_disks: Vec<_> = standby_cmd
            .arguments()
            .windows(2)
            .filter(|p| p[0] == "--disk")
            .map(|p| p[1].to_str().unwrap())
            .collect();
        assert!(
            standby_disks
                .iter()
                .any(|d| d.contains("id=cw-state,") && d.contains("num_queues=1,"))
        );
        assert!(
            standby_disks
                .iter()
                .any(|d| d.contains("id=cw-vol-0,") && d.contains("num_queues=1,"))
        );

        // Cold-boot 4 vCPU and 8 vCPU VMs emit num_queues=4 on writable & volume disks.
        for (vcpus, expected) in [(2_u8, 2_u8), (4, 4), (8, 4)] {
            let mut cold = config();
            cold.vcpus = vcpus;
            cold.max_vcpus = Some(32);
            cold.extra_volumes = vec![ExtraVolumeDisk {
                path: "/state/volumes/vol-0.raw".into(),
                serial: "CWVOL0".into(),
                mount_path: "/mnt/data".into(),
                read_only: false,
                direct: true,
            }];
            let cmd = cold.command().unwrap();
            let disks: Vec<_> = cmd
                .arguments()
                .windows(2)
                .filter(|p| p[0] == "--disk")
                .map(|p| p[1].to_str().unwrap())
                .collect();
            let needle = format!("num_queues={expected},");
            assert!(
                disks
                    .iter()
                    .any(|d| d.contains("id=cw-state,") && d.contains(&needle)),
                "vcpus={vcpus} expected {needle} on cw-state: {disks:?}"
            );
            assert!(
                disks
                    .iter()
                    .any(|d| d.contains("id=cw-vol-0,") && d.contains(&needle)),
                "vcpus={vcpus} expected {needle} on cw-vol-0: {disks:?}"
            );
        }
    }

    #[test]
    fn nested_kvm_toggles_cpus_nested_flag_and_enforces_allowlist() {
        let mut standard = config();
        standard.vcpus = 4;
        assert!(!standard.nested_kvm);
        let standard_cmd = standard.command().unwrap();
        standard_cmd.validate_allowlist().unwrap();
        let standard_cpus = standard_cmd
            .arguments()
            .windows(2)
            .find(|pair| pair[0] == "--cpus")
            .unwrap()[1]
            .to_str()
            .unwrap();
        assert_eq!(standard_cpus, "boot=4,max=4");
        let standard_cmdline = standard_cmd
            .arguments()
            .windows(2)
            .find(|pair| pair[0] == "--cmdline")
            .unwrap()[1]
            .to_str()
            .unwrap();
        assert!(
            !standard_cmdline
                .contains(codewire_vmm_guest_probe::hosted_control::NESTED_KVM_PARAMETER),
            "default cmdline must omit codewire.nested_kvm=1: {standard_cmdline}"
        );

        let nested = standard.clone().with_nested_kvm(true);
        assert!(nested.nested_kvm);
        let nested_cmd = nested.command().unwrap();
        nested_cmd.validate_allowlist().unwrap();
        let nested_cpus = nested_cmd
            .arguments()
            .windows(2)
            .find(|pair| pair[0] == "--cpus")
            .unwrap()[1]
            .to_str()
            .unwrap();
        assert_eq!(nested_cpus, "boot=4,max=4,nested=on");
        let nested_cmdline = nested_cmd
            .arguments()
            .windows(2)
            .find(|pair| pair[0] == "--cmdline")
            .unwrap()[1]
            .to_str()
            .unwrap();
        assert!(
            codewire_vmm_guest_probe::hosted_control::nested_kvm_from_command_line(nested_cmdline),
            "nested cmdline must include codewire.nested_kvm=1: {nested_cmdline}"
        );

        // Injecting `codewire.nested_kvm=1` into a non-nested cmdline must fail allowlist validation.
        let mut tampered_cmdline = standard_cmd.clone();
        let cmdline_idx = tampered_cmdline
            .arguments
            .iter()
            .position(|arg| arg == "--cmdline")
            .unwrap()
            + 1;
        tampered_cmdline.arguments[cmdline_idx] = OsString::from(format!(
            "{standard_cmdline} {}",
            codewire_vmm_guest_probe::hosted_control::NESTED_KVM_PARAMETER
        ));
        assert!(matches!(
            tampered_cmdline.validate_allowlist(),
            Err(CloudHypervisorConfigError::InvalidFlagValue { flag: "--cmdline" })
        ));

        // Dropping `codewire.nested_kvm=1` from a nested cmdline must also fail allowlist validation.
        let mut stripped_cmdline = nested_cmd.clone();
        let cmdline_idx = stripped_cmdline
            .arguments
            .iter()
            .position(|arg| arg == "--cmdline")
            .unwrap()
            + 1;
        stripped_cmdline.arguments[cmdline_idx] = OsString::from(standard_cmdline);
        assert!(matches!(
            stripped_cmdline.validate_allowlist(),
            Err(CloudHypervisorConfigError::InvalidFlagValue { flag: "--cmdline" })
        ));

        let nested_hotplug = standard
            .with_live_resize_headroom(Some(16), Some(2048))
            .unwrap()
            .with_nested_kvm(true);
        let hotplug_cmd = nested_hotplug.command().unwrap();
        hotplug_cmd.validate_allowlist().unwrap();
        let hotplug_cpus = hotplug_cmd
            .arguments()
            .windows(2)
            .find(|pair| pair[0] == "--cpus")
            .unwrap()[1]
            .to_str()
            .unwrap();
        assert_eq!(hotplug_cpus, "boot=4,max=16,nested=on");

        // Injecting `nested=on` into a non-nested CommandSpec must fail allowlist validation.
        let mut tampered = standard_cmd.clone();
        let cpu_idx = tampered
            .arguments
            .iter()
            .position(|arg| arg == "--cpus")
            .unwrap()
            + 1;
        tampered.arguments[cpu_idx] = OsString::from("boot=4,max=4,nested=on");
        assert!(matches!(
            tampered.validate_allowlist(),
            Err(CloudHypervisorConfigError::InvalidFlagValue { flag: "--cpus" })
        ));

        // Dropping `nested=on` from a nested CommandSpec must also fail allowlist validation.
        let mut stripped = nested_cmd.clone();
        let cpu_idx = stripped
            .arguments
            .iter()
            .position(|arg| arg == "--cpus")
            .unwrap()
            + 1;
        stripped.arguments[cpu_idx] = OsString::from("boot=4,max=4");
        assert!(matches!(
            stripped.validate_allowlist(),
            Err(CloudHypervisorConfigError::InvalidFlagValue { flag: "--cpus" })
        ));
    }

    #[test]
    fn extra_volume_disks_emit_validated_virtio_blk_flags() {
        let cfg = config()
            .with_extra_volumes(vec![
                ExtraVolumeDisk {
                    path: PathBuf::from("/var/lib/cw-metal-worker/vms/sbx-1/vol-0.raw"),
                    serial: "CWVOL0".to_owned(),
                    mount_path: "/mnt/data".to_owned(),
                    read_only: false,
                    direct: true,
                },
                ExtraVolumeDisk {
                    path: PathBuf::from("/var/lib/cw-metal-worker/vms/sbx-1/vol-1.raw"),
                    serial: "CWVOL1".to_owned(),
                    mount_path: "/mnt/shared".to_owned(),
                    read_only: true,
                    direct: false,
                },
            ])
            .unwrap();
        let cmd = cfg.command().unwrap();
        let disks: Vec<&str> = cmd
            .arguments
            .windows(2)
            .filter_map(|pair| (pair[0] == "--disk").then(|| pair[1].to_str()).flatten())
            .collect();
        assert_eq!(disks.len(), 5);
        assert!(disks.iter().any(|d| d.contains("serial=CWVOL0")
            && d.contains("readonly=off")
            && d.contains("direct=on")
            && d.contains("id=cw-vol-0")));
        assert!(disks.iter().any(|d| d.contains("serial=CWVOL1")
            && d.contains("readonly=on")
            && d.contains("direct=off")
            && d.contains("id=cw-vol-1")));

        assert!(
            config()
                .with_extra_volumes(vec![ExtraVolumeDisk {
                    path: PathBuf::from("/var/lib/cw-metal-worker/vms/sbx-1/vol-0.raw"),
                    serial: "CWVOL0".to_owned(),
                    mount_path: "/etc/passwd".to_owned(),
                    read_only: false,
                    direct: true,
                }])
                .is_err()
        );
    }

    #[test]
    fn erofs_layer_disks_attach_readonly_page_cache_and_enforce_8_layer_cap() {
        let layers: Vec<PathBuf> = (0..8)
            .map(|i| PathBuf::from(format!("/var/lib/cw/erofs/{i:064x}.erofs")))
            .collect();
        let cmd = config()
            .with_image_disk(Some("/var/lib/cw/image.raw".into()))
            .unwrap()
            .with_erofs_layer_disks(layers)
            .unwrap()
            .command()
            .unwrap();
        let disks: Vec<&str> = cmd
            .arguments
            .windows(2)
            .filter_map(|pair| (pair[0] == "--disk").then(|| pair[1].to_str()).flatten())
            .collect();
        for i in 0..8 {
            let id = format!("id=cw-layer-{i}");
            let serial = format!("serial=CWLAYER{i}");
            assert!(
                disks.iter().any(|d| {
                    d.contains(&id)
                        && d.contains(&serial)
                        && d.contains("readonly=on")
                        && d.contains("direct=off")
                }),
                "missing read-only page-cached EROFS layer disk {i}"
            );
        }

        let nine_layers: Vec<PathBuf> = (0..9)
            .map(|i| PathBuf::from(format!("/var/lib/cw/erofs/{i:064x}.erofs")))
            .collect();
        assert!(matches!(
            config().with_erofs_layer_disks(nine_layers),
            Err(CloudHypervisorConfigError::InvalidDiskLayout)
        ));

        assert!(matches!(
            config().with_erofs_layer_disks(vec![
                PathBuf::from("/var/lib/cw/erofs/dup.erofs"),
                PathBuf::from("/var/lib/cw/erofs/dup.erofs"),
            ]),
            Err(CloudHypervisorConfigError::AliasedDiskPaths)
        ));
    }

    #[test]
    fn hotplug_volumes_dir_adds_second_landlock_rule_and_rejects_shallow_or_duplicate_paths() {
        let cmd = config()
            .with_checkpoint_dir(Some(PathBuf::from("/state/vms/1/checkpoints")))
            .unwrap()
            .with_hotplug_volumes_dir(Some(PathBuf::from("/var/lib/cw-metal-worker/volumes")))
            .unwrap()
            .command()
            .unwrap();
        let rules: Vec<&str> = cmd
            .arguments
            .windows(2)
            .filter_map(|pair| {
                (pair[0] == "--landlock-rules")
                    .then(|| pair[1].to_str())
                    .flatten()
            })
            .collect();
        assert_eq!(
            rules,
            vec![
                "path=/state/vms/1/checkpoints,access=rw",
                "path=/var/lib/cw-metal-worker/volumes,access=rw",
            ]
        );

        // Shallow/root paths and duplicates of checkpoint_dir must be rejected.
        assert!(
            config()
                .with_hotplug_volumes_dir(Some(PathBuf::from("/")))
                .is_err()
        );
        assert!(
            config()
                .with_hotplug_volumes_dir(Some(PathBuf::from("/volumes")))
                .is_err()
        );
        assert!(
            config()
                .with_checkpoint_dir(Some(PathBuf::from("/state/checkpoints")))
                .unwrap()
                .with_hotplug_volumes_dir(Some(PathBuf::from("/state/checkpoints")))
                .is_err()
        );
    }

    #[test]
    fn restore_command_spec_validates_restore_allowlist_and_rejects_tampering() {
        use crate::cloud_hypervisor_restore::{RestoreMemoryMode, restore_arguments};

        for mode in [RestoreMemoryMode::CopyOnWrite, RestoreMemoryMode::Copy] {
            let args = restore_arguments(
                Path::new("/run/codewire/api/api.sock"),
                Path::new("/state/runtime/restore-in"),
                mode,
            )
            .expect("build restore arguments");
            let spec = CommandSpec::restore(PathBuf::from("/opt/codewire/cloud-hypervisor"), args);
            spec.validate_allowlist()
                .expect("valid restore CommandSpec must pass allowlist");
        }

        // Cold-boot CommandSpec must still reject --restore as a forbidden device flag.
        let cold_with_restore = CommandSpec::for_test_with_arguments(
            PathBuf::from("/opt/codewire/cloud-hypervisor"),
            vec![
                OsString::from("--restore"),
                OsString::from(
                    "source_url=file:///state/restore-in,prefault=off,memory_restore_mode=copyonwrite,resume=true",
                ),
            ],
        );
        assert!(matches!(
            cold_with_restore.validate_allowlist(),
            Err(CloudHypervisorConfigError::ForbiddenDevice(ref flag)) if flag == "--restore"
        ));

        // Restore CommandSpec must reject forbidden device flags like --net.
        let mut with_net = restore_arguments(
            Path::new("/run/codewire/api/api.sock"),
            Path::new("/state/runtime/restore-in"),
            RestoreMemoryMode::CopyOnWrite,
        )
        .unwrap();
        with_net.push(OsString::from("--net"));
        with_net.push(OsString::from("tap=tap0"));
        let net_spec =
            CommandSpec::restore(PathBuf::from("/opt/codewire/cloud-hypervisor"), with_net);
        assert!(matches!(
            net_spec.validate_allowlist(),
            Err(CloudHypervisorConfigError::ForbiddenDevice(ref flag)) if flag == "--net"
        ));

        // Restore CommandSpec must reject --seccomp false and prefault=on.
        let bad_seccomp = CommandSpec::restore(
            PathBuf::from("/opt/codewire/cloud-hypervisor"),
            vec![
                OsString::from("--api-socket"),
                OsString::from("path=/run/codewire/api/api.sock"),
                OsString::from("--restore"),
                OsString::from(
                    "source_url=file:///state/restore-in,prefault=off,memory_restore_mode=copyonwrite,resume=true",
                ),
                OsString::from("--seccomp"),
                OsString::from("false"),
            ],
        );
        assert!(matches!(
            bad_seccomp.validate_allowlist(),
            Err(CloudHypervisorConfigError::InvalidSeccompValue)
        ));

        let eager_prefault = CommandSpec::restore(
            PathBuf::from("/opt/codewire/cloud-hypervisor"),
            vec![
                OsString::from("--api-socket"),
                OsString::from("path=/run/codewire/api/api.sock"),
                OsString::from("--restore"),
                OsString::from(
                    "source_url=file:///state/restore-in,prefault=on,memory_restore_mode=copyonwrite,resume=true",
                ),
                OsString::from("--seccomp"),
                OsString::from("true"),
            ],
        );
        assert!(matches!(
            eager_prefault.validate_allowlist(),
            Err(CloudHypervisorConfigError::InvalidFlagValue { flag: "--restore" })
        ));
    }
}
