//! Direct local `dm-thin` (LVM2 thin-pool) block storage backend for
//! `cw-metal-worker` (#8109, Metal V2 Phase 1 Lever L2).
//!
//! When `CW_METAL_DM_THIN_POOL=<vg>/<thinpool>` is configured on a worker node,
//! VM workspace/state disks are provisioned as LVM thin logical volumes under
//! `/dev/<vg>/cw-vm-<id>` and attached directly to Cloud Hypervisor with
//! `direct=on`, `sparse=on`, and a bounded virtio-blk
//! rate limiter (default 600 MiB/s). Thin snapshots provide O(1) CoW cloning
//! from pre-formatted templates or captured VM snapshots.
//!
//! When `CW_METAL_DM_THIN_POOL` is unset or empty, [`DmThinPool::from_env`]
//! returns `Ok(None)` and `cw-metal-worker` falls back cleanly to the existing
//! file-backed `state.raw` / `disk.raw` storage with zero behavioral change.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, PoisonError};

use sha2::{Digest as _, Sha256};

use crate::credentials::chown_if_root;
use crate::error::WorkerError;
use crate::types::validate_vm_id;

/// Optional environment variable enabling local `dm-thin` block storage
/// (`<vg_name>/<thin_pool_name>`, e.g. `cw-vg/thinpool`).
pub const CW_METAL_DM_THIN_POOL_ENV: &str = "CW_METAL_DM_THIN_POOL";

/// Optional environment variable configuring the per-VM Cloud Hypervisor disk
/// bandwidth ceiling in MiB/s (default `600`, valid range `1..=4096`).
pub const CW_METAL_DISK_MAX_BW_MB_PER_SEC_ENV: &str = "CW_METAL_DISK_MAX_BW_MB_PER_SEC";

/// Optional environment variable configuring the per-VM Cloud Hypervisor disk
/// IOPS ceiling (default `3000`, valid range `100..=200000`).
pub const CW_METAL_DISK_MAX_IOPS_ENV: &str = "CW_METAL_DISK_MAX_IOPS";

/// Maximum length of a validated LVM VG, thin-pool, or LV name.
const MAX_LVM_NAME_LEN: usize = 64;

/// Maximum allowed virtual thin-LV size in GiB (aligned with `VmResources`).
const MAX_THIN_LV_GIB: u32 = 16_384;

/// Additional headroom (GiB) added to a VM's requested workspace `disk_gib` so
/// unified single-disk `dm-thin` LVs include docker + root space (matching
/// `PodSettings::unified_disk_bytes()`).
pub const UNIFIED_VM_DISK_OVERHEAD_GIB: u32 = 16;

/// Compute the unified `dm-thin` logical volume size (GiB) for a VM, clamped
/// to `MAX_THIN_LV_GIB`, so `MetalVmManager` and `HostedGuestVmmBackend` always
/// provision identically sized volumes.
pub fn unified_vm_disk_gib(disk_gib: u32) -> u32 {
    disk_gib
        .max(2)
        .saturating_add(UNIFIED_VM_DISK_OVERHEAD_GIB)
        .min(MAX_THIN_LV_GIB)
}

/// Reserved LVM2 internal names that must never be used as user-facing LV/VG names.
const RESERVED_LVM_EXACT_NAMES: &[&str] = &["snapshot", "pvmove"];

/// Reserved LVM2 internal suffixes rejected by `lvm(8)`.
const RESERVED_LVM_SUBSTRINGS: &[&str] = &[
    "_mlog", "_mimage", "_rimage", "_rmeta", "_tmeta", "_tdata", "_vorigin", "_cmeta", "_cdata",
    "_corig", "_pmspare",
];

/// Trusted absolute search directories for LVM2 binaries (never via shell or untrusted `PATH`).
const TRUSTED_LVM_BIN_DIRS: &[&str] = &["/usr/sbin", "/sbin", "/usr/bin", "/bin"];

/// Closed set of LVM2 / device-mapper executables invoked directly via `execve` (zero shell).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LvmBinary {
    LvCreate,
    LvRemove,
    LvResize,
    Lvs,
    DmSetup,
    ThinDelta,
}

impl LvmBinary {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LvCreate => "lvcreate",
            Self::LvRemove => "lvremove",
            Self::LvResize => "lvresize",
            Self::Lvs => "lvs",
            Self::DmSetup => "dmsetup",
            Self::ThinDelta => "thin_delta",
        }
    }
}

/// Output captured from a single direct LVM2 binary invocation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LvmCommandOutput {
    pub status_code: i32,
    pub stdout: String,
    pub stderr: String,
}

impl LvmCommandOutput {
    pub const fn success(&self) -> bool {
        self.status_code == 0
    }
}

/// Pluggable executor for LVM2 commands so unit tests can verify exact argv
/// sanitization, CoW clone commands, and error handling without root/LVM.
pub trait LvmCommandExecutor: Send + Sync {
    fn run(&self, binary: LvmBinary, args: &[String]) -> Result<LvmCommandOutput, WorkerError>;
}

/// Production LVM2 executor invoking fixed system binaries directly via
/// `Command::new` with a cleared environment (`env_clear`), zero shell.
#[derive(Clone, Debug, Default)]
pub struct SystemLvmExecutor {
    binary_dir: Option<PathBuf>,
}

impl SystemLvmExecutor {
    pub fn new(binary_dir: Option<PathBuf>) -> Self {
        Self { binary_dir }
    }

    fn resolve_binary(&self, binary: LvmBinary) -> Result<PathBuf, WorkerError> {
        let name = binary.as_str();
        if let Some(dir) = &self.binary_dir {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Ok(candidate);
            }
            return Err(WorkerError::Vmm(format!(
                "LVM binary {name} not found in configured directory {}",
                dir.display()
            )));
        }
        for dir in TRUSTED_LVM_BIN_DIRS {
            let candidate = Path::new(dir).join(name);
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
        Err(WorkerError::Vmm(format!(
            "LVM binary {name} not found in trusted system directories"
        )))
    }
}

impl LvmCommandExecutor for SystemLvmExecutor {
    fn run(&self, binary: LvmBinary, args: &[String]) -> Result<LvmCommandOutput, WorkerError> {
        for arg in args {
            if arg.contains('\0') || arg.contains('\n') || arg.contains('\r') {
                return Err(WorkerError::InvalidRequest(format!(
                    "LVM argument for {} contains disallowed control characters",
                    binary.as_str()
                )));
            }
        }
        let path = self.resolve_binary(binary)?;
        let output = Command::new(&path)
            .args(args)
            .env_clear()
            .env("LC_ALL", "C")
            .env("LVM_SUPPRESS_FD_WARNINGS", "1")
            .output()
            .map_err(|err| {
                WorkerError::Vmm(format!(
                    "execute {} ({}): {err}",
                    binary.as_str(),
                    path.display()
                ))
            })?;
        Ok(LvmCommandOutput {
            status_code: output.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }
}

/// Validated static configuration for a local LVM2 `dm-thin` pool.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DmThinConfig {
    pub vg_name: String,
    pub pool_name: String,
    pub dev_root: PathBuf,
    pub lvm_binary_dir: Option<PathBuf>,
}

impl DmThinConfig {
    /// Parse and strictly validate a `<vg_name>/<pool_name>` pool specification.
    pub fn parse_pool_spec(raw: &str) -> Result<Self, WorkerError> {
        let trimmed = raw.trim();
        let (vg, pool) = trimmed.split_once('/').ok_or_else(|| {
            WorkerError::InvalidRequest(format!(
                "{CW_METAL_DM_THIN_POOL_ENV} must have format <vg>/<thinpool>, got {trimmed:?}"
            ))
        })?;
        if pool.contains('/') {
            return Err(WorkerError::InvalidRequest(format!(
                "{CW_METAL_DM_THIN_POOL_ENV} must contain exactly one '/', got {trimmed:?}"
            )));
        }
        validate_lvm_name(vg, "volume group")?;
        validate_lvm_name(pool, "thin pool")?;
        Ok(Self {
            vg_name: vg.to_owned(),
            pool_name: pool.to_owned(),
            dev_root: PathBuf::from("/dev"),
            lvm_binary_dir: None,
        })
    }

    pub fn with_dev_root(mut self, dev_root: PathBuf) -> Result<Self, WorkerError> {
        if !dev_root.is_absolute()
            || dev_root
                .components()
                .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
        {
            return Err(WorkerError::InvalidRequest(format!(
                "dm-thin dev_root must be a normalized absolute path: {}",
                dev_root.display()
            )));
        }
        self.dev_root = dev_root;
        Ok(self)
    }

    pub fn with_lvm_binary_dir(mut self, dir: PathBuf) -> Result<Self, WorkerError> {
        if !dir.is_absolute()
            || dir
                .components()
                .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
        {
            return Err(WorkerError::InvalidRequest(format!(
                "dm-thin lvm_binary_dir must be a normalized absolute path: {}",
                dir.display()
            )));
        }
        self.lvm_binary_dir = Some(dir);
        Ok(self)
    }

    /// Canonical `<vg>/<pool>` target passed to `lvcreate -T`.
    pub fn pool_target(&self) -> String {
        format!("{}/{}", self.vg_name, self.pool_name)
    }

    /// Directory under `dev_root` containing this VG's logical volume device nodes.
    pub fn vg_dev_dir(&self) -> PathBuf {
        self.dev_root.join(&self.vg_name)
    }
}

/// Metadata for a provisioned per-VM `dm-thin` logical volume.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DmThinVolume {
    pub lv_name: String,
    pub device_path: PathBuf,
    pub size_gib: u32,
    pub cloned_from_template: bool,
    pub reused_existing: bool,
}

/// Direct local LVM2 `dm-thin` block storage pool manager.
#[derive(Clone)]
pub struct DmThinPool {
    config: DmThinConfig,
    executor: Arc<dyn LvmCommandExecutor>,
    /// Serializes `dmsetup message ... reserve_metadata_snap` / `thin_delta` /
    /// `release_metadata_snap` per thin-pool because Linux dm-thin allows only
    /// one active metadata snapshot per pool at a time.
    metadata_snap_lock: Arc<Mutex<()>>,
    /// When `true` (production), require the device node to exist and apply
    /// `0o600` + `chown(uid, gid)`. Unit tests with mock executors may disable
    /// host `/dev` mutation.
    prepare_device_permissions: bool,
}

impl std::fmt::Debug for DmThinPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DmThinPool")
            .field("config", &self.config)
            .field(
                "prepare_device_permissions",
                &self.prepare_device_permissions,
            )
            .finish()
    }
}

impl DmThinPool {
    /// Load a `DmThinPool` from `CW_METAL_DM_THIN_POOL` if set.
    ///
    /// Returns `Ok(None)` when unset or blank so nodes without a provisioned
    /// thin-pool cleanly fall back to file-backed storage. Fails closed (`Err`)
    /// if the variable is set to an invalid specification.
    pub fn from_env() -> Result<Option<Self>, WorkerError> {
        let raw = match std::env::var(CW_METAL_DM_THIN_POOL_ENV) {
            Ok(v) if !v.trim().is_empty() => v,
            _ => return Ok(None),
        };
        let config = DmThinConfig::parse_pool_spec(&raw)?;
        let executor = Arc::new(SystemLvmExecutor::new(config.lvm_binary_dir.clone()));
        Ok(Some(Self {
            config,
            executor,
            metadata_snap_lock: Arc::new(Mutex::new(())),
            prepare_device_permissions: true,
        }))
    }

    /// Construct a `DmThinPool` with an explicit configuration and command executor.
    pub fn with_executor(config: DmThinConfig, executor: Arc<dyn LvmCommandExecutor>) -> Self {
        Self {
            config,
            executor,
            metadata_snap_lock: Arc::new(Mutex::new(())),
            prepare_device_permissions: true,
        }
    }

    /// Disable host `/dev` `chmod`/`chown` for unit tests using a mock executor.
    pub fn without_host_device_permissions(mut self) -> Self {
        self.prepare_device_permissions = false;
        self
    }

    pub fn config(&self) -> &DmThinConfig {
        &self.config
    }

    pub fn vg_dev_dir(&self) -> PathBuf {
        self.config.vg_dev_dir()
    }

    /// Derive and validate the block device path `<dev_root>/<vg>/<lv_name>`.
    pub fn lv_device_path(&self, lv_name: &str) -> Result<PathBuf, WorkerError> {
        validate_lvm_name(lv_name, "logical volume")?;
        let path = self.config.vg_dev_dir().join(lv_name);
        if !path.starts_with(&self.config.dev_root)
            || path
                .components()
                .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
        {
            return Err(WorkerError::InvalidRequest(format!(
                "derived dm-thin device path escapes dev_root: {}",
                path.display()
            )));
        }
        Ok(path)
    }

    /// Check whether logical volume `lv_name` currently exists in the configured VG.
    pub fn lv_exists(&self, lv_name: &str) -> Result<bool, WorkerError> {
        validate_lvm_name(lv_name, "logical volume")?;
        let target = format!("{}/{}", self.config.vg_name, lv_name);
        let output = self.executor.run(
            LvmBinary::Lvs,
            &[
                "--noheadings".to_owned(),
                "--nosuffix".to_owned(),
                "-o".to_owned(),
                "lv_name".to_owned(),
                target,
            ],
        )?;
        Ok(output.success() && output.stdout.trim() == lv_name)
    }

    /// Provision or reuse the per-VM `dm-thin` logical volume `cw-vm-<vm_id>`.
    ///
    /// - If `cw-vm-<vm_id>` already exists (e.g. `stop_vm -> start_vm` resume),
    ///   reuses it without formatting or overwriting.
    /// - Otherwise, if a pre-formatted template LV `cw-tpl-<disk_gib>g` exists,
    ///   clones it in O(1) via an LVM thin snapshot.
    /// - Otherwise, creates a fresh thin LV of size `disk_gib` GiB in the pool.
    pub fn ensure_vm_volume(
        &self,
        vm_id: &str,
        disk_gib: u32,
        uid: u32,
        gid: u32,
    ) -> Result<DmThinVolume, WorkerError> {
        validate_thin_lv_size_gib(disk_gib)?;
        let lv_name = vm_lv_name(vm_id)?;
        let device_path = self.lv_device_path(&lv_name)?;

        if self.lv_exists(&lv_name)? {
            self.apply_device_ownership(&device_path, uid, gid)?;
            return Ok(DmThinVolume {
                lv_name,
                device_path,
                size_gib: disk_gib,
                cloned_from_template: false,
                reused_existing: true,
            });
        }

        let tpl_lv = template_lv_name(disk_gib)?;
        let cloned_from_template = if self.lv_exists(&tpl_lv)? {
            self.clone_thin_snapshot(&tpl_lv, &lv_name, false)?;
            true
        } else {
            self.create_thin_lv(&lv_name, disk_gib)?;
            false
        };

        if let Err(err) = self.apply_device_ownership(&device_path, uid, gid) {
            // Roll back the freshly created LV on ownership/verification failure.
            let _ = self.remove_lv(&lv_name); // Best-effort cleanup; original error takes precedence.
            return Err(err);
        }

        Ok(DmThinVolume {
            lv_name,
            device_path,
            size_gib: disk_gib,
            cloned_from_template,
            reused_existing: false,
        })
    }

    /// Create a fresh thin logical volume of virtual size `size_gib` GiB.
    pub fn create_thin_lv(&self, lv_name: &str, size_gib: u32) -> Result<PathBuf, WorkerError> {
        validate_lvm_name(lv_name, "logical volume")?;
        validate_thin_lv_size_gib(size_gib)?;
        let args = vec![
            "--yes".to_owned(),
            "--type".to_owned(),
            "thin".to_owned(),
            "-V".to_owned(),
            format!("{size_gib}G"),
            "-T".to_owned(),
            self.config.pool_target(),
            "-n".to_owned(),
            lv_name.to_owned(),
        ];
        let output = self.executor.run(LvmBinary::LvCreate, &args)?;
        if !output.success() {
            return Err(WorkerError::Vmm(format!(
                "lvcreate thin LV {}/{} ({size_gib}G) failed (exit {}): {}",
                self.config.vg_name,
                lv_name,
                output.status_code,
                output.stderr.trim()
            )));
        }
        self.lv_device_path(lv_name)
    }

    /// Create an instant O(1) LVM thin-snapshot CoW clone of `source_lv` named
    /// `target_lv` (`--ignoreactivationskip --activate y`).
    pub fn clone_thin_snapshot(
        &self,
        source_lv: &str,
        target_lv: &str,
        readonly: bool,
    ) -> Result<PathBuf, WorkerError> {
        validate_lvm_name(source_lv, "source logical volume")?;
        validate_lvm_name(target_lv, "target logical volume")?;
        if source_lv == target_lv {
            return Err(WorkerError::InvalidRequest(format!(
                "dm-thin snapshot target {target_lv:?} must differ from source"
            )));
        }
        let mut args = vec![
            "--yes".to_owned(),
            "--snapshot".to_owned(),
            "--ignoreactivationskip".to_owned(),
            "--activate".to_owned(),
            "y".to_owned(),
        ];
        if readonly {
            args.push("--permission".to_owned());
            args.push("r".to_owned());
        }
        args.push("--name".to_owned());
        args.push(target_lv.to_owned());
        args.push(format!("{}/{}", self.config.vg_name, source_lv));

        let output = self.executor.run(LvmBinary::LvCreate, &args)?;
        if !output.success() {
            return Err(WorkerError::Vmm(format!(
                "lvcreate thin snapshot {}/{} -> {} failed (exit {}): {}",
                self.config.vg_name,
                source_lv,
                target_lv,
                output.status_code,
                output.stderr.trim()
            )));
        }
        self.lv_device_path(target_lv)
    }

    /// Capture an instant CoW thin snapshot of VM `vm_id` under `snapshot_id`.
    pub fn snapshot_vm(
        &self,
        vm_id: &str,
        snapshot_id: &str,
        readonly: bool,
    ) -> Result<PathBuf, WorkerError> {
        let src_lv = vm_lv_name(vm_id)?;
        let snap_lv = snapshot_lv_name(snapshot_id)?;
        self.clone_thin_snapshot(&src_lv, &snap_lv, readonly)
    }

    /// Provision a new VM's writable block volume as an instant CoW clone of
    /// thin snapshot `snapshot_id`.
    pub fn clone_from_snapshot(
        &self,
        snapshot_id: &str,
        target_vm_id: &str,
        disk_gib: u32,
        uid: u32,
        gid: u32,
    ) -> Result<DmThinVolume, WorkerError> {
        validate_thin_lv_size_gib(disk_gib)?;
        let snap_lv = snapshot_lv_name(snapshot_id)?;
        let target_lv = vm_lv_name(target_vm_id)?;
        let device_path = self.clone_thin_snapshot(&snap_lv, &target_lv, false)?;
        if let Err(err) = self.apply_device_ownership(&device_path, uid, gid) {
            // Roll back the freshly cloned LV on ownership/verification failure.
            let _ = self.remove_lv(&target_lv); // Best-effort cleanup; original error takes precedence.
            return Err(err);
        }
        Ok(DmThinVolume {
            lv_name: target_lv,
            device_path,
            size_gib: disk_gib,
            cloned_from_template: true,
            reused_existing: false,
        })
    }

    /// Provision an ephemeral writable thin LV for capturing a zero-tenant
    /// golden snapshot (cloning from `cw-tpl-<disk_gib>g` if available).
    pub fn ensure_golden_capture_volume(
        &self,
        seq: u64,
        disk_gib: u32,
        uid: u32,
        gid: u32,
    ) -> Result<DmThinVolume, WorkerError> {
        validate_thin_lv_size_gib(disk_gib)?;
        let lv_name = golden_capture_lv_name(seq)?;
        let _ = self.remove_lv(&lv_name);
        let tpl_lv = template_lv_name(disk_gib)?;
        let cloned_from_template = if self.lv_exists(&tpl_lv)? {
            self.clone_thin_snapshot(&tpl_lv, &lv_name, false)?;
            true
        } else {
            self.create_thin_lv(&lv_name, disk_gib)?;
            false
        };
        let device_path = self.lv_device_path(&lv_name)?;
        if let Err(err) = self.apply_device_ownership(&device_path, uid, gid) {
            let _ = self.remove_lv(&lv_name);
            return Err(err);
        }
        Ok(DmThinVolume {
            lv_name,
            device_path,
            size_gib: disk_gib,
            cloned_from_template,
            reused_existing: false,
        })
    }

    /// Promote a captured golden LV to a read-only content-addressed thin
    /// snapshot (`cw-gld-<key16>`) and remove the temporary capture LV.
    pub fn publish_golden_volume(
        &self,
        capture_lv: &str,
        key: &str,
    ) -> Result<PathBuf, WorkerError> {
        let golden_lv = golden_lv_name(key)?;
        let device_path = if self.lv_exists(&golden_lv)? {
            self.lv_device_path(&golden_lv)?
        } else {
            self.clone_thin_snapshot(capture_lv, &golden_lv, true)?
        };
        let _ = self.remove_lv(capture_lv);
        Ok(device_path)
    }

    /// Whether the read-only golden thin LV for `key` exists.
    pub fn golden_volume_exists(&self, key: &str) -> Result<bool, WorkerError> {
        let golden_lv = golden_lv_name(key)?;
        self.lv_exists(&golden_lv)
    }

    /// Provision a new VM's writable block volume as an O(1) CoW thin clone of
    /// the read-only golden snapshot LV for `key`.
    pub fn clone_from_golden_volume(
        &self,
        key: &str,
        target_vm_id: &str,
        disk_gib: u32,
        uid: u32,
        gid: u32,
    ) -> Result<DmThinVolume, WorkerError> {
        validate_thin_lv_size_gib(disk_gib)?;
        let golden_lv = golden_lv_name(key)?;
        let target_lv = vm_lv_name(target_vm_id)?;
        let device_path = self.clone_thin_snapshot(&golden_lv, &target_lv, false)?;
        if let Err(err) = self.apply_device_ownership(&device_path, uid, gid) {
            let _ = self.remove_lv(&target_lv);
            return Err(err);
        }
        Ok(DmThinVolume {
            lv_name: target_lv,
            device_path,
            size_gib: disk_gib,
            cloned_from_template: true,
            reused_existing: false,
        })
    }

    /// Remove a golden snapshot's read-only thin LV (idempotent if absent).
    pub fn remove_golden_volume(&self, key: &str) -> Result<(), WorkerError> {
        let golden_lv = golden_lv_name(key)?;
        self.remove_lv(&golden_lv)
    }

    /// Grow a VM's thin logical volume to `new_gib` GiB (strictly grow-only).
    pub fn resize_vm_volume(
        &self,
        vm_id: &str,
        current_gib: u32,
        new_gib: u32,
    ) -> Result<(), WorkerError> {
        validate_thin_lv_size_gib(new_gib)?;
        if new_gib <= current_gib {
            return Err(WorkerError::InvalidRequest(format!(
                "dm-thin LV growth must strictly increase size ({new_gib}G <= {current_gib}G)"
            )));
        }
        let lv_name = vm_lv_name(vm_id)?;
        let target = format!("{}/{}", self.config.vg_name, lv_name);
        let output = self.executor.run(
            LvmBinary::LvResize,
            &["--size".to_owned(), format!("{new_gib}G"), target],
        )?;
        if !output.success() {
            return Err(WorkerError::Vmm(format!(
                "lvresize {}/{} to {new_gib}G failed (exit {}): {}",
                self.config.vg_name,
                lv_name,
                output.status_code,
                output.stderr.trim()
            )));
        }
        Ok(())
    }

    /// Remove a VM's thin logical volume (idempotent if already absent).
    pub fn remove_vm_volume(&self, vm_id: &str) -> Result<(), WorkerError> {
        let lv_name = vm_lv_name(vm_id)?;
        self.remove_lv(&lv_name)
    }

    /// Remove a snapshot thin logical volume (idempotent if already absent).
    pub fn remove_snapshot(&self, snapshot_id: &str) -> Result<(), WorkerError> {
        let lv_name = snapshot_lv_name(snapshot_id)?;
        self.remove_lv(&lv_name)
    }

    /// Query the numeric thin-pool device ID (`thin_id`) of `lv_name`.
    pub fn lv_thin_id(&self, lv_name: &str) -> Result<u64, WorkerError> {
        validate_lvm_name(lv_name, "logical volume")?;
        let target = format!("{}/{}", self.config.vg_name, lv_name);
        let output = self.executor.run(
            LvmBinary::Lvs,
            &[
                "--noheadings".to_owned(),
                "--nosuffix".to_owned(),
                "-o".to_owned(),
                "thin_id".to_owned(),
                target,
            ],
        )?;
        if !output.success() {
            return Err(WorkerError::Vmm(format!(
                "lvs thin_id for {}/{} failed (exit {}): {}",
                self.config.vg_name,
                lv_name,
                output.status_code,
                output.stderr.trim()
            )));
        }
        output.stdout.trim().parse::<u64>().map_err(|err| {
            WorkerError::Vmm(format!(
                "parse thin_id for {}/{} ({:?}): {err}",
                self.config.vg_name,
                lv_name,
                output.stdout.trim()
            ))
        })
    }

    /// Device-mapper name of the thin-pool (`<vg_esc>-<pool_esc>-tpool`).
    pub fn pool_dm_name(&self) -> String {
        format!(
            "{}-{}-tpool",
            escape_dm_name(&self.config.vg_name),
            escape_dm_name(&self.config.pool_name)
        )
    }

    /// Device-mapper path of the thin-pool metadata LV (`<dev_root>/mapper/<vg_esc>-<pool_esc>_tmeta`).
    pub fn pool_metadata_device_path(&self) -> PathBuf {
        self.config.dev_root.join("mapper").join(format!(
            "{}-{}_tmeta",
            escape_dm_name(&self.config.vg_name),
            escape_dm_name(&self.config.pool_name)
        ))
    }

    /// Run `thin_delta --metadata-snap` between two read-only thin snapshot LVs
    /// (`left_lv` = Pass 1, `right_lv` = Pass 2), reserving and unconditionally
    /// releasing the live pool metadata snapshot via `dmsetup message`.
    ///
    /// Serialized per pool via `metadata_snap_lock` because Linux dm-thin
    /// permits only one live metadata snapshot per thin-pool at a time.
    pub fn thin_delta_xml(&self, left_lv: &str, right_lv: &str) -> Result<String, WorkerError> {
        let left_id = self.lv_thin_id(left_lv)?;
        let right_id = self.lv_thin_id(right_lv)?;
        let pool_dm = self.pool_dm_name();
        let tmeta_path = self.pool_metadata_device_path();

        // Declared before `_release_guard` so `_release_guard` drops (and runs
        // `release_metadata_snap`) before the pool mutex is unlocked.
        let _meta_snap_guard = self
            .metadata_snap_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);

        let reserve = self.executor.run(
            LvmBinary::DmSetup,
            &[
                "message".to_owned(),
                pool_dm.clone(),
                "0".to_owned(),
                "reserve_metadata_snap".to_owned(),
            ],
        )?;
        if !reserve.success() {
            return Err(WorkerError::Vmm(format!(
                "dmsetup reserve_metadata_snap on {pool_dm} failed (exit {}): {}",
                reserve.status_code,
                reserve.stderr.trim()
            )));
        }

        struct MetadataSnapReleaseGuard<'a> {
            executor: &'a dyn LvmCommandExecutor,
            pool_dm: String,
        }
        impl Drop for MetadataSnapReleaseGuard<'_> {
            fn drop(&mut self) {
                // Best-effort release so a reserved metadata snapshot is never leaked.
                let _ = self.executor.run(
                    LvmBinary::DmSetup,
                    &[
                        "message".to_owned(),
                        self.pool_dm.clone(),
                        "0".to_owned(),
                        "release_metadata_snap".to_owned(),
                    ],
                );
            }
        }
        let _release_guard = MetadataSnapReleaseGuard {
            executor: self.executor.as_ref(),
            pool_dm,
        };

        let delta = self.executor.run(
            LvmBinary::ThinDelta,
            &[
                "--metadata-snap".to_owned(),
                "--thin1".to_owned(),
                left_id.to_string(),
                "--thin2".to_owned(),
                right_id.to_string(),
                tmeta_path.display().to_string(),
            ],
        )?;
        if !delta.success() {
            return Err(WorkerError::Vmm(format!(
                "thin_delta ({left_lv}={left_id} -> {right_lv}={right_id}) failed (exit {}): {}",
                delta.status_code,
                delta.stderr.trim()
            )));
        }
        Ok(delta.stdout)
    }

    /// Remove any validated logical volume in the configured VG (idempotent if absent).
    pub fn remove_lv(&self, lv_name: &str) -> Result<(), WorkerError> {
        validate_lvm_name(lv_name, "logical volume")?;
        let target = format!("{}/{}", self.config.vg_name, lv_name);
        let output = self
            .executor
            .run(LvmBinary::LvRemove, &["--force".to_owned(), target])?;
        if output.success() {
            return Ok(());
        }
        let stderr_lower = output.stderr.to_ascii_lowercase();
        if stderr_lower.contains("failed to find logical volume")
            || stderr_lower.contains("not found")
        {
            return Ok(());
        }
        Err(WorkerError::Vmm(format!(
            "lvremove {}/{} failed (exit {}): {}",
            self.config.vg_name,
            lv_name,
            output.status_code,
            output.stderr.trim()
        )))
    }

    pub(crate) fn apply_device_ownership_for_volume(
        &self,
        device_path: &Path,
        uid: u32,
        gid: u32,
    ) -> Result<(), WorkerError> {
        self.apply_device_ownership(device_path, uid, gid)
    }

    fn apply_device_ownership(
        &self,
        device_path: &Path,
        uid: u32,
        gid: u32,
    ) -> Result<(), WorkerError> {
        if !self.prepare_device_permissions {
            return Ok(());
        }
        // `/dev/<vg>/<lv>` is normally a udev symlink to `/dev/dm-N`. Canonicalize
        // and verify the resolved device node stays strictly inside `dev_root`.
        let resolved = fs::canonicalize(device_path).map_err(|err| {
            WorkerError::Vmm(format!(
                "canonicalize dm-thin device {}: {err}",
                device_path.display()
            ))
        })?;
        let canonical_dev_root = fs::canonicalize(&self.config.dev_root)
            .unwrap_or_else(|_| self.config.dev_root.clone());
        if !resolved.starts_with(&canonical_dev_root) {
            return Err(WorkerError::InvalidRequest(format!(
                "dm-thin device {} resolved outside {}: {}",
                device_path.display(),
                canonical_dev_root.display(),
                resolved.display()
            )));
        }
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::FileTypeExt as _;
            let meta = fs::metadata(&resolved).map_err(WorkerError::Io)?;
            if !meta.file_type().is_block_device() {
                return Err(WorkerError::InvalidRequest(format!(
                    "dm-thin device {} ({}) is not a block device",
                    device_path.display(),
                    resolved.display()
                )));
            }
        }
        chown_if_root(&resolved, uid, gid)?;
        fs::set_permissions(&resolved, fs::Permissions::from_mode(0o600))
            .map_err(WorkerError::Io)?;
        Ok(())
    }
}

fn escape_dm_name(name: &str) -> String {
    name.replace('-', "--")
}

/// Strictly validate an LVM2 volume group, thin-pool, or logical volume name.
///
/// Enforces an ASCII allowlist starting with an alphanumeric character (never
/// `-` so it cannot be interpreted as a CLI flag), rejects traversal/control
/// characters, and rejects reserved LVM2 internal names and suffixes.
pub fn validate_lvm_name(name: &str, kind: &str) -> Result<(), WorkerError> {
    if name.is_empty() || name.len() > MAX_LVM_NAME_LEN {
        return Err(WorkerError::InvalidRequest(format!(
            "invalid LVM {kind} name {name:?}: length must be 1..={MAX_LVM_NAME_LEN}"
        )));
    }
    let bytes = name.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(WorkerError::InvalidRequest(format!(
            "invalid LVM {kind} name {name:?}: must start with an ASCII alphanumeric character"
        )));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(WorkerError::InvalidRequest(format!(
            "invalid LVM {kind} name {name:?}: contains disallowed characters"
        )));
    }
    if name.contains("..") {
        return Err(WorkerError::InvalidRequest(format!(
            "invalid LVM {kind} name {name:?}: must not contain '..'"
        )));
    }
    if RESERVED_LVM_EXACT_NAMES.contains(&name) {
        return Err(WorkerError::InvalidRequest(format!(
            "invalid LVM {kind} name {name:?}: reserved LVM2 identifier"
        )));
    }
    for reserved in RESERVED_LVM_SUBSTRINGS {
        if name.contains(reserved) {
            return Err(WorkerError::InvalidRequest(format!(
                "invalid LVM {kind} name {name:?}: contains reserved LVM2 substring {reserved:?}"
            )));
        }
    }
    Ok(())
}

/// Derive the deterministic, bounded, sanitized LVM thin LV name for a VM.
pub fn vm_lv_name(vm_id: &str) -> Result<String, WorkerError> {
    validate_vm_id(vm_id).map_err(WorkerError::InvalidRequest)?;
    bounded_prefixed_lv_name("cw-vm-", vm_id)
}

/// Derive the deterministic, bounded, sanitized LVM thin LV name for a snapshot.
pub fn snapshot_lv_name(snapshot_id: &str) -> Result<String, WorkerError> {
    validate_vm_id(snapshot_id).map_err(WorkerError::InvalidRequest)?;
    bounded_prefixed_lv_name("cw-snap-", snapshot_id)
}

/// Derive the deterministic LVM thin LV name for a pre-formatted size template.
pub fn template_lv_name(disk_gib: u32) -> Result<String, WorkerError> {
    validate_thin_lv_size_gib(disk_gib)?;
    let name = format!("cw-tpl-{disk_gib}g");
    validate_lvm_name(&name, "template logical volume")?;
    Ok(name)
}

/// Derive the deterministic LVM thin LV name for a persistent volume (`cw-vol-<id>`).
pub fn persistent_volume_lv_name(volume_id: &str) -> Result<String, WorkerError> {
    bounded_prefixed_lv_name("cw-vol-", volume_id)
}

/// Derive the deterministic read-only LVM thin LV name for a content-addressed
/// golden snapshot key (64-hex SHA-256). Uses a 24-hex-char prefix (96 bits).
pub fn golden_lv_name(key: &str) -> Result<String, WorkerError> {
    if key.len() < 24 || !key.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(WorkerError::InvalidRequest(format!(
            "invalid golden snapshot key {key:?}: expected >=24 hex characters"
        )));
    }
    let prefix = key[..24].to_ascii_lowercase();
    let name = format!("cw-gld-{prefix}");
    validate_lvm_name(&name, "golden logical volume")?;
    Ok(name)
}

/// Derive the temporary writable LVM thin LV name for an in-flight golden
/// snapshot capture sequence number.
pub fn golden_capture_lv_name(seq: u64) -> Result<String, WorkerError> {
    let name = format!("cw-gldcap-{seq}");
    validate_lvm_name(&name, "golden capture logical volume")?;
    Ok(name)
}

fn bounded_prefixed_lv_name(prefix: &str, raw_id: &str) -> Result<String, WorkerError> {
    let candidate = format!("{prefix}{raw_id}");
    let name = if candidate.len() <= MAX_LVM_NAME_LEN && validate_lvm_name(&candidate, "lv").is_ok()
    {
        candidate
    } else {
        let digest = Sha256::digest(raw_id.as_bytes());
        let mut hex = String::with_capacity(16);
        for byte in &digest[..8] {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{byte:02x}"); // Writing into String is infallible.
        }
        // Keep a readable prefix while staying strictly <= MAX_LVM_NAME_LEN.
        let keep = MAX_LVM_NAME_LEN.saturating_sub(prefix.len() + 1 + hex.len());
        let truncated: String = raw_id
            .chars()
            .take(keep)
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
            .collect();
        format!("{prefix}{truncated}-{hex}")
    };
    validate_lvm_name(&name, "logical volume")?;
    Ok(name)
}

fn validate_thin_lv_size_gib(size_gib: u32) -> Result<(), WorkerError> {
    if size_gib == 0 || size_gib > MAX_THIN_LV_GIB {
        return Err(WorkerError::InvalidRequest(format!(
            "dm-thin LV size {size_gib} GiB must be in 1..={MAX_THIN_LV_GIB}"
        )));
    }
    Ok(())
}

/// Parse optional `CW_METAL_DISK_MAX_BW_MB_PER_SEC` and `CW_METAL_DISK_MAX_IOPS`
/// environment variables into validated [`crate::vmm::DiskIoLimits`] (defaulting
/// to 600 MiB/s and 3,000 IOPS).
pub fn parse_disk_io_limits_from_env() -> Result<crate::vmm::DiskIoLimits, WorkerError> {
    let bw_raw = std::env::var(CW_METAL_DISK_MAX_BW_MB_PER_SEC_ENV).ok();
    let iops_raw = std::env::var(CW_METAL_DISK_MAX_IOPS_ENV).ok();
    parse_disk_io_limits(bw_raw.as_deref(), iops_raw.as_deref())
}

/// Pure parser for disk bandwidth (MiB/s) and IOPS configuration overrides.
pub fn parse_disk_io_limits(
    bw_mib_per_sec: Option<&str>,
    max_iops: Option<&str>,
) -> Result<crate::vmm::DiskIoLimits, WorkerError> {
    let mut limits = crate::vmm::DiskIoLimits::default();
    if let Some(raw) = bw_mib_per_sec.map(str::trim).filter(|s| !s.is_empty()) {
        let mib: u64 = raw.parse().map_err(|err| {
            WorkerError::InvalidRequest(format!(
                "invalid {CW_METAL_DISK_MAX_BW_MB_PER_SEC_ENV} {raw:?}: {err}"
            ))
        })?;
        limits.max_bw_bytes_per_sec = mib.checked_mul(1024 * 1024).ok_or_else(|| {
            WorkerError::InvalidRequest(format!(
                "{CW_METAL_DISK_MAX_BW_MB_PER_SEC_ENV} overflow: {raw:?}"
            ))
        })?;
    }
    if let Some(raw) = max_iops.map(str::trim).filter(|s| !s.is_empty()) {
        limits.max_iops = raw.parse().map_err(|err| {
            WorkerError::InvalidRequest(format!(
                "invalid {CW_METAL_DISK_MAX_IOPS_ENV} {raw:?}: {err}"
            ))
        })?;
    }
    limits.validate()?;
    Ok(limits)
}

#[cfg(test)]
#[path = "dm_thin_tests.rs"]
mod tests;
