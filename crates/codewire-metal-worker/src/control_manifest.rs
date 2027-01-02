//! Worker-only atomic persisted VM control manifests under
//! `<state_root>/control/vms/<vm_id>.json` (#8109).
//!
//! Security invariants:
//! - Manifests live strictly under `<state_root>/control/vms/` (`0700 root:root`),
//!   NEVER inside `<state_root>/vms/<vm_id>/` (which is chowned to the VM's
//!   unprivileged `uid_slot`), preventing a compromised VMM from forging its
//!   own `uid_slot`, `resources`, `confidential` flag, or `migration_epoch`.
//! - Writes use temp-file (`O_CREAT | O_EXCL | O_NOFOLLOW`, `0600 root:root`) +
//!   `fsync` + atomic `rename` + parent-dir `fsync`, so a crash at any point
//!   leaves either the previous valid manifest or the complete new manifest.
//! - Credentials store ONLY salted SHA-256 hashes from [`ScopedVmCredentials`];
//!   zero plaintext tokens, DEKs, `init_data_toml`, or binding secrets are ever
//!   written to the control manifest.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, Read as _, Write as _};
use std::net::Ipv4Addr;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::credentials::PersistedCredentialHashes;
use crate::error::WorkerError;
use crate::manager::ManagedVm;
use crate::runtime_cache::is_valid_sha256_hex;
use crate::types::{LaunchMode, VmPhase, VmResources, VmmBackend, utc_rfc3339, validate_vm_id};

/// Current on-disk schema version for [`VmControlManifest`].
pub const CONTROL_MANIFEST_SCHEMA_VERSION: u32 = 1;

const CONTROL_DIR_NAME: &str = "control";
const CONTROL_VMS_DIR_NAME: &str = "vms";
const TEMP_PREFIX: &str = ".tmp-";

/// Worker-only persisted control manifest for one supervised VM.
///
/// Contains identity, process/path handles, QoS/network state, and salted
/// SHA-256 credential hashes ONLY (never plaintext secrets or DEKs).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmControlManifest {
    pub schema_version: u32,
    pub vm_id: String,
    pub environment_id: String,
    pub organization_id: String,
    pub claim_uid: String,
    pub pod_uid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incarnation_uid: Option<String>,
    pub phase: VmPhase,
    pub launch_mode: LaunchMode,
    pub confidential: bool,
    /// True when this VM was provisioned with reserved 1:1 physical CPU cores
    /// (`dedicated_cpu`). Defaults to `false` for pre-existing manifests.
    #[serde(default)]
    pub dedicated_cpu: bool,
    pub nested_kvm: bool,
    #[serde(default)]
    pub vmm_backend: VmmBackend,
    pub migration_epoch: u64,
    #[serde(with = "utc_rfc3339")]
    pub created_at: OffsetDateTime,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder_vm_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder_vm_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supervisor_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supervisor_start_ticks: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launcher_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launcher_start_ticks: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ch_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ch_start_ticks: Option<u64>,
    pub uid_slot: u32,
    pub uid: u32,
    pub gid: u32,
    /// Actual unprivileged UID running the live VMM process when distinct from
    /// `uid` (for example a claimed warm-pool standby running under its
    /// warm-pool UID slot). Persisted so worker restarts verify `SO_PEERCRED`
    /// and reserve/release the standby UID even against older holders whose
    /// `AdoptInventory` omits `uid`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vmm_uid: Option<u32>,
    /// Actual unprivileged GID running the live VMM process when distinct from
    /// `gid`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vmm_gid: Option<u32>,
    pub cgroup_path: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub netns_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ch_api_socket: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vsock_socket: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dm_thin_lv: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attached_volumes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_artifact_sha256: Option<String>,
    /// Optional per-VM runtime directory basename under `<state_root>/r/`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_dir_name: Option<String>,

    pub resources: VmResources,
    pub baseline_cpu_quota_us: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub throttled_cpu_percent: Option<u8>,
    pub quarantined: bool,
    pub balloon_target_mib: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct_udp_port: Option<u16>,
    pub tenant_vni: u32,
    pub virtual_ip: Ipv4Addr,

    /// Salted SHA-256 digests from [`crate::credentials::ScopedVmCredentials`].
    /// Never stores plaintext tokens, DEKs, or binding secrets.
    pub credentials: PersistedCredentialHashes,
}

impl VmControlManifest {
    /// Snapshot a [`ManagedVm`] into its persisted control manifest.
    pub(crate) fn from_managed_vm(
        vm: &ManagedVm,
        attached_volumes: Vec<String>,
        dm_thin_lv: Option<String>,
        runtime_artifact_sha256: Option<String>,
        vsock_socket: Option<PathBuf>,
        vmm_uid: Option<u32>,
        runtime_dir_name: Option<String>,
    ) -> Self {
        let ch_pid = vm.vmm.as_ref().map(|h| h.pid);
        let ch_start_ticks = vm.ch_start_ticks.or_else(|| {
            if vm.holder_vm_token.is_some() {
                None
            } else {
                ch_pid.and_then(read_proc_start_ticks)
            }
        });
        let ch_api_socket = vm.vmm.as_ref().map(|h| h.api_socket.clone());
        let vsock_socket = vsock_socket.or_else(|| Some(vm.vm_state_dir.join("vsock.sock")));
        let disk_path = Some(vm.vm_state_dir.join("workspace.raw"));
        let netns_path = vm.netns.as_ref().map(|n| n.path.clone());
        let direct_udp_port = if vm.record.confidential {
            None
        } else {
            vm.direct_udp.as_ref().map(|d| d.port())
        };
        let balloon_target_mib = if vm.record.confidential {
            0
        } else {
            vm.balloon_target_mib
        };

        let (vmm_uid, vmm_gid) = match vmm_uid {
            Some(owner_uid) if owner_uid != vm.uid_slot.uid => (Some(owner_uid), Some(owner_uid)),
            _ => (None, None),
        };

        Self {
            schema_version: CONTROL_MANIFEST_SCHEMA_VERSION,
            vm_id: vm.record.vm_id.clone(),
            environment_id: vm.record.environment_id.clone(),
            organization_id: vm.record.organization_id.clone(),
            claim_uid: vm.record.claim_uid.clone(),
            pod_uid: vm.record.pod_uid().to_owned(),
            incarnation_uid: vm.record.incarnation_uid.clone(),
            phase: vm.record.phase,
            launch_mode: vm.launch_mode.clone(),
            confidential: vm.record.confidential,
            dedicated_cpu: vm.dedicated_cpu,
            nested_kvm: vm.record.nested_kvm,
            vmm_backend: vm.record.vmm_backend,
            migration_epoch: vm.record.migration_epoch,
            created_at: vm.record.created_at,
            holder_vm_id: vm.holder_vm_id.clone(),
            holder_vm_token: vm.holder_vm_token.clone(),
            supervisor_pid: vm.supervisor_pid,
            supervisor_start_ticks: vm.supervisor_start_ticks,
            launcher_pid: vm.launcher_pid,
            launcher_start_ticks: vm.launcher_start_ticks,
            ch_pid,
            ch_start_ticks,
            uid_slot: vm.uid_slot.slot_index,
            uid: vm.uid_slot.uid,
            gid: vm.uid_slot.gid,
            vmm_uid,
            vmm_gid,
            cgroup_path: vm.cgroup.path.clone(),
            netns_path,
            ch_api_socket,
            vsock_socket,
            disk_path,
            dm_thin_lv,
            attached_volumes,
            runtime_artifact_sha256,
            runtime_dir_name: runtime_dir_name.or_else(|| vm.runtime_dir_name.clone()),
            resources: vm.record.resources,
            baseline_cpu_quota_us: vm.baseline_cpu_quota_us,
            throttled_cpu_percent: vm.throttled_cpu_percent,
            quarantined: vm.quarantined,
            balloon_target_mib,
            direct_udp_port,
            tenant_vni: vm.record.tenant_vni,
            virtual_ip: vm.record.virtual_ip,
            credentials: vm.credentials.persisted_hashes(),
        }
    }

    /// Returns `true` when this manifest represents a VM that still owns
    /// active runtime resources (VMM process, cgroup, or runtime-cache bundle).
    pub const fn is_live(&self) -> bool {
        matches!(
            self.phase,
            VmPhase::Creating
                | VmPhase::Running
                | VmPhase::Paused
                | VmPhase::Snapshotting
                | VmPhase::Migrating
                | VmPhase::Fenced
        )
    }

    /// Returns `true` when this manifest's per-VM state directory under
    /// `<state_root>/vms/<vm_id>` must be preserved on startup scrub.
    pub const fn retains_vm_state_dir(&self) -> bool {
        !matches!(self.phase, VmPhase::Terminated)
    }

    /// Effective `vm_id` under which this VM is registered in `cw-metal-holder`
    /// (`holder_vm_id` for claimed warm standbys, `vm_id` otherwise).
    pub fn effective_holder_vm_id(&self) -> &str {
        self.holder_vm_id.as_deref().unwrap_or(&self.vm_id)
    }

    /// Effective unprivileged UID of the running VMM process (`vmm_uid` for
    /// claimed warm standbys, `uid` otherwise).
    pub const fn effective_vmm_uid(&self) -> u32 {
        match self.vmm_uid {
            Some(uid) => uid,
            None => self.uid,
        }
    }

    /// Effective unprivileged GID of the running VMM process (`vmm_gid` for
    /// claimed warm standbys, `gid` otherwise).
    pub const fn effective_vmm_gid(&self) -> u32 {
        match self.vmm_gid {
            Some(gid) => gid,
            None => self.gid,
        }
    }
}

/// Manages atomic persistence and tamper-isolated reads of
/// `<state_root>/control/vms/<vm_id>.json`.
#[derive(Clone, Debug)]
pub struct ControlManifestStore {
    state_root: PathBuf,
    control_root: PathBuf,
    vms_dir: PathBuf,
}

impl ControlManifestStore {
    /// Initialize `<state_root>/control` and `<state_root>/control/vms` with
    /// strict `0700 root:root` permissions, refusing symlinks.
    pub fn new(state_root: impl AsRef<Path>) -> Result<Self, WorkerError> {
        let state_root = state_root.as_ref().to_path_buf();
        let control_root = state_root.join(CONTROL_DIR_NAME);
        let vms_dir = control_root.join(CONTROL_VMS_DIR_NAME);
        ensure_private_dir(&control_root)?;
        ensure_private_dir(&vms_dir)?;
        Ok(Self {
            state_root,
            control_root,
            vms_dir,
        })
    }

    /// Open an existing control manifest store without creating directories
    /// if `<state_root>/control/vms` does not exist yet.
    pub fn open_existing(state_root: impl AsRef<Path>) -> Result<Option<Self>, WorkerError> {
        let state_root = state_root.as_ref().to_path_buf();
        let control_root = state_root.join(CONTROL_DIR_NAME);
        let vms_dir = control_root.join(CONTROL_VMS_DIR_NAME);
        match fs::symlink_metadata(&vms_dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(WorkerError::Vmm(format!(
                        "refusing non-directory or symlink control manifest dir {}",
                        vms_dir.display()
                    )));
                }
                Ok(Some(Self {
                    state_root,
                    control_root,
                    vms_dir,
                }))
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(WorkerError::Vmm(format!(
                "stat control manifest dir {}: {err}",
                vms_dir.display()
            ))),
        }
    }

    /// Return `<state_root>/control/vms`.
    pub fn vms_dir(&self) -> &Path {
        &self.vms_dir
    }

    /// Resolve `<state_root>/control/vms/<vm_id>.json` after validating
    /// `vm_id` and verifying tamper isolation outside `<state_root>/vms/`.
    pub fn manifest_path(&self, vm_id: &str) -> Result<PathBuf, WorkerError> {
        validate_vm_id(vm_id).map_err(WorkerError::InvalidRequest)?;
        let path = self.vms_dir.join(format!("{vm_id}.json"));
        let untrusted_vms_root = self.state_root.join("vms");
        if path.starts_with(&untrusted_vms_root) {
            return Err(WorkerError::Vmm(format!(
                "control manifest path {} must never live inside {}",
                path.display(),
                untrusted_vms_root.display()
            )));
        }
        Ok(path)
    }

    /// Atomically persist `manifest` to `<state_root>/control/vms/<vm_id>.json`
    /// via temp-file (`O_CREAT | O_EXCL | O_NOFOLLOW`, `0600 root:root`) +
    /// `fsync` + `rename` + directory `fsync`.
    pub fn write_atomic(&self, manifest: &VmControlManifest) -> Result<PathBuf, WorkerError> {
        if manifest.schema_version != CONTROL_MANIFEST_SCHEMA_VERSION {
            return Err(WorkerError::InvalidRequest(format!(
                "unsupported control manifest schema_version {}",
                manifest.schema_version
            )));
        }
        if let Some(digest) = manifest.runtime_artifact_sha256.as_deref()
            && !is_valid_sha256_hex(digest)
        {
            return Err(WorkerError::InvalidRequest(format!(
                "invalid runtime_artifact_sha256 {digest:?} in control manifest"
            )));
        }
        let target = self.manifest_path(&manifest.vm_id)?;
        ensure_private_dir(&self.control_root)?;
        ensure_private_dir(&self.vms_dir)?;

        let payload = serde_json::to_vec_pretty(manifest).map_err(|err| {
            WorkerError::Vmm(format!(
                "serialize control manifest for {}: {err}",
                manifest.vm_id
            ))
        })?;

        let tmp_path = self.vms_dir.join(format!(
            "{TEMP_PREFIX}{}-{}",
            manifest.vm_id,
            uuid::Uuid::new_v4()
        ));
        let write_res = (|| -> Result<(), WorkerError> {
            let mut file = create_exclusive_private_file(&tmp_path)?;
            file.write_all(&payload).map_err(|err| {
                WorkerError::Vmm(format!(
                    "write temp control manifest {}: {err}",
                    tmp_path.display()
                ))
            })?;
            file.sync_all().map_err(|err| {
                WorkerError::Vmm(format!(
                    "fsync temp control manifest {}: {err}",
                    tmp_path.display()
                ))
            })?;
            Ok(())
        })();

        if let Err(err) = write_res {
            // Best-effort removal of incomplete temp file on write/fsync failure.
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }

        if let Err(err) = fs::rename(&tmp_path, &target) {
            let _ = fs::remove_file(&tmp_path);
            return Err(WorkerError::Vmm(format!(
                "atomically rename control manifest {} -> {}: {err}",
                tmp_path.display(),
                target.display()
            )));
        }

        sync_dir(&self.vms_dir)?;
        Ok(target)
    }

    /// Read and validate `<state_root>/control/vms/<vm_id>.json`, refusing
    /// symlinks, hardlinks, group/world-accessible permissions, or mismatched
    /// `vm_id` / `schema_version`.
    pub fn read(&self, vm_id: &str) -> Result<Option<VmControlManifest>, WorkerError> {
        let path = self.manifest_path(vm_id)?;
        let raw = match read_private_regular_file(&path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(WorkerError::Vmm(format!(
                    "read control manifest {}: {err}",
                    path.display()
                )));
            }
        };
        let manifest: VmControlManifest = serde_json::from_slice(&raw).map_err(|err| {
            WorkerError::Vmm(format!("parse control manifest {}: {err}", path.display()))
        })?;
        if manifest.schema_version != CONTROL_MANIFEST_SCHEMA_VERSION {
            return Err(WorkerError::Vmm(format!(
                "control manifest {} has unsupported schema_version {}",
                path.display(),
                manifest.schema_version
            )));
        }
        if manifest.vm_id != vm_id {
            return Err(WorkerError::Vmm(format!(
                "control manifest {} vm_id mismatch: expected {vm_id:?}, got {:?}",
                path.display(),
                manifest.vm_id
            )));
        }
        Ok(Some(manifest))
    }

    /// Remove `<state_root>/control/vms/<vm_id>.json` if present.
    pub fn remove(&self, vm_id: &str) -> Result<(), WorkerError> {
        let path = self.manifest_path(vm_id)?;
        match fs::remove_file(&path) {
            Ok(()) => {
                sync_dir(&self.vms_dir)?;
                Ok(())
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(WorkerError::Vmm(format!(
                "remove control manifest {}: {err}",
                path.display()
            ))),
        }
    }

    /// Load all valid persisted manifests from `<state_root>/control/vms/`,
    /// ignoring any leftover `.tmp-*` crash fragments.
    pub fn list_all(&self) -> Result<Vec<VmControlManifest>, WorkerError> {
        let entries = match fs::read_dir(&self.vms_dir) {
            Ok(entries) => entries,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => {
                return Err(WorkerError::Vmm(format!(
                    "read control manifest dir {}: {err}",
                    self.vms_dir.display()
                )));
            }
        };
        let mut manifests = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|err| {
                WorkerError::Vmm(format!(
                    "iterate control manifest dir {}: {err}",
                    self.vms_dir.display()
                ))
            })?;
            let file_name = entry.file_name();
            let Some(name_str) = file_name.to_str() else {
                continue;
            };
            if name_str.starts_with(TEMP_PREFIX) {
                continue;
            }
            let Some(vm_id) = name_str.strip_suffix(".json") else {
                continue;
            };
            if let Some(manifest) = self.read(vm_id)? {
                manifests.push(manifest);
            }
        }
        manifests.sort_by(|a, b| a.vm_id.cmp(&b.vm_id));
        Ok(manifests)
    }

    /// Collect all `runtime_artifact_sha256` digests referenced by live VMs
    /// so [`crate::runtime_cache::RuntimeArtifactCache::gc_unreferenced`]
    /// retains every backing binary/image still in use.
    pub fn referenced_runtime_artifact_digests(&self) -> Result<BTreeSet<String>, WorkerError> {
        let mut digests = BTreeSet::new();
        for manifest in self.list_all()? {
            if manifest.is_live()
                && let Some(sha) = manifest.runtime_artifact_sha256
                && is_valid_sha256_hex(&sha)
            {
                digests.insert(sha);
            }
        }
        Ok(digests)
    }
}

/// Read field 22 (`starttime`, in clock ticks since boot) from `/proc/<pid>/stat`
/// to defeat PID reuse across worker restarts.
pub fn read_proc_start_ticks(pid: u32) -> Option<u64> {
    let raw = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    parse_proc_stat_start_ticks(&raw)
}

/// Parse field 22 (`starttime`) from a `/proc/<pid>/stat` line, safely handling
/// process `comm` names containing spaces or parentheses.
pub fn parse_proc_stat_start_ticks(stat_line: &str) -> Option<u64> {
    let rparen = stat_line.rfind(')')?;
    let after_comm = stat_line.get(rparen + 1..)?.trim_start();
    // Fields after `)` start at field 3 (`state`), so field 22 (`starttime`)
    // is 0-indexed offset 19.
    after_comm.split_whitespace().nth(19)?.parse().ok()
}

fn ensure_private_dir(dir: &Path) -> Result<(), WorkerError> {
    fs::create_dir_all(dir).map_err(|err| {
        WorkerError::Vmm(format!(
            "create private control dir {}: {err}",
            dir.display()
        ))
    })?;
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd as _;
        let fd = crate::fs_guard::open_dir_no_follow(dir).map_err(|err| {
            WorkerError::Vmm(format!(
                "open private control dir {} without following symlinks: {err}",
                dir.display()
            ))
        })?;
        crate::fs_guard::fchown_if_root(fd.as_raw_fd(), 0, 0).map_err(|err| {
            WorkerError::Vmm(format!(
                "fchown private control dir {}: {err}",
                dir.display()
            ))
        })?;
        crate::fs_guard::fchmod_fd(fd.as_raw_fd(), 0o700).map_err(|err| {
            WorkerError::Vmm(format!(
                "fchmod private control dir {}: {err}",
                dir.display()
            ))
        })?;
    }
    #[cfg(not(target_os = "linux"))]
    {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|err| {
            WorkerError::Vmm(format!(
                "chmod private control dir {}: {err}",
                dir.display()
            ))
        })?;
    }
    Ok(())
}

fn create_exclusive_private_file(path: &Path) -> Result<File, WorkerError> {
    #[cfg(target_os = "linux")]
    {
        use std::ffi::CString;
        use std::os::fd::{AsRawFd as _, FromRawFd as _};
        use std::os::unix::ffi::OsStrExt as _;

        let c_path = CString::new(path.as_os_str().as_bytes())
            .map_err(|err| WorkerError::Vmm(format!("invalid path {}: {err}", path.display())))?;
        // SAFETY: `c_path` is a valid NUL-terminated path and `0o600` is passed for `O_CREAT`.
        let fd = unsafe {
            libc::open(
                c_path.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600 as libc::c_uint,
            )
        };
        if fd < 0 {
            return Err(WorkerError::Vmm(format!(
                "create temp control manifest {}: {}",
                path.display(),
                io::Error::last_os_error()
            )));
        }
        // SAFETY: `fd` is a newly created descriptor owned exclusively by this `File`.
        let file = unsafe { File::from_raw_fd(fd) };
        crate::fs_guard::fchown_if_root(file.as_raw_fd(), 0, 0).map_err(|err| {
            WorkerError::Vmm(format!(
                "fchown temp control manifest {}: {err}",
                path.display()
            ))
        })?;
        crate::fs_guard::fchmod_fd(file.as_raw_fd(), 0o600).map_err(|err| {
            WorkerError::Vmm(format!(
                "fchmod temp control manifest {}: {err}",
                path.display()
            ))
        })?;
        Ok(file)
    }
    #[cfg(not(target_os = "linux"))]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|err| {
                WorkerError::Vmm(format!(
                    "create temp control manifest {}: {err}",
                    path.display()
                ))
            })
    }
}

fn read_private_regular_file(path: &Path) -> io::Result<Vec<u8>> {
    #[cfg(target_os = "linux")]
    let mut file = crate::fs_guard::open_regular_no_follow(path, libc::O_RDONLY, true)?;
    #[cfg(not(target_os = "linux"))]
    let mut file = {
        let meta = fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("refusing non-regular control manifest {}", path.display()),
            ));
        }
        File::open(path)?
    };
    let meta = file.metadata()?;
    let mode = meta.permissions().mode() & 0o777;
    if (mode & 0o077) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "refusing control manifest {} with overly permissive mode {mode:04o}",
                path.display()
            ),
        ));
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt as _;
        if crate::fs_guard::is_effective_root() && meta.uid() != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "refusing non-root control manifest {} (uid={})",
                    path.display(),
                    meta.uid()
                ),
            ));
        }
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn sync_dir(dir: &Path) -> Result<(), WorkerError> {
    let file = File::open(dir).map_err(|err| {
        WorkerError::Vmm(format!(
            "open control dir {} for fsync: {err}",
            dir.display()
        ))
    })?;
    file.sync_all()
        .map_err(|err| WorkerError::Vmm(format!("fsync control dir {}: {err}", dir.display())))
}

#[cfg(test)]
#[path = "control_manifest_tests.rs"]
mod tests;
