//! Warm single-use Phase 1 OCI pull VM pool (Wave 1B 4a, #8109).
//!
//! Parks at most 1 pre-booted, zero-secret Phase 1 pull VM with a pre-assigned
//! sparse staging `image.raw` disk (running under a dedicated non-tenant pull
//! UID). Claiming it consumes the parked handle (enforcing single-use) and
//! immediately triggers an asynchronous replacement boot in the background.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use tokio::io::BufReader;
use tokio::sync::Notify;

use crate::error::WorkerError;
use crate::hosted_guest_launcher::SupervisorChild;

/// Env opt-out for parking 1 pre-booted zero-secret Phase 1 Pull VM (enabled
/// by default; set to `0`, `false`, `no`, or `off` to disable).
pub const CW_METAL_WARM_PULL_VM_ENABLED_ENV: &str = "CW_METAL_WARM_PULL_VM_ENABLED";

/// Env opt-out for in-KVM per-layer `.erofs` caching + guest overlayfs on
/// custom OCI images (Wave 1B 3b, `For #8109`; enabled by default, set to
/// `0`, `false`, `no`, or `off` to force legacy ext4 `/image/lower` unpack).
pub const CW_METAL_EROFS_LAYERS_ENABLED_ENV: &str = "CW_METAL_EROFS_LAYERS_ENABLED";

pub(crate) const WARM_PULL_VM_VCPUS: u32 = 2;
pub(crate) const WARM_PULL_VM_MEMORY_MIB: u32 = 1024;
pub(crate) const WARM_PULL_VM_RETRY_BACKOFF: Duration = Duration::from_secs(5);

pub(crate) fn parse_warm_pull_vm_enabled(raw: Option<&str>) -> bool {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => true,
        Some(v) => !matches!(
            v.to_ascii_lowercase().as_str(),
            "0" | "false" | "no" | "off"
        ),
    }
}

pub(crate) fn parse_erofs_layers_enabled(raw: Option<&str>) -> bool {
    parse_warm_pull_vm_enabled(raw)
}

/// Verify, seal (`chown target_owner`, `chmod 0444`), and atomically move any
/// newly uploaded opaque `<digest>.erofs` layer blobs out of
/// `staged_out_dir/erofs-layers` into `shared_erofs_cache_dir`, then remove
/// the staging subdirectory so `seal_oci_cache_dir_for_publish` sees only
/// `image.raw` and `record.json`.
///
/// The host never parses or mounts any `.erofs` file; it verifies only file
/// type (regular, no symlink, `nlink == 1`), digest filename, read-only mode,
/// and 4 KiB block alignment.
pub(crate) fn promote_staged_erofs_layers(
    staged_out_dir: &Path,
    shared_erofs_cache_dir: &Path,
    target_owner: Option<(u32, u32)>,
) -> Result<usize, WorkerError> {
    let staged_layers_dir =
        staged_out_dir.join(codewire_local_vmm::erofs_cache::STAGED_EROFS_LAYERS_DIR);
    if !staged_layers_dir.exists() {
        return Ok(0);
    }

    let (_dir_fd, seen) = crate::fs_guard::seal_dir_tree_fd(
        &staged_layers_dir,
        target_owner,
        0o700,
        0o444,
        false,
        None,
    )?;

    fs::create_dir_all(shared_erofs_cache_dir).map_err(|err| {
        WorkerError::Vmm(format!(
            "create shared EROFS layer cache dir {}: {err}",
            shared_erofs_cache_dir.display()
        ))
    })?;
    fs::set_permissions(shared_erofs_cache_dir, fs::Permissions::from_mode(0o755)).map_err(
        |err| {
            WorkerError::Vmm(format!(
                "chmod shared EROFS layer cache dir {}: {err}",
                shared_erofs_cache_dir.display()
            ))
        },
    )?;

    let mut promoted = 0usize;
    for filename in seen {
        let Some(digest) = filename.strip_suffix(".erofs") else {
            return Err(WorkerError::Vmm(format!(
                "unexpected non-erofs entry in staged erofs-layers: {filename}"
            )));
        };
        if !codewire_vmm_guest_probe::erofs_layer::is_valid_layer_digest(digest) {
            return Err(WorkerError::Vmm(format!(
                "invalid EROFS layer filename in staged erofs-layers: {filename}"
            )));
        }
        let src = staged_layers_dir.join(&filename);
        codewire_local_vmm::erofs_cache::admit_erofs_layer_file(&src).map_err(|err| {
            WorkerError::Vmm(format!(
                "staged EROFS layer {} failed admission: {err}",
                src.display()
            ))
        })?;
        let dst = shared_erofs_cache_dir.join(&filename);
        if dst.exists() {
            let _ = fs::remove_file(&src);
        } else {
            fs::rename(&src, &dst).map_err(|err| {
                WorkerError::Vmm(format!(
                    "promote EROFS layer {} -> {}: {err}",
                    src.display(),
                    dst.display()
                ))
            })?;
            promoted += 1;
        }
    }

    fs::remove_dir_all(&staged_layers_dir).map_err(|err| {
        WorkerError::Vmm(format!(
            "remove staged erofs-layers dir {}: {err}",
            staged_layers_dir.display()
        ))
    })?;
    Ok(promoted)
}

/// A parked, zero-secret, single-use Phase 1 pull supervisor child ready to
/// accept one `HostedSupervisorPullActivate` command on stdin.
pub(crate) struct ParkedPullVm {
    pub(crate) child: SupervisorChild,
    pub(crate) stdout: BufReader<tokio::process::ChildStdout>,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) seq: u64,
    pub(crate) engine_root: PathBuf,
    pub(crate) helper_cgroup: Option<crate::fs_guard::EphemeralHelperCgroup>,
    pub(crate) pid: u32,
}

/// Single-slot warm pool for a pre-booted Phase 1 OCI pull VM.
pub(crate) struct WarmPullVmState {
    enabled: bool,
    parked: Mutex<Option<ParkedPullVm>>,
    refill_notify: Notify,
}

impl WarmPullVmState {
    pub(crate) fn new(enabled: bool) -> Self {
        Self {
            enabled,
            parked: Mutex::new(None),
            refill_notify: Notify::new(),
        }
    }

    pub(crate) fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub(crate) fn has_parked(&self) -> bool {
        self.parked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some()
    }

    /// Claim the parked single-use pull VM if one is ready, immediately
    /// signalling the background refiller to boot an async replacement.
    pub(crate) fn take_parked(&self) -> Option<ParkedPullVm> {
        let taken = self
            .parked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if self.enabled {
            self.refill_notify.notify_one();
        }
        taken
    }

    /// Install a freshly pre-booted pull VM into the single slot, returning
    /// any displaced entry so the caller can stop it cleanly.
    pub(crate) fn install_parked(&self, vm: ParkedPullVm) -> Option<ParkedPullVm> {
        self.parked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .replace(vm)
    }

    pub(crate) async fn wait_for_refill_signal(&self) {
        self.refill_notify.notified().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn warm_pull_vm_defaults_enabled_and_honors_opt_out() {
        assert!(parse_warm_pull_vm_enabled(None));
        assert!(parse_warm_pull_vm_enabled(Some("")));
        assert!(parse_warm_pull_vm_enabled(Some("1")));
        assert!(parse_warm_pull_vm_enabled(Some("true")));
        assert!(!parse_warm_pull_vm_enabled(Some("0")));
        assert!(!parse_warm_pull_vm_enabled(Some("false")));
        assert!(!parse_warm_pull_vm_enabled(Some("NO")));
        assert!(!parse_warm_pull_vm_enabled(Some("off")));
    }

    #[test]
    fn erofs_layers_flag_defaults_enabled_and_honors_opt_out() {
        assert!(parse_erofs_layers_enabled(None));
        assert!(parse_erofs_layers_enabled(Some("1")));
        assert!(!parse_erofs_layers_enabled(Some("0")));
        assert!(!parse_erofs_layers_enabled(Some("false")));
    }

    #[test]
    fn promote_staged_erofs_layers_seals_and_moves_valid_blobs() {
        let dir = tempfile::tempdir().unwrap();
        let staged_out = dir.path().join("out");
        let staged_layers = staged_out.join("erofs-layers");
        let shared_cache = dir.path().join("erofs-layer-cache");
        fs::create_dir_all(&staged_layers).unwrap();

        let digest = "a".repeat(64);
        let blob_path = staged_layers.join(format!("{digest}.erofs"));
        fs::write(&blob_path, vec![0x42_u8; 4096]).unwrap();

        let promoted = promote_staged_erofs_layers(&staged_out, &shared_cache, None).unwrap();
        assert_eq!(promoted, 1);
        assert!(!staged_layers.exists());
        let final_blob = shared_cache.join(format!("{digest}.erofs"));
        assert!(final_blob.is_file());
        assert_eq!(
            fs::metadata(&final_blob).unwrap().permissions().mode() & 0o777,
            0o444
        );
    }

    #[test]
    fn empty_warm_pull_state_returns_none_and_reports_enabled_flag() {
        let enabled = WarmPullVmState::new(true);
        assert!(enabled.is_enabled());
        assert!(!enabled.has_parked());
        assert!(enabled.take_parked().is_none());

        let disabled = WarmPullVmState::new(false);
        assert!(!disabled.is_enabled());
        assert!(!disabled.has_parked());
        assert!(disabled.take_parked().is_none());
    }
}
