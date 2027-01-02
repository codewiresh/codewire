//! Golden-forked Phase-1 OCI pull VM pool (For #9049).
//!
//! Captures a single golden snapshot of the zero-secret Phase-1 Pull VM and
//! `MAP_PRIVATE` CoW-forks disposable single-use pull VMs on demand under a
//! bounded concurrency semaphore so N concurrent cold OCI pulls start in
//! <50 ms with 0 idle RAM.

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use codewire_local_vmm::pod_runtime::metal_guest::{
    SealedGoldenPullHandle, verify_sealed_golden_pull_handle,
};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};

use crate::error::WorkerError;
use crate::hosted_guest_launcher::{SupervisorChild, stop_supervisor_child_with_timeout};

/// Env opt-out for golden-forked Phase-1 Pull VMs (enabled by default; set to
/// `0`, `false`, `no`, or `off` to fall back to cold pull VM boots).
pub const CW_METAL_WARM_PULL_VM_ENABLED_ENV: &str = "CW_METAL_WARM_PULL_VM_ENABLED";

/// Env override for Phase-1 Pull VM vCPU count (default `4`, clamped `2..=8`).
pub const CW_METAL_PULL_VM_VCPUS_ENV: &str = "CW_METAL_PULL_VM_VCPUS";

/// Env override for Phase-1 Pull VM RAM in MiB (default `2048`, clamped `1024..=4096`).
pub const CW_METAL_PULL_VM_MEMORY_MIB_ENV: &str = "CW_METAL_PULL_VM_MEMORY_MIB";

/// Env override for maximum concurrent Phase-1 Pull VMs (default `4`, clamped `1..=16`).
pub const CW_METAL_PULL_VM_MAX_CONCURRENT_ENV: &str = "CW_METAL_PULL_VM_MAX_CONCURRENT";

/// Env opt-out for in-KVM per-layer `.erofs` caching + guest overlayfs on
/// custom OCI images (Wave 1B 3b, `For #8109`; enabled by default, set to
/// `0`, `false`, `no`, or `off` to force legacy ext4 `/image/lower` unpack).
pub const CW_METAL_EROFS_LAYERS_ENABLED_ENV: &str = "CW_METAL_EROFS_LAYERS_ENABLED";

pub(crate) const DEFAULT_PULL_VM_VCPUS: u32 = 4;
pub(crate) const MIN_PULL_VM_VCPUS: u32 = 2;
pub(crate) const MAX_PULL_VM_VCPUS: u32 = 8;

pub(crate) const DEFAULT_PULL_VM_MEMORY_MIB: u32 = 2048;
pub(crate) const MIN_PULL_VM_MEMORY_MIB: u32 = 1024;
pub(crate) const MAX_PULL_VM_MEMORY_MIB: u32 = 4096;

pub(crate) const DEFAULT_PULL_VM_MAX_CONCURRENT: usize = 4;
pub(crate) const MAX_PULL_VM_MAX_CONCURRENT: usize = 16;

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

pub(crate) fn parse_bounded_u32(raw: Option<&str>, default: u32, min: u32, max: u32) -> u32 {
    raw.and_then(|v| v.trim().parse::<u32>().ok())
        .unwrap_or(default)
        .clamp(min, max)
}

pub(crate) fn parse_pull_vm_max_concurrent(raw: Option<&str>) -> usize {
    raw.and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(DEFAULT_PULL_VM_MAX_CONCURRENT)
        .clamp(1, MAX_PULL_VM_MAX_CONCURRENT)
}

/// Configuration for golden-forked Phase-1 OCI pull VMs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct GoldenPullVmConfig {
    pub(crate) enabled: bool,
    pub(crate) vcpus: u32,
    pub(crate) memory_mib: u32,
    pub(crate) max_concurrent: usize,
}

impl GoldenPullVmConfig {
    pub(crate) fn from_env() -> Self {
        Self {
            enabled: parse_warm_pull_vm_enabled(
                std::env::var(CW_METAL_WARM_PULL_VM_ENABLED_ENV)
                    .ok()
                    .as_deref(),
            ),
            vcpus: parse_bounded_u32(
                std::env::var(CW_METAL_PULL_VM_VCPUS_ENV).ok().as_deref(),
                DEFAULT_PULL_VM_VCPUS,
                MIN_PULL_VM_VCPUS,
                MAX_PULL_VM_VCPUS,
            ),
            memory_mib: parse_bounded_u32(
                std::env::var(CW_METAL_PULL_VM_MEMORY_MIB_ENV)
                    .ok()
                    .as_deref(),
                DEFAULT_PULL_VM_MEMORY_MIB,
                MIN_PULL_VM_MEMORY_MIB,
                MAX_PULL_VM_MEMORY_MIB,
            ),
            max_concurrent: parse_pull_vm_max_concurrent(
                std::env::var(CW_METAL_PULL_VM_MAX_CONCURRENT_ENV)
                    .ok()
                    .as_deref(),
            ),
        }
    }

    #[cfg(test)]
    pub(crate) fn disabled() -> Self {
        Self {
            enabled: false,
            vcpus: DEFAULT_PULL_VM_VCPUS,
            memory_mib: DEFAULT_PULL_VM_MEMORY_MIB,
            max_concurrent: DEFAULT_PULL_VM_MAX_CONCURRENT,
        }
    }
}

/// Policy governing whether staged Phase-1 `.erofs` blobs may enter the
/// cross-tenant shared `erofs-layer-cache` directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ErofsPromotionPolicy {
    /// Untrusted pull without host-precomputed keys: refuse any promotion of
    /// guest-produced `.erofs` blobs and fall back to isolated ext4 `image.raw`.
    DenyUntrusted,
    /// Non-official Zot-mirrored custom OCI pull: reuse verified shared base
    /// layers read-only while sealing newly converted upper layers strictly
    /// inside `staged_out_dir/erofs-layers/` (never writing to the cross-tenant
    /// shared `erofs-layer-cache`).
    IsolatePerImage(BTreeSet<String>),
    /// Trusted preseed or official `docker.io/library/*` Zot pull: promote
    /// only `.erofs` blobs whose digest appears in the host-precomputed
    /// `planned_keys` set into the shared local NVMe EROFS layer cache.
    AllowPlanned(BTreeSet<String>),
}

/// Verify, seal (`chown target_owner`, `chmod 0444`), and atomically promote
/// or isolate any newly uploaded opaque `<digest>.erofs` layer blobs out of
/// `staged_out_dir/erofs-layers` according to `policy`.
///
/// The host never parses or mounts any `.erofs` file; it verifies file type
/// (regular, no symlink, `nlink == 1`), digest filename, read-only mode, 4 KiB
/// block alignment, writes a verified `.erofs.sha256` sidecar, and enforces
/// `policy` before promoting any blob into the shared cross-tenant cache.
pub(crate) fn promote_staged_erofs_layers_into_cache(
    staged_out_dir: &Path,
    nvme_cache: &crate::erofs_nvme_cache::NvmeErofsLayerCache,
    target_owner: Option<(u32, u32)>,
    policy: &ErofsPromotionPolicy,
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

    let (allowed_keys, isolate_per_image) = match policy {
        ErofsPromotionPolicy::DenyUntrusted => {
            let _ = fs::remove_dir_all(&staged_layers_dir);
            if !seen.is_empty() {
                return Err(WorkerError::Vmm(format!(
                    "refused to promote {} untrusted Phase-1 EROFS layer blob(s) into shared cache",
                    seen.len()
                )));
            }
            return Ok(0);
        }
        ErofsPromotionPolicy::IsolatePerImage(allowed) => (allowed, true),
        ErofsPromotionPolicy::AllowPlanned(allowed) => (allowed, false),
    };

    // Validate the entire staged batch against the host-precomputed allowlist
    // and file admission rules BEFORE promoting any blob into shared or
    // per-image storage, so a misbehaving Phase-1 VM cannot partially poison
    // cached layers.
    let mut validated_digests: Vec<String> = Vec::with_capacity(seen.len());
    for filename in seen {
        let Some(digest) = filename.strip_suffix(".erofs") else {
            let _ = fs::remove_dir_all(&staged_layers_dir);
            return Err(WorkerError::Vmm(format!(
                "unexpected non-erofs entry in staged erofs-layers: {filename}"
            )));
        };
        if !codewire_vmm_guest_probe::erofs_layer::is_valid_layer_digest(digest) {
            let _ = fs::remove_dir_all(&staged_layers_dir);
            return Err(WorkerError::Vmm(format!(
                "invalid EROFS layer filename in staged erofs-layers: {filename}"
            )));
        }
        if !allowed_keys.contains(digest) {
            let _ = fs::remove_dir_all(&staged_layers_dir);
            return Err(WorkerError::Vmm(format!(
                "refused to promote unplanned guest-declared EROFS layer {digest} into shared cache"
            )));
        }
        let src = staged_layers_dir.join(&filename);
        if let Err(err) = codewire_local_vmm::erofs_cache::admit_erofs_layer_file(&src) {
            let _ = fs::remove_dir_all(&staged_layers_dir);
            return Err(WorkerError::Vmm(format!(
                "staged EROFS layer {} failed admission: {err}",
                src.display()
            )));
        }
        validated_digests.push(digest.to_owned());
    }

    if isolate_per_image {
        if validated_digests.is_empty() {
            fs::remove_dir_all(&staged_layers_dir).map_err(|err| {
                WorkerError::Vmm(format!(
                    "remove empty staged erofs-layers dir {}: {err}",
                    staged_layers_dir.display()
                ))
            })?;
            return Ok(0);
        }
        for digest in &validated_digests {
            crate::erofs_nvme_cache::seal_per_image_erofs_layer_sidecar(
                &staged_layers_dir,
                digest,
                crate::erofs_nvme_cache::MAX_NVME_EROFS_LAYER_BYTES,
                target_owner,
            )?;
        }
        fs::set_permissions(&staged_layers_dir, fs::Permissions::from_mode(0o500)).map_err(
            |err| {
                WorkerError::Vmm(format!(
                    "seal per-image erofs-layers dir {}: {err}",
                    staged_layers_dir.display()
                ))
            },
        )?;
        return Ok(0);
    }

    let mut promoted = 0usize;
    for digest in validated_digests {
        let src = staged_layers_dir.join(format!("{digest}.erofs"));
        match nvme_cache.promote_staged_file(&src, &digest, None, target_owner)? {
            crate::erofs_nvme_cache::ErofsPromoteOutcome::Promoted { .. } => {
                promoted += 1;
            }
            crate::erofs_nvme_cache::ErofsPromoteOutcome::AlreadyCached { .. } => {}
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

/// Choose the EROFS promotion policy for an OCI pull given host-precomputed
/// exact layer keys (`planned_keys`):
/// - Empty `planned_keys` -> [`ErofsPromotionPolicy::DenyUntrusted`] (ext4 fallback).
/// - Trusted preseed or official `docker.io/library/*` -> [`ErofsPromotionPolicy::AllowPlanned`]
///   (promotes verified blobs into the shared local NVMe EROFS layer cache).
/// - Non-official mirrored custom OCI image -> [`ErofsPromotionPolicy::IsolatePerImage`]
///   (reuses verified shared base layers read-only; keeps upper layers isolated
///   inside the image's own directory).
pub(crate) fn select_erofs_promotion_policy(
    erofs_requested: bool,
    allow_shared_promotion: bool,
    normalized_ref: &str,
    planned_keys: &[String],
) -> ErofsPromotionPolicy {
    if !erofs_requested || planned_keys.is_empty() {
        return ErofsPromotionPolicy::DenyUntrusted;
    }
    let allowed: BTreeSet<String> = planned_keys.iter().cloned().collect();
    if allow_shared_promotion
        || crate::hosted_guest_oci_layer_singleflight::is_official_zot_library_image(normalized_ref)
    {
        ErofsPromotionPolicy::AllowPlanned(allowed)
    } else {
        ErofsPromotionPolicy::IsolatePerImage(allowed)
    }
}

/// Resolve and verify all ordered `erofs_layers` for a sealed OCI image,
/// checking image-private `<image_dir>/erofs-layers/` first and falling back
/// to the shared local NVMe [`NvmeErofsLayerCache`].
pub(crate) fn admit_image_erofs_layers(
    image_dir: &Path,
    nvme_cache: &crate::erofs_nvme_cache::NvmeErofsLayerCache,
    erofs_layers: &[String],
) -> Result<Vec<PathBuf>, WorkerError> {
    if erofs_layers.is_empty() {
        return Ok(Vec::new());
    }
    if erofs_layers.len() > codewire_vmm_guest_probe::erofs_layer::MAX_EROFS_LAYER_DISKS {
        return Err(WorkerError::InvalidRequest(format!(
            "too many EROFS layer disks: {}",
            erofs_layers.len()
        )));
    }
    let private_dir = image_dir.join(codewire_local_vmm::erofs_cache::STAGED_EROFS_LAYERS_DIR);
    let has_private_dir = private_dir.is_dir();
    let mut paths = Vec::with_capacity(erofs_layers.len());
    for digest in erofs_layers {
        if has_private_dir
            && crate::erofs_nvme_cache::erofs_layer_path(&private_dir, digest).exists()
        {
            let verified = nvme_cache.admit_per_image_layer(&private_dir, digest)?;
            paths.push(verified.path);
        } else {
            paths.push(nvme_cache.admit_layer(digest)?.path);
        }
    }
    Ok(paths)
}

/// Verify that an image-private `erofs-layers` directory contains only sealed
/// regular `<digest>.erofs` and `<digest>.erofs.sha256` files matching
/// `record_layers` (zero symlinks, zero subdirectories, zero extra files).
pub(crate) fn validate_sealed_per_image_erofs_dir(
    image_dir: &Path,
    record_layers: &[String],
) -> Result<(), WorkerError> {
    let private_dir = image_dir.join(codewire_local_vmm::erofs_cache::STAGED_EROFS_LAYERS_DIR);
    if !private_dir.exists() {
        return Ok(());
    }
    let allowed: BTreeSet<&str> = record_layers.iter().map(String::as_str).collect();
    for entry in fs::read_dir(&private_dir).map_err(|err| {
        WorkerError::Vmm(format!(
            "read sealed per-image erofs-layers dir {}: {err}",
            private_dir.display()
        ))
    })? {
        let entry = entry.map_err(WorkerError::Io)?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            return Err(WorkerError::Vmm(
                "non-UTF8 entry in sealed per-image erofs-layers dir".into(),
            ));
        };
        let digest = name_str
            .strip_suffix(crate::erofs_nvme_cache::EROFS_DIGEST_SIDECAR_SUFFIX)
            .or_else(|| name_str.strip_suffix(".erofs"))
            .ok_or_else(|| {
                WorkerError::Vmm(format!(
                    "unexpected file {name_str:?} in sealed per-image erofs-layers dir"
                ))
            })?;
        if !allowed.contains(digest) {
            return Err(WorkerError::Vmm(format!(
                "unreferenced layer {digest} in sealed per-image erofs-layers dir"
            )));
        }
        let meta = fs::symlink_metadata(entry.path()).map_err(WorkerError::Io)?;
        if !meta.file_type().is_file() || meta.permissions().mode() & 0o222 != 0 {
            return Err(WorkerError::Vmm(format!(
                "non-regular or writable entry {name_str:?} in sealed per-image erofs-layers dir"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn promote_staged_erofs_layers(
    staged_out_dir: &Path,
    shared_erofs_cache_dir: &Path,
    target_owner: Option<(u32, u32)>,
    policy: &ErofsPromotionPolicy,
) -> Result<usize, WorkerError> {
    let cache = crate::erofs_nvme_cache::NvmeErofsLayerCache::new(
        shared_erofs_cache_dir.to_path_buf(),
        crate::erofs_nvme_cache::DEFAULT_NVME_EROFS_MAX_ENTRIES,
        crate::erofs_nvme_cache::DEFAULT_NVME_EROFS_MAX_BYTES,
    )
    .with_strict_sidecar(true);
    promote_staged_erofs_layers_into_cache(staged_out_dir, &cache, target_owner, policy)
}

/// Failure from exchanging a pull command with a Phase-1 OCI pull supervisor.
#[derive(Debug)]
pub(crate) enum PullExchangeError {
    /// A golden-forked pull VM failed to start or died before replying;
    /// caller must clean up its staging dir and fall back to a fresh cold
    /// Phase-1 pull VM.
    StandbyUnhealthy(String),
    /// Non-fallback failure (cold pull error or malformed reply).
    Fatal(WorkerError),
}

/// Returns `true` when a `PullOciImageFromGolden` failure indicates a broken
/// or incompatible golden pull VM fork (rather than an OCI image/registry
/// pull failure at `SetupFailed`), so `cw-metal-worker` should invalidate the
/// cached golden pull snapshot and fall back to a fresh cold Phase-1 pull VM.
pub(crate) fn should_fallback_golden_pull_error(
    err: &codewire_local_vmm::pod_runtime::PodRuntimeError,
) -> bool {
    match err {
        codewire_local_vmm::pod_runtime::PodRuntimeError::OciPull(oci) => {
            oci.should_fallback_from_golden()
        }
        codewire_local_vmm::pod_runtime::PodRuntimeError::Setting(msg) => {
            msg.to_ascii_lowercase().contains("golden")
        }
        codewire_local_vmm::pod_runtime::PodRuntimeError::Io(_) => true,
        _ => false,
    }
}

/// Backwards-compatible fallback classifier for older supervisor error strings
/// emitted without the typed `GoldenPullFallback` reply variant.
pub(crate) fn is_legacy_golden_pull_fallback_message(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    lower.contains("golden") || lower.contains("exited before completing image unpack")
}

struct ReadyGoldenPull {
    key: String,
    bundle_dir: PathBuf,
    handle: Arc<SealedGoldenPullHandle>,
}

/// Manages the single zero-secret Phase-1 Pull VM golden snapshot (0 idle RAM)
/// and the bounded concurrency semaphore gating on-demand `MAP_PRIVATE` CoW
/// pull VM forks.
pub(crate) struct GoldenPullVmState {
    config: GoldenPullVmConfig,
    root_dir: PathBuf,
    staging_dir: PathBuf,
    shutting_down: AtomicBool,
    concurrency: Arc<Semaphore>,
    ready: Mutex<Option<ReadyGoldenPull>>,
    capture_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
    capture_notify: Notify,
}

impl GoldenPullVmState {
    pub(crate) fn new(root_dir: PathBuf, staging_dir: PathBuf, config: GoldenPullVmConfig) -> Self {
        Self {
            concurrency: Arc::new(Semaphore::new(config.max_concurrent.max(1))),
            config,
            root_dir,
            staging_dir,
            shutting_down: AtomicBool::new(false),
            ready: Mutex::new(None),
            capture_task: Mutex::new(None),
            capture_notify: Notify::new(),
        }
    }

    /// Create and permission the published root (`0700` root-only) and sibling
    /// staging root (`0711` traversable by unprivileged pull UIDs). Fails
    /// closed if `staging_dir` is nested inside `root_dir`, where `0700` would
    /// block unprivileged pull supervisors with `EACCES`.
    pub(crate) fn prepare_capture_dirs(&self) -> Result<(), WorkerError> {
        if self.staging_dir.starts_with(&self.root_dir) {
            return Err(WorkerError::Vmm(format!(
                "golden pull VM staging dir {} must not be nested inside 0700 root {}",
                self.staging_dir.display(),
                self.root_dir.display()
            )));
        }
        fs::create_dir_all(&self.root_dir).map_err(|err| {
            WorkerError::Vmm(format!(
                "create golden pull VM root {}: {err}",
                self.root_dir.display()
            ))
        })?;
        fs::set_permissions(&self.root_dir, fs::Permissions::from_mode(0o700)).map_err(|err| {
            WorkerError::Vmm(format!(
                "chmod golden pull VM root {}: {err}",
                self.root_dir.display()
            ))
        })?;
        fs::create_dir_all(&self.staging_dir).map_err(|err| {
            WorkerError::Vmm(format!(
                "create golden pull VM staging dir {}: {err}",
                self.staging_dir.display()
            ))
        })?;
        fs::set_permissions(&self.staging_dir, fs::Permissions::from_mode(0o711)).map_err(
            |err| {
                WorkerError::Vmm(format!(
                    "chmod golden pull VM staging dir {}: {err}",
                    self.staging_dir.display()
                ))
            },
        )?;
        Ok(())
    }

    pub(crate) fn config(&self) -> GoldenPullVmConfig {
        self.config
    }

    pub(crate) fn is_enabled(&self) -> bool {
        self.config.enabled
    }

    #[cfg(test)]
    pub(crate) fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    pub(crate) fn staging_dir(&self) -> &Path {
        &self.staging_dir
    }

    pub(crate) fn dir_for_key(&self, key: &str) -> PathBuf {
        self.root_dir.join(key)
    }

    pub(crate) fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::Acquire)
    }

    pub(crate) fn has_ready_for(&self, key: &str) -> bool {
        self.ready
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .is_some_and(|entry| entry.key == key)
    }

    #[cfg(test)]
    pub(crate) fn available_permits(&self) -> usize {
        self.concurrency.available_permits()
    }

    pub(crate) fn set_capture_task(&self, handle: tokio::task::JoinHandle<()>) {
        if let Some(prev) = self
            .capture_task
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .replace(handle)
        {
            prev.abort();
        }
    }

    pub(crate) fn take_capture_task(&self) -> Option<tokio::task::JoinHandle<()>> {
        self.capture_task
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }

    /// Acquire one permit from the bounded Phase-1 Pull VM concurrency
    /// semaphore.
    pub(crate) async fn acquire_pull_permit(&self) -> Result<OwnedSemaphorePermit, WorkerError> {
        Arc::clone(&self.concurrency)
            .acquire_owned()
            .await
            .map_err(|_| WorkerError::Vmm("golden pull VM semaphore closed".into()))
    }

    /// Attempt to rehydrate an already-sealed golden pull VM bundle from disk
    /// matching `expected_key` on startup, pruning stale keys in `root_dir`.
    pub(crate) fn rehydrate_for_key(&self, expected_key: &str) -> bool {
        if !self.config.enabled || self.is_shutting_down() {
            return false;
        }
        let bundle_dir = self.dir_for_key(expected_key);
        if !bundle_dir.is_dir() {
            return false;
        }
        match verify_sealed_golden_pull_handle(&bundle_dir) {
            Ok(handle) if handle.manifest().key == expected_key => {
                self.install_sealed(expected_key.to_owned(), bundle_dir, handle);
                true
            }
            Ok(_) | Err(_) => {
                // Corrupt or stale on-disk bundle; remove so capturer rebuilds it.
                let _ = fs::remove_dir_all(&bundle_dir);
                false
            }
        }
    }

    /// Return the verified golden pull VM bundle for `expected_key` after an
    /// `O(1)` `lstat` integrity check. On miss or tamper, fails closed and
    /// signals the background capturer so the caller falls back to a cold pull.
    pub(crate) fn get_verified(
        &self,
        expected_key: &str,
    ) -> Option<(PathBuf, Arc<SealedGoldenPullHandle>)> {
        if !self.config.enabled || self.is_shutting_down() {
            return None;
        }
        let candidate = {
            let guard = self.ready.lock().unwrap_or_else(PoisonError::into_inner);
            guard
                .as_ref()
                .filter(|entry| entry.key == expected_key)
                .map(|entry| (entry.bundle_dir.clone(), Arc::clone(&entry.handle)))
        }?;
        if candidate.1.validate_unchanged(&candidate.0).is_ok() {
            return Some(candidate);
        }
        self.invalidate(expected_key);
        None
    }

    /// Install a freshly sealed golden pull VM bundle and prune any older
    /// keys under `root_dir`.
    pub(crate) fn install_sealed(
        &self,
        key: String,
        bundle_dir: PathBuf,
        handle: SealedGoldenPullHandle,
    ) {
        if !self.config.enabled || self.is_shutting_down() {
            return;
        }
        {
            let mut guard = self.ready.lock().unwrap_or_else(PoisonError::into_inner);
            *guard = Some(ReadyGoldenPull {
                key: key.clone(),
                bundle_dir,
                handle: Arc::new(handle),
            });
        }
        self.prune_stale_keys(&key);
    }

    /// Drop any cached golden pull VM bundle for `key` and wake the background
    /// capturer to rebuild it.
    pub(crate) fn invalidate(&self, key: &str) {
        let removed_dir = {
            let mut guard = self.ready.lock().unwrap_or_else(PoisonError::into_inner);
            if guard.as_ref().is_some_and(|entry| entry.key == key) {
                guard.take().map(|entry| entry.bundle_dir)
            } else {
                None
            }
        };
        if let Some(dir) = removed_dir {
            // Best-effort cleanup of invalidated bundle; capturer will recreate.
            let _ = fs::remove_dir_all(dir);
        }
        if self.config.enabled && !self.is_shutting_down() {
            self.capture_notify.notify_one();
        }
    }

    fn prune_stale_keys(&self, keep_key: &str) {
        let Ok(entries) = fs::read_dir(&self.root_dir) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if name_str == keep_key || name_str.starts_with('.') {
                continue;
            }
            // Best-effort cleanup of superseded golden pull snapshot dirs.
            let _ = fs::remove_dir_all(entry.path());
        }
    }

    pub(crate) async fn wait_for_capture_signal(&self) {
        let notified = self.capture_notify.notified();
        if self.is_shutting_down() {
            return;
        }
        notified.await;
    }

    /// Shut down the golden pull VM capturer cleanly and remove any leftover
    /// staging directories while preserving the sealed golden bundle on disk
    /// for instant post-restart rehydration.
    pub(crate) async fn shutdown_and_drain(&self, stop_timeout: Duration) {
        self.shutting_down.store(true, Ordering::Release);
        self.capture_notify.notify_waiters();
        if let Some(mut handle) = self.take_capture_task()
            && tokio::time::timeout(stop_timeout, &mut handle)
                .await
                .is_err()
        {
            handle.abort();
            let _ = handle.await;
        }
        // Best-effort cleanup of any in-flight capture staging directory.
        let _ = fs::remove_dir_all(&self.staging_dir);
    }
}

/// Verify, chown to `target_owner` (root), seal permissions (`0700` dirs,
/// `0400` metadata, `0444` `vmm/memory-ranges` for shared RO `MAP_PRIVATE`
/// hardlinking), and verify SHA-256 digests of a staged golden pull VM bundle.
pub(crate) fn seal_golden_pull_bundle_for_publish(
    staged_dir: &Path,
    target_owner: Option<(u32, u32)>,
) -> Result<SealedGoldenPullHandle, WorkerError> {
    let (_root_fd, _) =
        crate::fs_guard::seal_dir_tree_fd(staged_dir, target_owner, 0o700, 0o400, true, None)?;
    let mem_path = staged_dir.join("vmm").join("memory-ranges");
    fs::set_permissions(&mem_path, fs::Permissions::from_mode(0o444)).map_err(|err| {
        WorkerError::Vmm(format!(
            "chmod golden pull memory-ranges {}: {err}",
            mem_path.display()
        ))
    })?;
    verify_sealed_golden_pull_handle(staged_dir).map_err(|err| {
        WorkerError::Vmm(format!(
            "verify sealed golden pull bundle {}: {err}",
            staged_dir.display()
        ))
    })
}

/// Stage a per-pull restore directory inside the pull UID's `engine_root` from
/// the shared root-owned golden pull bundle:
/// - `memory-ranges`: hardlinked from `0444` root-owned golden file so all N
///   concurrent pull VMs share the same host page cache via `MAP_PRIVATE` CoW
/// - `image.raw`: O(1) `FICLONE` reflinked (or sparse-copied) `0600` pull-UID
/// - `config.json`, `state.json`, `seed.raw`: copied `0400` pull-UID
pub(crate) fn stage_golden_pull_bundle_for_vm(
    golden_dir: &Path,
    dst_dir: &Path,
    uid: u32,
    gid: u32,
) -> Result<(), WorkerError> {
    fs::create_dir_all(dst_dir).map_err(|err| {
        WorkerError::Vmm(format!(
            "create golden pull stage dir {}: {err}",
            dst_dir.display()
        ))
    })?;
    fs::set_permissions(dst_dir, fs::Permissions::from_mode(0o700)).map_err(|err| {
        WorkerError::Vmm(format!(
            "chmod golden pull stage dir {}: {err}",
            dst_dir.display()
        ))
    })?;

    let src_mem = golden_dir.join("vmm").join("memory-ranges");
    let dst_mem = dst_dir.join("memory-ranges");
    if fs::hard_link(&src_mem, &dst_mem).is_err() {
        fs::copy(&src_mem, &dst_mem).map_err(|err| {
            WorkerError::Vmm(format!(
                "copy golden pull memory-ranges {} -> {}: {err}",
                src_mem.display(),
                dst_mem.display()
            ))
        })?;
        fs::set_permissions(&dst_mem, fs::Permissions::from_mode(0o444))
            .map_err(|err| WorkerError::Vmm(format!("chmod {}: {err}", dst_mem.display())))?;
    }

    for (src_rel, dst_name) in [
        ("vmm/config.json", "config.json"),
        ("vmm/state.json", "state.json"),
        ("disks/seed.raw", "seed.raw"),
    ] {
        let src = golden_dir.join(src_rel);
        let dst = dst_dir.join(dst_name);
        fs::copy(&src, &dst).map_err(|err| {
            WorkerError::Vmm(format!(
                "copy golden pull {} -> {}: {err}",
                src.display(),
                dst.display()
            ))
        })?;
        fs::set_permissions(&dst, fs::Permissions::from_mode(0o400))
            .map_err(|err| WorkerError::Vmm(format!("chmod {}: {err}", dst.display())))?;
        crate::fs_guard::chown_no_follow_if_root(&dst, uid, gid)
            .map_err(|err| WorkerError::Vmm(format!("fchown {}: {err}", dst.display())))?;
    }

    let src_img = golden_dir.join("disks").join("image.raw");
    let dst_img = dst_dir.join("image.raw");
    crate::disk_io::copy_regular_reflink_or_sparse(&src_img, &dst_img, 0o600, false).map_err(
        |err| {
            WorkerError::Vmm(format!(
                "reflink golden pull image.raw {} -> {}: {err}",
                src_img.display(),
                dst_img.display()
            ))
        },
    )?;
    crate::fs_guard::chown_no_follow_if_root(&dst_img, uid, gid)
        .map_err(|err| WorkerError::Vmm(format!("fchown {}: {err}", dst_img.display())))?;

    crate::fs_guard::chown_no_follow_if_root(dst_dir, uid, gid)
        .map_err(|err| WorkerError::Vmm(format!("fchown {}: {err}", dst_dir.display())))?;
    Ok(())
}

/// Send one newline-delimited JSON command to a Phase-1 OCI pull supervisor
/// and read its single JSON reply line, reaping or stopping the child on
/// every exit path.
pub(crate) async fn exchange_pull_supervisor_command(
    mut child: SupervisorChild,
    reader: Option<BufReader<tokio::process::ChildStdout>>,
    req_line: &str,
    allow_cold_fallback: bool,
    stop_timeout: Duration,
) -> Result<String, PullExchangeError> {
    if let Some(mut stdin) = child.stdin.take() {
        if let Err(err) = stdin.write_all(req_line.as_bytes()).await {
            stop_supervisor_child_with_timeout(child, stop_timeout).await;
            return Err(if allow_cold_fallback {
                PullExchangeError::StandbyUnhealthy(format!(
                    "write golden pull supervisor stdin: {err}"
                ))
            } else {
                PullExchangeError::Fatal(WorkerError::Vmm(format!(
                    "write pull_oci_image stdin: {err}"
                )))
            });
        }
        // Best-effort EOF signal on stdin; supervisor exits on broken pipe.
        let _ = stdin.shutdown().await;
    } else if allow_cold_fallback {
        stop_supervisor_child_with_timeout(child, stop_timeout).await;
        return Err(PullExchangeError::StandbyUnhealthy(
            "golden pull supervisor stdin missing".into(),
        ));
    }

    let mut reader = match reader {
        Some(existing) => existing,
        None => match child.stdout.take() {
            Some(stdout) => BufReader::new(stdout),
            None => {
                stop_supervisor_child_with_timeout(child, stop_timeout).await;
                return Err(PullExchangeError::Fatal(WorkerError::Vmm(
                    "pull_oci_image stdout missing".into(),
                )));
            }
        },
    };

    let mut line = String::new();
    match reader.read_line(&mut line).await {
        Ok(0) => {
            let status = child.wait().await.ok();
            Err(if allow_cold_fallback {
                PullExchangeError::StandbyUnhealthy(format!(
                    "golden pull supervisor exited before reply (status: {status:?})"
                ))
            } else {
                PullExchangeError::Fatal(WorkerError::Vmm(format!(
                    "pull_oci_image supervisor exited before reply (status: {status:?})"
                )))
            })
        }
        Ok(_) => {
            // Reap the single-use supervisor and its companion netns launcher.
            let _ = child.wait().await;
            Ok(line)
        }
        Err(err) => {
            stop_supervisor_child_with_timeout(child, stop_timeout).await;
            Err(if allow_cold_fallback {
                PullExchangeError::StandbyUnhealthy(format!(
                    "read golden pull supervisor reply: {err}"
                ))
            } else {
                PullExchangeError::Fatal(WorkerError::Vmm(format!(
                    "read pull_oci_image reply: {err}"
                )))
            })
        }
    }
}

#[cfg(test)]
#[path = "hosted_guest_oci_pull_tests.rs"]
mod tests;
