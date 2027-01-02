//! Content-addressed runtime artifact staging under
//! `<state_root>/runtime-cache/<sha256>/` (#8109).
//!
//! Moving `cw-metal-worker`, `cw-metal-vmm-shim`, `cloud-hypervisor`,
//! `wirevm`, guest kernels, `stage0.igvm`, and helper binaries out of a
//! Pod-local `emptyDir` or frozen holder container rootfs into
//! content-addressed directories on the shared hostPath XFS `state_root`
//! ensures:
//! - running VMs never lose their backing binaries or firmware images when
//!   `cw-metal-worker` restarts,
//! - newly spawned VMs and warm standbys immediately execute the rolled-out
//!   worker/supervisor/shim/VMM binaries even when `cw-metal-vmm-holder` stays
//!   on an older image, and
//! - garbage collection retains every in-use digest (active worker pin,
//!   persisted live VM manifests, and adopted holder inventory) plus a bounded
//!   LRU window of recent unreferenced versions for fast rollbacks.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::SystemTime;

use sha2::{Digest as _, Sha256};

use crate::error::WorkerError;

/// Subdirectory under `<state_root>` holding content-addressed runtime bundles.
pub const RUNTIME_CACHE_DIR_NAME: &str = "runtime-cache";

/// Default number of most-recently-used unreferenced bundles kept by
/// [`RuntimeArtifactCache::gc_with_lru`] for fast rollbacks.
pub const DEFAULT_RUNTIME_CACHE_MAX_UNREFERENCED: usize = 2;

/// Upper bound for `CW_METAL_RUNTIME_CACHE_MAX_UNREFERENCED`.
pub const MAX_RUNTIME_CACHE_MAX_UNREFERENCED: usize = 16;

/// Optional environment variable configuring how many unreferenced bundles
/// [`RuntimeArtifactCache::gc_with_lru`] retains in LRU order.
pub const CW_METAL_RUNTIME_CACHE_MAX_UNREFERENCED_ENV: &str =
    "CW_METAL_RUNTIME_CACHE_MAX_UNREFERENCED";

/// Optional environment variable (`1`/`true`) disabling startup staging into
/// `<state_root>/runtime-cache/<sha256>/`.
pub const CW_METAL_RUNTIME_CACHE_DISABLE_ENV: &str = "CW_METAL_RUNTIME_CACHE_DISABLE";

/// Canonical staged filename for the `cw-metal-worker` / supervisor binary.
pub const STAGED_WORKER_BINARY_NAME: &str = "cw-metal-worker";

/// Canonical staged filename for the standalone `cw-metal-vmm-shim` binary.
pub const STAGED_VMM_SHIM_BINARY_NAME: &str = "cw-metal-vmm-shim";

const STAGING_PREFIX: &str = ".staging-";
const DIGEST_HEX_LEN: usize = 64;
const COPY_BUF_BYTES: usize = 64 * 1024;

/// A sealed content-addressed runtime artifact bundle under
/// `<state_root>/runtime-cache/<sha256>/`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagedRuntimeArtifacts {
    pub sha256: String,
    pub dir: PathBuf,
}

impl StagedRuntimeArtifacts {
    /// Resolve a relative artifact path (e.g. `cloud-hypervisor`, `vmlinux`,
    /// `stage0.igvm`) inside this staged bundle, refusing traversal or
    /// absolute paths.
    pub fn resolve(&self, relative_path: &Path) -> Result<PathBuf, WorkerError> {
        validate_relative_artifact_path(relative_path)?;
        Ok(self.dir.join(relative_path))
    }
}

/// Content-addressed worker/supervisor and optional standalone VMM shim
/// binaries staged under `<state_root>/runtime-cache/<sha256>/`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagedWorkerBinaries {
    pub sha256: String,
    pub dir: PathBuf,
    pub worker_binary: PathBuf,
    pub vmm_shim_binary: Option<PathBuf>,
}

/// Content-addressed guest runtime root (VMM binaries, kernel, initramfs,
/// `artifacts.lock`, `cw-runtime.lock.json`, and `cw`) staged under
/// `<state_root>/runtime-cache/<sha256>/`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagedRuntimeRoot {
    pub sha256: String,
    pub dir: PathBuf,
    pub cw_binary: PathBuf,
}

/// Combined staged guest runtime bundle and worker control-plane binary bundle.
///
/// Keeping guest-artifact and worker-binary bundles under separate digests lets
/// control-plane-only worker upgrades immediately execute new supervisor/shim
/// binaries for new VMs while adopting 100% of digest-matching warm standbys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagedHostedRuntimeCache {
    pub guest_runtime: StagedRuntimeRoot,
    pub worker_binaries: StagedWorkerBinaries,
}

/// Active worker-level runtime-cache handle that holds RAII refcount pins on
/// both the staged guest-artifact bundle and the staged worker-binary bundle.
#[derive(Debug)]
pub struct HostedRuntimeCacheState {
    cache: RuntimeArtifactCache,
    staged: StagedHostedRuntimeCache,
    _guest_pin: RuntimeCachePin,
    _worker_pin: RuntimeCachePin,
}

impl HostedRuntimeCacheState {
    /// Stage both `runtime_root` (plus `cw_binary`) and `worker_exe` (plus
    /// optional `vmm_shim_exe`) into `<state_root>/runtime-cache/<sha256>/`
    /// atomically and pin both digests in memory.
    pub fn stage(
        state_root: impl AsRef<Path>,
        runtime_root: &Path,
        cw_binary: Option<&Path>,
        worker_exe: &Path,
        vmm_shim_exe: Option<&Path>,
    ) -> Result<Self, WorkerError> {
        let cache = RuntimeArtifactCache::new(state_root);
        let guest_runtime = cache.stage_runtime_root(runtime_root, cw_binary)?;
        let worker_binaries = cache.stage_worker_binaries(worker_exe, vmm_shim_exe)?;
        Self::from_staged(
            cache,
            StagedHostedRuntimeCache {
                guest_runtime,
                worker_binaries,
            },
        )
    }

    /// Wrap an already-staged bundle pair and pin both digests in `cache`.
    pub fn from_staged(
        cache: RuntimeArtifactCache,
        staged: StagedHostedRuntimeCache,
    ) -> Result<Self, WorkerError> {
        let guest_pin = cache.pin(&staged.guest_runtime.sha256)?;
        let worker_pin = cache.pin(&staged.worker_binaries.sha256)?;
        Ok(Self {
            cache,
            staged,
            _guest_pin: guest_pin,
            _worker_pin: worker_pin,
        })
    }

    pub fn cache(&self) -> &RuntimeArtifactCache {
        &self.cache
    }

    pub fn staged(&self) -> &StagedHostedRuntimeCache {
        &self.staged
    }

    pub fn guest_runtime_sha256(&self) -> &str {
        &self.staged.guest_runtime.sha256
    }

    pub fn worker_binaries_sha256(&self) -> &str {
        &self.staged.worker_binaries.sha256
    }

    /// Run refcount + LRU garbage collection after holder startup adoption,
    /// preserving all pinned active bundles, every live control-manifest
    /// digest, every adopted standby digest, and up to `max_unreferenced`
    /// most-recently-used unreferenced bundles for fast rollback.
    pub fn gc_after_adoption(
        &self,
        control_manifests: &crate::control_manifest::ControlManifestStore,
        extra_referenced_digests: impl IntoIterator<Item = String>,
        max_unreferenced: usize,
    ) -> Result<RuntimeCacheGcReport, WorkerError> {
        let mut referenced = control_manifests.referenced_runtime_artifact_digests()?;
        for sha in extra_referenced_digests {
            if is_valid_sha256_hex(&sha) {
                referenced.insert(sha);
            }
        }
        self.cache.gc_with_lru(&referenced, max_unreferenced)
    }
}

/// Outcome of fail-closed startup runtime-cache GC after holder adoption.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StartupRuntimeCacheGcReport {
    pub hosted: Option<RuntimeCacheGcReport>,
    pub bare: Option<RuntimeCacheGcReport>,
}

/// Run startup runtime-cache LRU/refcount GC fail-closed: if EITHER the holder
/// `AdoptInventory` query OR the local `ControlManifestStore` digest query
/// fails, skip GC without evicting any bundles and return the error so the
/// caller logs a warning and continues startup safely.
pub fn run_startup_runtime_cache_gc(
    holder_inventory: Result<codewire_metal_holder::protocol::AdoptInventoryResponse, WorkerError>,
    control_manifests: &crate::control_manifest::ControlManifestStore,
    hosted_cache: Option<&HostedRuntimeCacheState>,
    bare_cache: Option<&RuntimeArtifactCache>,
    max_unreferenced: usize,
) -> Result<StartupRuntimeCacheGcReport, WorkerError> {
    let inventory = holder_inventory?;
    let mut referenced = control_manifests.referenced_runtime_artifact_digests()?;
    for vm in inventory.vms {
        if let Some(sha) = vm.runtime_artifact_sha256
            && is_valid_sha256_hex(&sha)
        {
            referenced.insert(sha);
        }
    }
    let mut report = StartupRuntimeCacheGcReport::default();
    if let Some(cache_state) = hosted_cache {
        match cache_state
            .cache()
            .gc_with_lru(&referenced, max_unreferenced)
        {
            Ok(gc) => {
                tracing::info!(
                    retained = gc.retained,
                    removed = gc.removed,
                    removed_staging = gc.removed_staging,
                    max_unreferenced,
                    "completed startup runtime-cache LRU/refcount GC"
                );
                report.hosted = Some(gc);
            }
            Err(err) => tracing::warn!(
                error = %err,
                "startup runtime-cache LRU/refcount GC failed"
            ),
        }
    }
    if let Some(cache) = bare_cache {
        match cache.gc_with_lru(&referenced, max_unreferenced) {
            Ok(gc) => {
                tracing::info!(
                    retained = gc.retained,
                    removed = gc.removed,
                    removed_staging = gc.removed_staging,
                    max_unreferenced,
                    "completed startup bare runtime-cache LRU/refcount GC"
                );
                report.bare = Some(gc);
            }
            Err(err) => tracing::warn!(error = %err, "startup bare runtime-cache GC failed"),
        }
    }
    Ok(report)
}

/// Result of staging a bare VMM binary into `<state_root>/runtime-cache/<sha256>/`.
#[derive(Debug)]
pub struct StagedBareVmmForHolder {
    pub binary_path: PathBuf,
    pub sha256: Option<String>,
    pub cache_pin: Option<(RuntimeArtifactCache, RuntimeCachePin)>,
}

/// Stage a single bare VMM binary (e.g. `cloud-hypervisor`) into
/// `<state_root>/runtime-cache/<sha256>/` when holder `runtime_cache_exec` is
/// supported and runtime-cache staging is enabled, returning the resolved
/// binary path, optional bundle SHA-256, and RAII cache pin.
pub fn stage_bare_vmm_for_holder(
    state_root: &Path,
    holder: &crate::holder_client::HolderBridge,
    vmm_binary: PathBuf,
    enabled: bool,
) -> Result<StagedBareVmmForHolder, WorkerError> {
    if !enabled
        || !holder.supports_capability(
            codewire_metal_holder::protocol::HolderCapability::RuntimeCacheExec,
        )
        || !vmm_binary.is_file()
    {
        return Ok(StagedBareVmmForHolder {
            binary_path: vmm_binary,
            sha256: None,
            cache_pin: None,
        });
    }
    let cache = RuntimeArtifactCache::new(state_root);
    let staged = cache.stage_files(&[(PathBuf::from("cloud-hypervisor"), vmm_binary)])?;
    let pin = cache.pin(&staged.sha256)?;
    let ch_path = staged.resolve(Path::new("cloud-hypervisor"))?;
    let sha = staged.sha256;
    Ok(StagedBareVmmForHolder {
        binary_path: ch_path,
        sha256: Some(sha),
        cache_pin: Some((cache, pin)),
    })
}

/// RAII refcount pin keeping a `<sha256>` bundle protected from GC for as long
/// as the pin is held.
#[derive(Debug)]
pub struct RuntimeCachePin {
    sha256: String,
    pins: Arc<Mutex<BTreeMap<String, usize>>>,
}

impl RuntimeCachePin {
    /// Return the pinned 64-hex SHA-256 digest.
    pub fn sha256(&self) -> &str {
        &self.sha256
    }
}

impl Drop for RuntimeCachePin {
    fn drop(&mut self) {
        let mut pins = self.pins.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = pins.get_mut(&self.sha256) {
            if *count <= 1 {
                pins.remove(&self.sha256);
            } else {
                *count -= 1;
            }
        }
    }
}

/// Summary of one runtime-cache garbage-collection sweep.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RuntimeCacheGcReport {
    pub retained: usize,
    pub removed: usize,
    pub removed_staging: usize,
    pub removed_digests: Vec<String>,
}

/// Manages content-addressed runtime artifact staging, SHA-256 integrity
/// verification, refcount pinning, and LRU garbage collection under
/// `<state_root>/runtime-cache/<sha256>/`.
#[derive(Clone, Debug)]
pub struct RuntimeArtifactCache {
    cache_root: PathBuf,
    pins: Arc<Mutex<BTreeMap<String, usize>>>,
    lru_seq: Arc<Mutex<BTreeMap<String, u64>>>,
    next_seq: Arc<AtomicU64>,
}

impl RuntimeArtifactCache {
    /// Create a cache handle rooted at `<state_root>/runtime-cache`.
    pub fn new(state_root: impl AsRef<Path>) -> Self {
        Self {
            cache_root: state_root.as_ref().join(RUNTIME_CACHE_DIR_NAME),
            pins: Arc::new(Mutex::new(BTreeMap::new())),
            lru_seq: Arc::new(Mutex::new(BTreeMap::new())),
            next_seq: Arc::new(AtomicU64::new(1)),
        }
    }

    /// Return `<state_root>/runtime-cache`.
    pub fn cache_root(&self) -> &Path {
        &self.cache_root
    }

    /// Return `<state_root>/runtime-cache/<sha256>` after validating `sha256`
    /// is a 64-character lowercase hex digest.
    pub fn bundle_dir(&self, sha256: &str) -> Result<PathBuf, WorkerError> {
        if !is_valid_sha256_hex(sha256) {
            return Err(WorkerError::InvalidRequest(format!(
                "invalid runtime artifact sha256 digest {sha256:?}"
            )));
        }
        Ok(self.cache_root.join(sha256))
    }

    /// Pin `sha256` in memory so [`Self::gc_with_lru`] and
    /// [`Self::gc_unreferenced`] strictly retain it until the returned
    /// [`RuntimeCachePin`] is dropped.
    pub fn pin(&self, sha256: &str) -> Result<RuntimeCachePin, WorkerError> {
        if !is_valid_sha256_hex(sha256) {
            return Err(WorkerError::InvalidRequest(format!(
                "invalid runtime artifact sha256 digest {sha256:?}"
            )));
        }
        self.touch(sha256);
        let mut pins = self.pins.lock().unwrap_or_else(PoisonError::into_inner);
        *pins.entry(sha256.to_owned()).or_insert(0) += 1;
        Ok(RuntimeCachePin {
            sha256: sha256.to_owned(),
            pins: Arc::clone(&self.pins),
        })
    }

    /// Return the current in-memory reference count for `sha256`.
    pub fn refcount(&self, sha256: &str) -> usize {
        self.pins
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(sha256)
            .copied()
            .unwrap_or(0)
    }

    /// Return all digests currently pinned in memory (`refcount > 0`).
    pub fn pinned_digests(&self) -> BTreeSet<String> {
        self.pins
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .keys()
            .cloned()
            .collect()
    }

    /// Record a most-recently-used access for `sha256` for LRU eviction order.
    pub fn touch(&self, sha256: &str) {
        if !is_valid_sha256_hex(sha256) {
            return;
        }
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        self.lru_seq
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(sha256.to_owned(), seq);
    }

    /// Stage `cw-metal-worker` and optional standalone `cw-metal-vmm-shim`
    /// binaries into `<state_root>/runtime-cache/<sha256>/` (`0555`, fsynced,
    /// SHA-256 verified, atomic rename).
    pub fn stage_worker_binaries(
        &self,
        worker_exe: &Path,
        vmm_shim_exe: Option<&Path>,
    ) -> Result<StagedWorkerBinaries, WorkerError> {
        let mut files = vec![(
            PathBuf::from(STAGED_WORKER_BINARY_NAME),
            worker_exe.to_path_buf(),
        )];
        let include_shim = vmm_shim_exe.filter(|shim| *shim != worker_exe);
        if let Some(shim) = include_shim {
            files.push((
                PathBuf::from(STAGED_VMM_SHIM_BINARY_NAME),
                shim.to_path_buf(),
            ));
        }
        let staged = self.stage_files(&files)?;
        let worker_binary = staged.resolve(Path::new(STAGED_WORKER_BINARY_NAME))?;
        let vmm_shim_binary = include_shim
            .map(|_| staged.resolve(Path::new(STAGED_VMM_SHIM_BINARY_NAME)))
            .transpose()?;
        Ok(StagedWorkerBinaries {
            sha256: staged.sha256,
            dir: staged.dir,
            worker_binary,
            vmm_shim_binary,
        })
    }

    /// Stage a full guest runtime root (e.g. `/opt/codewire/runtime`) and its
    /// `cw` binary into `<state_root>/runtime-cache/<sha256>/` atomically.
    ///
    /// If `source_runtime_root` is already a sealed bundle inside this cache,
    /// verifies its SHA-256 integrity fail-closed and reuses it directly.
    pub fn stage_runtime_root(
        &self,
        source_runtime_root: &Path,
        source_cw_binary: Option<&Path>,
    ) -> Result<StagedRuntimeRoot, WorkerError> {
        if let Some(existing_sha) = self.extract_bundle_sha(source_runtime_root) {
            let verified = self.verify_bundle(existing_sha)?;
            let cw_rel = source_cw_binary
                .and_then(|p| p.strip_prefix(source_runtime_root).ok())
                .unwrap_or_else(|| Path::new("cw"));
            let cw_binary = verified.resolve(cw_rel)?;
            return Ok(StagedRuntimeRoot {
                sha256: verified.sha256,
                dir: verified.dir,
                cw_binary,
            });
        }

        let mut entries = BTreeMap::new();
        collect_source_files(source_runtime_root, Path::new(""), &mut entries)?;
        if entries.is_empty() {
            return Err(WorkerError::InvalidRequest(format!(
                "runtime artifact source directory {} contains no regular files",
                source_runtime_root.display()
            )));
        }

        let cw_rel = match source_cw_binary {
            Some(cw_path) => match cw_path.strip_prefix(source_runtime_root) {
                Ok(rel) if !rel.as_os_str().is_empty() => {
                    validate_relative_artifact_path(rel)?;
                    rel.to_path_buf()
                }
                _ => {
                    let rel = PathBuf::from("cw");
                    entries
                        .entry(rel.clone())
                        .or_insert_with(|| cw_path.to_path_buf());
                    rel
                }
            },
            None => PathBuf::from("cw"),
        };

        let pairs: Vec<(PathBuf, PathBuf)> = entries.into_iter().collect();
        let staged = self.stage_files(&pairs)?;
        let cw_binary = staged.resolve(&cw_rel)?;
        Ok(StagedRuntimeRoot {
            sha256: staged.sha256,
            dir: staged.dir,
            cw_binary,
        })
    }

    /// Stage all regular files from `source_dir` into
    /// `<state_root>/runtime-cache/<sha256>/` atomically.
    ///
    /// Symlinks, FIFOs, sockets, device nodes, and hardlinked files (`nlink != 1`)
    /// inside `source_dir` are rejected fail-closed so an untrusted staging
    /// source cannot smuggle host files into the shared runtime cache.
    pub fn stage_from_dir(&self, source_dir: &Path) -> Result<StagedRuntimeArtifacts, WorkerError> {
        let mut entries = BTreeMap::new();
        collect_source_files(source_dir, Path::new(""), &mut entries)?;
        if entries.is_empty() {
            return Err(WorkerError::InvalidRequest(format!(
                "runtime artifact source directory {} contains no regular files",
                source_dir.display()
            )));
        }
        let pairs: Vec<(PathBuf, PathBuf)> = entries.into_iter().collect();
        self.stage_files(&pairs)
    }

    /// Stage an explicit set of `(relative_name, source_path)` regular files
    /// into `<state_root>/runtime-cache/<sha256>/` atomically.
    ///
    /// Every file is copied into a temporary `.staging-<sha256>-<uuid>`
    /// directory, hashed while written, `fsync`ed, sealed (`0555` for
    /// executables / `0444` for data files, `0555` on all directories),
    /// verified against the expected bundle SHA-256 before atomic `rename`,
    /// and followed by a parent directory `fsync`.
    pub fn stage_files(
        &self,
        files: &[(PathBuf, PathBuf)],
    ) -> Result<StagedRuntimeArtifacts, WorkerError> {
        if files.is_empty() {
            return Err(WorkerError::InvalidRequest(
                "runtime artifact bundle must contain at least one file".into(),
            ));
        }
        let mut ordered = BTreeMap::new();
        for (rel, src) in files {
            validate_relative_artifact_path(rel)?;
            if ordered.insert(rel.clone(), src.clone()).is_some() {
                return Err(WorkerError::InvalidRequest(format!(
                    "duplicate runtime artifact entry {}",
                    rel.display()
                )));
            }
        }

        let digest = compute_bundle_digest(&ordered)?;
        ensure_cache_root(&self.cache_root)?;

        let final_dir = self.cache_root.join(&digest);
        if is_existing_real_dir(&final_dir)? {
            return self.verify_bundle(&digest);
        }

        let staging_dir = self
            .cache_root
            .join(format!("{STAGING_PREFIX}{digest}-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&staging_dir).map_err(|err| {
            WorkerError::Vmm(format!(
                "create runtime-cache staging dir {}: {err}",
                staging_dir.display()
            ))
        })?;

        let stage_res = (|| -> Result<(), WorkerError> {
            let mut staged_bundle_hasher = Sha256::new();
            for (rel, src) in &ordered {
                let dst = staging_dir.join(rel);
                if let Some(parent) = dst.parent()
                    && parent != staging_dir
                {
                    fs::create_dir_all(parent).map_err(|err| {
                        WorkerError::Vmm(format!(
                            "create runtime-cache parent {}: {err}",
                            parent.display()
                        ))
                    })?;
                }
                let staged_entry = copy_and_seal_artifact(src, &dst)?;
                update_bundle_digest(
                    &mut staged_bundle_hasher,
                    rel,
                    staged_entry.is_exec,
                    staged_entry.len,
                    &staged_entry.sha256,
                )?;
            }
            let staged_digest = hex_encode(&staged_bundle_hasher.finalize());
            if staged_digest != digest {
                return Err(WorkerError::Vmm(format!(
                    "runtime-cache staging SHA-256 verification failed (expected {digest}, staged {staged_digest})"
                )));
            }
            seal_bundle_tree(&staging_dir)?;
            sync_dir_tree(&staging_dir)?;
            Ok(())
        })();

        if let Err(err) = stage_res {
            // Best-effort cleanup of incomplete or mismatched staging directory.
            let _ = remove_sealed_tree(&staging_dir);
            return Err(err);
        }

        match fs::rename(&staging_dir, &final_dir) {
            Ok(()) => {
                sync_dir(&self.cache_root)?;
                self.touch(&digest);
                Ok(StagedRuntimeArtifacts {
                    sha256: digest,
                    dir: final_dir,
                })
            }
            Err(_err) if is_existing_real_dir(&final_dir).unwrap_or(false) => {
                // Another worker concurrently staged the same content hash;
                // verify its integrity fail-closed before accepting it.
                let _ = remove_sealed_tree(&staging_dir);
                self.verify_bundle(&digest)
            }
            Err(err) => {
                let _ = remove_sealed_tree(&staging_dir);
                Err(WorkerError::Vmm(format!(
                    "atomically publish runtime-cache bundle {}: {err}",
                    final_dir.display()
                )))
            }
        }
    }

    /// Fail-closed SHA-256 and permission verification of an already-staged
    /// `<state_root>/runtime-cache/<sha256>/` bundle.
    ///
    /// Rejects invalid digests, symlinks anywhere inside the bundle, writable
    /// directories or files (`mode & 0o222 != 0`), hardlinked files
    /// (`nlink != 1`), non-regular files, and any content digest mismatch.
    pub fn verify_bundle(&self, sha256: &str) -> Result<StagedRuntimeArtifacts, WorkerError> {
        let bundle_dir = self.bundle_dir(sha256)?;
        #[cfg(target_os = "linux")]
        {
            let _cache_fd =
                crate::fs_guard::open_dir_no_follow(&self.cache_root).map_err(|err| {
                    WorkerError::Vmm(format!(
                        "open runtime-cache root {} without following symlinks: {err}",
                        self.cache_root.display()
                    ))
                })?;
        }
        let mut entries = BTreeMap::new();
        collect_sealed_bundle_files(&bundle_dir, Path::new(""), &mut entries)?;
        if entries.is_empty() {
            return Err(WorkerError::Vmm(format!(
                "runtime-cache bundle {} contains no regular files",
                bundle_dir.display()
            )));
        }

        let mut bundle_hasher = Sha256::new();
        let mut buf = vec![0_u8; COPY_BUF_BYTES];
        for (rel, full_path) in &entries {
            let (mut file, mode, len) = open_sealed_bundle_file(full_path)?;
            let mut file_hasher = Sha256::new();
            let mut total_read = 0_u64;
            loop {
                let n = file.read(&mut buf).map_err(|err| {
                    WorkerError::Vmm(format!(
                        "read sealed runtime artifact {}: {err}",
                        full_path.display()
                    ))
                })?;
                if n == 0 {
                    break;
                }
                total_read = total_read.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
                file_hasher.update(&buf[..n]);
            }
            if total_read != len {
                return Err(WorkerError::Vmm(format!(
                    "runtime-cache artifact {} size changed during verification (expected {len}, read {total_read})",
                    full_path.display()
                )));
            }
            let file_digest: [u8; 32] = file_hasher.finalize().into();
            let is_exec = (mode & 0o111) != 0;
            update_bundle_digest(&mut bundle_hasher, rel, is_exec, len, &file_digest)?;
        }

        let actual_digest = hex_encode(&bundle_hasher.finalize());
        if actual_digest != sha256 {
            return Err(WorkerError::Vmm(format!(
                "runtime-cache bundle {} SHA-256 verification failed: expected {sha256}, computed {actual_digest}",
                bundle_dir.display()
            )));
        }
        self.touch(sha256);
        Ok(StagedRuntimeArtifacts {
            sha256: sha256.to_owned(),
            dir: bundle_dir,
        })
    }

    /// Resolve and fail-closed validate one artifact inside
    /// `<state_root>/runtime-cache/<sha256>/<relative_path>` without following
    /// symlinks at any component beneath `cache_root`.
    pub fn resolve_verified_artifact(
        &self,
        sha256: &str,
        relative_path: &Path,
        require_executable: bool,
    ) -> Result<PathBuf, WorkerError> {
        let bundle_dir = self.bundle_dir(sha256)?;
        validate_relative_artifact_path(relative_path)?;
        let mut cursor = self.cache_root.clone();
        check_dir_no_symlink(&cursor, false)?;
        cursor.push(sha256);
        check_dir_no_symlink(&cursor, true)?;

        let components: Vec<_> = relative_path.components().collect();
        for (idx, comp) in components.iter().enumerate() {
            cursor.push(comp.as_os_str());
            let is_last = idx + 1 == components.len();
            if is_last {
                let (_file, mode, _len) = open_sealed_bundle_file(&cursor)?;
                if require_executable && (mode & 0o555) != 0o555 {
                    return Err(WorkerError::Vmm(format!(
                        "runtime-cache executable {} has non-0555 mode {:04o}",
                        cursor.display(),
                        mode & 0o777
                    )));
                }
            } else {
                check_dir_no_symlink(&cursor, true)?;
            }
        }
        if !cursor.starts_with(&bundle_dir) {
            return Err(WorkerError::InvalidRequest(format!(
                "resolved runtime artifact {} escaped bundle {}",
                cursor.display(),
                bundle_dir.display()
            )));
        }
        self.touch(sha256);
        Ok(cursor)
    }

    /// Garbage-collect unreferenced runtime artifact bundles and stale
    /// `.staging-*` directories under `<state_root>/runtime-cache/`.
    ///
    /// Any `<sha256>` directory present in `referenced_digests` OR currently
    /// pinned via [`Self::pin`] is strictly retained.
    pub fn gc_unreferenced(
        &self,
        referenced_digests: &BTreeSet<String>,
    ) -> Result<RuntimeCacheGcReport, WorkerError> {
        self.gc_with_lru(referenced_digests, 0)
    }

    /// Refcount- and LRU-aware garbage collection under
    /// `<state_root>/runtime-cache/`.
    ///
    /// - Every digest in `external_referenced` or currently pinned via
    ///   [`Self::pin`] (`refcount > 0`) is strictly retained.
    /// - All stale `.staging-*` directories are removed.
    /// - Among unreferenced bundles, up to `max_unreferenced_retain`
    ///   most-recently-used bundles are retained (ordered by in-memory touch
    ///   sequence, then directory mtime, then digest), and all older
    ///   unreferenced bundles are removed.
    pub fn gc_with_lru(
        &self,
        external_referenced: &BTreeSet<String>,
        max_unreferenced_retain: usize,
    ) -> Result<RuntimeCacheGcReport, WorkerError> {
        let entries = match fs::read_dir(&self.cache_root) {
            Ok(entries) => entries,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                return Ok(RuntimeCacheGcReport::default());
            }
            Err(err) => {
                return Err(WorkerError::Vmm(format!(
                    "read runtime-cache {}: {err}",
                    self.cache_root.display()
                )));
            }
        };

        let mut protected = external_referenced.clone();
        protected.extend(self.pinned_digests());
        let lru_snapshot = self
            .lru_seq
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();

        let mut report = RuntimeCacheGcReport::default();
        let mut unreferenced: Vec<(u64, SystemTime, String, PathBuf)> = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|err| {
                WorkerError::Vmm(format!(
                    "iterate runtime-cache {}: {err}",
                    self.cache_root.display()
                ))
            })?;
            let path = entry.path();
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if name_str.starts_with(STAGING_PREFIX) {
                remove_sealed_tree(&path).map_err(|err| {
                    WorkerError::Vmm(format!(
                        "remove stale runtime-cache staging dir {}: {err}",
                        path.display()
                    ))
                })?;
                report.removed_staging += 1;
                continue;
            }
            if !is_valid_sha256_hex(name_str) {
                continue;
            }
            if protected.contains(name_str) {
                report.retained += 1;
                continue;
            }
            let seq = lru_snapshot.get(name_str).copied().unwrap_or(0);
            let mtime = fs::symlink_metadata(&path)
                .and_then(|meta| meta.modified())
                .unwrap_or(SystemTime::UNIX_EPOCH);
            unreferenced.push((seq, mtime, name_str.to_owned(), path));
        }

        // Most-recently-used first: keep `max_unreferenced_retain`, evict tail.
        unreferenced.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| b.1.cmp(&a.1))
                .then_with(|| b.2.cmp(&a.2))
        });

        let mut evicted_digests = Vec::new();
        for (idx, (_seq, _mtime, digest, path)) in unreferenced.into_iter().enumerate() {
            if idx < max_unreferenced_retain {
                report.retained += 1;
                continue;
            }
            remove_sealed_tree(&path).map_err(|err| {
                WorkerError::Vmm(format!(
                    "remove unreferenced runtime-cache bundle {}: {err}",
                    path.display()
                ))
            })?;
            report.removed += 1;
            evicted_digests.push(digest.clone());
            report.removed_digests.push(digest);
        }

        if !evicted_digests.is_empty() {
            let mut lru = self.lru_seq.lock().unwrap_or_else(PoisonError::into_inner);
            for digest in evicted_digests {
                lru.remove(&digest);
            }
        }
        report.removed_digests.sort();
        Ok(report)
    }

    fn extract_bundle_sha<'a>(&self, path: &'a Path) -> Option<&'a str> {
        let rel = path.strip_prefix(&self.cache_root).ok()?;
        let mut comps = rel.components();
        let Component::Normal(first) = comps.next()? else {
            return None;
        };
        if comps.next().is_some() {
            return None;
        }
        let sha = first.to_str()?;
        is_valid_sha256_hex(sha).then_some(sha)
    }
}

/// Read the LRU retention count for unreferenced runtime-cache bundles from
/// `CW_METAL_RUNTIME_CACHE_MAX_UNREFERENCED`, clamped to
/// `0..=MAX_RUNTIME_CACHE_MAX_UNREFERENCED`.
pub fn max_unreferenced_from_env() -> usize {
    std::env::var(CW_METAL_RUNTIME_CACHE_MAX_UNREFERENCED_ENV)
        .ok()
        .and_then(|raw| raw.trim().parse::<usize>().ok())
        .unwrap_or(DEFAULT_RUNTIME_CACHE_MAX_UNREFERENCED)
        .min(MAX_RUNTIME_CACHE_MAX_UNREFERENCED)
}

/// Returns `true` when `CW_METAL_RUNTIME_CACHE_DISABLE` explicitly disables
/// startup runtime-cache staging.
pub fn is_runtime_cache_disabled_from_env() -> bool {
    std::env::var(CW_METAL_RUNTIME_CACHE_DISABLE_ENV)
        .ok()
        .is_some_and(|raw| {
            matches!(
                raw.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
}

/// Returns `true` when `digest` is a 64-character lowercase hexadecimal SHA-256 string.
pub fn is_valid_sha256_hex(digest: &str) -> bool {
    digest.len() == DIGEST_HEX_LEN
        && digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Compute the lowercase 64-hex SHA-256 digest of a regular file without
/// following symlinks.
pub fn sha256_regular_file(path: &Path) -> Result<String, WorkerError> {
    let (mut file, _mode, _len) = open_source_artifact(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0_u8; COPY_BUF_BYTES];
    loop {
        let n = file.read(&mut buf).map_err(|err| {
            WorkerError::Vmm(format!("read runtime artifact {}: {err}", path.display()))
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex_encode(&hasher.finalize()))
}

struct StagedFileDigest {
    is_exec: bool,
    len: u64,
    sha256: [u8; 32],
}

fn validate_relative_artifact_path(path: &Path) -> Result<(), WorkerError> {
    if path.as_os_str().is_empty() || path.is_absolute() {
        return Err(WorkerError::InvalidRequest(format!(
            "runtime artifact path {} must be a non-empty relative path",
            path.display()
        )));
    }
    let mut saw_normal = false;
    for comp in path.components() {
        match comp {
            Component::Normal(_) => saw_normal = true,
            Component::CurDir
            | Component::ParentDir
            | Component::RootDir
            | Component::Prefix(_) => {
                return Err(WorkerError::InvalidRequest(format!(
                    "runtime artifact path {} contains disallowed component",
                    path.display()
                )));
            }
        }
    }
    if !saw_normal {
        return Err(WorkerError::InvalidRequest(format!(
            "runtime artifact path {} must name a file",
            path.display()
        )));
    }
    Ok(())
}

fn update_bundle_digest(
    bundle_hasher: &mut Sha256,
    rel: &Path,
    is_exec: bool,
    len: u64,
    file_digest: &[u8; 32],
) -> Result<(), WorkerError> {
    let rel_str = rel.to_str().ok_or_else(|| {
        WorkerError::InvalidRequest(format!(
            "runtime artifact path {} must be valid UTF-8",
            rel.display()
        ))
    })?;
    bundle_hasher.update((rel_str.len() as u64).to_le_bytes());
    bundle_hasher.update(rel_str.as_bytes());
    bundle_hasher.update([u8::from(is_exec)]);
    bundle_hasher.update(len.to_le_bytes());
    bundle_hasher.update(file_digest);
    Ok(())
}

fn check_dir_no_symlink(dir: &Path, require_read_only: bool) -> Result<(), WorkerError> {
    #[cfg(target_os = "linux")]
    let meta = {
        use std::os::fd::FromRawFd as _;
        let fd = crate::fs_guard::open_dir_no_follow(dir).map_err(|err| {
            WorkerError::Vmm(format!(
                "open runtime-cache dir {} without following symlinks: {err}",
                dir.display()
            ))
        })?;
        // SAFETY: `fd` is a newly opened directory fd owned by `File`.
        let file = unsafe { File::from_raw_fd(std::os::fd::IntoRawFd::into_raw_fd(fd)) };
        file.metadata().map_err(|err| {
            WorkerError::Vmm(format!("fstat runtime-cache dir {}: {err}", dir.display()))
        })?
    };
    #[cfg(not(target_os = "linux"))]
    let meta = {
        let meta = fs::symlink_metadata(dir).map_err(|err| {
            WorkerError::Vmm(format!("stat runtime-cache dir {}: {err}", dir.display()))
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(WorkerError::Vmm(format!(
                "refusing symlink or non-directory runtime-cache path {}",
                dir.display()
            )));
        }
        meta
    };
    if require_read_only && (meta.permissions().mode() & 0o222) != 0 {
        return Err(WorkerError::Vmm(format!(
            "refusing writable runtime-cache dir {} (mode {:04o})",
            dir.display(),
            meta.permissions().mode() & 0o777
        )));
    }
    Ok(())
}

fn collect_source_files(
    base_dir: &Path,
    rel_prefix: &Path,
    out: &mut BTreeMap<PathBuf, PathBuf>,
) -> Result<(), WorkerError> {
    let dir_path = if rel_prefix.as_os_str().is_empty() {
        base_dir.to_path_buf()
    } else {
        base_dir.join(rel_prefix)
    };
    check_dir_no_symlink(&dir_path, false)?;

    for entry in fs::read_dir(&dir_path).map_err(|err| {
        WorkerError::Vmm(format!(
            "read runtime artifact source dir {}: {err}",
            dir_path.display()
        ))
    })? {
        let entry = entry.map_err(|err| {
            WorkerError::Vmm(format!(
                "iterate runtime artifact source dir {}: {err}",
                dir_path.display()
            ))
        })?;
        let name = entry.file_name();
        let full = dir_path.join(&name);
        let rel = if rel_prefix.as_os_str().is_empty() {
            PathBuf::from(&name)
        } else {
            rel_prefix.join(&name)
        };
        let meta = fs::symlink_metadata(&full).map_err(|err| {
            WorkerError::Vmm(format!("stat runtime artifact {}: {err}", full.display()))
        })?;
        if meta.file_type().is_symlink() {
            return Err(WorkerError::InvalidRequest(format!(
                "refusing symlink runtime artifact {}",
                full.display()
            )));
        }
        if meta.file_type().is_dir() {
            collect_source_files(base_dir, &rel, out)?;
        } else if meta.file_type().is_file() {
            validate_relative_artifact_path(&rel)?;
            out.insert(rel, full);
        } else {
            return Err(WorkerError::InvalidRequest(format!(
                "refusing non-regular runtime artifact {}",
                full.display()
            )));
        }
    }
    Ok(())
}

fn collect_sealed_bundle_files(
    base_dir: &Path,
    rel_prefix: &Path,
    out: &mut BTreeMap<PathBuf, PathBuf>,
) -> Result<(), WorkerError> {
    let dir_path = if rel_prefix.as_os_str().is_empty() {
        base_dir.to_path_buf()
    } else {
        base_dir.join(rel_prefix)
    };
    check_dir_no_symlink(&dir_path, true)?;

    for entry in fs::read_dir(&dir_path).map_err(|err| {
        WorkerError::Vmm(format!(
            "read sealed runtime-cache dir {}: {err}",
            dir_path.display()
        ))
    })? {
        let entry = entry.map_err(|err| {
            WorkerError::Vmm(format!(
                "iterate sealed runtime-cache dir {}: {err}",
                dir_path.display()
            ))
        })?;
        let name = entry.file_name();
        let full = dir_path.join(&name);
        let rel = if rel_prefix.as_os_str().is_empty() {
            PathBuf::from(&name)
        } else {
            rel_prefix.join(&name)
        };
        let meta = fs::symlink_metadata(&full).map_err(|err| {
            WorkerError::Vmm(format!(
                "stat sealed runtime artifact {}: {err}",
                full.display()
            ))
        })?;
        if meta.file_type().is_symlink() {
            return Err(WorkerError::Vmm(format!(
                "refusing symlink inside sealed runtime-cache bundle: {}",
                full.display()
            )));
        }
        if meta.file_type().is_dir() {
            collect_sealed_bundle_files(base_dir, &rel, out)?;
        } else if meta.file_type().is_file() {
            validate_relative_artifact_path(&rel)?;
            out.insert(rel, full);
        } else {
            return Err(WorkerError::Vmm(format!(
                "refusing non-regular file inside sealed runtime-cache bundle: {}",
                full.display()
            )));
        }
    }
    Ok(())
}

fn compute_bundle_digest(ordered: &BTreeMap<PathBuf, PathBuf>) -> Result<String, WorkerError> {
    let mut bundle_hasher = Sha256::new();
    let mut buf = vec![0_u8; COPY_BUF_BYTES];
    for (rel, src) in ordered {
        let (mut file, mode, len) = open_source_artifact(src)?;
        let mut file_hasher = Sha256::new();
        loop {
            let n = file.read(&mut buf).map_err(|err| {
                WorkerError::Vmm(format!("read runtime artifact {}: {err}", src.display()))
            })?;
            if n == 0 {
                break;
            }
            file_hasher.update(&buf[..n]);
        }
        let file_digest: [u8; 32] = file_hasher.finalize().into();
        let is_exec = (mode & 0o111) != 0;
        update_bundle_digest(&mut bundle_hasher, rel, is_exec, len, &file_digest)?;
    }
    Ok(hex_encode(&bundle_hasher.finalize()))
}

fn open_source_artifact(path: &Path) -> Result<(File, u32, u64), WorkerError> {
    #[cfg(target_os = "linux")]
    let file =
        crate::fs_guard::open_regular_no_follow(path, libc::O_RDONLY, true).map_err(|err| {
            WorkerError::Vmm(format!(
                "open runtime artifact {} without following symlinks: {err}",
                path.display()
            ))
        })?;
    #[cfg(not(target_os = "linux"))]
    let file = {
        let meta = fs::symlink_metadata(path).map_err(|err| {
            WorkerError::Vmm(format!("stat runtime artifact {}: {err}", path.display()))
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(WorkerError::InvalidRequest(format!(
                "refusing symlink or non-regular runtime artifact {}",
                path.display()
            )));
        }
        File::open(path).map_err(|err| {
            WorkerError::Vmm(format!("open runtime artifact {}: {err}", path.display()))
        })?
    };
    let meta = file.metadata().map_err(|err| {
        WorkerError::Vmm(format!("fstat runtime artifact {}: {err}", path.display()))
    })?;
    Ok((file, meta.permissions().mode(), meta.len()))
}

fn open_sealed_bundle_file(path: &Path) -> Result<(File, u32, u64), WorkerError> {
    let (file, mode, len) = open_source_artifact(path)?;
    if (mode & 0o222) != 0 {
        return Err(WorkerError::Vmm(format!(
            "refusing writable file inside sealed runtime-cache bundle {} (mode {:04o})",
            path.display(),
            mode & 0o777
        )));
    }
    Ok((file, mode, len))
}

fn copy_and_seal_artifact(src: &Path, dst: &Path) -> Result<StagedFileDigest, WorkerError> {
    let (mut src_file, src_mode, _) = open_source_artifact(src)?;
    let is_exec = (src_mode & 0o111) != 0;
    let target_mode = if is_exec { 0o555 } else { 0o444 };
    #[cfg(target_os = "linux")]
    let mut dst_file =
        crate::fs_guard::open_create_regular_no_follow(dst, 0o600, true).map_err(|err| {
            WorkerError::Vmm(format!(
                "create staged runtime artifact {}: {err}",
                dst.display()
            ))
        })?;
    #[cfg(not(target_os = "linux"))]
    let mut dst_file = File::create(dst).map_err(|err| {
        WorkerError::Vmm(format!(
            "create staged runtime artifact {}: {err}",
            dst.display()
        ))
    })?;

    let mut file_hasher = Sha256::new();
    let mut total_written = 0_u64;
    let mut buf = vec![0_u8; COPY_BUF_BYTES];
    loop {
        let n = src_file.read(&mut buf).map_err(|err| {
            WorkerError::Vmm(format!("read runtime artifact {}: {err}", src.display()))
        })?;
        if n == 0 {
            break;
        }
        file_hasher.update(&buf[..n]);
        dst_file.write_all(&buf[..n]).map_err(|err| {
            WorkerError::Vmm(format!(
                "write staged runtime artifact {}: {err}",
                dst.display()
            ))
        })?;
        total_written = total_written.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
    }
    dst_file.sync_all().map_err(|err| {
        WorkerError::Vmm(format!(
            "fsync staged runtime artifact {}: {err}",
            dst.display()
        ))
    })?;
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd as _;
        crate::fs_guard::fchown_if_root(dst_file.as_raw_fd(), 0, 0).map_err(|err| {
            WorkerError::Vmm(format!(
                "fchown staged runtime artifact {}: {err}",
                dst.display()
            ))
        })?;
        crate::fs_guard::fchmod_fd(dst_file.as_raw_fd(), target_mode).map_err(|err| {
            WorkerError::Vmm(format!(
                "fchmod staged runtime artifact {}: {err}",
                dst.display()
            ))
        })?;
    }
    #[cfg(not(target_os = "linux"))]
    {
        fs::set_permissions(dst, fs::Permissions::from_mode(target_mode)).map_err(|err| {
            WorkerError::Vmm(format!(
                "chmod staged runtime artifact {}: {err}",
                dst.display()
            ))
        })?;
    }
    Ok(StagedFileDigest {
        is_exec,
        len: total_written,
        sha256: file_hasher.finalize().into(),
    })
}

fn ensure_cache_root(cache_root: &Path) -> Result<(), WorkerError> {
    fs::create_dir_all(cache_root).map_err(|err| {
        WorkerError::Vmm(format!(
            "create runtime-cache root {}: {err}",
            cache_root.display()
        ))
    })?;
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd as _;
        let fd = crate::fs_guard::open_dir_no_follow(cache_root).map_err(|err| {
            WorkerError::Vmm(format!(
                "open runtime-cache root {} without following symlinks: {err}",
                cache_root.display()
            ))
        })?;
        crate::fs_guard::fchown_if_root(fd.as_raw_fd(), 0, 0).map_err(|err| {
            WorkerError::Vmm(format!(
                "fchown runtime-cache root {}: {err}",
                cache_root.display()
            ))
        })?;
        crate::fs_guard::fchmod_fd(fd.as_raw_fd(), 0o755).map_err(|err| {
            WorkerError::Vmm(format!(
                "fchmod runtime-cache root {}: {err}",
                cache_root.display()
            ))
        })?;
    }
    #[cfg(not(target_os = "linux"))]
    {
        fs::set_permissions(cache_root, fs::Permissions::from_mode(0o755)).map_err(|err| {
            WorkerError::Vmm(format!(
                "chmod runtime-cache root {}: {err}",
                cache_root.display()
            ))
        })?;
    }
    Ok(())
}

fn seal_bundle_tree(dir: &Path) -> Result<(), WorkerError> {
    for entry in fs::read_dir(dir).map_err(|err| {
        WorkerError::Vmm(format!("read runtime-cache dir {}: {err}", dir.display()))
    })? {
        let entry = entry.map_err(|err| {
            WorkerError::Vmm(format!(
                "iterate runtime-cache dir {}: {err}",
                dir.display()
            ))
        })?;
        let path = entry.path();
        if entry
            .file_type()
            .map_err(|err| WorkerError::Vmm(format!("stat {}: {err}", path.display())))?
            .is_dir()
        {
            seal_bundle_tree(&path)?;
        }
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd as _;
        let fd = crate::fs_guard::open_dir_no_follow(dir).map_err(|err| {
            WorkerError::Vmm(format!("open runtime-cache dir {}: {err}", dir.display()))
        })?;
        crate::fs_guard::fchown_if_root(fd.as_raw_fd(), 0, 0).map_err(|err| {
            WorkerError::Vmm(format!("fchown runtime-cache dir {}: {err}", dir.display()))
        })?;
        // 0o555 keeps unprivileged VMMs able to traverse and execute/read while
        // preventing any writes inside a published content-addressed bundle.
        crate::fs_guard::fchmod_fd(fd.as_raw_fd(), 0o555).map_err(|err| {
            WorkerError::Vmm(format!("fchmod runtime-cache dir {}: {err}", dir.display()))
        })?;
    }
    #[cfg(not(target_os = "linux"))]
    {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o555)).map_err(|err| {
            WorkerError::Vmm(format!("chmod runtime-cache dir {}: {err}", dir.display()))
        })?;
    }
    Ok(())
}

fn sync_dir_tree(dir: &Path) -> Result<(), WorkerError> {
    for entry in fs::read_dir(dir).map_err(|err| {
        WorkerError::Vmm(format!("read runtime-cache dir {}: {err}", dir.display()))
    })? {
        let entry = entry.map_err(|err| {
            WorkerError::Vmm(format!(
                "iterate runtime-cache dir {}: {err}",
                dir.display()
            ))
        })?;
        let path = entry.path();
        if entry
            .file_type()
            .map_err(|err| WorkerError::Vmm(format!("stat {}: {err}", path.display())))?
            .is_dir()
        {
            sync_dir_tree(&path)?;
        }
    }
    sync_dir(dir)
}

fn is_existing_real_dir(path: &Path) -> Result<bool, WorkerError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(WorkerError::Vmm(format!(
                    "refusing symlink at runtime-cache entry {}",
                    path.display()
                )));
            }
            Ok(meta.file_type().is_dir())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(WorkerError::Vmm(format!(
            "stat runtime-cache entry {}: {err}",
            path.display()
        ))),
    }
}

fn remove_sealed_tree(path: &Path) -> io::Result<()> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err),
    };
    if meta.file_type().is_dir() {
        make_dirs_writable(path)?;
        fs::remove_dir_all(path)
    } else {
        fs::remove_file(path)
    }
}

fn make_dirs_writable(dir: &Path) -> io::Result<()> {
    fs::set_permissions(dir, fs::Permissions::from_mode(0o755))?;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if fs::symlink_metadata(&path)?.file_type().is_dir() {
            make_dirs_writable(&path)?;
        }
    }
    Ok(())
}

fn sync_dir(dir: &Path) -> Result<(), WorkerError> {
    let file = File::open(dir)
        .map_err(|err| WorkerError::Vmm(format!("open dir {} for fsync: {err}", dir.display())))?;
    file.sync_all()
        .map_err(|err| WorkerError::Vmm(format!("fsync dir {}: {err}", dir.display())))
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
#[path = "runtime_cache_tests.rs"]
mod tests;
