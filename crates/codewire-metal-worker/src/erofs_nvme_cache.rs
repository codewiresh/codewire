//! Persistent local NVMe content-addressed per-layer `.erofs` cache in front
//! of Zot (`For #9197` Lever #2).
//!
//! Security & durability invariants:
//! - **Opaque read-only blocks:** The host NEVER parses or mounts any `.erofs`
//!   file. Every `<digest>.erofs` blob is treated strictly as an opaque,
//!   read-only (`0444`), 4 KiB-aligned regular file keyed by its 64-char
//!   lowercase hex OCI layer cache key.
//! - **Fail-closed content digest verification:** Every blob promoted through
//!   [`NvmeErofsLayerCache`] is sealed alongside an atomic `<digest>.erofs.sha256`
//!   sidecar recording the exact SHA-256 of its bytes. Hot-path admissions verify
//!   `(dev, ino, len, mode, uid)` in O(1) against the verified in-memory handle;
//!   cold rehydration or identity drift streams SHA-256 and fails closed
//!   (quarantining corrupt blobs/sidecars so corrupted bytes are never attached
//!   to Phase-2 guests).
//! - **Atomic write-once promotion safe under `fs.protected_hardlinks=1`
//!   without `CAP_FOWNER`:** Staging blobs are reclaimed to `euid` (`0:0` when
//!   running as root) while `nlink == 1` and sealed `0444` BEFORE `hard_link`
//!   promotion, falling back to `renameat2(RENAME_NOREPLACE)` on `EPERM` or
//!   same-filesystem re-staging on `EXDEV`, and never overwriting a live blob.
//! - **Bounded LRU eviction & singleflight deduplication:** Concurrent pulls
//!   sharing base layers deduplicate via [`ErofsLayerSingleflight`]; in-flight
//!   and image-referenced layer digests are always protected from LRU and NVMe
//!   watermark pressure eviction.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File, OpenOptions};
use std::future::Future;
use std::io::{self, Read as _, Seek as _, SeekFrom, Write as _};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use codewire_vmm_guest_probe::erofs_layer::{
    EROFS_BLOCK_SIZE, MAX_CACHED_EROFS_LAYERS_HINT, MAX_EROFS_LAYER_DISKS, is_valid_layer_digest,
};
use sha2::{Digest as _, Sha256};
use tokio::sync::watch;
use uuid::Uuid;

use crate::error::WorkerError;

/// Default maximum number of `.erofs` layer blobs retained on local NVMe.
pub const DEFAULT_NVME_EROFS_MAX_ENTRIES: usize = MAX_CACHED_EROFS_LAYERS_HINT;

/// Default maximum total bytes retained in the local NVMe `.erofs` layer cache (32 GiB).
pub const DEFAULT_NVME_EROFS_MAX_BYTES: u64 = 32 * 1024 * 1024 * 1024;

/// Maximum accepted size of a single cached `.erofs` layer blob (4 GiB).
pub const MAX_NVME_EROFS_LAYER_BYTES: u64 = 4 * 1024 * 1024 * 1024;

/// Sidecar filename suffix storing the verified 64-hex SHA-256 of `<digest>.erofs`.
pub const EROFS_DIGEST_SIDECAR_SUFFIX: &str = ".erofs.sha256";

/// Default upper bound on waiting for a sibling pull in singleflight before
/// falling back to an independent pull so a stalled tenant cannot starve others.
pub const DEFAULT_EROFS_SINGLEFLIGHT_WAIT_TIMEOUT: Duration = Duration::from_secs(30);

const MAX_SIDECAR_BYTES: u64 = 128;
const MAX_PER_IMAGE_VERIFIED_ENTRIES: usize = 512;

/// Outcome of atomically promoting a verified `.erofs` blob into the cache.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ErofsPromoteOutcome {
    Promoted { bytes: u64, sha256: String },
    AlreadyCached { bytes: u64, sha256: String },
}

/// Summary returned by [`NvmeErofsLayerCache::rehydrate_from_disk`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ErofsRehydrateStats {
    pub rehydrated_entries: usize,
    pub rehydrated_bytes: u64,
    pub evicted_over_cap: usize,
    pub quarantined_corrupt: usize,
    pub cleaned_tmp_files: usize,
}

/// Summary returned by LRU or pressure eviction on [`NvmeErofsLayerCache`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ErofsCacheEvictStats {
    pub evicted_entries: usize,
    pub evicted_bytes: u64,
    pub retained_entries: usize,
    pub retained_bytes: u64,
}

/// Point-in-time telemetry snapshot for [`NvmeErofsLayerCache`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ErofsCacheStats {
    pub max_entries: usize,
    pub max_bytes: u64,
    pub retained_entries: usize,
    pub retained_bytes: u64,
    pub hits: u64,
    pub misses: u64,
    pub promotions: u64,
    pub evictions: u64,
    pub corrupt_rejections: u64,
}

/// Verified cached `.erofs` layer path and content digest ready for zero-copy
/// `hard_link` staging into a Phase-2 VM `engine_root`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedCachedLayer {
    pub path: PathBuf,
    pub size_bytes: u64,
    pub sha256: String,
}

/// Refcounted RAII pin protecting EROFS layer digests from LRU/pressure
/// eviction and quarantine while an in-flight pull or VM boot depends on them.
pub struct ErofsLayerPinGuard {
    pinned: Arc<Mutex<HashMap<String, usize>>>,
    keys: Vec<String>,
}

impl ErofsLayerPinGuard {
    pub fn pinned_keys(&self) -> &[String] {
        &self.keys
    }
}

impl Drop for ErofsLayerPinGuard {
    fn drop(&mut self) {
        if self.keys.is_empty() {
            return;
        }
        let mut guard = self.pinned.lock().unwrap_or_else(PoisonError::into_inner);
        for key in self.keys.drain(..) {
            if let Some(count) = guard.get_mut(&key) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    guard.remove(&key);
                }
            }
        }
    }
}

/// Per-layer-digest singleflight coordinator across concurrent OCI pulls.
///
/// Guarantees:
/// - Deadlock-free across arbitrary overlapping layer sets (waiters never hold
///   claims while awaiting in-flight digests).
/// - Zero lost wakeups (`tokio::sync::watch` completion channels).
/// - Bounded wait timeout so a stalled tenant never starves unrelated pulls.
/// - Eviction pinning for BOTH cache hits and cache misses for the lifetime of
///   [`LayerSingleflightGuard`], cancel-safe via RAII drop release.
#[derive(Clone, Default)]
pub struct ErofsLayerSingleflight {
    in_flight: Arc<Mutex<HashMap<String, Arc<watch::Sender<bool>>>>>,
    pinned: Arc<Mutex<HashMap<String, usize>>>,
}

/// RAII guard releasing claimed and pinned layer digests on completion, error,
/// or cancel.
pub struct LayerSingleflightGuard {
    in_flight: Arc<Mutex<HashMap<String, Arc<watch::Sender<bool>>>>>,
    claimed: Vec<(String, Arc<watch::Sender<bool>>)>,
    pin_guard: ErofsLayerPinGuard,
    timed_out: bool,
}

impl LayerSingleflightGuard {
    /// Digests actively claimed by this pull (empty if all layers were already
    /// cached or no digests were pre-resolved).
    pub fn claimed_keys(&self) -> Vec<String> {
        self.claimed.iter().map(|(k, _)| k.clone()).collect()
    }

    /// All digests (both cache hits and misses) protected from eviction while
    /// this guard is alive.
    pub fn pinned_keys(&self) -> &[String] {
        self.pin_guard.pinned_keys()
    }

    /// Returns `true` when the singleflight wait hit its bounded timeout and
    /// proceeded without waiting further for a stalled sibling pull.
    pub fn timed_out(&self) -> bool {
        self.timed_out
    }
}

impl Drop for LayerSingleflightGuard {
    fn drop(&mut self) {
        if self.claimed.is_empty() {
            return;
        }
        let mut guard = self
            .in_flight
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for (key, tx) in self.claimed.drain(..) {
            if let Some(current) = guard.get(&key)
                && Arc::ptr_eq(current, &tx)
            {
                guard.remove(&key);
            }
            // Waiters may already have been cancelled/dropped; ignore send errors.
            let _ = tx.send(true);
        }
    }
}

impl ErofsLayerSingleflight {
    pub fn new() -> Self {
        Self::default()
    }

    /// Pin `layer_keys` against LRU/pressure eviction until the returned
    /// [`ErofsLayerPinGuard`] is dropped.
    pub fn pin_keys(&self, layer_keys: &[String]) -> ErofsLayerPinGuard {
        let canonical = canonicalize_layer_keys(layer_keys);
        if !canonical.is_empty() {
            let mut guard = self.pinned.lock().unwrap_or_else(PoisonError::into_inner);
            for key in &canonical {
                let entry = guard.entry(key.clone()).or_insert(0);
                *entry = entry.saturating_add(1);
            }
        }
        ErofsLayerPinGuard {
            pinned: Arc::clone(&self.pinned),
            keys: canonical,
        }
    }

    /// Wait (up to [`DEFAULT_EROFS_SINGLEFLIGHT_WAIT_TIMEOUT`]) for any
    /// in-flight layers in `layer_keys` to finish, pin ALL `layer_keys` (hits
    /// and misses) against eviction, and claim remaining uncached layers.
    pub async fn acquire_or_wait<F>(
        &self,
        layer_keys: &[String],
        is_cached: F,
    ) -> LayerSingleflightGuard
    where
        F: FnMut(&str) -> bool,
    {
        self.acquire_or_wait_with_timeout(
            layer_keys,
            DEFAULT_EROFS_SINGLEFLIGHT_WAIT_TIMEOUT,
            is_cached,
        )
        .await
    }

    /// Bounded variant of [`Self::acquire_or_wait`] with an explicit wait cap.
    pub async fn acquire_or_wait_with_timeout<F>(
        &self,
        layer_keys: &[String],
        wait_timeout: Duration,
        mut is_cached: F,
    ) -> LayerSingleflightGuard
    where
        F: FnMut(&str) -> bool,
    {
        self.acquire_or_wait_async(layer_keys, wait_timeout, |keys| {
            let uncached: Vec<String> = keys.into_iter().filter(|k| !is_cached(k)).collect();
            async move { uncached }
        })
        .await
    }

    /// Async-predicate variant of [`Self::acquire_or_wait_with_timeout`] so
    /// callers can run blocking cache admission checks on `spawn_blocking`.
    pub async fn acquire_or_wait_async<F, Fut>(
        &self,
        layer_keys: &[String],
        wait_timeout: Duration,
        mut filter_uncached: F,
    ) -> LayerSingleflightGuard
    where
        F: FnMut(Vec<String>) -> Fut,
        Fut: Future<Output = Vec<String>>,
    {
        // Pin ALL requested keys BEFORE checking cache membership or waiting so
        // concurrent eviction cannot unlink an already-cached or freshly
        // promoted base layer during singleflight handoff or Phase-1 pull.
        let pin_guard = self.pin_keys(layer_keys);
        let canonical = pin_guard.pinned_keys().to_vec();
        if canonical.is_empty() {
            return LayerSingleflightGuard {
                in_flight: Arc::clone(&self.in_flight),
                claimed: Vec::new(),
                pin_guard,
                timed_out: false,
            };
        }

        let deadline = tokio::time::Instant::now() + wait_timeout;
        loop {
            let uncached = filter_uncached(canonical.clone()).await;
            if uncached.is_empty() {
                return LayerSingleflightGuard {
                    in_flight: Arc::clone(&self.in_flight),
                    claimed: Vec::new(),
                    pin_guard,
                    timed_out: false,
                };
            }

            let waiters: Vec<watch::Receiver<bool>> = {
                let mut guard = self
                    .in_flight
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                let busy: Vec<watch::Receiver<bool>> = uncached
                    .iter()
                    .filter_map(|k| guard.get(k).map(|tx| tx.subscribe()))
                    .collect();
                if busy.is_empty() {
                    let mut claimed = Vec::with_capacity(uncached.len());
                    for key in uncached {
                        let (tx, _rx) = watch::channel(false);
                        let tx = Arc::new(tx);
                        guard.insert(key.clone(), Arc::clone(&tx));
                        claimed.push((key, tx));
                    }
                    return LayerSingleflightGuard {
                        in_flight: Arc::clone(&self.in_flight),
                        claimed,
                        pin_guard,
                        timed_out: false,
                    };
                }
                busy
            };

            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            let wait_fut =
                futures::future::join_all(waiters.into_iter().map(|mut rx| async move {
                    // `Err(RecvError)` means the owner dropped its guard, which also
                    // signals completion/release for the next retry iteration.
                    let _ = rx.wait_for(|done| *done).await;
                }));
            if remaining.is_zero() || tokio::time::timeout(remaining, wait_fut).await.is_err() {
                // Bounded wait expired: do not allow a stalled sibling pull to
                // starve this caller. Claim any currently unowned uncached keys
                // and proceed; atomic write-once promotion safely deduplicates.
                let uncached_after = filter_uncached(canonical).await;
                let claimed = {
                    let mut guard = self
                        .in_flight
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    let mut claimed = Vec::new();
                    for key in uncached_after {
                        if !guard.contains_key(&key) {
                            let (tx, _rx) = watch::channel(false);
                            let tx = Arc::new(tx);
                            guard.insert(key.clone(), Arc::clone(&tx));
                            claimed.push((key, tx));
                        }
                    }
                    claimed
                };
                return LayerSingleflightGuard {
                    in_flight: Arc::clone(&self.in_flight),
                    claimed,
                    pin_guard,
                    timed_out: true,
                };
            }
        }
    }

    /// Snapshot all currently in-flight layer keys so eviction never removes a
    /// blob while a concurrent pull depends on it.
    pub fn in_flight_keys(&self) -> BTreeSet<String> {
        self.in_flight
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .keys()
            .cloned()
            .collect()
    }

    /// Snapshot all currently pinned layer keys (both cache hits and misses).
    pub fn pinned_keys(&self) -> BTreeSet<String> {
        self.pinned
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .keys()
            .cloned()
            .collect()
    }

    pub fn in_flight_count(&self) -> usize {
        self.in_flight
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

fn canonicalize_layer_keys(layer_keys: &[String]) -> Vec<String> {
    layer_keys
        .iter()
        .map(|k| k.trim().to_owned())
        .filter(|k| !k.is_empty())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

#[derive(Clone, Debug)]
struct CachedLayerRecord {
    dev: u64,
    ino: u64,
    size_bytes: u64,
    sha256: String,
    has_sidecar: bool,
    last_used_seq: u64,
}

#[derive(Default)]
struct LruCacheState {
    entries: HashMap<String, CachedLayerRecord>,
    order: BTreeMap<u64, String>,
    current_bytes: u64,
    next_seq: u64,
}

impl LruCacheState {
    fn alloc_seq(&mut self) -> u64 {
        self.next_seq = self.next_seq.saturating_add(1);
        self.next_seq
    }

    fn insert_or_update(
        &mut self,
        digest: String,
        dev: u64,
        ino: u64,
        size_bytes: u64,
        sha256: String,
        has_sidecar: bool,
    ) {
        if let Some(prev) = self.entries.remove(&digest) {
            self.order.remove(&prev.last_used_seq);
            self.current_bytes = self.current_bytes.saturating_sub(prev.size_bytes);
        }
        let seq = self.alloc_seq();
        self.order.insert(seq, digest.clone());
        self.entries.insert(
            digest,
            CachedLayerRecord {
                dev,
                ino,
                size_bytes,
                sha256,
                has_sidecar,
                last_used_seq: seq,
            },
        );
        self.current_bytes = self.current_bytes.saturating_add(size_bytes);
    }

    fn touch(&mut self, digest: &str) {
        let Some(prev_seq) = self.entries.get(digest).map(|e| e.last_used_seq) else {
            return;
        };
        let next_seq = self.alloc_seq();
        self.order.remove(&prev_seq);
        self.order.insert(next_seq, digest.to_owned());
        if let Some(entry) = self.entries.get_mut(digest) {
            entry.last_used_seq = next_seq;
        }
    }

    fn remove(&mut self, digest: &str) -> Option<CachedLayerRecord> {
        let removed = self.entries.remove(digest)?;
        self.order.remove(&removed.last_used_seq);
        self.current_bytes = self.current_bytes.saturating_sub(removed.size_bytes);
        Some(removed)
    }
}

struct TempFileGuard {
    path: PathBuf,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path }
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        // Best-effort cleanup of temp file (already unlinked/moved on success).
        let _ = fs::remove_file(&self.path);
    }
}

/// Persistent local NVMe content-addressed per-layer `.erofs` cache with
/// bounded LRU eviction, atomic write-once promotion, singleflight dedup, and
/// fail-closed SHA-256 verification.
pub struct NvmeErofsLayerCache {
    cache_dir: PathBuf,
    max_entries: usize,
    max_bytes: u64,
    max_layer_bytes: u64,
    strict_sidecar: bool,
    state: Mutex<LruCacheState>,
    per_image_verified: Mutex<HashMap<PathBuf, (u64, u64, u64, String)>>,
    commit_lock: RwLock<()>,
    singleflight: ErofsLayerSingleflight,
    hits: AtomicU64,
    misses: AtomicU64,
    promotions: AtomicU64,
    evictions: AtomicU64,
    corrupt_rejections: AtomicU64,
}

impl NvmeErofsLayerCache {
    pub fn new(cache_dir: PathBuf, max_entries: usize, max_bytes: u64) -> Self {
        Self {
            cache_dir,
            max_entries: max_entries.max(1),
            max_bytes,
            max_layer_bytes: MAX_NVME_EROFS_LAYER_BYTES,
            strict_sidecar: true,
            state: Mutex::new(LruCacheState::default()),
            per_image_verified: Mutex::new(HashMap::new()),
            commit_lock: RwLock::new(()),
            singleflight: ErofsLayerSingleflight::new(),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            promotions: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
            corrupt_rejections: AtomicU64::new(0),
        }
    }

    pub fn with_max_layer_bytes(mut self, max_layer_bytes: u64) -> Self {
        self.max_layer_bytes = max_layer_bytes.max(EROFS_BLOCK_SIZE);
        self
    }

    /// When enabled, reject `.erofs` blobs that lack a sealed `.erofs.sha256`
    /// digest sidecar instead of admitting legacy sidecar-less blobs.
    pub fn with_strict_sidecar(mut self, strict_sidecar: bool) -> Self {
        self.strict_sidecar = strict_sidecar;
        self
    }

    pub fn strict_sidecar(&self) -> bool {
        self.strict_sidecar
    }

    pub fn cache_dir(&self) -> &Path {
        &self.cache_dir
    }

    pub fn singleflight(&self) -> &ErofsLayerSingleflight {
        &self.singleflight
    }

    /// Pin `digests` against LRU/pressure eviction until the returned guard is
    /// dropped.
    pub fn pin_layers(&self, digests: &[String]) -> ErofsLayerPinGuard {
        self.singleflight.pin_keys(digests)
    }

    /// Snapshot all currently pinned layer digests.
    pub fn pinned_keys(&self) -> BTreeSet<String> {
        self.singleflight.pinned_keys()
    }

    /// Acquire bounded singleflight coordination for `layer_keys`, running all
    /// blocking disk admission checks off the Tokio async worker pool via
    /// `spawn_blocking`.
    pub async fn acquire_singleflight_bounded(
        self: &Arc<Self>,
        layer_keys: &[String],
        wait_timeout: Duration,
    ) -> LayerSingleflightGuard {
        self.singleflight
            .acquire_or_wait_async(layer_keys, wait_timeout, |keys| {
                let cache = Arc::clone(self);
                async move {
                    tokio::task::spawn_blocking(move || {
                        keys.into_iter().filter(|k| !cache.is_cached(k)).collect()
                    })
                    .await
                    .unwrap_or_default()
                }
            })
            .await
    }

    /// Admit an image-private `.erofs` layer (`<dir>/<digest>.erofs`) with O(1)
    /// inode-identity caching on repeat boots and fail-closed SHA-256 +
    /// required `.erofs.sha256` sidecar verification on cold access or drift.
    pub fn admit_per_image_layer(
        &self,
        dir: &Path,
        digest: &str,
    ) -> Result<VerifiedCachedLayer, WorkerError> {
        if !is_valid_layer_digest(digest) {
            return Err(WorkerError::InvalidRequest(format!(
                "invalid EROFS layer digest {digest:?}"
            )));
        }
        let blob_path = erofs_layer_path(dir, digest);
        let sidecar_path = erofs_sidecar_path(dir, digest);
        let mut file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(&blob_path)
            .map_err(WorkerError::Io)?;
        let meta = file.metadata().map_err(WorkerError::Io)?;
        validate_blob_metadata(&meta, self.max_layer_bytes)?;

        let expected_sha = match read_sidecar_digest(&sidecar_path) {
            SidecarRead::Present(sha) => sha,
            SidecarRead::Missing => {
                return Err(WorkerError::Vmm(format!(
                    "missing required digest sidecar {}",
                    sidecar_path.display()
                )));
            }
            SidecarRead::Corrupt(reason) => {
                return Err(WorkerError::Vmm(format!(
                    "corrupt digest sidecar {}: {reason}",
                    sidecar_path.display()
                )));
            }
        };

        let dev = meta.dev();
        let ino = meta.ino();
        let size_bytes = meta.len();
        {
            let verified = self
                .per_image_verified
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some((c_dev, c_ino, c_len, c_sha)) = verified.get(&blob_path)
                && *c_dev == dev
                && *c_ino == ino
                && *c_len == size_bytes
                && *c_sha == expected_sha
            {
                return Ok(VerifiedCachedLayer {
                    path: blob_path,
                    size_bytes,
                    sha256: expected_sha,
                });
            }
        }

        let actual_sha = hash_open_file_sha256(&mut file)?;
        if actual_sha != expected_sha {
            self.per_image_verified
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&blob_path);
            return Err(WorkerError::Vmm(format!(
                "EROFS blob {} SHA-256 mismatch: expected {expected_sha}, actual {actual_sha}",
                blob_path.display()
            )));
        }

        {
            let mut verified = self
                .per_image_verified
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if verified.len() >= MAX_PER_IMAGE_VERIFIED_ENTRIES {
                verified.clear();
            }
            verified.insert(
                blob_path.clone(),
                (dev, ino, size_bytes, actual_sha.clone()),
            );
        }

        Ok(VerifiedCachedLayer {
            path: blob_path,
            size_bytes,
            sha256: actual_sha,
        })
    }

    fn lock_dir_shared(&self) -> Option<File> {
        #[cfg(target_os = "linux")]
        {
            crate::fs_guard::acquire_shared_flock(&self.cache_dir.join(".promote.lock"))
                .ok()
                .flatten()
        }
        #[cfg(not(target_os = "linux"))]
        {
            None
        }
    }

    fn lock_dir_exclusive(&self) -> Result<Option<File>, WorkerError> {
        #[cfg(target_os = "linux")]
        {
            if !self.cache_dir.is_dir() {
                return Ok(None);
            }
            crate::fs_guard::acquire_exclusive_flock(&self.cache_dir.join(".promote.lock"))
                .map(Some)
                .map_err(|err| {
                    WorkerError::Vmm(format!(
                        "lock EROFS layer cache {}: {err}",
                        self.cache_dir.display()
                    ))
                })
        }
        #[cfg(not(target_os = "linux"))]
        {
            Ok(None)
        }
    }

    fn is_protected_from_eviction(&self, digest: &str) -> bool {
        self.singleflight.in_flight_keys().contains(digest)
            || self.singleflight.pinned_keys().contains(digest)
    }

    pub fn stats(&self) -> ErofsCacheStats {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        ErofsCacheStats {
            max_entries: self.max_entries,
            max_bytes: self.max_bytes,
            retained_entries: guard.entries.len(),
            retained_bytes: guard.current_bytes,
            hits: self.hits.load(Ordering::Acquire),
            misses: self.misses.load(Ordering::Acquire),
            promotions: self.promotions.load(Ordering::Acquire),
            evictions: self.evictions.load(Ordering::Acquire),
            corrupt_rejections: self.corrupt_rejections.load(Ordering::Acquire),
        }
    }

    /// Rehydrate persisted `.erofs` layer blobs from disk on startup:
    /// - Removes leftover `.tmp-*` staging files from interrupted writes.
    /// - Verifies metadata and `.erofs.sha256` sidecar digests fail-closed,
    ///   quarantining corrupt blobs and orphan sidecars.
    /// - Seeds the bounded LRU oldest-first by mtime and enforces
    ///   `(max_entries, max_bytes)` while preserving `protected_keys`.
    pub fn rehydrate_from_disk(&self, protected_keys: &BTreeSet<String>) -> ErofsRehydrateStats {
        let Ok(read_dir) = fs::read_dir(&self.cache_dir) else {
            return ErofsRehydrateStats::default();
        };

        let mut cleaned_tmp_files = 0usize;
        let mut quarantined_corrupt = 0usize;
        let mut blob_digests: Vec<String> = Vec::new();
        let mut sidecar_digests: BTreeSet<String> = BTreeSet::new();

        for entry in read_dir.flatten() {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            let path = entry.path();
            if name_str.starts_with(".tmp-") {
                if fs::remove_file(&path).is_ok() {
                    cleaned_tmp_files += 1;
                }
                continue;
            }
            if let Some(digest) = name_str.strip_suffix(EROFS_DIGEST_SIDECAR_SUFFIX) {
                if is_valid_layer_digest(digest) {
                    sidecar_digests.insert(digest.to_owned());
                } else if fs::remove_file(&path).is_ok() {
                    quarantined_corrupt += 1;
                }
                continue;
            }
            if let Some(digest) = name_str.strip_suffix(".erofs") {
                if is_valid_layer_digest(digest) {
                    blob_digests.push(digest.to_owned());
                } else if fs::remove_file(&path).is_ok() {
                    quarantined_corrupt += 1;
                }
            }
        }

        let mut verified: Vec<(SystemTime, String, u64, u64, u64, String, bool)> = Vec::new();
        let mut valid_digests: BTreeSet<String> = BTreeSet::new();
        for digest in blob_digests {
            let blob_path = erofs_layer_path(&self.cache_dir, &digest);
            let sidecar_path = erofs_sidecar_path(&self.cache_dir, &digest);
            match verify_blob_and_sidecar(
                &blob_path,
                &sidecar_path,
                self.max_layer_bytes,
                self.strict_sidecar,
            ) {
                Ok(v) => {
                    valid_digests.insert(digest.clone());
                    verified.push((
                        v.mtime,
                        digest,
                        v.dev,
                        v.ino,
                        v.size_bytes,
                        v.sha256,
                        v.has_sidecar,
                    ));
                }
                Err(_) => {
                    self.corrupt_rejections.fetch_add(1, Ordering::AcqRel);
                    if !protected_keys.contains(&digest) {
                        remove_layer_and_sidecar(&self.cache_dir, &digest);
                    }
                    quarantined_corrupt += 1;
                }
            }
        }

        // Remove orphan sidecars whose `.erofs` blob is missing or was quarantined.
        {
            let _write_guard = self
                .commit_lock
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            let _dir_flock = self.lock_dir_exclusive().ok().flatten();
            for digest in sidecar_digests {
                if !valid_digests.contains(&digest)
                    && !protected_keys.contains(&digest)
                    && !self.is_protected_from_eviction(&digest)
                {
                    // Best-effort cleanup of orphan digest sidecar.
                    let _ = fs::remove_file(erofs_sidecar_path(&self.cache_dir, &digest));
                }
            }
        }

        verified.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

        {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            *state = LruCacheState::default();
            for (_, digest, dev, ino, size_bytes, sha256, has_sidecar) in verified {
                state.insert_or_update(digest, dev, ino, size_bytes, sha256, has_sidecar);
            }
        }

        let evict_stats = self.evict_to_bounds(protected_keys);
        ErofsRehydrateStats {
            rehydrated_entries: evict_stats.retained_entries,
            rehydrated_bytes: evict_stats.retained_bytes,
            evicted_over_cap: evict_stats.evicted_entries,
            quarantined_corrupt,
            cleaned_tmp_files,
        }
    }

    /// Return `true` if `digest` is currently admitted and passes fail-closed
    /// metadata + SHA-256 verification.
    pub fn is_cached(&self, digest: &str) -> bool {
        self.admit_layer(digest).is_ok()
    }

    /// Return only the subset of `planned_digests` that are currently admitted
    /// in this cache (preserving deterministic sorted order, never advertising
    /// unrelated cache keys).
    pub fn filter_cached_layers(&self, planned_digests: &[String]) -> Vec<String> {
        let mut hits: Vec<String> = planned_digests
            .iter()
            .filter(|d| is_valid_layer_digest(d) && self.is_cached(d))
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        hits.sort();
        hits
    }

    /// Admit a single cached `<digest>.erofs` layer fail-closed.
    ///
    /// Hot path validates `(dev, ino, len, mode, uid)` in O(1) when the inode
    /// matches a verified handle and its sidecar status has not regressed;
    /// cold path or identity change streams SHA-256 against `<digest>.erofs.sha256`
    /// and quarantines corrupt entries on mismatch.
    ///
    /// Holds a shared reader lock (`commit_lock.read()` + `LOCK_SH` flock)
    /// across opening the blob and reading its sidecar so readers never race
    /// with atomic promotion or eviction, releasing the lock before streaming
    /// SHA-256 on cold hits.
    pub fn admit_layer(&self, digest: &str) -> Result<VerifiedCachedLayer, WorkerError> {
        self.admit_layer_inner(digest, true)
    }

    /// Variant of [`Self::admit_layer`] called from `promote_staged_file` while
    /// the exclusive `commit_lock.write()` and `LOCK_EX` flock are already held.
    fn admit_layer_under_write_lock(
        &self,
        digest: &str,
    ) -> Result<VerifiedCachedLayer, WorkerError> {
        self.admit_layer_inner(digest, false)
    }

    fn open_blob_and_sidecar_for_admit(
        &self,
        digest: &str,
        blob_path: &Path,
        sidecar_path: &Path,
        acquire_shared_lock: bool,
    ) -> Result<OpenedAdmitBlob, WorkerError> {
        let _read_guard = acquire_shared_lock.then(|| {
            self.commit_lock
                .read()
                .unwrap_or_else(PoisonError::into_inner)
        });
        let _dir_flock = if acquire_shared_lock {
            self.lock_dir_shared()
        } else {
            None
        };

        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(blob_path)
        {
            Ok(file) => file,
            Err(err) => {
                self.misses.fetch_add(1, Ordering::AcqRel);
                self.state
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(digest);
                return Err(WorkerError::NotFound(format!(
                    "EROFS layer {digest} not cached: {err}"
                )));
            }
        };
        let meta = file.metadata().map_err(WorkerError::Io)?;
        let meta_validation = validate_blob_metadata(&meta, self.max_layer_bytes)
            .map(|()| (meta.dev(), meta.ino(), meta.len()));
        let sidecar_state = if meta_validation.is_ok() {
            read_sidecar_digest(sidecar_path)
        } else {
            SidecarRead::Missing
        };
        Ok(OpenedAdmitBlob {
            file,
            meta_validation,
            sidecar_state,
        })
    }

    fn quarantine_entry_for_lock_mode(&self, digest: &str, acquire_shared_lock: bool) {
        if acquire_shared_lock {
            self.quarantine_entry_if_unprotected(digest);
        } else {
            self.quarantine_entry_under_write_lock(digest);
        }
    }

    fn admit_layer_inner(
        &self,
        digest: &str,
        acquire_shared_lock: bool,
    ) -> Result<VerifiedCachedLayer, WorkerError> {
        if !is_valid_layer_digest(digest) {
            return Err(WorkerError::InvalidRequest(format!(
                "invalid EROFS layer digest {digest:?}"
            )));
        }
        let blob_path = erofs_layer_path(&self.cache_dir, digest);
        let sidecar_path = erofs_sidecar_path(&self.cache_dir, digest);

        // Open blob and read sidecar atomically with respect to writers and
        // evictors, then release the shared lock before any SHA-256 hashing or
        // write-locked quarantine so we never hold locks across multi-GB I/O
        // or attempt to upgrade a read lock to a write lock.
        let OpenedAdmitBlob {
            file,
            meta_validation,
            sidecar_state,
        } = self.open_blob_and_sidecar_for_admit(
            digest,
            &blob_path,
            &sidecar_path,
            acquire_shared_lock,
        )?;

        let (dev, ino, size_bytes) = match meta_validation {
            Ok(tuple) => tuple,
            Err(err) => {
                self.corrupt_rejections.fetch_add(1, Ordering::AcqRel);
                self.quarantine_entry_for_lock_mode(digest, acquire_shared_lock);
                return Err(err);
            }
        };

        let cached_record = {
            let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            state.entries.get(digest).cloned()
        };

        // Fast O(1) hit: inode identity matches verified in-memory record and
        // sidecar matches (or was never present on a legacy non-strict blob).
        if let Some(rec) = &cached_record
            && rec.dev == dev
            && rec.ino == ino
            && rec.size_bytes == size_bytes
        {
            let hit_ok = match &sidecar_state {
                SidecarRead::Present(sidecar_sha) => *sidecar_sha == rec.sha256,
                SidecarRead::Missing => !rec.has_sidecar && !self.strict_sidecar,
                SidecarRead::Corrupt(_) => false,
            };
            if hit_ok {
                self.state
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .touch(digest);
                // Best-effort mtime refresh for disk LRU ordering.
                let _ = file.set_modified(SystemTime::now());
                self.hits.fetch_add(1, Ordering::AcqRel);
                return Ok(VerifiedCachedLayer {
                    path: blob_path,
                    size_bytes,
                    sha256: rec.sha256.clone(),
                });
            }
            // Sidecar vanished, changed, or became corrupt since sealing: fail closed.
            self.corrupt_rejections.fetch_add(1, Ordering::AcqRel);
            self.quarantine_entry_for_lock_mode(digest, acquire_shared_lock);
            return Err(WorkerError::Vmm(format!(
                "EROFS layer {digest} digest sidecar tampered or missing"
            )));
        }

        // Cold verification (post-restart or inode drift): verify SHA-256 on disk.
        let expected_sidecar = match sidecar_state {
            SidecarRead::Present(sha) => Some(sha),
            SidecarRead::Missing => {
                let previously_had_sidecar = cached_record.as_ref().is_some_and(|r| r.has_sidecar);
                if self.strict_sidecar || previously_had_sidecar {
                    self.corrupt_rejections.fetch_add(1, Ordering::AcqRel);
                    self.quarantine_entry_for_lock_mode(digest, acquire_shared_lock);
                    return Err(WorkerError::Vmm(format!(
                        "EROFS layer {digest} missing required digest sidecar"
                    )));
                }
                None
            }
            SidecarRead::Corrupt(reason) => {
                self.corrupt_rejections.fetch_add(1, Ordering::AcqRel);
                self.quarantine_entry_for_lock_mode(digest, acquire_shared_lock);
                return Err(WorkerError::Vmm(format!(
                    "EROFS layer {digest} corrupt digest sidecar: {reason}"
                )));
            }
        };

        let mut file = file;
        let actual_sha = hash_open_file_sha256(&mut file)?;
        if let Some(expected) = &expected_sidecar
            && actual_sha != *expected
        {
            self.corrupt_rejections.fetch_add(1, Ordering::AcqRel);
            self.quarantine_entry_for_lock_mode(digest, acquire_shared_lock);
            return Err(WorkerError::Vmm(format!(
                "EROFS layer {digest} SHA-256 mismatch: sidecar {expected}, actual {actual_sha}"
            )));
        }

        // Best-effort mtime refresh for disk LRU ordering.
        let _ = file.set_modified(SystemTime::now());
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert_or_update(
                digest.to_owned(),
                dev,
                ino,
                size_bytes,
                actual_sha.clone(),
                expected_sidecar.is_some(),
            );
        self.hits.fetch_add(1, Ordering::AcqRel);
        Ok(VerifiedCachedLayer {
            path: blob_path,
            size_bytes,
            sha256: actual_sha,
        })
    }

    /// Resolve and verify up to `MAX_EROFS_LAYER_DISKS` ordered `.erofs` layers
    /// from this cache, failing closed if any layer is missing or corrupted.
    pub fn admit_layers(&self, digests: &[String]) -> Result<Vec<PathBuf>, WorkerError> {
        if digests.len() > MAX_EROFS_LAYER_DISKS {
            return Err(WorkerError::InvalidRequest(format!(
                "too many EROFS layer disks: {} > {MAX_EROFS_LAYER_DISKS}",
                digests.len()
            )));
        }
        let mut paths = Vec::with_capacity(digests.len());
        for digest in digests {
            paths.push(self.admit_layer(digest)?.path);
        }
        Ok(paths)
    }

    /// Verify, seal (`0o444`, owned by `euid` / `0:0`), and atomically promote
    /// a staged `.erofs` file into this NVMe cache alongside its verified
    /// `<digest>.erofs.sha256` sidecar.
    ///
    /// Atomic write-once: if a valid cached blob already exists for `digest`,
    /// leaves the existing inode completely untouched and discards `src_path`.
    /// Safe under `fs.protected_hardlinks=1` without `CAP_FOWNER`.
    pub fn promote_staged_file(
        &self,
        src_path: &Path,
        digest: &str,
        expected_sha256: Option<&str>,
        target_owner: Option<(u32, u32)>,
    ) -> Result<ErofsPromoteOutcome, WorkerError> {
        if !is_valid_layer_digest(digest) {
            return Err(WorkerError::InvalidRequest(format!(
                "invalid EROFS layer digest {digest:?}"
            )));
        }
        if let Some(expected) = expected_sha256
            && !is_valid_layer_digest(expected)
        {
            return Err(WorkerError::InvalidRequest(format!(
                "invalid expected EROFS SHA-256 {expected:?}"
            )));
        }

        // Pin `src_path` via O_NOFOLLOW, verify regular + nlink == 1 + size/alignment,
        // reclaim ownership to root (0:0) when running as root BEFORE hard_link
        // so `fs.protected_hardlinks=1` never rejects with EPERM, then seal 0444
        // and compute its exact SHA-256 before taking `commit_lock`.
        let (size_bytes, actual_sha256) =
            seal_and_hash_staging_blob(src_path, self.max_layer_bytes, target_owner)?;
        if let Some(expected) = expected_sha256
            && actual_sha256 != expected
        {
            return Err(WorkerError::Vmm(format!(
                "EROFS layer {digest} SHA-256 mismatch before promotion: expected {expected}, actual {actual_sha256}"
            )));
        }

        ensure_cache_dir(&self.cache_dir)?;

        let tmp_sidecar = self
            .cache_dir
            .join(format!(".tmp-sha-{digest}-{}", Uuid::new_v4()));
        let _tmp_sidecar_guard = TempFileGuard::new(tmp_sidecar.clone());
        write_sealed_sidecar_file(&tmp_sidecar, &actual_sha256, target_owner)?;

        let dst_blob = erofs_layer_path(&self.cache_dir, digest);
        let dst_sidecar = erofs_sidecar_path(&self.cache_dir, digest);

        let _commit_guard = self
            .commit_lock
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        let _dir_flock = self.lock_dir_exclusive()?;

        // If a valid blob already exists at `dst_blob`, preserve it untouched.
        if fs::symlink_metadata(&dst_blob).is_ok() {
            match self.admit_layer_under_write_lock(digest) {
                Ok(existing) => {
                    // Best-effort removal of duplicate staging file.
                    let _ = fs::remove_file(src_path);
                    return Ok(ErofsPromoteOutcome::AlreadyCached {
                        bytes: existing.size_bytes,
                        sha256: existing.sha256,
                    });
                }
                Err(_) => {
                    // Existing destination was corrupt; unlink blob first then
                    // sidecar before publishing our freshly verified pair.
                    remove_layer_and_sidecar(&self.cache_dir, digest);
                }
            }
        } else {
            // Remove any stale orphan sidecar left behind without a blob.
            let _ = fs::remove_file(&dst_sidecar);
        }

        // Publish `dst_sidecar` atomically BEFORE `dst_blob` (under the
        // exclusive commit lock + flock) so readers and crash recovery can
        // NEVER observe a live `.erofs` blob without its verified `.sha256`
        // sidecar.
        if let Err(err) = atomic_write_once_link_or_rename(&tmp_sidecar, &dst_sidecar) {
            return Err(WorkerError::Vmm(format!(
                "commit EROFS digest sidecar {} -> {}: {err}",
                tmp_sidecar.display(),
                dst_sidecar.display()
            )));
        }

        let newly_committed = match atomic_write_once_link_or_rename(src_path, &dst_blob) {
            Ok(committed) => committed,
            Err(err) => {
                // Roll back the sidecar if blob promotion failed so no orphan
                // sidecar is left behind.
                let _ = fs::remove_file(&dst_sidecar);
                return Err(WorkerError::Vmm(format!(
                    "commit EROFS layer {} -> {}: {err}",
                    src_path.display(),
                    dst_blob.display()
                )));
            }
        };

        if !newly_committed {
            // External concurrent winner published `dst_blob` first; verify the
            // existing destination fail-closed before admitting.
            let existing = self.admit_layer_under_write_lock(digest)?;
            return Ok(ErofsPromoteOutcome::AlreadyCached {
                bytes: existing.size_bytes,
                sha256: existing.sha256,
            });
        }

        let final_meta = open_regular_metadata_no_follow(&dst_blob)?;
        touch_file_no_follow(&dst_blob);
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert_or_update(
                digest.to_owned(),
                final_meta.dev(),
                final_meta.ino(),
                size_bytes,
                actual_sha256.clone(),
                true,
            );
        self.promotions.fetch_add(1, Ordering::AcqRel);
        Ok(ErofsPromoteOutcome::Promoted {
            bytes: size_bytes,
            sha256: actual_sha256,
        })
    }

    /// Enforce `(max_entries, max_bytes)` bounds by evicting oldest-LRU
    /// unreferenced `.erofs` blobs (and their `.erofs.sha256` sidecars).
    ///
    /// Never evicts digests in `protected_keys` or active singleflight claims.
    pub fn evict_to_bounds(&self, protected_keys: &BTreeSet<String>) -> ErofsCacheEvictStats {
        self.evict_inner(protected_keys, None)
    }

    /// Evict oldest-LRU unreferenced `.erofs` blobs until at least
    /// `target_reclaim_bytes` are reclaimed or no evictable blobs remain.
    ///
    /// Never evicts digests in `protected_keys` or active singleflight claims.
    pub fn evict_bytes(
        &self,
        protected_keys: &BTreeSet<String>,
        target_reclaim_bytes: u64,
    ) -> ErofsCacheEvictStats {
        if target_reclaim_bytes == 0 {
            let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            return ErofsCacheEvictStats {
                evicted_entries: 0,
                evicted_bytes: 0,
                retained_entries: state.entries.len(),
                retained_bytes: state.current_bytes,
            };
        }
        self.evict_inner(protected_keys, Some(target_reclaim_bytes))
    }

    fn evict_inner(
        &self,
        protected_keys: &BTreeSet<String>,
        target_reclaim_bytes: Option<u64>,
    ) -> ErofsCacheEvictStats {
        let _write_guard = self
            .commit_lock
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        let _dir_flock = self.lock_dir_exclusive().ok().flatten();

        let mut effective_protected = protected_keys.clone();
        effective_protected.extend(self.singleflight.in_flight_keys());
        effective_protected.extend(self.singleflight.pinned_keys());

        // Reconcile any externally written `.erofs` blobs on disk (e.g. legacy
        // pre-existing files or peer commits) so bounds apply to the entire dir.
        let disk_entries = scan_disk_erofs_entries(&self.cache_dir, self.max_layer_bytes);

        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);

        // Drop in-memory entries whose backing files disappeared externally.
        let disk_digests: BTreeSet<&str> = disk_entries.iter().map(|e| e.digest.as_str()).collect();
        let vanished: Vec<String> = state
            .entries
            .keys()
            .filter(|k| !disk_digests.contains(k.as_str()))
            .cloned()
            .collect();
        for key in vanished {
            state.remove(&key);
        }

        // Build candidate list ordered by a strict total order:
        // `(tracked_rank, order_key, digest)` where untracked entries (`0`)
        // sort oldest-mtime-first and tracked entries (`1`) sort oldest-LRU-seq
        // first, so `sort_by` is mathematically transitive and can never panic.
        let mut total_entries = disk_entries.len();
        let mut total_bytes: u64 = disk_entries
            .iter()
            .fold(0_u64, |acc, e| acc.saturating_add(e.size_bytes));

        let mut candidates: Vec<(u8, u128, String, u64)> = disk_entries
            .into_iter()
            .filter(|e| !effective_protected.contains(&e.digest))
            .map(|e| match state.entries.get(&e.digest) {
                Some(rec) => (1_u8, u128::from(rec.last_used_seq), e.digest, e.size_bytes),
                None => {
                    let mtime_nanos = e
                        .mtime
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_nanos())
                        .unwrap_or(0);
                    (0_u8, mtime_nanos, e.digest, e.size_bytes)
                }
            })
            .collect();
        candidates.sort_by(|a, b| (a.0, a.1, a.2.as_str()).cmp(&(b.0, b.1, b.2.as_str())));

        let mut evicted_entries = 0usize;
        let mut evicted_bytes = 0u64;
        for (_, _, digest, size_bytes) in candidates {
            let done = match target_reclaim_bytes {
                Some(target) => evicted_bytes >= target,
                None => total_entries <= self.max_entries && total_bytes <= self.max_bytes,
            };
            if done {
                break;
            }
            // Unlink `.erofs` blob FIRST, then `.erofs.sha256` sidecar, preserving
            // the invariant that no live blob is ever observed without its sidecar.
            let blob_path = erofs_layer_path(&self.cache_dir, &digest);
            match fs::remove_file(&blob_path) {
                Ok(()) => {
                    // Best-effort cleanup of paired digest sidecar.
                    let _ = fs::remove_file(erofs_sidecar_path(&self.cache_dir, &digest));
                    state.remove(&digest);
                    total_entries = total_entries.saturating_sub(1);
                    total_bytes = total_bytes.saturating_sub(size_bytes);
                    evicted_entries += 1;
                    evicted_bytes = evicted_bytes.saturating_add(size_bytes);
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    let _ = fs::remove_file(erofs_sidecar_path(&self.cache_dir, &digest));
                    state.remove(&digest);
                    total_entries = total_entries.saturating_sub(1);
                    total_bytes = total_bytes.saturating_sub(size_bytes);
                }
                Err(_) => {}
            }
        }

        if evicted_entries > 0 {
            self.evictions.fetch_add(
                u64::try_from(evicted_entries).unwrap_or(u64::MAX),
                Ordering::AcqRel,
            );
        }

        ErofsCacheEvictStats {
            evicted_entries,
            evicted_bytes,
            retained_entries: total_entries,
            retained_bytes: total_bytes,
        }
    }

    fn quarantine_entry_if_unprotected(&self, digest: &str) {
        let _write_guard = self
            .commit_lock
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        let _dir_flock = self.lock_dir_exclusive().ok().flatten();
        self.quarantine_entry_under_write_lock(digest);
    }

    fn quarantine_entry_under_write_lock(&self, digest: &str) {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(digest);
        if !self.is_protected_from_eviction(digest) {
            remove_layer_and_sidecar(&self.cache_dir, digest);
        }
    }
}

/// Path to `<cache_dir>/<digest>.erofs`.
pub fn erofs_layer_path(cache_dir: &Path, digest: &str) -> PathBuf {
    cache_dir.join(format!("{digest}.erofs"))
}

/// Path to `<cache_dir>/<digest>.erofs.sha256`.
pub fn erofs_sidecar_path(cache_dir: &Path, digest: &str) -> PathBuf {
    cache_dir.join(format!("{digest}{EROFS_DIGEST_SIDECAR_SUFFIX}"))
}

/// Seal a directory-private `.erofs` blob and write its verified
/// `<digest>.erofs.sha256` sidecar right beside it in `dir` (used for
/// `ErofsPromotionPolicy::IsolatePerImage` so untrusted tenant layers stay
/// isolated inside their own `oci-images/<key>/erofs-layers/` directory while
/// still carrying fail-closed SHA-256 verification).
pub fn seal_per_image_erofs_layer_sidecar(
    dir: &Path,
    digest: &str,
    max_layer_bytes: u64,
    target_owner: Option<(u32, u32)>,
) -> Result<(u64, String), WorkerError> {
    if !is_valid_layer_digest(digest) {
        return Err(WorkerError::InvalidRequest(format!(
            "invalid EROFS layer digest {digest:?}"
        )));
    }
    let blob_path = erofs_layer_path(dir, digest);
    let (size_bytes, sha256) =
        seal_and_hash_staging_blob(&blob_path, max_layer_bytes, target_owner)?;
    let sidecar_path = erofs_sidecar_path(dir, digest);
    let tmp_sidecar = dir.join(format!(".tmp-sha-{digest}-{}", Uuid::new_v4()));
    let _guard = TempFileGuard::new(tmp_sidecar.clone());
    write_sealed_sidecar_file(&tmp_sidecar, &sha256, target_owner)?;
    let _ = fs::remove_file(&sidecar_path);
    let _ = atomic_write_once_link_or_rename(&tmp_sidecar, &sidecar_path).map_err(|err| {
        WorkerError::Vmm(format!(
            "commit per-image EROFS sidecar {} -> {}: {err}",
            tmp_sidecar.display(),
            sidecar_path.display()
        ))
    })?;
    Ok((size_bytes, sha256))
}

/// Verify an image-private `.erofs` blob and its required `.erofs.sha256`
/// sidecar inside `<oci_image_dir>/erofs-layers/` fail-closed.
pub fn verify_per_image_erofs_layer(
    dir: &Path,
    digest: &str,
    max_layer_bytes: u64,
) -> Result<VerifiedCachedLayer, WorkerError> {
    if !is_valid_layer_digest(digest) {
        return Err(WorkerError::InvalidRequest(format!(
            "invalid EROFS layer digest {digest:?}"
        )));
    }
    let blob_path = erofs_layer_path(dir, digest);
    let sidecar_path = erofs_sidecar_path(dir, digest);
    let verified = verify_blob_and_sidecar(&blob_path, &sidecar_path, max_layer_bytes, true)?;
    Ok(VerifiedCachedLayer {
        path: blob_path,
        size_bytes: verified.size_bytes,
        sha256: verified.sha256,
    })
}

/// Read and validate the required `<cache_dir>/<digest>.erofs.sha256` digest
/// sidecar fail-closed (regular, `0444`, root-owned when effective root, valid
/// 64-hex SHA-256).
pub fn read_required_sidecar_digest(cache_dir: &Path, digest: &str) -> Result<String, WorkerError> {
    let sidecar_path = erofs_sidecar_path(cache_dir, digest);
    match read_sidecar_digest(&sidecar_path) {
        SidecarRead::Present(expected) => Ok(expected),
        SidecarRead::Missing => Err(WorkerError::Vmm(format!(
            "EROFS layer {digest} missing required digest sidecar"
        ))),
        SidecarRead::Corrupt(reason) => Err(WorkerError::Vmm(format!(
            "EROFS layer {digest} corrupt digest sidecar: {reason}"
        ))),
    }
}

/// Atomically publish a sealed `0444` regular file `src` to `dst` using
/// write-once semantics: returns `Ok(true)` if `dst` was created, or
/// `Ok(false)` if `dst` already existed (preserving the existing winner and
/// removing `src`).
///
/// Safe under `fs.protected_hardlinks=1` without `CAP_FOWNER`:
/// - Only calls `hard_link(src, dst)` when `src` is a regular file with
///   `nlink == 1` owned by `current_euid()`.
/// - Falls back to `renameat2(RENAME_NOREPLACE)` on Linux when `hard_link` is
///   refused (`EPERM`/`EOPNOTSUPP`) or `src` is not owned by `current_euid()`,
///   never silently overwriting an existing `dst`.
/// - On `EXDEV` (cross-device), copies `src` into a same-filesystem temp file
///   beside `dst` (owned by `current_euid()`, mode `0444`, `sync_all()`) and
///   publishes that temp file write-once.
pub fn atomic_write_once_link_or_rename(src: &Path, dst: &Path) -> io::Result<bool> {
    let src_meta = open_regular_metadata_no_follow(src).map_err(|err| match err {
        WorkerError::Io(io_err) => io_err,
        other => io::Error::new(io::ErrorKind::InvalidInput, other.to_string()),
    })?;
    if src_meta.nlink() != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "refusing to promote aliased file {} (nlink={})",
                src.display(),
                src_meta.nlink()
            ),
        ));
    }

    let same_owner = src_meta.uid() == current_euid();
    if same_owner {
        match fs::hard_link(src, dst) {
            Ok(()) => {
                // Best-effort cleanup of staging path; caller TempFileGuard also cleans up.
                let _ = fs::remove_file(src);
                return Ok(true);
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                // Concurrent publisher won the race; discard duplicate safely.
                let _ = fs::remove_file(src);
                return Ok(false);
            }
            Err(err) if err.kind() == io::ErrorKind::CrossesDevices => {
                return promote_cross_device_write_once(src, dst);
            }
            Err(err)
                if err.kind() == io::ErrorKind::PermissionDenied
                    || err.kind() == io::ErrorKind::Unsupported =>
            {
                // Fall through to atomic `renameat2(RENAME_NOREPLACE)`.
            }
            Err(err) => return Err(err),
        }
    }

    match rename_noreplace_platform(src, dst) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            // Concurrent publisher won the race; discard duplicate safely.
            let _ = fs::remove_file(src);
            Ok(false)
        }
        Err(err) if err.kind() == io::ErrorKind::CrossesDevices => {
            promote_cross_device_write_once(src, dst)
        }
        Err(err) => Err(err),
    }
}

fn promote_cross_device_write_once(src: &Path, dst: &Path) -> io::Result<bool> {
    let parent = dst.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("destination {} has no parent directory", dst.display()),
        )
    })?;
    let tmp = parent.join(format!(".tmp-xdev-{}", Uuid::new_v4()));
    let _guard = TempFileGuard::new(tmp.clone());

    let mut reader = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(src)?;
    let mut writer = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&tmp)?;
    io::copy(&mut reader, &mut writer)?;
    writer.sync_all()?;
    drop(writer);
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o444))?;

    let committed = match fs::hard_link(&tmp, dst) {
        Ok(()) => {
            let _ = fs::remove_file(&tmp);
            true
        }
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            let _ = fs::remove_file(&tmp);
            false
        }
        Err(err)
            if err.kind() == io::ErrorKind::PermissionDenied
                || err.kind() == io::ErrorKind::Unsupported =>
        {
            match rename_noreplace_platform(&tmp, dst) {
                Ok(()) => true,
                Err(rename_err) if rename_err.kind() == io::ErrorKind::AlreadyExists => false,
                Err(rename_err) => return Err(rename_err),
            }
        }
        Err(err) => return Err(err),
    };
    // Best-effort cleanup of source after cross-device copy commit.
    let _ = fs::remove_file(src);
    Ok(committed)
}

#[cfg(target_os = "linux")]
fn rename_noreplace_platform(src: &Path, dst: &Path) -> io::Result<()> {
    crate::fs_guard::rename_noreplace(src, dst)
}

#[cfg(not(target_os = "linux"))]
fn rename_noreplace_platform(src: &Path, dst: &Path) -> io::Result<()> {
    if dst.exists() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "destination already exists",
        ));
    }
    fs::rename(src, dst)
}

#[cfg(target_os = "linux")]
fn current_euid() -> u32 {
    crate::fs_guard::current_euid()
}

#[cfg(not(target_os = "linux"))]
fn current_euid() -> u32 {
    0
}

#[cfg(target_os = "linux")]
fn is_effective_root() -> bool {
    crate::fs_guard::is_effective_root()
}

#[cfg(not(target_os = "linux"))]
fn is_effective_root() -> bool {
    false
}

fn ensure_cache_dir(dir: &Path) -> Result<(), WorkerError> {
    fs::create_dir_all(dir).map_err(|err| {
        WorkerError::Vmm(format!(
            "create EROFS layer cache dir {}: {err}",
            dir.display()
        ))
    })?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o755)).map_err(|err| {
        WorkerError::Vmm(format!(
            "chmod EROFS layer cache dir {}: {err}",
            dir.display()
        ))
    })?;
    Ok(())
}

fn remove_layer_and_sidecar(cache_dir: &Path, digest: &str) {
    // Best-effort unlink of both `.erofs` blob and `.erofs.sha256` sidecar.
    let _ = fs::remove_file(erofs_layer_path(cache_dir, digest));
    let _ = fs::remove_file(erofs_sidecar_path(cache_dir, digest));
}

fn touch_file_no_follow(path: &Path) {
    if let Ok(file) = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        && let Ok(meta) = file.metadata()
        && meta.file_type().is_file()
    {
        // Best-effort mtime refresh for disk LRU ordering; may return EPERM for non-owner.
        let _ = file.set_modified(SystemTime::now());
    }
}

fn open_regular_metadata_no_follow(path: &Path) -> Result<fs::Metadata, WorkerError> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .map_err(WorkerError::Io)?;
    let meta = file.metadata().map_err(WorkerError::Io)?;
    if !meta.file_type().is_file() {
        return Err(WorkerError::Vmm(format!(
            "EROFS path {} is not a regular file",
            path.display()
        )));
    }
    Ok(meta)
}

fn validate_blob_metadata(meta: &fs::Metadata, max_layer_bytes: u64) -> Result<(), WorkerError> {
    if !meta.file_type().is_file() {
        return Err(WorkerError::Vmm("EROFS layer is not a regular file".into()));
    }
    if meta.permissions().mode() & 0o222 != 0 {
        return Err(WorkerError::Vmm(
            "EROFS layer is not sealed read-only".into(),
        ));
    }
    if is_effective_root() && meta.uid() != 0 {
        return Err(WorkerError::Vmm(format!(
            "EROFS layer owned by unexpected uid {} (expected 0)",
            meta.uid()
        )));
    }
    let len = meta.len();
    if len == 0 || len > max_layer_bytes || !len.is_multiple_of(EROFS_BLOCK_SIZE) {
        return Err(WorkerError::Vmm(format!(
            "EROFS layer length {len} is invalid (must be 4096-aligned and <= {max_layer_bytes})"
        )));
    }
    Ok(())
}

fn seal_and_hash_staging_blob(
    src_path: &Path,
    max_layer_bytes: u64,
    target_owner: Option<(u32, u32)>,
) -> Result<(u64, String), WorkerError> {
    use std::os::fd::AsRawFd as _;

    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(src_path)
        .map_err(WorkerError::Io)?;
    let meta = file.metadata().map_err(WorkerError::Io)?;
    if !meta.file_type().is_file() {
        return Err(WorkerError::Vmm(format!(
            "staged EROFS layer {} is not a regular file",
            src_path.display()
        )));
    }
    if meta.nlink() != 1 {
        return Err(WorkerError::Vmm(format!(
            "refusing aliased staged EROFS layer {} (nlink={})",
            src_path.display(),
            meta.nlink()
        )));
    }
    let len = meta.len();
    if len == 0 || len > max_layer_bytes || !len.is_multiple_of(EROFS_BLOCK_SIZE) {
        return Err(WorkerError::Vmm(format!(
            "staged EROFS layer {} has invalid length {len}",
            src_path.display()
        )));
    }

    // Reclaim ownership to `euid` (`0:0` when root) via pinned fd BEFORE
    // sealing `0444` and calling `hard_link`, so `fs.protected_hardlinks=1`
    // without `CAP_FOWNER` always succeeds.
    #[cfg(target_os = "linux")]
    {
        let effective_owner = if is_effective_root() {
            Some(target_owner.unwrap_or((0, 0)))
        } else {
            target_owner
        };
        if let Some((uid, gid)) = effective_owner {
            crate::fs_guard::fchown_if_root(file.as_raw_fd(), uid, gid).map_err(WorkerError::Io)?;
        }
        crate::fs_guard::fchmod_fd(file.as_raw_fd(), 0o444).map_err(WorkerError::Io)?;
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = target_owner;
        file.set_permissions(fs::Permissions::from_mode(0o444))
            .map_err(WorkerError::Io)?;
    }

    let sha256 = hash_open_file_sha256(&mut file)?;
    Ok((len, sha256))
}

fn write_sealed_sidecar_file(
    path: &Path,
    sha256_hex: &str,
    target_owner: Option<(u32, u32)>,
) -> Result<(), WorkerError> {
    use std::os::fd::AsRawFd as _;

    if !is_valid_layer_digest(sha256_hex) {
        return Err(WorkerError::InvalidRequest(format!(
            "invalid SHA-256 sidecar digest {sha256_hex:?}"
        )));
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(WorkerError::Io)?;
    file.write_all(sha256_hex.as_bytes())
        .map_err(WorkerError::Io)?;
    file.sync_all().map_err(WorkerError::Io)?;
    #[cfg(target_os = "linux")]
    {
        let effective_owner = if is_effective_root() {
            Some(target_owner.unwrap_or((0, 0)))
        } else {
            target_owner
        };
        if let Some((uid, gid)) = effective_owner {
            crate::fs_guard::fchown_if_root(file.as_raw_fd(), uid, gid).map_err(WorkerError::Io)?;
        }
        crate::fs_guard::fchmod_fd(file.as_raw_fd(), 0o444).map_err(WorkerError::Io)?;
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = target_owner;
        file.set_permissions(fs::Permissions::from_mode(0o444))
            .map_err(WorkerError::Io)?;
    }
    Ok(())
}

struct OpenedAdmitBlob {
    file: File,
    meta_validation: Result<(u64, u64, u64), WorkerError>,
    sidecar_state: SidecarRead,
}

enum SidecarRead {
    Present(String),
    Missing,
    Corrupt(&'static str),
}

fn read_sidecar_digest(sidecar_path: &Path) -> SidecarRead {
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(sidecar_path)
    {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return SidecarRead::Missing,
        Err(_) => return SidecarRead::Corrupt("unreadable or symlink"),
    };
    let Ok(meta) = file.metadata() else {
        return SidecarRead::Corrupt("stat failed");
    };
    if !meta.file_type().is_file() {
        return SidecarRead::Corrupt("not a regular file");
    }
    if meta.permissions().mode() & 0o222 != 0 {
        return SidecarRead::Corrupt("sidecar is writable");
    }
    if is_effective_root() && meta.uid() != 0 {
        return SidecarRead::Corrupt("unexpected owner uid");
    }
    if meta.len() == 0 || meta.len() > MAX_SIDECAR_BYTES {
        return SidecarRead::Corrupt("size out of bounds");
    }
    let mut raw = String::new();
    if file.read_to_string(&mut raw).is_err() {
        return SidecarRead::Corrupt("invalid UTF-8");
    }
    let trimmed = raw.trim();
    if !is_valid_layer_digest(trimmed) {
        return SidecarRead::Corrupt("invalid SHA-256 hex");
    }
    SidecarRead::Present(trimmed.to_owned())
}

struct VerifiedDiskBlob {
    dev: u64,
    ino: u64,
    size_bytes: u64,
    mtime: SystemTime,
    sha256: String,
    has_sidecar: bool,
}

fn verify_blob_and_sidecar(
    blob_path: &Path,
    sidecar_path: &Path,
    max_layer_bytes: u64,
    require_sidecar: bool,
) -> Result<VerifiedDiskBlob, WorkerError> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(blob_path)
        .map_err(WorkerError::Io)?;
    let meta = file.metadata().map_err(WorkerError::Io)?;
    validate_blob_metadata(&meta, max_layer_bytes)?;

    let expected_sidecar = match read_sidecar_digest(sidecar_path) {
        SidecarRead::Present(sha) => Some(sha),
        SidecarRead::Missing if require_sidecar => {
            return Err(WorkerError::Vmm(format!(
                "missing required digest sidecar {}",
                sidecar_path.display()
            )));
        }
        SidecarRead::Missing => None,
        SidecarRead::Corrupt(reason) => {
            return Err(WorkerError::Vmm(format!(
                "corrupt digest sidecar {}: {reason}",
                sidecar_path.display()
            )));
        }
    };

    let actual_sha = hash_open_file_sha256(&mut file)?;
    if let Some(expected) = &expected_sidecar
        && actual_sha != *expected
    {
        return Err(WorkerError::Vmm(format!(
            "EROFS blob {} SHA-256 mismatch: expected {expected}, actual {actual_sha}",
            blob_path.display()
        )));
    }

    Ok(VerifiedDiskBlob {
        dev: meta.dev(),
        ino: meta.ino(),
        size_bytes: meta.len(),
        mtime: meta.modified().unwrap_or(UNIX_EPOCH),
        sha256: actual_sha,
        has_sidecar: expected_sidecar.is_some(),
    })
}

struct DiskErofsEntry {
    digest: String,
    size_bytes: u64,
    mtime: SystemTime,
}

fn scan_disk_erofs_entries(cache_dir: &Path, max_layer_bytes: u64) -> Vec<DiskErofsEntry> {
    let Ok(entries) = fs::read_dir(cache_dir) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Some(digest) = name_str.strip_suffix(".erofs") else {
            continue;
        };
        if !is_valid_layer_digest(digest) {
            continue;
        }
        let path = entry.path();
        if let Ok(meta) = open_regular_metadata_no_follow(&path)
            && validate_blob_metadata(&meta, max_layer_bytes).is_ok()
        {
            found.push(DiskErofsEntry {
                digest: digest.to_owned(),
                size_bytes: meta.len(),
                mtime: meta.modified().unwrap_or(UNIX_EPOCH),
            });
        }
    }
    found
}

fn hash_open_file_sha256(file: &mut File) -> Result<String, WorkerError> {
    file.seek(SeekFrom::Start(0)).map_err(WorkerError::Io)?;
    let mut hasher = Sha256::new();
    let mut buf = [0_u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).map_err(WorkerError::Io)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex_digest(hasher.finalize()))
}

fn hex_digest(bytes: impl AsRef<[u8]>) -> String {
    let mut out = String::with_capacity(64);
    for byte in bytes.as_ref() {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
#[path = "erofs_nvme_cache_tests.rs"]
mod tests;
