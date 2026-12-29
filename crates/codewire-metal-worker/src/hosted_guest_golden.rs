//! Bounded LRU NVMe cache management for content-addressed golden snapshots
//! and cached custom OCI image disks in [`crate::hosted_guest`].

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use codewire_local_vmm::pod_runtime::metal_guest::{
    SealedGoldenSnapshotHandle, verify_sealed_golden_snapshot_handle,
};

use crate::error::WorkerError;

/// Maximum number of non-pinned content-addressed golden snapshots retained on
/// NVMe (default `16`, clamped `1..=64`).
pub const CW_METAL_GOLDEN_SNAPSHOT_MAX_ENTRIES_ENV: &str = "CW_METAL_GOLDEN_SNAPSHOT_MAX_ENTRIES";
pub(crate) const DEFAULT_GOLDEN_SNAPSHOT_MAX_ENTRIES: usize = 16;
pub(crate) const MAX_GOLDEN_SNAPSHOT_MAX_ENTRIES: usize = 64;

/// Maximum number of sealed custom OCI image disks retained on NVMe under
/// `<state_root>/oci-images` (default `32`, clamped `1..=128`).
pub const CW_METAL_OCI_IMAGE_CACHE_MAX_ENTRIES_ENV: &str = "CW_METAL_OCI_IMAGE_CACHE_MAX_ENTRIES";
pub(crate) const DEFAULT_OCI_IMAGE_CACHE_MAX_ENTRIES: usize = 32;
pub(crate) const MAX_OCI_IMAGE_CACHE_MAX_ENTRIES: usize = 128;

/// Maximum number of opaque `.erofs` layer blobs retained in
/// `<state_root>/erofs-layer-cache` before unreferenced LRU blobs are evicted.
pub const CW_METAL_EROFS_CACHE_MAX_ENTRIES_ENV: &str = "CW_METAL_EROFS_CACHE_MAX_ENTRIES";

/// Maximum total bytes retained in `<state_root>/erofs-layer-cache` before
/// unreferenced LRU blobs are evicted (default `32 GiB`, clamped `64 MiB..=512 GiB`).
pub const CW_METAL_EROFS_CACHE_MAX_BYTES_ENV: &str = "CW_METAL_EROFS_CACHE_MAX_BYTES";
pub(crate) const MIN_EROFS_CACHE_MAX_BYTES: u64 = 64 * 1024 * 1024;
pub(crate) const MAX_EROFS_CACHE_MAX_BYTES: u64 = 512 * 1024 * 1024 * 1024;

/// Parse a bounded u64 byte ceiling from an optional env string.
pub(crate) fn parse_bounded_cache_bytes(
    raw: Option<&str>,
    default: u64,
    min: u64,
    max: u64,
) -> u64 {
    raw.and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(default)
        .clamp(min, max)
}

/// Parse `CW_METAL_AUTO_GOLDEN_SNAPSHOT`: enabled by default so custom OCI
/// images and default shapes get sub-500ms CoW golden restores with 0 idle RAM,
/// unless explicitly disabled (`0`, `false`, `no`, `off`).
pub(crate) fn parse_auto_golden_snapshot_enabled(raw: Option<&str>) -> bool {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => true,
        Some(v) => !matches!(
            v.to_ascii_lowercase().as_str(),
            "0" | "false" | "no" | "off"
        ),
    }
}

/// Parse a bounded cache entry ceiling from an optional env string.
pub(crate) fn parse_bounded_cache_max(raw: Option<&str>, default: usize, max: usize) -> usize {
    raw.and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(default)
        .clamp(1, max)
}

/// Bounded LRU tracker for NVMe-cached content-addressed keys.
///
/// Pinned keys (such as configured default warm-pool shapes) never count
/// against `max_dynamic_entries` and are never evicted. Dynamic keys (such as
/// per-OCI-digest golden snapshots or cached OCI image disks) are ordered
/// least-recently-used at the front and most-recently-used at the back.
#[derive(Debug)]
pub(crate) struct BoundedLruKeys {
    max_dynamic_entries: usize,
    pinned: BTreeSet<String>,
    lru: VecDeque<String>,
}

impl BoundedLruKeys {
    pub(crate) fn new(max_dynamic_entries: usize) -> Self {
        Self {
            max_dynamic_entries: max_dynamic_entries.max(1),
            pinned: BTreeSet::new(),
            lru: VecDeque::new(),
        }
    }

    /// Pin a key so it is always retained and does not consume dynamic LRU budget.
    pub(crate) fn pin(&mut self, key: String) {
        self.lru.retain(|k| k != &key);
        self.pinned.insert(key);
    }

    /// Record a use or insertion of `key`, promoting it to most-recently-used
    /// if it is not pinned.
    pub(crate) fn touch(&mut self, key: &str) {
        if self.pinned.contains(key) {
            return;
        }
        if let Some(pos) = self.lru.iter().position(|k| k == key) {
            self.lru.remove(pos);
        }
        self.lru.push_back(key.to_owned());
    }

    /// Remove a specific key from the dynamic LRU (e.g. on failed capture).
    pub(crate) fn remove(&mut self, key: &str) {
        self.lru.retain(|k| k != key);
    }

    /// Number of dynamic (non-pinned) keys currently tracked in the LRU.
    pub(crate) fn len(&self) -> usize {
        self.lru.len()
    }

    /// Seed the dynamic LRU from disk on startup in oldest-to-newest order,
    /// preserving any already-pinned or already-tracked keys.
    pub(crate) fn rehydrate_oldest_first(&mut self, keys: impl IntoIterator<Item = String>) {
        for key in keys {
            if self.pinned.contains(&key) || self.lru.iter().any(|existing| existing == &key) {
                continue;
            }
            self.lru.push_back(key);
        }
    }

    /// Evict the single oldest non-pinned, non-protected dynamic key,
    /// returning it if one was available. Used by the NVMe watermark pressure
    /// evictor to reclaim disk space progressively without touching active or
    /// pinned entries.
    pub(crate) fn evict_one_lru(&mut self, protected: &HashSet<String>) -> Option<String> {
        let pos = self.lru.iter().position(|k| !protected.contains(k))?;
        self.lru.remove(pos)
    }

    /// Evict least-recently-used dynamic keys beyond `max_dynamic_entries`,
    /// skipping any key currently in `protected` (e.g. in-flight captures or
    /// pulls). Returns the evicted keys in eviction order.
    pub(crate) fn evict_excess(&mut self, protected: &HashSet<String>) -> Vec<String> {
        let mut evicted = Vec::new();
        let mut idx = 0;
        while self.lru.len() > self.max_dynamic_entries && idx < self.lru.len() {
            if protected.contains(&self.lru[idx]) {
                idx += 1;
                continue;
            }
            if let Some(key) = self.lru.remove(idx) {
                evicted.push(key);
            }
        }
        evicted
    }

    /// Snapshot the full set of retained keys (pinned + dynamic + protected)
    /// for directory pruning.
    pub(crate) fn keep_set(&self, protected: &HashSet<String>) -> BTreeSet<String> {
        let mut keep = self.pinned.clone();
        keep.extend(self.lru.iter().cloned());
        keep.extend(protected.iter().cloned());
        keep
    }

    /// Iterate all tracked keys in priority order: pinned keys first, followed
    /// by dynamic keys from most-recently-used to least-recently-used.
    pub(crate) fn iter_mru_first(&self) -> impl Iterator<Item = &str> {
        self.pinned
            .iter()
            .map(String::as_str)
            .chain(self.lru.iter().rev().map(String::as_str))
    }
}

/// Refcounted RAII tracker for cache keys actively being staged or restored so
/// NVMe watermark pressure eviction never removes in-use directories.
#[derive(Debug, Default)]
pub(crate) struct ActiveKeyLeases {
    counts: Mutex<HashMap<String, usize>>,
}

impl ActiveKeyLeases {
    pub(crate) fn acquire(&self, key: &str) -> ActiveKeyLeaseGuard<'_> {
        let mut guard = self.counts.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = guard.entry(key.to_owned()).or_insert(0);
        *entry = entry.saturating_add(1);
        ActiveKeyLeaseGuard {
            leases: self,
            key: key.to_owned(),
        }
    }

    pub(crate) fn extend_protected(&self, protected: &mut HashSet<String>) {
        let guard = self.counts.lock().unwrap_or_else(PoisonError::into_inner);
        protected.extend(guard.keys().cloned());
    }
}

pub(crate) struct ActiveKeyLeaseGuard<'a> {
    leases: &'a ActiveKeyLeases,
    key: String,
}

impl Drop for ActiveKeyLeaseGuard<'_> {
    fn drop(&mut self) {
        let mut guard = self
            .leases
            .counts
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = guard.get_mut(&self.key) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                guard.remove(&self.key);
            }
        }
    }
}

/// Process-local cache of verified [`SealedGoldenSnapshotHandle`] entries
/// keyed by golden snapshot key (#8841).
///
/// Newly sealed golden snapshots are inserted immediately after seal-time
/// verification. Pre-existing golden snapshot directories loaded after a
/// worker restart are verified once on first use and cached. Every warm create
/// hot path validates the cached handle in `O(1)` via `lstat`, failing closed
/// and evicting the cache entry if any file was replaced, truncated, or made
/// writable.
#[derive(Debug, Default)]
pub(crate) struct SealedGoldenHandleCache {
    entries: Mutex<HashMap<String, Arc<SealedGoldenSnapshotHandle>>>,
}

impl SealedGoldenHandleCache {
    pub(crate) fn insert(&self, key: String, handle: SealedGoldenSnapshotHandle) {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key, Arc::new(handle));
    }

    pub(crate) fn remove(&self, key: &str) {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(key);
    }

    /// Return a validated immutable seal handle for `(key, golden_dir)`.
    /// Hits validate in `O(1)` via `lstat`; misses verify SHA-256 + sizes once
    /// at load time and cache the handle. Any tamper or mismatch fails closed.
    pub(crate) fn get_or_verify(
        &self,
        key: &str,
        golden_dir: &Path,
    ) -> Result<Arc<SealedGoldenSnapshotHandle>, WorkerError> {
        let cached = self
            .entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(key)
            .cloned();
        if let Some(handle) = cached {
            if let Err(err) = handle.validate_unchanged(golden_dir) {
                self.remove(key);
                return Err(WorkerError::Vmm(format!(
                    "sealed golden snapshot {} failed hot-path integrity check: {err}",
                    golden_dir.display()
                )));
            }
            return Ok(handle);
        }
        let handle = verify_sealed_golden_snapshot_handle(golden_dir).map_err(|err| {
            WorkerError::Vmm(format!(
                "golden snapshot {} failed load-time seal verification: {err}",
                golden_dir.display()
            ))
        })?;
        let handle = Arc::new(handle);
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key.to_owned(), Arc::clone(&handle));
        Ok(handle)
    }
}

/// Scan `root` for non-symlink subdirectories satisfying `predicate`, returning
/// `(key, mtime)` sorted oldest-first (LRU order) for startup cache rehydration.
pub(crate) fn scan_rehydratable_cache_dirs<F>(root: &Path, mut predicate: F) -> Vec<String>
where
    F: FnMut(&str, &Path) -> bool,
{
    let Ok(entries) = fs::read_dir(root) else {
        return Vec::new();
    };
    let mut found: Vec<(SystemTime, String)> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(key) = name.to_str() else {
            continue;
        };
        if key.is_empty() || key.starts_with('.') {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_dir() {
            continue;
        }
        if !predicate(key, &path) {
            continue;
        }
        let mtime = meta.modified().unwrap_or(UNIX_EPOCH);
        found.push((mtime, key.to_owned()));
    }
    found.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    found.into_iter().map(|(_, key)| key).collect()
}

/// Best-effort recursive regular-file allocated disk byte sum for `dir`, never
/// following symlinks. Uses `st_blocks * 512` on Unix so sparse disk images
/// report actual NVMe blocks reclaimed rather than apparent logical size.
pub(crate) fn dir_disk_bytes_no_follow(dir: &Path) -> u64 {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let mut total: u64 = 0;
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_file() {
            total = total.saturating_add(regular_file_disk_bytes(&meta));
        } else if meta.file_type().is_dir() {
            total = total.saturating_add(dir_disk_bytes_no_follow(&path));
        }
    }
    total
}

#[cfg(unix)]
fn regular_file_disk_bytes(meta: &fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt as _;

    let allocated = meta.blocks().saturating_mul(512);
    if allocated > 0 {
        allocated
    } else if meta.len() <= 4096 {
        meta.len()
    } else {
        // Pure sparse hole (> 4 KiB apparent size, 0 allocated blocks).
        0
    }
}

#[cfg(not(unix))]
fn regular_file_disk_bytes(meta: &fs::Metadata) -> u64 {
    meta.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_golden_snapshot_defaults_enabled_and_honors_explicit_opt_out() {
        assert!(parse_auto_golden_snapshot_enabled(None));
        assert!(parse_auto_golden_snapshot_enabled(Some("")));
        assert!(parse_auto_golden_snapshot_enabled(Some("true")));
        assert!(parse_auto_golden_snapshot_enabled(Some("1")));
        assert!(!parse_auto_golden_snapshot_enabled(Some("false")));
        assert!(!parse_auto_golden_snapshot_enabled(Some("0")));
        assert!(!parse_auto_golden_snapshot_enabled(Some("no")));
        assert!(!parse_auto_golden_snapshot_enabled(Some("OFF")));
    }

    #[test]
    fn bounded_lru_evicts_oldest_dynamic_keys_and_preserves_pinned_and_protected() {
        let mut lru = BoundedLruKeys::new(2);
        lru.pin("pinned-default".to_owned());
        lru.touch("oci-a");
        lru.touch("oci-b");
        lru.touch("oci-c");
        // Promote oci-a so oci-b becomes the LRU victim.
        lru.touch("oci-a");

        let protected = HashSet::from(["oci-b".to_owned()]);
        // oci-b is protected (in-flight), so oci-c is evicted instead.
        let evicted = lru.evict_excess(&protected);
        assert_eq!(evicted, vec!["oci-c".to_owned()]);

        let keep = lru.keep_set(&protected);
        assert!(keep.contains("pinned-default"));
        assert!(keep.contains("oci-a"));
        assert!(keep.contains("oci-b"));
        assert!(!keep.contains("oci-c"));

        // Once oci-b is no longer protected, touching oci-d evicts oci-b.
        lru.touch("oci-d");
        let evicted2 = lru.evict_excess(&HashSet::new());
        assert_eq!(evicted2, vec!["oci-b".to_owned()]);
    }

    #[test]
    fn bounded_lru_rehydrates_oldest_first_and_evicts_single_unprotected_lru() {
        let mut lru = BoundedLruKeys::new(4);
        lru.pin("pinned-default".to_owned());
        lru.rehydrate_oldest_first([
            "pinned-default".to_owned(),
            "old-1".to_owned(),
            "mid-2".to_owned(),
            "new-3".to_owned(),
        ]);
        assert_eq!(lru.len(), 3);

        // Protect old-1: evict_one_lru must skip pinned and protected and pop mid-2.
        let protected = HashSet::from(["old-1".to_owned()]);
        assert_eq!(lru.evict_one_lru(&protected), Some("mid-2".to_owned()));
        assert_eq!(lru.evict_one_lru(&protected), Some("new-3".to_owned()));
        assert_eq!(lru.evict_one_lru(&protected), None);
        assert_eq!(lru.len(), 1);
    }

    #[test]
    fn sealed_golden_handle_cache_verifies_on_first_load_and_fails_closed_on_tamper() {
        use std::os::unix::fs::PermissionsExt as _;

        use codewire_local_vmm::pod_runtime::metal_guest::{
            GOLDEN_MANIFEST_FILE, GOLDEN_SNAPSHOT_SCHEMA_VERSION, GoldenSnapshotManifest,
        };
        use sha2::{Digest as _, Sha256};

        let dir = tempfile::tempdir().unwrap();
        let bundle = dir.path().join("golden-key-1");
        std::fs::create_dir_all(bundle.join("vmm")).unwrap();
        std::fs::create_dir_all(bundle.join("disks")).unwrap();
        let config_bytes = b"{\"cpus\":1}";
        let state_bytes = b"{\"vcpus\":1,\"ok\":true}";
        let memory_bytes = vec![0x3c_u8; 4096];
        let manifest = GoldenSnapshotManifest {
            schema_version: GOLDEN_SNAPSHOT_SCHEMA_VERSION,
            key: "b".repeat(64),
            vcpus: 1,
            memory_mib: 1024,
            disk_gib: 20,
            workspace_image: "registry.example.test/codewire/workspace:dev".to_owned(),
            checkpoint_id: uuid::Uuid::new_v4(),
            source_environment_id: uuid::Uuid::new_v4(),
            source_generation: 1,
            config_sha256: format!("{:x}", Sha256::digest(config_bytes)),
            state_sha256: format!("{:x}", Sha256::digest(state_bytes)),
            memory_bytes: u64::try_from(memory_bytes.len()).unwrap(),
            setup_disk_bytes: None,
            vmm_sha256: "f".repeat(64),
            unified_disk: true,
            cw_runtime_catalog_generation: None,
            daemon_vsock_port: 7777,
            image_disk: None,
            prebooted_claim_uid: None,
            dm_thin_backed: false,
            state_bytes: Some(u64::try_from(state_bytes.len()).unwrap()),
        };
        std::fs::write(
            bundle.join(GOLDEN_MANIFEST_FILE),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        std::fs::write(bundle.join("vmm/config.json"), config_bytes).unwrap();
        std::fs::write(bundle.join("vmm/state.json"), state_bytes).unwrap();
        std::fs::write(bundle.join("vmm/memory-ranges"), &memory_bytes).unwrap();
        std::fs::set_permissions(
            bundle.join(GOLDEN_MANIFEST_FILE),
            std::fs::Permissions::from_mode(0o400),
        )
        .unwrap();
        std::fs::set_permissions(
            bundle.join("vmm/config.json"),
            std::fs::Permissions::from_mode(0o400),
        )
        .unwrap();
        std::fs::set_permissions(
            bundle.join("vmm/state.json"),
            std::fs::Permissions::from_mode(0o400),
        )
        .unwrap();
        std::fs::set_permissions(
            bundle.join("vmm/memory-ranges"),
            std::fs::Permissions::from_mode(0o444),
        )
        .unwrap();

        let cache = SealedGoldenHandleCache::default();
        // Cold load (e.g. after worker restart) verifies full digests once and caches handle.
        let h1 = cache.get_or_verify("key-1", &bundle).unwrap();
        assert_eq!(h1.manifest().key, manifest.key);
        // Subsequent warm call reuses cached immutable handle via O(1) lstat check.
        let h2 = cache.get_or_verify("key-1", &bundle).unwrap();
        assert!(Arc::ptr_eq(&h1, &h2));

        // Tampering with state.json (same length, new inode) fails closed and evicts cache entry.
        let fake = dir.path().join("fake-state.json");
        std::fs::write(&fake, vec![b'Z'; state_bytes.len()]).unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o400)).unwrap();
        std::fs::rename(&fake, bundle.join("vmm/state.json")).unwrap();
        assert!(cache.get_or_verify("key-1", &bundle).is_err());
        // Next call must still fail closed (full digest mismatch after cache eviction).
        assert!(cache.get_or_verify("key-1", &bundle).is_err());
    }

    #[test]
    fn active_key_leases_refcount_and_release_on_drop() {
        let leases = ActiveKeyLeases::default();
        let g1 = leases.acquire("k1");
        let g2 = leases.acquire("k1");
        let mut protected = HashSet::new();
        leases.extend_protected(&mut protected);
        assert!(protected.contains("k1"));

        drop(g1);
        let mut protected_after_one = HashSet::new();
        leases.extend_protected(&mut protected_after_one);
        assert!(
            protected_after_one.contains("k1"),
            "second overlapping lease must keep key protected"
        );

        drop(g2);
        let mut protected_after_all = HashSet::new();
        leases.extend_protected(&mut protected_after_all);
        assert!(!protected_after_all.contains("k1"));
    }

    #[cfg(unix)]
    #[test]
    fn dir_disk_bytes_no_follow_accounts_for_sparse_files_by_allocated_blocks() {
        let dir = tempfile::tempdir().unwrap();
        let sparse_path = dir.path().join("sparse.raw");
        let file = fs::File::create(&sparse_path).unwrap();
        // 16 MiB apparent size, 0 allocated blocks.
        file.set_len(16 * 1024 * 1024).unwrap();
        drop(file);

        let bytes = dir_disk_bytes_no_follow(dir.path());
        assert_eq!(
            bytes, 0,
            "pure sparse hole must not over-report apparent logical bytes"
        );

        // Writing a real 8 KiB file reports allocated disk bytes (>= 8 KiB, << 16 MiB).
        fs::write(dir.path().join("real.bin"), vec![0xab; 8192]).unwrap();
        let bytes_after = dir_disk_bytes_no_follow(dir.path());
        assert!(bytes_after >= 8192);
        assert!(bytes_after < 1024 * 1024);
    }
}
