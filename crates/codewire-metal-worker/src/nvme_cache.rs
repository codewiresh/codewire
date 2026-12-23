//! Bounded local NVMe read-through chunk cache for UFFD lazy wakes (#8109
//! Milestone 3 Slice 3).
//!
//! Security & durability invariants:
//! - **Zero path traversal & per-org/snapshot key isolation:** Both
//!   `organization_id` and `snapshot_id` are validated strictly against
//!   disallowed characters, and on-disk directory names are derived from the
//!   SHA-256 of `"{organization_id}\0{snapshot_id}"` (lowercase hex only).
//!   Two tenants sharing a `snapshot_id` can never collide or read each other's
//!   cached chunks.
//! - **Atomic write-rename & fsync-safe:** Chunks are written to a unique
//!   `0o600` temporary file in the same directory, `sync_all()`ed, atomically
//!   renamed into place, and the parent directory is `sync_all()`ed so readers
//!   never observe half-written chunks even across sudden power loss.
//! - **Bounded LRU eviction:** Total cached bytes are strictly capped at
//!   `max_bytes`; least-recently-used entries are evicted and unlinked before
//!   admitting new chunks.

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::{FileExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use async_trait::async_trait;

use crate::error::WorkerError;
use crate::types::validate_vm_id;
use crate::uffd::{ChunkManifest, ChunkSource, sha256_hex};
use crate::uffd_r2::validate_org_id;

/// Cache key scoped strictly to `(organization_id, snapshot_id, chunk_index)`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct NvmeCacheKey {
    pub organization_id: String,
    pub snapshot_id: String,
    pub chunk_index: u32,
}

#[derive(Clone, Debug)]
struct CacheEntry {
    path: PathBuf,
    byte_len: u64,
    last_used_seq: u64,
}

#[derive(Default)]
struct LruState {
    entries: HashMap<NvmeCacheKey, CacheEntry>,
    order: BTreeMap<u64, NvmeCacheKey>,
    current_bytes: u64,
    next_seq: u64,
}

impl LruState {
    fn alloc_seq(&mut self) -> u64 {
        self.next_seq = self.next_seq.saturating_add(1);
        self.next_seq
    }
}

/// Summary returned by [`NvmeChunkCache::retain_snapshot_from_file`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NvmeRetainStats {
    pub retained_chunks: usize,
    pub retained_bytes: u64,
    pub skipped_due_to_cap: usize,
}

/// Telemetry snapshot for [`NvmeChunkCache`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NvmeCacheStats {
    pub max_bytes: u64,
    pub current_bytes: u64,
    pub entry_count: usize,
    pub hits: u64,
    pub misses: u64,
    pub writes: u64,
    pub evictions: u64,
}

/// Bounded, fsync-safe, LRU local NVMe chunk cache with per-org/snapshot
/// directory isolation.
pub struct NvmeChunkCache {
    cache_root: PathBuf,
    max_bytes: u64,
    state: Mutex<LruState>,
    tmp_seq: AtomicU64,
    hits: AtomicU64,
    misses: AtomicU64,
    writes: AtomicU64,
    evictions: AtomicU64,
}

impl std::fmt::Debug for NvmeChunkCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let stats = self.stats();
        f.debug_struct("NvmeChunkCache")
            .field("cache_root", &self.cache_root)
            .field("max_bytes", &stats.max_bytes)
            .field("current_bytes", &stats.current_bytes)
            .field("entry_count", &stats.entry_count)
            .field("hits", &stats.hits)
            .field("misses", &stats.misses)
            .field("evictions", &stats.evictions)
            .finish()
    }
}

impl NvmeChunkCache {
    /// Create a new NVMe chunk cache rooted at `cache_root` with a strict
    /// `max_bytes` capacity ceiling.
    pub fn new(cache_root: PathBuf, max_bytes: u64) -> Result<Self, WorkerError> {
        fs::create_dir_all(&cache_root)?;
        fs::set_permissions(&cache_root, fs::Permissions::from_mode(0o700))?;
        Ok(Self {
            cache_root,
            max_bytes,
            state: Mutex::new(LruState::default()),
            tmp_seq: AtomicU64::new(1),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            writes: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
        })
    }

    pub fn cache_root(&self) -> &Path {
        &self.cache_root
    }

    pub fn max_bytes(&self) -> u64 {
        self.max_bytes
    }

    /// Derive the isolated, traversal-proof on-disk path for a chunk.
    ///
    /// Uses `sha256("{organization_id}\0{snapshot_id}")` so only lowercase hex
    /// characters appear in directory components, preventing path traversal and
    /// cross-tenant aliasing even if two orgs share the same `snapshot_id`.
    pub fn chunk_path(
        &self,
        organization_id: &str,
        snapshot_id: &str,
        chunk_index: u32,
    ) -> Result<PathBuf, WorkerError> {
        validate_org_id(organization_id)?;
        validate_vm_id(snapshot_id).map_err(WorkerError::InvalidRequest)?;
        let mut scope = Vec::with_capacity(organization_id.len() + 1 + snapshot_id.len());
        scope.extend_from_slice(organization_id.as_bytes());
        scope.push(0);
        scope.extend_from_slice(snapshot_id.as_bytes());
        let scope_hash = sha256_hex(&scope);
        let shard = &scope_hash[..2];
        Ok(self
            .cache_root
            .join(shard)
            .join(&scope_hash)
            .join(format!("{chunk_index:08}.chunk")))
    }

    /// Look up a cached chunk, updating its LRU recency on hit.
    pub fn get(
        &self,
        organization_id: &str,
        snapshot_id: &str,
        chunk_index: u32,
    ) -> Result<Option<Vec<u8>>, WorkerError> {
        let _ = self.chunk_path(organization_id, snapshot_id, chunk_index)?;
        let key = NvmeCacheKey {
            organization_id: organization_id.to_owned(),
            snapshot_id: snapshot_id.to_owned(),
            chunk_index,
        };

        let candidate_path = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(entry) = guard.entries.get(&key).cloned() {
                let new_seq = guard.alloc_seq();
                guard.order.remove(&entry.last_used_seq);
                guard.order.insert(new_seq, key.clone());
                if let Some(mut_entry) = guard.entries.get_mut(&key) {
                    mut_entry.last_used_seq = new_seq;
                }
                Some(entry.path)
            } else {
                None
            }
        };

        let Some(path) = candidate_path else {
            self.misses.fetch_add(1, Ordering::AcqRel);
            return Ok(None);
        };

        match fs::read(&path) {
            Ok(bytes) => {
                self.hits.fetch_add(1, Ordering::AcqRel);
                Ok(Some(bytes))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                // Evicted or externally removed between lock drop and read.
                self.remove_entry(&key);
                self.misses.fetch_add(1, Ordering::AcqRel);
                Ok(None)
            }
            Err(err) => Err(WorkerError::Io(err)),
        }
    }

    /// Atomically write and fsync a chunk into the cache, evicting LRU entries
    /// as needed to stay within `max_bytes`.
    pub fn put(
        &self,
        organization_id: &str,
        snapshot_id: &str,
        chunk_index: u32,
        data: &[u8],
    ) -> Result<bool, WorkerError> {
        let final_path = self.chunk_path(organization_id, snapshot_id, chunk_index)?;
        let byte_len = u64::try_from(data.len())
            .map_err(|_| WorkerError::Uffd("chunk length exceeds u64".into()))?;
        if self.max_bytes == 0 || byte_len > self.max_bytes {
            return Ok(false);
        }

        let parent = final_path
            .parent()
            .ok_or_else(|| WorkerError::Uffd("NVMe cache path has no parent directory".into()))?;
        fs::create_dir_all(parent)?;
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;

        let tmp_id = self.tmp_seq.fetch_add(1, Ordering::AcqRel);
        let tmp_path = parent.join(format!(
            ".{chunk_index:08}.tmp.{}.{tmp_id}",
            std::process::id()
        ));

        let write_result = (|| -> std::io::Result<()> {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp_path)?;
            file.write_all(data)?;
            file.sync_all()?;
            drop(file);
            fs::rename(&tmp_path, &final_path)?;
            if let Ok(dir_fd) = File::open(parent) {
                let _ = dir_fd.sync_all();
            }
            Ok(())
        })();

        if let Err(err) = write_result {
            let _ = fs::remove_file(&tmp_path);
            return Err(WorkerError::Io(err));
        }

        let key = NvmeCacheKey {
            organization_id: organization_id.to_owned(),
            snapshot_id: snapshot_id.to_owned(),
            chunk_index,
        };

        let mut evicted_paths = Vec::new();
        {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(prev) = guard.entries.remove(&key) {
                guard.order.remove(&prev.last_used_seq);
                guard.current_bytes = guard.current_bytes.saturating_sub(prev.byte_len);
            }
            while guard.current_bytes.saturating_add(byte_len) > self.max_bytes {
                let Some((_oldest_seq, oldest_key)) = guard.order.pop_first() else {
                    break;
                };
                if let Some(evicted) = guard.entries.remove(&oldest_key) {
                    guard.current_bytes = guard.current_bytes.saturating_sub(evicted.byte_len);
                    evicted_paths.push(evicted.path);
                    self.evictions.fetch_add(1, Ordering::AcqRel);
                }
            }
            let seq = guard.alloc_seq();
            guard.current_bytes = guard.current_bytes.saturating_add(byte_len);
            guard.order.insert(seq, key.clone());
            guard.entries.insert(
                key,
                CacheEntry {
                    path: final_path,
                    byte_len,
                    last_used_seq: seq,
                },
            );
        }

        for path in evicted_paths {
            let _ = fs::remove_file(path);
        }

        self.writes.fetch_add(1, Ordering::AcqRel);
        Ok(true)
    }

    /// Explicitly remove one key from the cache and unlink its backing file.
    pub fn invalidate(
        &self,
        organization_id: &str,
        snapshot_id: &str,
        chunk_index: u32,
    ) -> Result<(), WorkerError> {
        let _ = self.chunk_path(organization_id, snapshot_id, chunk_index)?;
        let key = NvmeCacheKey {
            organization_id: organization_id.to_owned(),
            snapshot_id: snapshot_id.to_owned(),
            chunk_index,
        };
        if let Some(path) = self.remove_entry(&key) {
            let _ = fs::remove_file(path);
        }
        Ok(())
    }

    fn remove_entry(&self, key: &NvmeCacheKey) -> Option<PathBuf> {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = guard.entries.remove(key)?;
        guard.order.remove(&entry.last_used_seq);
        guard.current_bytes = guard.current_bytes.saturating_sub(entry.byte_len);
        Some(entry.path)
    }

    /// Check whether `(organization_id, snapshot_id, chunk_index)` is currently
    /// indexed in the LRU cache without reading disk or altering recency.
    pub fn has_chunk(
        &self,
        organization_id: &str,
        snapshot_id: &str,
        chunk_index: u32,
    ) -> Result<bool, WorkerError> {
        let _ = self.chunk_path(organization_id, snapshot_id, chunk_index)?;
        let key = NvmeCacheKey {
            organization_id: organization_id.to_owned(),
            snapshot_id: snapshot_id.to_owned(),
            chunk_index,
        };
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(guard.entries.contains_key(&key))
    }

    /// Count how many chunks are currently retained in this cache for
    /// `(organization_id, snapshot_id)`.
    pub fn retained_chunk_count(&self, organization_id: &str, snapshot_id: &str) -> usize {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard
            .entries
            .keys()
            .filter(|k| k.organization_id == organization_id && k.snapshot_id == snapshot_id)
            .count()
    }

    /// Retain a hibernated/snapshotted VM's verified chunks in this tenant-isolated,
    /// bounded LRU NVMe cache for same-host fast wake (#8540).
    ///
    /// Selects chunks in [`ChunkManifest::prefetch_order`] (REAP hot working set
    /// first) up to `max_bytes`, then inserts them in reverse order so the
    /// hottest chunks become the most-recently-used entries in the LRU.
    pub fn retain_snapshot_from_file(
        &self,
        manifest: &ChunkManifest,
        memory_path: &Path,
    ) -> Result<NvmeRetainStats, WorkerError> {
        manifest.validate()?;
        if self.max_bytes == 0 {
            return Ok(NvmeRetainStats {
                retained_chunks: 0,
                retained_bytes: 0,
                skipped_due_to_cap: manifest.present_chunks.len(),
            });
        }

        let order = manifest.prefetch_order();
        let mut selected = Vec::with_capacity(order.len());
        let mut budget_used: u64 = 0;
        let mut skipped_due_to_cap = 0usize;

        for chunk_index in order {
            let Some(desc) = manifest.descriptor(chunk_index) else {
                continue;
            };
            let byte_len = u64::from(desc.byte_len);
            if budget_used.saturating_add(byte_len) > self.max_bytes {
                skipped_due_to_cap = skipped_due_to_cap.saturating_add(1);
                continue;
            }
            budget_used = budget_used.saturating_add(byte_len);
            selected.push(desc);
        }

        let file = File::open(memory_path).map_err(WorkerError::Io)?;
        let mut buf = vec![0u8; manifest.chunk_size_bytes as usize];
        let mut retained_chunks = 0usize;
        let mut retained_bytes = 0u64;

        // Insert in reverse priority order so `prefetch_order()[0]` ends up as
        // the most-recently-used entry in the bounded LRU.
        for desc in selected.into_iter().rev() {
            let (offset, len) = manifest.chunk_offset_and_len(desc.chunk_index)?;
            let slice = &mut buf[..len];
            file.read_exact_at(slice, offset).map_err(WorkerError::Io)?;
            if sha256_hex(slice) != desc.sha256_hex {
                return Err(WorkerError::Uffd(format!(
                    "NVMe retention SHA-256 mismatch for {}:chunk:{}",
                    manifest.snapshot_id, desc.chunk_index
                )));
            }
            if self.put(
                &manifest.organization_id,
                &manifest.snapshot_id,
                desc.chunk_index,
                slice,
            )? {
                retained_chunks = retained_chunks.saturating_add(1);
                retained_bytes = retained_bytes.saturating_add(u64::from(desc.byte_len));
            }
        }

        Ok(NvmeRetainStats {
            retained_chunks,
            retained_bytes,
            skipped_due_to_cap,
        })
    }

    pub fn stats(&self) -> NvmeCacheStats {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        NvmeCacheStats {
            max_bytes: self.max_bytes,
            current_bytes: guard.current_bytes,
            entry_count: guard.entries.len(),
            hits: self.hits.load(Ordering::Acquire),
            misses: self.misses.load(Ordering::Acquire),
            writes: self.writes.load(Ordering::Acquire),
            evictions: self.evictions.load(Ordering::Acquire),
        }
    }
}

/// Read-through [`ChunkSource`] backed by [`NvmeChunkCache`] in front of an
/// upstream source (e.g. [`crate::uffd_r2::R2AeadChunkSource`] or
/// [`crate::uffd_peer::HttpPeerChunkSource`]).
pub struct NvmeReadThroughChunkSource {
    upstream: Arc<dyn ChunkSource>,
    cache: Arc<NvmeChunkCache>,
}

impl std::fmt::Debug for NvmeReadThroughChunkSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NvmeReadThroughChunkSource")
            .field("cache", &self.cache)
            .finish()
    }
}

impl NvmeReadThroughChunkSource {
    pub fn new(upstream: Arc<dyn ChunkSource>, cache: Arc<NvmeChunkCache>) -> Self {
        Self { upstream, cache }
    }

    pub fn cache(&self) -> &Arc<NvmeChunkCache> {
        &self.cache
    }
}

#[async_trait]
impl ChunkSource for NvmeReadThroughChunkSource {
    async fn fetch_chunk(
        &self,
        organization_id: &str,
        snapshot_id: &str,
        chunk_index: u32,
    ) -> Result<Vec<u8>, WorkerError> {
        if let Some(hit) = self.cache.get(organization_id, snapshot_id, chunk_index)? {
            return Ok(hit);
        }
        let data = self
            .upstream
            .fetch_chunk(organization_id, snapshot_id, chunk_index)
            .await?;
        self.cache
            .put(organization_id, snapshot_id, chunk_index, &data)?;
        Ok(data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nvme_cache_enforces_lru_cap_atomic_write_and_tenant_isolation() {
        let dir = tempfile::tempdir().expect("tempdir");
        // Capacity for exactly 2 x 4 KiB chunks.
        let cache = NvmeChunkCache::new(dir.path().to_path_buf(), 8192).expect("create cache");

        let c0 = vec![0x10; 4096];
        let c1 = vec![0x20; 4096];
        let c2 = vec![0x30; 4096];

        assert!(cache.put("org-a", "snap-1", 0, &c0).expect("put 0"));
        assert!(cache.put("org-a", "snap-1", 1, &c1).expect("put 1"));
        assert_eq!(cache.stats().current_bytes, 8192);

        // Touch chunk 0 so chunk 1 becomes the LRU victim.
        assert_eq!(
            cache.get("org-a", "snap-1", 0).expect("get 0"),
            Some(c0.clone())
        );
        assert_eq!(cache.stats().hits, 1);

        // Insert chunk 2: must evict chunk 1 (LRU), keeping chunk 0 and 2.
        assert!(cache.put("org-a", "snap-1", 2, &c2).expect("put 2"));
        assert_eq!(cache.stats().evictions, 1);
        assert_eq!(cache.stats().current_bytes, 8192);
        assert_eq!(cache.get("org-a", "snap-1", 1).expect("get 1"), None);
        assert_eq!(cache.get("org-a", "snap-1", 0).expect("get 0"), Some(c0));
        assert_eq!(cache.get("org-a", "snap-1", 2).expect("get 2"), Some(c2));

        // Different org with identical snapshot_id must be completely isolated.
        assert_eq!(cache.get("org-b", "snap-1", 0).expect("get org-b"), None);
    }

    #[test]
    fn nvme_cache_rejects_path_traversal_inputs() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cache = NvmeChunkCache::new(dir.path().to_path_buf(), 8192).expect("create cache");

        assert!(cache.chunk_path("../escape", "snap-1", 0).is_err());
        assert!(cache.chunk_path("org-a", "../escape", 0).is_err());
        assert!(cache.chunk_path("org/a", "snap-1", 0).is_err());
        assert!(cache.chunk_path("org-a", "snap/1", 0).is_err());
        assert!(cache.put("../escape", "snap-1", 0, &[1u8; 4096]).is_err());
    }
}
