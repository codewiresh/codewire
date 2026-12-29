//! Bounded, zero-fsync, content-addressed local NVMe read-through chunk cache
//! for UFFD lazy wakes (#8109, #9043).
//!
//! Security & durability invariants:
//! - **Zero path traversal & per-org content isolation:** `organization_id` is
//!   strictly validated and hashed (`org_hash = sha256(organization_id)`), and
//!   `chunk_sha256` is validated as 64 lowercase hex characters. On-disk paths
//!   live under `<cache_root>/cas/<org_hash[..2]>/<org_hash>/<sha[..2]>/<sha>.chunk`
//!   so two tenants with identical RAM pages can never collide or read each
//!   other's cached chunks, while snapshots within the same org deduplicate
//!   identical chunks automatically.
//! - **Zero-fsync atomic write-rename + SHA-256 read verification:** Chunks are
//!   written to a unique `0o600` temporary file (`O_NOFOLLOW | O_CLOEXEC`) and
//!   atomically renamed into place with zero `sync_all()` barriers. Every read
//!   verifies `sha256(bytes) == chunk_sha256`, turning any post-crash partial or
//!   corrupt write into a safe self-healing cache miss.
//! - **Non-blocking async read-through writes:** [`NvmeReadThroughChunkSource`]
//!   enqueues cache fills onto a bounded background writer channel (`try_send`)
//!   so disk I/O never stalls `UFFDIO_COPY` on the guest page-fault path.
//! - **Startup disk rehydration & bounded LRU eviction:** On startup,
//!   [`NvmeChunkCache::new`] scans existing content-addressed chunks by mtime
//!   into the bounded LRU, cleans leftover `.tmp.*` files, and enforces
//!   `max_bytes` so caches survive worker restarts with accurate accounting.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{FileExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;

use crate::error::WorkerError;
use crate::types::validate_vm_id;
use crate::uffd::{ChunkManifest, ChunkSource, sha256_hex};
use crate::uffd_r2::validate_org_id;

/// Default bounded capacity of the background NVMe write channel.
pub const DEFAULT_ASYNC_WRITE_QUEUE_CAPACITY: usize = 256;

const CAS_SUBDIR: &str = "cas";

/// Content-addressed cache key scoped strictly to `(org_hash, chunk_sha256)`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct NvmeContentKey {
    pub org_hash: String,
    pub chunk_sha256: String,
}

/// Legacy snapshot-scoped lookup key `(organization_id, snapshot_id, chunk_index)`.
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
    entries: HashMap<NvmeContentKey, CacheEntry>,
    order: BTreeMap<u64, NvmeContentKey>,
    /// Secondary in-memory index mapping `(scope_hash, chunk_index)` to
    /// `chunk_sha256` for snapshot-scoped lookups (`get`, `has_chunk`,
    /// `retained_chunk_count`).
    snapshot_index: HashMap<(String, u32), String>,
    /// Reverse index from content key to all `(scope_hash, chunk_index)`
    /// bindings so LRU/pressure eviction prunes `snapshot_index` in O(k).
    content_to_snapshots: HashMap<NvmeContentKey, HashSet<(String, u32)>>,
    current_bytes: u64,
    next_seq: u64,
}

impl LruState {
    fn alloc_seq(&mut self) -> u64 {
        self.next_seq = self.next_seq.saturating_add(1);
        self.next_seq
    }

    fn bind_snapshot(&mut self, key: &NvmeContentKey, scope_hash: String, idx: u32) {
        let binding = (scope_hash, idx);
        if let Some(prev_sha) = self
            .snapshot_index
            .insert(binding.clone(), key.chunk_sha256.clone())
            && prev_sha != key.chunk_sha256
        {
            let prev_key = NvmeContentKey {
                org_hash: key.org_hash.clone(),
                chunk_sha256: prev_sha,
            };
            if let Some(bindings) = self.content_to_snapshots.get_mut(&prev_key) {
                bindings.remove(&binding);
                if bindings.is_empty() {
                    self.content_to_snapshots.remove(&prev_key);
                }
            }
        }
        self.content_to_snapshots
            .entry(key.clone())
            .or_default()
            .insert(binding);
    }

    fn prune_snapshot_index_for(&mut self, key: &NvmeContentKey) {
        if let Some(bindings) = self.content_to_snapshots.remove(key) {
            for binding in bindings {
                if self
                    .snapshot_index
                    .get(&binding)
                    .is_some_and(|sha| sha == &key.chunk_sha256)
                {
                    self.snapshot_index.remove(&binding);
                }
            }
        }
    }
}

/// Summary returned by [`NvmeChunkCache::retain_snapshot_from_file`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NvmeRetainStats {
    pub retained_chunks: usize,
    pub retained_bytes: u64,
    pub skipped_due_to_cap: usize,
}

/// Summary returned by [`NvmeChunkCache::rehydrate_from_disk`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NvmeRehydrateStats {
    pub rehydrated_entries: usize,
    pub rehydrated_bytes: u64,
    pub evicted_over_cap: usize,
    pub cleaned_tmp_files: usize,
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
    pub dropped_writes: u64,
    pub corrupt_misses: u64,
}

enum WriteJob {
    Put {
        organization_id: String,
        snapshot_id: Option<String>,
        chunk_index: Option<u32>,
        chunk_sha256: String,
        data: Vec<u8>,
    },
    Flush(SyncSender<()>),
}

struct NvmeCacheInner {
    cache_root: PathBuf,
    max_bytes: u64,
    state: Mutex<LruState>,
    tmp_seq: AtomicU64,
    hits: AtomicU64,
    misses: AtomicU64,
    writes: AtomicU64,
    evictions: AtomicU64,
    dropped_writes: AtomicU64,
    corrupt_misses: AtomicU64,
}

struct AsyncWriter {
    tx: Option<SyncSender<WriteJob>>,
    handle: Option<JoinHandle<()>>,
}

impl Drop for AsyncWriter {
    fn drop(&mut self) {
        // Close the channel first so the background thread drains and exits.
        drop(self.tx.take());
        if let Some(handle) = self.handle.take() {
            // Best-effort join on drop; a panicked writer thread must not abort drop.
            let _ = handle.join();
        }
    }
}

/// Bounded, zero-fsync, content-addressed LRU local NVMe chunk cache with
/// per-org isolation, startup disk rehydration, and non-blocking async writes.
pub struct NvmeChunkCache {
    inner: Arc<NvmeCacheInner>,
    writer: AsyncWriter,
}

impl std::fmt::Debug for NvmeChunkCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let stats = self.stats();
        f.debug_struct("NvmeChunkCache")
            .field("cache_root", &self.inner.cache_root)
            .field("max_bytes", &stats.max_bytes)
            .field("current_bytes", &stats.current_bytes)
            .field("entry_count", &stats.entry_count)
            .field("hits", &stats.hits)
            .field("misses", &stats.misses)
            .field("evictions", &stats.evictions)
            .field("dropped_writes", &stats.dropped_writes)
            .field("corrupt_misses", &stats.corrupt_misses)
            .finish()
    }
}

fn is_valid_sha256_hex(hex: &str) -> bool {
    hex.len() == 64
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn org_hash_for(organization_id: &str) -> Result<String, WorkerError> {
    validate_org_id(organization_id)?;
    Ok(sha256_hex(organization_id.as_bytes()))
}

fn scope_hash_for(organization_id: &str, snapshot_id: &str) -> Result<String, WorkerError> {
    validate_org_id(organization_id)?;
    validate_vm_id(snapshot_id).map_err(WorkerError::InvalidRequest)?;
    let mut scope = Vec::with_capacity(organization_id.len() + 1 + snapshot_id.len());
    scope.extend_from_slice(organization_id.as_bytes());
    scope.push(0);
    scope.extend_from_slice(snapshot_id.as_bytes());
    Ok(sha256_hex(&scope))
}

impl NvmeCacheInner {
    fn chunk_path_for_hashes(&self, org_hash: &str, chunk_sha256: &str) -> PathBuf {
        self.cache_root
            .join(CAS_SUBDIR)
            .join(&org_hash[..2])
            .join(org_hash)
            .join(&chunk_sha256[..2])
            .join(format!("{chunk_sha256}.chunk"))
    }

    fn chunk_path_by_hash(
        &self,
        organization_id: &str,
        chunk_sha256: &str,
    ) -> Result<PathBuf, WorkerError> {
        let org_hash = org_hash_for(organization_id)?;
        if !is_valid_sha256_hex(chunk_sha256) {
            return Err(WorkerError::InvalidRequest(format!(
                "invalid chunk sha256 hex digest: {chunk_sha256:?}"
            )));
        }
        Ok(self.chunk_path_for_hashes(&org_hash, chunk_sha256))
    }

    fn remove_content_entry(&self, key: &NvmeContentKey) -> Option<PathBuf> {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = guard.entries.remove(key)?;
        guard.order.remove(&entry.last_used_seq);
        guard.current_bytes = guard.current_bytes.saturating_sub(entry.byte_len);
        guard.prune_snapshot_index_for(key);
        Some(entry.path)
    }

    fn get_by_hash(
        &self,
        organization_id: &str,
        chunk_sha256: &str,
    ) -> Result<Option<Vec<u8>>, WorkerError> {
        let _ = self.chunk_path_by_hash(organization_id, chunk_sha256)?;
        let key = NvmeContentKey {
            org_hash: org_hash_for(organization_id)?,
            chunk_sha256: chunk_sha256.to_owned(),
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

        let mut file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)
        {
            Ok(f) => f,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                self.remove_content_entry(&key);
                self.misses.fetch_add(1, Ordering::AcqRel);
                return Ok(None);
            }
            Err(err) => return Err(WorkerError::Io(err)),
        };

        let meta = file.metadata()?;
        if !meta.file_type().is_file() {
            self.remove_content_entry(&key);
            self.misses.fetch_add(1, Ordering::AcqRel);
            return Ok(None);
        }

        let mut bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
        file.read_to_end(&mut bytes)?;

        // Verify content integrity on every read: without per-chunk fsync,
        // a power-loss partial write is safely detected and treated as a miss.
        if sha256_hex(&bytes) != chunk_sha256 {
            self.remove_content_entry(&key);
            // Best-effort unlink of corrupted cache file; next write will replace it.
            let _ = fs::remove_file(&path);
            self.corrupt_misses.fetch_add(1, Ordering::AcqRel);
            self.misses.fetch_add(1, Ordering::AcqRel);
            return Ok(None);
        }

        self.hits.fetch_add(1, Ordering::AcqRel);
        Ok(Some(bytes))
    }

    fn put_by_hash(
        &self,
        organization_id: &str,
        snapshot_id: Option<&str>,
        chunk_index: Option<u32>,
        chunk_sha256: &str,
        data: &[u8],
    ) -> Result<bool, WorkerError> {
        let final_path = self.chunk_path_by_hash(organization_id, chunk_sha256)?;
        let scope_binding = match (snapshot_id, chunk_index) {
            (Some(snap), Some(idx)) => Some((scope_hash_for(organization_id, snap)?, idx)),
            _ => None,
        };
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
            ".{}.tmp.{}.{tmp_id}",
            &chunk_sha256[..16],
            std::process::id()
        ));

        // Zero-fsync atomic write-rename: SHA-256 verification on read makes
        // post-crash partial writes a safe cache miss without journal stalls.
        let write_result = (|| -> std::io::Result<()> {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&tmp_path)?;
            file.write_all(data)?;
            drop(file);
            fs::rename(&tmp_path, &final_path)?;
            Ok(())
        })();

        if let Err(err) = write_result {
            // Best-effort cleanup of failed temp file.
            let _ = fs::remove_file(&tmp_path);
            return Err(WorkerError::Io(err));
        }

        let key = NvmeContentKey {
            org_hash: org_hash_for(organization_id)?,
            chunk_sha256: chunk_sha256.to_owned(),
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
                    guard.prune_snapshot_index_for(&oldest_key);
                    evicted_paths.push(evicted.path);
                    self.evictions.fetch_add(1, Ordering::AcqRel);
                }
            }
            let seq = guard.alloc_seq();
            guard.current_bytes = guard.current_bytes.saturating_add(byte_len);
            guard.order.insert(seq, key.clone());
            if let Some((scope_hash, idx)) = scope_binding {
                guard.bind_snapshot(&key, scope_hash, idx);
            }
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
            // Best-effort unlink of evicted cache file; ENOENT is harmless.
            let _ = fs::remove_file(path);
        }

        self.writes.fetch_add(1, Ordering::AcqRel);
        Ok(true)
    }

    fn rehydrate_from_disk(&self) -> Result<NvmeRehydrateStats, WorkerError> {
        let cas_root = self.cache_root.join(CAS_SUBDIR);
        if !cas_root.exists() {
            return Ok(NvmeRehydrateStats::default());
        }

        let mut discovered: Vec<(SystemTime, NvmeContentKey, PathBuf, u64)> = Vec::new();
        let mut cleaned_tmp_files = 0usize;

        for org_shard_entry in read_dir_or_empty(&cas_root) {
            let org_shard_path = org_shard_entry.path();
            if !is_real_dir(&org_shard_path) {
                continue;
            }
            for org_dir_entry in read_dir_or_empty(&org_shard_path) {
                let org_name = org_dir_entry.file_name();
                let Some(org_hash) = org_name.to_str() else {
                    continue;
                };
                if !is_valid_sha256_hex(org_hash) {
                    continue;
                }
                let org_dir_path = org_dir_entry.path();
                if !is_real_dir(&org_dir_path) {
                    continue;
                }
                for chunk_shard_entry in read_dir_or_empty(&org_dir_path) {
                    let chunk_shard_path = chunk_shard_entry.path();
                    if !is_real_dir(&chunk_shard_path) {
                        continue;
                    }
                    for file_entry in read_dir_or_empty(&chunk_shard_path) {
                        let fname = file_entry.file_name();
                        let Some(fname_str) = fname.to_str() else {
                            continue;
                        };
                        let fpath = file_entry.path();
                        if fname_str.starts_with('.') && fname_str.contains(".tmp.") {
                            if fs::remove_file(&fpath).is_ok() {
                                cleaned_tmp_files = cleaned_tmp_files.saturating_add(1);
                            }
                            continue;
                        }
                        let Some(chunk_sha256) = fname_str.strip_suffix(".chunk") else {
                            continue;
                        };
                        if !is_valid_sha256_hex(chunk_sha256) {
                            continue;
                        }
                        let Ok(meta) = fs::symlink_metadata(&fpath) else {
                            continue;
                        };
                        if !meta.file_type().is_file() {
                            continue;
                        }
                        let mtime = meta.modified().unwrap_or(UNIX_EPOCH);
                        discovered.push((
                            mtime,
                            NvmeContentKey {
                                org_hash: org_hash.to_owned(),
                                chunk_sha256: chunk_sha256.to_owned(),
                            },
                            fpath,
                            meta.len(),
                        ));
                    }
                }
            }
        }

        // Oldest mtime first so oldest entries sit at the front of the LRU.
        discovered.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| a.1.org_hash.cmp(&b.1.org_hash))
                .then_with(|| a.1.chunk_sha256.cmp(&b.1.chunk_sha256))
        });

        let mut evicted_paths = Vec::new();
        let mut evicted_over_cap = 0usize;
        let (rehydrated_entries, rehydrated_bytes) = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            for (_mtime, key, path, byte_len) in discovered {
                if guard.entries.contains_key(&key) {
                    continue;
                }
                let seq = guard.alloc_seq();
                guard.current_bytes = guard.current_bytes.saturating_add(byte_len);
                guard.order.insert(seq, key.clone());
                guard.entries.insert(
                    key,
                    CacheEntry {
                        path,
                        byte_len,
                        last_used_seq: seq,
                    },
                );
            }
            while guard.current_bytes > self.max_bytes {
                let Some((_oldest_seq, oldest_key)) = guard.order.pop_first() else {
                    break;
                };
                if let Some(evicted) = guard.entries.remove(&oldest_key) {
                    guard.current_bytes = guard.current_bytes.saturating_sub(evicted.byte_len);
                    guard.prune_snapshot_index_for(&oldest_key);
                    evicted_paths.push(evicted.path);
                    evicted_over_cap = evicted_over_cap.saturating_add(1);
                    self.evictions.fetch_add(1, Ordering::AcqRel);
                }
            }
            (guard.entries.len(), guard.current_bytes)
        };

        for path in evicted_paths {
            // Best-effort unlink of over-cap rehydrated file.
            let _ = fs::remove_file(path);
        }

        Ok(NvmeRehydrateStats {
            rehydrated_entries,
            rehydrated_bytes,
            evicted_over_cap,
            cleaned_tmp_files,
        })
    }

    fn evict_bytes(&self, target_reclaim_bytes: u64) -> (usize, u64) {
        if target_reclaim_bytes == 0 {
            return (0, 0);
        }
        let mut evicted_paths = Vec::new();
        let mut reclaimed_bytes = 0u64;
        {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            while reclaimed_bytes < target_reclaim_bytes {
                let Some((_oldest_seq, oldest_key)) = guard.order.pop_first() else {
                    break;
                };
                if let Some(evicted) = guard.entries.remove(&oldest_key) {
                    guard.current_bytes = guard.current_bytes.saturating_sub(evicted.byte_len);
                    guard.prune_snapshot_index_for(&oldest_key);
                    reclaimed_bytes = reclaimed_bytes.saturating_add(evicted.byte_len);
                    evicted_paths.push(evicted.path);
                    self.evictions.fetch_add(1, Ordering::AcqRel);
                }
            }
        }
        let evicted_count = evicted_paths.len();
        for path in evicted_paths {
            // Best-effort unlink of pressure-evicted chunk file.
            let _ = fs::remove_file(path);
        }
        (evicted_count, reclaimed_bytes)
    }
}

fn read_dir_or_empty(path: &Path) -> Vec<fs::DirEntry> {
    match fs::read_dir(path) {
        Ok(rd) => rd.flatten().collect(),
        Err(_) => Vec::new(),
    }
}

fn is_real_dir(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| m.file_type().is_dir())
        .unwrap_or(false)
}

impl NvmeChunkCache {
    /// Create a new NVMe chunk cache rooted at `cache_root` with a strict
    /// `max_bytes` capacity ceiling, rehydrating any surviving content-addressed
    /// chunks from disk into the bounded LRU.
    pub fn new(cache_root: PathBuf, max_bytes: u64) -> Result<Self, WorkerError> {
        Self::with_async_queue_capacity(cache_root, max_bytes, DEFAULT_ASYNC_WRITE_QUEUE_CAPACITY)
    }

    /// Create a new NVMe chunk cache with a custom bounded async background
    /// write queue capacity.
    pub fn with_async_queue_capacity(
        cache_root: PathBuf,
        max_bytes: u64,
        queue_capacity: usize,
    ) -> Result<Self, WorkerError> {
        fs::create_dir_all(&cache_root)?;
        fs::set_permissions(&cache_root, fs::Permissions::from_mode(0o700))?;
        let inner = Arc::new(NvmeCacheInner {
            cache_root,
            max_bytes,
            state: Mutex::new(LruState::default()),
            tmp_seq: AtomicU64::new(1),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            writes: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
            dropped_writes: AtomicU64::new(0),
            corrupt_misses: AtomicU64::new(0),
        });

        let rehydrate = inner.rehydrate_from_disk()?;
        if rehydrate.rehydrated_entries > 0 || rehydrate.cleaned_tmp_files > 0 {
            tracing::info!(
                cache_root = %inner.cache_root.display(),
                rehydrated_entries = rehydrate.rehydrated_entries,
                rehydrated_bytes = rehydrate.rehydrated_bytes,
                evicted_over_cap = rehydrate.evicted_over_cap,
                cleaned_tmp_files = rehydrate.cleaned_tmp_files,
                "rehydrated NVMe UFFD chunk cache from disk"
            );
        }

        let (tx, rx) = mpsc::sync_channel::<WriteJob>(queue_capacity.max(1));
        let worker_inner = Arc::clone(&inner);
        let handle = thread::Builder::new()
            .name("cw-nvme-cache-writer".to_owned())
            .spawn(move || {
                while let Ok(job) = rx.recv() {
                    match job {
                        WriteJob::Put {
                            organization_id,
                            snapshot_id,
                            chunk_index,
                            chunk_sha256,
                            data,
                        } => {
                            if let Err(err) = worker_inner.put_by_hash(
                                &organization_id,
                                snapshot_id.as_deref(),
                                chunk_index,
                                &chunk_sha256,
                                &data,
                            ) {
                                tracing::debug!(
                                    organization_id = %organization_id,
                                    chunk_sha256 = %chunk_sha256,
                                    error = %err,
                                    "async NVMe chunk cache write failed"
                                );
                            }
                        }
                        WriteJob::Flush(ack) => {
                            // Receiver may already be dropped if caller timed out.
                            let _ = ack.send(());
                        }
                    }
                }
            })
            .map_err(WorkerError::Io)?;

        Ok(Self {
            inner,
            writer: AsyncWriter {
                tx: Some(tx),
                handle: Some(handle),
            },
        })
    }

    pub fn cache_root(&self) -> &Path {
        &self.inner.cache_root
    }

    pub fn max_bytes(&self) -> u64 {
        self.inner.max_bytes
    }

    /// Re-scan `cache_root/cas` from disk into the bounded LRU, cleaning any
    /// leftover `.tmp.*` files and enforcing `max_bytes`.
    pub fn rehydrate_from_disk(&self) -> Result<NvmeRehydrateStats, WorkerError> {
        self.inner.rehydrate_from_disk()
    }

    /// Evict least-recently-used cached chunks until at least
    /// `target_reclaim_bytes` are unlinked or the cache is empty. Returns
    /// `(evicted_entries, reclaimed_bytes)`.
    pub fn evict_bytes(&self, target_reclaim_bytes: u64) -> (usize, u64) {
        self.inner.evict_bytes(target_reclaim_bytes)
    }

    /// Wait until all previously enqueued background cache writes have finished.
    pub fn flush_pending_writes(&self) {
        if let Some(tx) = &self.writer.tx {
            let (ack_tx, ack_rx) = mpsc::sync_channel(1);
            if tx.send(WriteJob::Flush(ack_tx)).is_ok() {
                // Writer thread exits only when `self` is dropped.
                let _ = ack_rx.recv();
            }
        }
    }

    /// Derive the isolated, traversal-proof content-addressed on-disk path for
    /// `(organization_id, chunk_sha256)`.
    pub fn chunk_path_by_hash(
        &self,
        organization_id: &str,
        chunk_sha256: &str,
    ) -> Result<PathBuf, WorkerError> {
        self.inner.chunk_path_by_hash(organization_id, chunk_sha256)
    }

    /// Validate `(organization_id, snapshot_id, chunk_index)` and derive a
    /// traversal-proof snapshot-scoped path (retained for callers inspecting
    /// tenant-isolated path derivation).
    pub fn chunk_path(
        &self,
        organization_id: &str,
        snapshot_id: &str,
        chunk_index: u32,
    ) -> Result<PathBuf, WorkerError> {
        let scope_hash = scope_hash_for(organization_id, snapshot_id)?;
        let shard = &scope_hash[..2];
        Ok(self
            .inner
            .cache_root
            .join(shard)
            .join(&scope_hash)
            .join(format!("{chunk_index:08}.chunk")))
    }

    /// Look up a cached chunk by content hash `(organization_id, chunk_sha256)`,
    /// verifying SHA-256 on read and updating LRU recency on hit.
    pub fn get_by_hash(
        &self,
        organization_id: &str,
        chunk_sha256: &str,
    ) -> Result<Option<Vec<u8>>, WorkerError> {
        self.inner.get_by_hash(organization_id, chunk_sha256)
    }

    /// Look up a cached chunk by `(organization_id, snapshot_id, chunk_index)`
    /// via the in-memory snapshot index, verifying SHA-256 on read.
    pub fn get(
        &self,
        organization_id: &str,
        snapshot_id: &str,
        chunk_index: u32,
    ) -> Result<Option<Vec<u8>>, WorkerError> {
        let scope_hash = scope_hash_for(organization_id, snapshot_id)?;
        let chunk_sha256 = {
            let guard = self
                .inner
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            guard
                .snapshot_index
                .get(&(scope_hash, chunk_index))
                .cloned()
        };
        let Some(chunk_sha256) = chunk_sha256 else {
            self.inner.misses.fetch_add(1, Ordering::AcqRel);
            return Ok(None);
        };
        self.inner.get_by_hash(organization_id, &chunk_sha256)
    }

    /// Atomically write a chunk into the content-addressed cache without
    /// `fsync`, evicting LRU entries as needed to stay within `max_bytes`.
    pub fn put_by_hash(
        &self,
        organization_id: &str,
        chunk_sha256: &str,
        data: &[u8],
    ) -> Result<bool, WorkerError> {
        self.inner
            .put_by_hash(organization_id, None, None, chunk_sha256, data)
    }

    /// Atomically write a chunk into the content-addressed cache (keyed by
    /// `(organization_id, sha256(data))`) and bind `(snapshot_id, chunk_index)`
    /// in the in-memory index, with zero `fsync` barriers.
    pub fn put(
        &self,
        organization_id: &str,
        snapshot_id: &str,
        chunk_index: u32,
        data: &[u8],
    ) -> Result<bool, WorkerError> {
        let chunk_sha256 = sha256_hex(data);
        self.inner.put_by_hash(
            organization_id,
            Some(snapshot_id),
            Some(chunk_index),
            &chunk_sha256,
            data,
        )
    }

    /// Non-blocking enqueue of a content-addressed chunk write onto the bounded
    /// background writer channel. Returns `false` and increments
    /// `dropped_writes` if the channel is full, never stalling callers.
    pub fn enqueue_put_by_hash(
        &self,
        organization_id: &str,
        snapshot_id: Option<&str>,
        chunk_index: Option<u32>,
        chunk_sha256: String,
        data: Vec<u8>,
    ) -> bool {
        let Some(tx) = &self.writer.tx else {
            self.inner.dropped_writes.fetch_add(1, Ordering::AcqRel);
            return false;
        };
        let job = WriteJob::Put {
            organization_id: organization_id.to_owned(),
            snapshot_id: snapshot_id.map(str::to_owned),
            chunk_index,
            chunk_sha256,
            data,
        };
        match tx.try_send(job) {
            Ok(()) => true,
            Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {
                self.inner.dropped_writes.fetch_add(1, Ordering::AcqRel);
                false
            }
        }
    }

    /// Explicitly remove one snapshot-indexed chunk from the cache and unlink
    /// its backing file.
    pub fn invalidate(
        &self,
        organization_id: &str,
        snapshot_id: &str,
        chunk_index: u32,
    ) -> Result<(), WorkerError> {
        let scope_hash = scope_hash_for(organization_id, snapshot_id)?;
        let org_hash = org_hash_for(organization_id)?;
        let chunk_sha256 = {
            let mut guard = self
                .inner
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            guard.snapshot_index.remove(&(scope_hash, chunk_index))
        };
        if let Some(chunk_sha256) = chunk_sha256 {
            let key = NvmeContentKey {
                org_hash,
                chunk_sha256,
            };
            if let Some(path) = self.inner.remove_content_entry(&key) {
                // Best-effort unlink on explicit invalidation.
                let _ = fs::remove_file(path);
            }
        }
        Ok(())
    }

    /// Check whether `(organization_id, chunk_sha256)` is currently indexed in
    /// the LRU cache without reading disk or altering recency.
    pub fn has_chunk_by_hash(
        &self,
        organization_id: &str,
        chunk_sha256: &str,
    ) -> Result<bool, WorkerError> {
        let _ = self.chunk_path_by_hash(organization_id, chunk_sha256)?;
        let key = NvmeContentKey {
            org_hash: org_hash_for(organization_id)?,
            chunk_sha256: chunk_sha256.to_owned(),
        };
        let guard = self
            .inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        Ok(guard.entries.contains_key(&key))
    }

    /// Check whether `(organization_id, snapshot_id, chunk_index)` is currently
    /// indexed in the LRU cache without reading disk or altering recency.
    pub fn has_chunk(
        &self,
        organization_id: &str,
        snapshot_id: &str,
        chunk_index: u32,
    ) -> Result<bool, WorkerError> {
        let scope_hash = scope_hash_for(organization_id, snapshot_id)?;
        let org_hash = org_hash_for(organization_id)?;
        let guard = self
            .inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(chunk_sha256) = guard.snapshot_index.get(&(scope_hash, chunk_index)) else {
            return Ok(false);
        };
        let key = NvmeContentKey {
            org_hash,
            chunk_sha256: chunk_sha256.clone(),
        };
        Ok(guard.entries.contains_key(&key))
    }

    /// Count how many chunks are currently retained in this cache for
    /// `(organization_id, snapshot_id)`.
    pub fn retained_chunk_count(&self, organization_id: &str, snapshot_id: &str) -> usize {
        let Ok(scope_hash) = scope_hash_for(organization_id, snapshot_id) else {
            return 0;
        };
        let Ok(org_hash) = org_hash_for(organization_id) else {
            return 0;
        };
        let guard = self
            .inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard
            .snapshot_index
            .iter()
            .filter(|((sh, _), sha)| {
                *sh == scope_hash
                    && guard.entries.contains_key(&NvmeContentKey {
                        org_hash: org_hash.clone(),
                        chunk_sha256: (*sha).clone(),
                    })
            })
            .count()
    }

    /// Retain a hibernated/snapshotted VM's verified chunks in this
    /// tenant-isolated, content-addressed, zero-fsync bounded LRU NVMe cache
    /// for same-host fast wake (#8540, #9043).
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
        if self.inner.max_bytes == 0 {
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
            if budget_used.saturating_add(byte_len) > self.inner.max_bytes {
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
            if self.inner.put_by_hash(
                &manifest.organization_id,
                Some(&manifest.snapshot_id),
                Some(desc.chunk_index),
                &desc.sha256_hex,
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
        let guard = self
            .inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        NvmeCacheStats {
            max_bytes: self.inner.max_bytes,
            current_bytes: guard.current_bytes,
            entry_count: guard.entries.len(),
            hits: self.inner.hits.load(Ordering::Acquire),
            misses: self.inner.misses.load(Ordering::Acquire),
            writes: self.inner.writes.load(Ordering::Acquire),
            evictions: self.inner.evictions.load(Ordering::Acquire),
            dropped_writes: self.inner.dropped_writes.load(Ordering::Acquire),
            corrupt_misses: self.inner.corrupt_misses.load(Ordering::Acquire),
        }
    }

    #[cfg(test)]
    pub(crate) fn snapshot_index_len(&self) -> usize {
        self.inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .snapshot_index
            .len()
    }

    #[cfg(test)]
    pub(crate) fn content_to_snapshots_len(&self) -> usize {
        self.inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .content_to_snapshots
            .len()
    }
}

/// Read-through [`ChunkSource`] backed by [`NvmeChunkCache`] in front of an
/// upstream source (e.g. [`crate::uffd_r2::R2AeadChunkSource`] or
/// [`crate::uffd_peer::HttpPeerChunkSource`]).
///
/// Cache fills are dispatched asynchronously onto [`NvmeChunkCache`]'s bounded
/// background writer channel so NVMe writes never stall `UFFDIO_COPY`.
pub struct NvmeReadThroughChunkSource {
    upstream: Arc<dyn ChunkSource>,
    cache: Arc<NvmeChunkCache>,
    manifest: Option<Arc<ChunkManifest>>,
}

impl std::fmt::Debug for NvmeReadThroughChunkSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NvmeReadThroughChunkSource")
            .field("cache", &self.cache)
            .field("has_manifest", &self.manifest.is_some())
            .finish()
    }
}

impl NvmeReadThroughChunkSource {
    pub fn new(upstream: Arc<dyn ChunkSource>, cache: Arc<NvmeChunkCache>) -> Self {
        Self {
            upstream,
            cache,
            manifest: None,
        }
    }

    /// Construct a read-through source with a verified [`ChunkManifest`] so
    /// lookups resolve directly by content hash `(organization_id, chunk_sha256)`,
    /// surviving worker restarts and deduplicating across snapshots.
    pub fn with_manifest(
        upstream: Arc<dyn ChunkSource>,
        cache: Arc<NvmeChunkCache>,
        manifest: ChunkManifest,
    ) -> Self {
        Self {
            upstream,
            cache,
            manifest: Some(Arc::new(manifest)),
        }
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
        let expected_sha256 = self
            .manifest
            .as_ref()
            .and_then(|m| m.descriptor(chunk_index))
            .map(|d| d.sha256_hex.as_str());

        let cache = Arc::clone(&self.cache);
        let org = organization_id.to_owned();
        let snap = snapshot_id.to_owned();
        let sha_owned = expected_sha256.map(str::to_owned);
        let hit = tokio::task::spawn_blocking(move || {
            if let Some(sha) = sha_owned.as_deref() {
                cache.get_by_hash(&org, sha)
            } else {
                cache.get(&org, &snap, chunk_index)
            }
        })
        .await
        .map_err(|err| WorkerError::Uffd(format!("NVMe cache read task failed: {err}")))??;
        if let Some(hit) = hit {
            return Ok(hit);
        }

        let data = self
            .upstream
            .fetch_chunk(organization_id, snapshot_id, chunk_index)
            .await?;

        let chunk_sha256 = expected_sha256
            .map(str::to_owned)
            .unwrap_or_else(|| sha256_hex(&data));
        let _ = self.cache.enqueue_put_by_hash(
            organization_id,
            Some(snapshot_id),
            Some(chunk_index),
            chunk_sha256,
            data.clone(),
        );
        Ok(data)
    }

    async fn fetch_subframe(
        &self,
        organization_id: &str,
        snapshot_id: &str,
        chunk_index: u32,
        offset_in_chunk: usize,
    ) -> Result<Option<crate::uffd_subframe::SubframeSlice>, WorkerError> {
        // When the full chunk is already warm on local NVMe, return `None` so
        // the caller resolves the whole chunk locally without a network Range GET.
        let expected_sha256 = self
            .manifest
            .as_ref()
            .and_then(|m| m.descriptor(chunk_index))
            .map(|d| d.sha256_hex.as_str());
        let local_hit = if let Some(sha) = expected_sha256 {
            self.cache.has_chunk_by_hash(organization_id, sha)?
        } else {
            self.cache
                .has_chunk(organization_id, snapshot_id, chunk_index)?
        };
        if local_hit {
            return Ok(None);
        }
        self.upstream
            .fetch_subframe(organization_id, snapshot_id, chunk_index, offset_in_chunk)
            .await
    }
}

#[cfg(test)]
#[path = "nvme_cache_tests.rs"]
mod tests;
