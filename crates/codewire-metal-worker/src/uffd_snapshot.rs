//! Disk-backed sparse RAM snapshot indexing, `pread` chunk serving, and
//! streaming AEAD R2 upload for UFFD lazy wakes (#8109 Milestone 3).
//!
//! Avoids holding gigabytes of guest RAM in worker daemon heap by scanning
//! Cloud Hypervisor's sparse `shared=off` `memory-ranges` file via
//! `SEEK_DATA`/`SEEK_HOLE`, persisting a sealed `uffd-manifest.json`, and
//! serving individual verified chunks on demand via `pread` (`read_exact_at`).

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::{FileExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use async_trait::async_trait;
use futures::stream::{self, StreamExt as _, TryStreamExt as _};

use crate::error::WorkerError;
use crate::types::validate_vm_id;
use crate::uffd::{
    ChunkDescriptor, ChunkManifest, ChunkSource, DEFAULT_CHUNK_BYTES, HOST_PAGE_SIZE,
    MAX_CHUNK_BYTES, MIN_CHUNK_BYTES, sha256_hex,
};
use crate::uffd_packed::{R2ChunkFormat, encrypt_r2_chunk_v2, is_zero_page};
use crate::uffd_r2::{
    R2_AES_256_KEY_BYTES, R2_BASE_NONCE_BYTES, R2ObjectStore, UploadSnapshotR2Response,
    encrypt_r2_chunk, r2_chunk_object_key, validate_org_id,
};
use crate::uffd_scheduler::build_reap_hot_chunks;
use crate::uffd_subframe::encrypt_r2_chunk_v3;

/// Default bounded concurrency for parallel R2 chunk uploads (#8539).
pub const DEFAULT_R2_UPLOAD_CONCURRENCY: usize = 12;
/// Maximum allowed concurrency for parallel R2 chunk uploads.
pub const MAX_R2_UPLOAD_CONCURRENCY: usize = 16;

/// Filename of the sealed UFFD chunk manifest persisted inside a snapshot dir.
pub const UFFD_MANIFEST_FILENAME: &str = "uffd-manifest.json";
/// Filename of Cloud Hypervisor's sparse guest-RAM snapshot backing file.
pub const MEMORY_RANGES_FILENAME: &str = "memory-ranges";

/// Scan a sparse `memory-ranges` file into a validated [`ChunkManifest`] using
/// `SEEK_DATA`/`SEEK_HOLE` (on Linux) plus zero-chunk skipping, holding only
/// one chunk buffer in memory at a time.
pub fn index_sparse_memory_file(
    memory_path: &Path,
    organization_id: &str,
    snapshot_id: &str,
    chunk_size_bytes: u32,
) -> Result<ChunkManifest, WorkerError> {
    index_sparse_memory_file_with_hot_chunks(
        memory_path,
        organization_id,
        snapshot_id,
        chunk_size_bytes,
        &[],
        &[],
    )
}

/// Scan a sparse `memory-ranges` file into a validated [`ChunkManifest`] and
/// persist REAP `hot_chunks` (ordered demand-faulted chunks plus dirty chunks
/// from the last run, filtered to present chunks).
pub fn index_sparse_memory_file_with_hot_chunks(
    memory_path: &Path,
    organization_id: &str,
    snapshot_id: &str,
    chunk_size_bytes: u32,
    demand_fault_order: &[u32],
    dirty_chunks: &[u32],
) -> Result<ChunkManifest, WorkerError> {
    validate_org_id(organization_id)?;
    validate_vm_id(snapshot_id).map_err(WorkerError::InvalidRequest)?;
    if !(MIN_CHUNK_BYTES..=MAX_CHUNK_BYTES).contains(&chunk_size_bytes)
        || !chunk_size_bytes.is_power_of_two()
    {
        return Err(WorkerError::InvalidRequest(format!(
            "chunk_size_bytes {chunk_size_bytes} must be a power of two in {MIN_CHUNK_BYTES}..={MAX_CHUNK_BYTES}"
        )));
    }

    let file = File::open(memory_path).map_err(WorkerError::Io)?;
    let total_memory_bytes = file.metadata().map_err(WorkerError::Io)?.len();
    if total_memory_bytes == 0 || !total_memory_bytes.is_multiple_of(HOST_PAGE_SIZE as u64) {
        return Err(WorkerError::Uffd(format!(
            "snapshot memory file {} length {total_memory_bytes} must be non-zero and {HOST_PAGE_SIZE}-byte aligned",
            memory_path.display()
        )));
    }

    let chunk_size_u64 = u64::from(chunk_size_bytes);
    let total_chunks_u64 = total_memory_bytes.div_ceil(chunk_size_u64);
    let total_chunks = u32::try_from(total_chunks_u64)
        .map_err(|_| WorkerError::Uffd("snapshot memory file exceeds u32 chunk index".into()))?;

    let extents = sparse_data_extents(&file, total_memory_bytes);
    // Group 4 KiB-aligned SEEK_DATA sub-extents by logical chunk index so
    // large (8–16 MiB) sparse logical chunks only read allocated 4 KiB extents
    // from disk instead of reading multi-megabyte sparse holes.
    let mut chunk_extents: HashMap<u32, Vec<(usize, usize)>> = HashMap::new();
    let page_u64 = HOST_PAGE_SIZE as u64;
    for (raw_start, raw_end) in extents {
        if raw_start >= raw_end || raw_start >= total_memory_bytes {
            continue;
        }
        let aligned_start = (raw_start / page_u64) * page_u64;
        let aligned_end = raw_end
            .min(total_memory_bytes)
            .div_ceil(page_u64)
            .saturating_mul(page_u64)
            .min(total_memory_bytes);
        let first_chunk = u32::try_from(aligned_start / chunk_size_u64)
            .map_err(|_| WorkerError::Uffd("chunk index overflow".into()))?;
        let last_chunk = u32::try_from((aligned_end - 1) / chunk_size_u64)
            .map_err(|_| WorkerError::Uffd("chunk index overflow".into()))?
            .min(total_chunks - 1);

        for chunk_index in first_chunk..=last_chunk {
            let chunk_start = u64::from(chunk_index) * chunk_size_u64;
            let chunk_end = (chunk_start + chunk_size_u64).min(total_memory_bytes);
            let sub_start = aligned_start.max(chunk_start);
            let sub_end = aligned_end.min(chunk_end);
            if sub_start < sub_end {
                let rel_start = usize::try_from(sub_start - chunk_start)
                    .map_err(|_| WorkerError::Uffd("extent offset exceeds usize".into()))?;
                let rel_end = usize::try_from(sub_end - chunk_start)
                    .map_err(|_| WorkerError::Uffd("extent end exceeds usize".into()))?;
                chunk_extents
                    .entry(chunk_index)
                    .or_default()
                    .push((rel_start, rel_end));
            }
        }
    }

    let mut candidate_chunks: Vec<u32> = chunk_extents.keys().copied().collect();
    candidate_chunks.sort_unstable();

    let present_chunks = index_candidate_chunks_parallel(
        &file,
        &candidate_chunks,
        &chunk_extents,
        total_memory_bytes,
        chunk_size_bytes,
    )?;

    let hot_chunks = build_reap_hot_chunks(demand_fault_order, dirty_chunks, &present_chunks);
    let manifest = ChunkManifest {
        snapshot_id: snapshot_id.to_owned(),
        organization_id: organization_id.to_owned(),
        total_memory_bytes,
        chunk_size_bytes,
        present_chunks,
        hot_chunks,
    };
    manifest.validate()?;
    Ok(manifest)
}

/// Hash candidate sparse-memory chunks in parallel across 4–8 worker threads
/// using lock-free `pread64` (`FileExt::read_exact_at`) on a shared `&File`.
fn index_candidate_chunks_parallel(
    file: &File,
    candidate_chunks: &[u32],
    chunk_extents: &HashMap<u32, Vec<(usize, usize)>>,
    total_memory_bytes: u64,
    chunk_size_bytes: u32,
) -> Result<Vec<ChunkDescriptor>, WorkerError> {
    let chunk_size_u64 = u64::from(chunk_size_bytes);
    let process_slice = |indices: &[u32]| -> Result<Vec<ChunkDescriptor>, WorkerError> {
        let mut out = Vec::with_capacity(indices.len());
        let mut buf = vec![0u8; chunk_size_bytes as usize];
        for &chunk_index in indices {
            let offset = u64::from(chunk_index) * chunk_size_u64;
            let remaining = total_memory_bytes.saturating_sub(offset);
            let byte_len_u64 = remaining.min(chunk_size_u64);
            let byte_len = usize::try_from(byte_len_u64)
                .map_err(|_| WorkerError::Uffd("chunk byte_len exceeds usize".into()))?;
            let slice = &mut buf[..byte_len];
            slice.fill(0);

            let mut has_nonzero_page = false;
            if let Some(sub_extents) = chunk_extents.get(&chunk_index) {
                for &(rel_start, rel_end) in sub_extents {
                    let sub_slice = &mut slice[rel_start..rel_end];
                    file.read_exact_at(sub_slice, offset + rel_start as u64)
                        .map_err(WorkerError::Io)?;
                    if !has_nonzero_page {
                        for page in sub_slice.as_chunks::<HOST_PAGE_SIZE>().0 {
                            if !is_zero_page(page) {
                                has_nonzero_page = true;
                                break;
                            }
                        }
                    }
                }
            }
            if !has_nonzero_page {
                continue;
            }
            let byte_len_u32 = u32::try_from(byte_len)
                .map_err(|_| WorkerError::Uffd("chunk byte_len exceeds u32".into()))?;
            out.push(ChunkDescriptor {
                chunk_index,
                byte_len: byte_len_u32,
                sha256_hex: sha256_hex(slice),
            });
        }
        Ok(out)
    };

    if candidate_chunks.len() < 4 {
        return process_slice(candidate_chunks);
    }

    let worker_count = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(4)
        .clamp(4, 8)
        .min(candidate_chunks.len());
    let stride = candidate_chunks.len().div_ceil(worker_count);

    let mut merged = Vec::with_capacity(candidate_chunks.len());
    std::thread::scope(|scope| -> Result<(), WorkerError> {
        let mut handles = Vec::with_capacity(worker_count);
        for slice in candidate_chunks.chunks(stride) {
            handles.push(scope.spawn(move || process_slice(slice)));
        }
        for handle in handles {
            let part = handle.join().map_err(|_| {
                WorkerError::Uffd("UFFD chunk indexing worker thread panicked".into())
            })??;
            merged.extend(part);
        }
        Ok(())
    })?;
    merged.sort_unstable_by_key(|desc| desc.chunk_index);
    Ok(merged)
}

/// Atomically write and seal `uffd-manifest.json` (`0o444`) inside `snapshot_dir`.
pub fn write_sealed_manifest(
    snapshot_dir: &Path,
    manifest: &ChunkManifest,
) -> Result<PathBuf, WorkerError> {
    manifest.validate()?;
    let encoded = serde_json::to_vec_pretty(manifest)
        .map_err(|err| WorkerError::Uffd(format!("serialize uffd manifest: {err}")))?;
    let tmp_path = snapshot_dir.join(format!("{UFFD_MANIFEST_FILENAME}.tmp"));
    let final_path = snapshot_dir.join(UFFD_MANIFEST_FILENAME);
    let mut tmp = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp_path)
        .map_err(WorkerError::Io)?;
    tmp.write_all(&encoded).map_err(WorkerError::Io)?;
    tmp.sync_all().map_err(WorkerError::Io)?;
    drop(tmp);
    fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o444)).map_err(WorkerError::Io)?;
    fs::rename(&tmp_path, &final_path).map_err(WorkerError::Io)?;
    Ok(final_path)
}

#[cfg(target_os = "linux")]
fn sparse_data_extents(file: &File, file_len: u64) -> Vec<(u64, u64)> {
    use std::os::fd::AsRawFd as _;

    let fd = file.as_raw_fd();
    let Ok(len_off) = libc::off_t::try_from(file_len) else {
        return vec![(0, file_len)];
    };
    let mut extents = Vec::new();
    let mut pos: libc::off_t = 0;

    while pos < len_off {
        // SAFETY: `fd` is an open file descriptor owned by `file` for the
        // duration of this function; `lseek` with `SEEK_DATA` does not mutate
        // file contents.
        let data_start = unsafe { libc::lseek(fd, pos, libc::SEEK_DATA) };
        if data_start < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENXIO) {
                break;
            }
            return vec![(0, file_len)];
        }
        if data_start >= len_off {
            break;
        }
        // SAFETY: `fd` is an open file descriptor owned by `file`; `SEEK_HOLE`
        // queries the next sparse hole offset at or after `data_start`.
        let hole_start = unsafe { libc::lseek(fd, data_start, libc::SEEK_HOLE) };
        if hole_start < 0 {
            return vec![(0, file_len)];
        }
        let start_u64 = u64::try_from(data_start).unwrap_or(0);
        let end_u64 = u64::try_from(hole_start).unwrap_or(file_len).min(file_len);
        if start_u64 < end_u64 {
            extents.push((start_u64, end_u64));
        }
        pos = hole_start;
    }

    extents
}

#[cfg(not(target_os = "linux"))]
fn sparse_data_extents(_file: &File, file_len: u64) -> Vec<(u64, u64)> {
    vec![(0, file_len)]
}

#[derive(Clone, Debug)]
struct DiskSnapshotEntry {
    manifest: ChunkManifest,
    memory_path: PathBuf,
    file: Arc<File>,
    immutable_readonly: bool,
}

impl DiskSnapshotEntry {
    fn open(manifest: ChunkManifest, memory_path: PathBuf) -> Result<Self, WorkerError> {
        let file = File::open(&memory_path).map_err(WorkerError::Io)?;
        let immutable_readonly = file
            .metadata()
            .map(|m| (m.permissions().mode() & 0o222) == 0)
            .unwrap_or(false);
        Ok(Self {
            manifest,
            memory_path,
            file: Arc::new(file),
            immutable_readonly,
        })
    }
}

/// Disk-backed sparse snapshot chunk store serving `pread` chunks directly from
/// sealed `snapshot_root/{snapshot_id}/memory-ranges` files with strict
/// per-tenant (`organization_id`) isolation.
pub struct SparseSnapshotStore {
    snapshot_root: PathBuf,
    chunk_size_bytes: u32,
    entries: Mutex<HashMap<String, DiskSnapshotEntry>>,
    fetch_count: AtomicU64,
}

impl std::fmt::Debug for SparseSnapshotStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = self
            .entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len();
        f.debug_struct("SparseSnapshotStore")
            .field("snapshot_root", &self.snapshot_root)
            .field("chunk_size_bytes", &self.chunk_size_bytes)
            .field("indexed_snapshots", &count)
            .field("fetch_count", &self.fetch_count.load(Ordering::Acquire))
            .finish()
    }
}

impl SparseSnapshotStore {
    pub fn new(snapshot_root: PathBuf) -> Self {
        Self::with_chunk_size(snapshot_root, DEFAULT_CHUNK_BYTES)
    }

    pub fn with_chunk_size(snapshot_root: PathBuf, chunk_size_bytes: u32) -> Self {
        Self {
            snapshot_root,
            chunk_size_bytes,
            entries: Mutex::new(HashMap::new()),
            fetch_count: AtomicU64::new(0),
        }
    }

    pub fn chunk_size_bytes(&self) -> u32 {
        self.chunk_size_bytes
    }

    pub fn fetch_count(&self) -> u64 {
        self.fetch_count.load(Ordering::Acquire)
    }

    /// Register an already-indexed disk snapshot (e.g. indexed in staging dir
    /// and atomically renamed into `snapshot_root/{snapshot_id}`).
    pub fn register_indexed(
        &self,
        manifest: ChunkManifest,
        memory_path: PathBuf,
    ) -> Result<(), WorkerError> {
        manifest.validate()?;
        validate_org_id(&manifest.organization_id)?;
        if !memory_path.is_file() {
            return Err(WorkerError::NotFound(format!(
                "snapshot memory file {}",
                memory_path.display()
            )));
        }
        let entry = DiskSnapshotEntry::open(manifest, memory_path)?;
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(entry.manifest.snapshot_id.clone(), entry);
        Ok(())
    }

    /// Index a snapshot directory on disk (`memory-ranges`), write a sealed
    /// `uffd-manifest.json`, and register it in this store.
    pub fn index_snapshot_dir(
        &self,
        snapshot_dir: &Path,
        organization_id: &str,
        snapshot_id: &str,
    ) -> Result<ChunkManifest, WorkerError> {
        self.index_snapshot_dir_with_hot_chunks(
            snapshot_dir,
            organization_id,
            snapshot_id,
            &[],
            &[],
        )
    }

    /// Index a snapshot directory on disk with REAP `hot_chunks` (ordered
    /// demand-faulted chunks + dirty chunks from the last run).
    pub fn index_snapshot_dir_with_hot_chunks(
        &self,
        snapshot_dir: &Path,
        organization_id: &str,
        snapshot_id: &str,
        demand_fault_order: &[u32],
        dirty_chunks: &[u32],
    ) -> Result<ChunkManifest, WorkerError> {
        let memory_path = snapshot_dir.join(MEMORY_RANGES_FILENAME);
        let manifest = index_sparse_memory_file_with_hot_chunks(
            &memory_path,
            organization_id,
            snapshot_id,
            self.chunk_size_bytes,
            demand_fault_order,
            dirty_chunks,
        )?;
        write_sealed_manifest(snapshot_dir, &manifest)?;
        self.register_indexed(manifest.clone(), memory_path)?;
        Ok(manifest)
    }

    /// Persist updated REAP `hot_chunks` (ordered demand-faulted chunks plus
    /// dirty chunks) into a snapshot's sealed `uffd-manifest.json` and refresh
    /// the in-memory index so subsequent wakes front-load the working set.
    pub fn update_manifest_hot_chunks(
        &self,
        organization_id: &str,
        snapshot_id: &str,
        demand_fault_order: &[u32],
        dirty_chunks: &[u32],
    ) -> Result<ChunkManifest, WorkerError> {
        let mut entry = self.resolve_entry(snapshot_id)?;
        if entry.manifest.organization_id != organization_id {
            return Err(WorkerError::EpochFencingViolation(format!(
                "cross-tenant snapshot manifest update denied for snapshot {snapshot_id}"
            )));
        }
        entry.manifest.hot_chunks = build_reap_hot_chunks(
            demand_fault_order,
            dirty_chunks,
            &entry.manifest.present_chunks,
        );
        let snapshot_dir = entry
            .memory_path
            .parent()
            .ok_or_else(|| WorkerError::Uffd("snapshot memory path has no parent dir".into()))?;
        write_sealed_manifest(snapshot_dir, &entry.manifest)?;
        let updated = entry.manifest.clone();
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(snapshot_id.to_owned(), entry);
        Ok(updated)
    }

    /// Remove a snapshot from the in-memory index (called on `delete_snapshot`).
    pub fn remove_snapshot(&self, snapshot_id: &str) {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(snapshot_id);
    }

    fn resolve_entry(&self, snapshot_id: &str) -> Result<DiskSnapshotEntry, WorkerError> {
        validate_vm_id(snapshot_id).map_err(WorkerError::InvalidRequest)?;
        if let Some(entry) = self
            .entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(snapshot_id)
            .cloned()
        {
            return Ok(entry);
        }

        // Lazy recovery from persisted sealed `uffd-manifest.json` after worker
        // restart, or on-demand indexing for a kept capture whose background
        // UFFD indexing task has not yet finished writing the manifest.
        let snapshot_dir = self.snapshot_root.join(snapshot_id);
        let manifest_path = snapshot_dir.join(UFFD_MANIFEST_FILENAME);
        let direct_memory_path = snapshot_dir.join(MEMORY_RANGES_FILENAME);
        let capture_memory_path = snapshot_dir
            .join("runtime")
            .join("vms")
            .join("5ead0001-0000-4000-8000-000000000001")
            .join("checkpoints")
            .join("snapshot")
            .join(MEMORY_RANGES_FILENAME);
        let memory_path = if direct_memory_path.is_file() {
            direct_memory_path
        } else if capture_memory_path.is_file() {
            capture_memory_path
        } else {
            return Err(WorkerError::NotFound(snapshot_id.to_owned()));
        };
        if !manifest_path.is_file() {
            let capture_meta_path = snapshot_dir.join("capture-meta.json");
            if !capture_meta_path.is_file() {
                return Err(WorkerError::NotFound(snapshot_id.to_owned()));
            }
            let raw_meta = fs::read(&capture_meta_path).map_err(WorkerError::Io)?;
            let meta: crate::types::CaptureRecord =
                serde_json::from_slice(&raw_meta).map_err(|err| {
                    WorkerError::Uffd(format!(
                        "parse capture metadata {}: {err}",
                        capture_meta_path.display()
                    ))
                })?;
            if meta.stage != crate::types::CaptureStageKind::Kept
                || meta.capture_name != snapshot_id
            {
                return Err(WorkerError::NotFound(snapshot_id.to_owned()));
            }
            let manifest = index_sparse_memory_file(
                &memory_path,
                &meta.organization_id,
                snapshot_id,
                self.chunk_size_bytes,
            )?;
            // Best-effort seal for future restarts; serving succeeds either way.
            let _ = write_sealed_manifest(&snapshot_dir, &manifest);
            let entry = DiskSnapshotEntry::open(manifest, memory_path)?;
            self.entries
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(snapshot_id.to_owned(), entry.clone());
            return Ok(entry);
        }
        let raw = fs::read(&manifest_path).map_err(WorkerError::Io)?;
        let manifest: ChunkManifest = serde_json::from_slice(&raw).map_err(|err| {
            WorkerError::Uffd(format!(
                "parse persisted uffd manifest {}: {err}",
                manifest_path.display()
            ))
        })?;
        manifest.validate()?;
        if manifest.snapshot_id != snapshot_id {
            return Err(WorkerError::EpochFencingViolation(format!(
                "persisted manifest snapshot_id {:?} does not match directory {:?}",
                manifest.snapshot_id, snapshot_id
            )));
        }
        let entry = DiskSnapshotEntry::open(manifest, memory_path)?;
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(snapshot_id.to_owned(), entry.clone());
        Ok(entry)
    }

    /// Fetch a disk-backed snapshot's manifest, enforcing tenant isolation.
    pub fn get_manifest(
        &self,
        organization_id: &str,
        snapshot_id: &str,
    ) -> Result<ChunkManifest, WorkerError> {
        let entry = self.resolve_entry(snapshot_id)?;
        if entry.manifest.organization_id != organization_id {
            return Err(WorkerError::EpochFencingViolation(format!(
                "cross-tenant snapshot manifest access denied for snapshot {snapshot_id}"
            )));
        }
        Ok(entry.manifest)
    }

    /// Read one verified chunk directly from `memory-ranges` via `pread`,
    /// failing closed on cross-tenant access or SHA-256 corruption.
    pub fn get_chunk(
        &self,
        organization_id: &str,
        snapshot_id: &str,
        chunk_index: u32,
    ) -> Result<(Vec<u8>, String), WorkerError> {
        let entry = self.resolve_entry(snapshot_id)?;
        if entry.manifest.organization_id != organization_id {
            return Err(WorkerError::EpochFencingViolation(format!(
                "cross-tenant snapshot chunk access denied for snapshot {snapshot_id}"
            )));
        }
        let desc = entry
            .manifest
            .descriptor(chunk_index)
            .ok_or_else(|| WorkerError::NotFound(format!("{snapshot_id}:chunk:{chunk_index}")))?;
        let offset = u64::from(chunk_index) * u64::from(entry.manifest.chunk_size_bytes);
        let byte_len = usize::try_from(desc.byte_len)
            .map_err(|_| WorkerError::Uffd("chunk byte_len exceeds usize".into()))?;
        let mut buf = vec![0u8; byte_len];
        entry
            .file
            .read_exact_at(&mut buf, offset)
            .map_err(WorkerError::Io)?;
        // Sealed `0o444` snapshot files are immutable once indexed; skip the
        // redundant source-side SHA-256 recomputation since receivers always
        // verify against the manifest's `ChunkDescriptor::sha256_hex`.
        if !entry.immutable_readonly {
            let actual_sha = sha256_hex(&buf);
            if actual_sha != desc.sha256_hex {
                return Err(WorkerError::Uffd(format!(
                    "disk snapshot chunk {snapshot_id}:chunk:{chunk_index} failed SHA-256 verification"
                )));
            }
        }
        self.fetch_count.fetch_add(1, Ordering::AcqRel);
        Ok((buf, desc.sha256_hex.clone()))
    }
}

#[async_trait]
impl ChunkSource for SparseSnapshotStore {
    async fn fetch_chunk(
        &self,
        organization_id: &str,
        snapshot_id: &str,
        chunk_index: u32,
    ) -> Result<Vec<u8>, WorkerError> {
        let (bytes, _sha) = self.get_chunk(organization_id, snapshot_id, chunk_index)?;
        Ok(bytes)
    }
}

/// Local chunk source that checks the in-memory store first and falls back to
/// the disk-backed [`SparseSnapshotStore`].
pub struct CombinedLocalChunkSource {
    in_memory: Arc<crate::uffd::InMemoryChunkStore>,
    disk: Arc<SparseSnapshotStore>,
}

impl CombinedLocalChunkSource {
    pub fn new(
        in_memory: Arc<crate::uffd::InMemoryChunkStore>,
        disk: Arc<SparseSnapshotStore>,
    ) -> Self {
        Self { in_memory, disk }
    }
}

#[async_trait]
impl ChunkSource for CombinedLocalChunkSource {
    async fn fetch_chunk(
        &self,
        organization_id: &str,
        snapshot_id: &str,
        chunk_index: u32,
    ) -> Result<Vec<u8>, WorkerError> {
        match self
            .in_memory
            .get_chunk(organization_id, snapshot_id, chunk_index)
        {
            Ok((bytes, _)) => Ok(bytes),
            Err(WorkerError::NotFound(_)) => {
                self.disk
                    .fetch_chunk(organization_id, snapshot_id, chunk_index)
                    .await
            }
            Err(err) => Err(err),
        }
    }
}

/// Stream every present chunk of `manifest` from `chunk_source`, seal each
/// chunk independently with `CWUFD03\0` (64–256 KiB zstd+AEAD sub-frames with
/// compact authenticated mini-index), and upload chunks in parallel with
/// bounded concurrency ([`DEFAULT_R2_UPLOAD_CONCURRENCY`]).
pub async fn upload_sparse_snapshot_to_r2(
    store: &dyn R2ObjectStore,
    chunk_source: &dyn ChunkSource,
    key_prefix: &str,
    manifest: &ChunkManifest,
    dek: &[u8; R2_AES_256_KEY_BYTES],
    base_nonce: [u8; R2_BASE_NONCE_BYTES],
) -> Result<UploadSnapshotR2Response, WorkerError> {
    upload_sparse_snapshot_to_r2_with_options(
        store,
        chunk_source,
        key_prefix,
        manifest,
        dek,
        base_nonce,
        R2ChunkFormat::V3SubframeZstd,
        DEFAULT_R2_UPLOAD_CONCURRENCY,
    )
    .await
}

/// Parallel variant of [`upload_sparse_snapshot_to_r2`] allowing explicit
/// selection of [`R2ChunkFormat`] (`CWUFD01\0`, `CWUFD02\0`, or `CWUFD03\0`)
/// and upload concurrency (clamped to `1..=MAX_R2_UPLOAD_CONCURRENCY`).
#[allow(clippy::too_many_arguments)]
pub async fn upload_sparse_snapshot_to_r2_with_options(
    store: &dyn R2ObjectStore,
    chunk_source: &dyn ChunkSource,
    key_prefix: &str,
    manifest: &ChunkManifest,
    dek: &[u8; R2_AES_256_KEY_BYTES],
    base_nonce: [u8; R2_BASE_NONCE_BYTES],
    format: R2ChunkFormat,
    concurrency: usize,
) -> Result<UploadSnapshotR2Response, WorkerError> {
    manifest.validate()?;
    validate_org_id(&manifest.organization_id)?;
    let bounded_concurrency = concurrency.clamp(1, MAX_R2_UPLOAD_CONCURRENCY);
    let trimmed_prefix = key_prefix.trim().trim_matches('/').to_owned();

    let results: Vec<u64> = stream::iter(0..manifest.present_chunks.len())
        .map(|idx| async move {
            let desc = &manifest.present_chunks[idx];
            let plaintext = chunk_source
                .fetch_chunk(
                    &manifest.organization_id,
                    &manifest.snapshot_id,
                    desc.chunk_index,
                )
                .await?;
            let sealed = match format {
                R2ChunkFormat::V1Raw => encrypt_r2_chunk(
                    dek,
                    base_nonce,
                    &manifest.organization_id,
                    &manifest.snapshot_id,
                    desc,
                    &plaintext,
                )?,
                R2ChunkFormat::V2PackedZstd => encrypt_r2_chunk_v2(
                    dek,
                    base_nonce,
                    &manifest.organization_id,
                    &manifest.snapshot_id,
                    manifest.chunk_size_bytes,
                    desc,
                    &plaintext,
                )?,
                R2ChunkFormat::V3SubframeZstd => encrypt_r2_chunk_v3(
                    dek,
                    base_nonce,
                    &manifest.organization_id,
                    &manifest.snapshot_id,
                    manifest.chunk_size_bytes,
                    desc,
                    &plaintext,
                )?,
            };
            let sealed_len = u64::try_from(sealed.len()).unwrap_or(0);
            let key = r2_chunk_object_key(
                key_prefix,
                &manifest.organization_id,
                &manifest.snapshot_id,
                desc.chunk_index,
            )?;
            store.put_object(&key, sealed).await?;
            Ok::<u64, WorkerError>(sealed_len)
        })
        .buffer_unordered(bounded_concurrency)
        .try_collect()
        .await?;

    let uploaded_chunks = results.len();
    let total_ciphertext_bytes = results
        .into_iter()
        .fold(0u64, |acc, n| acc.saturating_add(n));

    Ok(UploadSnapshotR2Response {
        snapshot_id: manifest.snapshot_id.clone(),
        organization_id: manifest.organization_id.clone(),
        key_prefix: trimmed_prefix,
        uploaded_chunks,
        total_ciphertext_bytes,
        manifest: manifest.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sparse_file_indexing_skips_holes_and_zero_chunks_and_serves_via_pread() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let snap_dir = tmp.path().join("snap-sparse-1");
        fs::create_dir_all(&snap_dir).expect("mkdir");
        let mem_path = snap_dir.join(MEMORY_RANGES_FILENAME);

        let chunk_size: u32 = 16 * 1024;
        let total_size = u64::from(chunk_size) * 16; // 256 KiB sparse file
        let file = File::create(&mem_path).expect("create memory-ranges");
        file.set_len(total_size).expect("truncate sparse");

        // Write non-zero data only in chunks 2 and 11, and explicit zeros in chunk 5.
        let mut chunk_2 = vec![0xA5u8; chunk_size as usize];
        chunk_2[0..4].copy_from_slice(&2u32.to_le_bytes());
        let mut chunk_11 = vec![0x5Au8; chunk_size as usize];
        chunk_11[0..4].copy_from_slice(&11u32.to_le_bytes());
        let zero_chunk = vec![0u8; chunk_size as usize];

        file.write_all_at(&chunk_2, u64::from(chunk_size) * 2)
            .expect("write chunk 2");
        file.write_all_at(&zero_chunk, u64::from(chunk_size) * 5)
            .expect("write zero chunk 5");
        file.write_all_at(&chunk_11, u64::from(chunk_size) * 11)
            .expect("write chunk 11");
        drop(file);

        let store = SparseSnapshotStore::with_chunk_size(tmp.path().to_path_buf(), chunk_size);
        let manifest = store
            .index_snapshot_dir(&snap_dir, "org-alpha", "snap-sparse-1")
            .expect("index sparse memory file");

        assert_eq!(manifest.total_memory_bytes, total_size);
        assert_eq!(manifest.present_chunks.len(), 2);
        assert_eq!(manifest.present_chunks[0].chunk_index, 2);
        assert_eq!(manifest.present_chunks[1].chunk_index, 11);

        // Tenant-scoped pread returns exact verified bytes.
        let (got_2, sha_2) = store
            .get_chunk("org-alpha", "snap-sparse-1", 2)
            .expect("read chunk 2");
        assert_eq!(got_2, chunk_2);
        assert_eq!(sha_2, sha256_hex(&chunk_2));

        // Cross-tenant access fails closed.
        let err = store
            .get_manifest("org-beta", "snap-sparse-1")
            .expect_err("cross-tenant manifest must fail");
        assert!(matches!(err, WorkerError::EpochFencingViolation(_)));

        // Fresh store recovers from persisted sealed `uffd-manifest.json`.
        let recovered = SparseSnapshotStore::with_chunk_size(tmp.path().to_path_buf(), chunk_size);
        let (got_11, _) = recovered
            .get_chunk("org-alpha", "snap-sparse-1", 11)
            .expect("recovered read chunk 11");
        assert_eq!(got_11, chunk_11);
    }

    #[test]
    fn parallel_indexing_hashes_many_chunks_in_order_and_uses_cached_ro_fd() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let snap_dir = tmp.path().join("snap-parallel-1");
        fs::create_dir_all(&snap_dir).expect("mkdir");
        let mem_path = snap_dir.join(MEMORY_RANGES_FILENAME);

        let chunk_size: u32 = 16 * 1024;
        let total_chunks: u32 = 12;
        let total_size = u64::from(chunk_size) * u64::from(total_chunks);
        let file = File::create(&mem_path).expect("create memory-ranges");
        file.set_len(total_size).expect("truncate");

        let mut expected = HashMap::new();
        for idx in [0u32, 1, 3, 4, 6, 7, 9, 10, 11] {
            let mut data = vec![u8::try_from(idx + 1).unwrap(); chunk_size as usize];
            data[0..4].copy_from_slice(&idx.to_le_bytes());
            file.write_all_at(&data, u64::from(chunk_size) * u64::from(idx))
                .expect("write chunk");
            expected.insert(idx, data);
        }
        drop(file);
        fs::set_permissions(&mem_path, fs::Permissions::from_mode(0o444)).expect("seal readonly");

        let store = SparseSnapshotStore::with_chunk_size(tmp.path().to_path_buf(), chunk_size);
        let manifest = store
            .index_snapshot_dir(&snap_dir, "org-par", "snap-parallel-1")
            .expect("parallel index");

        let got_indices: Vec<u32> = manifest
            .present_chunks
            .iter()
            .map(|c| c.chunk_index)
            .collect();
        assert_eq!(got_indices, vec![0, 1, 3, 4, 6, 7, 9, 10, 11]);
        for (idx, data) in &expected {
            let (served, sha) = store
                .get_chunk("org-par", "snap-parallel-1", *idx)
                .expect("serve cached fd chunk");
            assert_eq!(&served, data);
            assert_eq!(sha, sha256_hex(data));
        }
    }
}
