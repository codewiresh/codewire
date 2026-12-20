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

use crate::error::WorkerError;
use crate::types::validate_vm_id;
use crate::uffd::{
    ChunkDescriptor, ChunkManifest, ChunkSource, DEFAULT_CHUNK_BYTES, HOST_PAGE_SIZE,
    MAX_CHUNK_BYTES, MIN_CHUNK_BYTES, sha256_hex,
};
use crate::uffd_r2::{
    R2_AES_256_KEY_BYTES, R2_BASE_NONCE_BYTES, R2ObjectStore, UploadSnapshotR2Response,
    encrypt_r2_chunk, r2_chunk_object_key, validate_org_id,
};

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
    let mut present_chunks = Vec::new();
    let mut buf = vec![0u8; chunk_size_bytes as usize];
    let mut last_scanned_chunk: Option<u32> = None;

    for (start, end) in extents {
        if start >= end || start >= total_memory_bytes {
            continue;
        }
        let clamped_end = end.min(total_memory_bytes);
        let first_chunk = u32::try_from(start / chunk_size_u64)
            .map_err(|_| WorkerError::Uffd("chunk index overflow".into()))?;
        let last_chunk = u32::try_from((clamped_end - 1) / chunk_size_u64)
            .map_err(|_| WorkerError::Uffd("chunk index overflow".into()))?
            .min(total_chunks - 1);

        let begin = match last_scanned_chunk {
            Some(prev) => first_chunk.max(prev.saturating_add(1)),
            None => first_chunk,
        };
        if begin > last_chunk {
            continue;
        }

        for chunk_index in begin..=last_chunk {
            let offset = u64::from(chunk_index) * chunk_size_u64;
            let remaining = total_memory_bytes.saturating_sub(offset);
            let byte_len_u64 = remaining.min(chunk_size_u64);
            let byte_len = usize::try_from(byte_len_u64)
                .map_err(|_| WorkerError::Uffd("chunk byte_len exceeds usize".into()))?;
            let slice = &mut buf[..byte_len];
            file.read_exact_at(slice, offset).map_err(WorkerError::Io)?;
            if slice.iter().all(|&b| b == 0) {
                continue;
            }
            let byte_len_u32 = u32::try_from(byte_len)
                .map_err(|_| WorkerError::Uffd("chunk byte_len exceeds u32".into()))?;
            present_chunks.push(ChunkDescriptor {
                chunk_index,
                byte_len: byte_len_u32,
                sha256_hex: sha256_hex(slice),
            });
        }
        last_scanned_chunk = Some(last_chunk);
    }

    let manifest = ChunkManifest {
        snapshot_id: snapshot_id.to_owned(),
        organization_id: organization_id.to_owned(),
        total_memory_bytes,
        chunk_size_bytes,
        present_chunks,
    };
    manifest.validate()?;
    Ok(manifest)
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
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
                manifest.snapshot_id.clone(),
                DiskSnapshotEntry {
                    manifest,
                    memory_path,
                },
            );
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
        let memory_path = snapshot_dir.join(MEMORY_RANGES_FILENAME);
        let manifest = index_sparse_memory_file(
            &memory_path,
            organization_id,
            snapshot_id,
            self.chunk_size_bytes,
        )?;
        write_sealed_manifest(snapshot_dir, &manifest)?;
        self.register_indexed(manifest.clone(), memory_path)?;
        Ok(manifest)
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
        // restart.
        let snapshot_dir = self.snapshot_root.join(snapshot_id);
        let manifest_path = snapshot_dir.join(UFFD_MANIFEST_FILENAME);
        let memory_path = snapshot_dir.join(MEMORY_RANGES_FILENAME);
        if !manifest_path.is_file() || !memory_path.is_file() {
            return Err(WorkerError::NotFound(snapshot_id.to_owned()));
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
        let entry = DiskSnapshotEntry {
            manifest,
            memory_path,
        };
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
        let file = File::open(&entry.memory_path).map_err(WorkerError::Io)?;
        file.read_exact_at(&mut buf, offset)
            .map_err(WorkerError::Io)?;
        let actual_sha = sha256_hex(&buf);
        if actual_sha != desc.sha256_hex {
            return Err(WorkerError::Uffd(format!(
                "disk snapshot chunk {snapshot_id}:chunk:{chunk_index} failed SHA-256 verification"
            )));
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
/// chunk independently with AES-256-GCM bound to `(organization_id,
/// snapshot_id, chunk_index, byte_len, sha256_hex)`, and upload it to `store`.
pub async fn upload_sparse_snapshot_to_r2(
    store: &dyn R2ObjectStore,
    chunk_source: &dyn ChunkSource,
    key_prefix: &str,
    manifest: &ChunkManifest,
    dek: &[u8; R2_AES_256_KEY_BYTES],
    base_nonce: [u8; R2_BASE_NONCE_BYTES],
) -> Result<UploadSnapshotR2Response, WorkerError> {
    manifest.validate()?;
    validate_org_id(&manifest.organization_id)?;
    let mut uploaded_chunks = 0usize;
    let mut total_ciphertext_bytes = 0u64;

    for desc in &manifest.present_chunks {
        let plaintext = chunk_source
            .fetch_chunk(
                &manifest.organization_id,
                &manifest.snapshot_id,
                desc.chunk_index,
            )
            .await?;
        let sealed = encrypt_r2_chunk(
            dek,
            base_nonce,
            &manifest.organization_id,
            &manifest.snapshot_id,
            desc,
            &plaintext,
        )?;
        total_ciphertext_bytes =
            total_ciphertext_bytes.saturating_add(u64::try_from(sealed.len()).unwrap_or(0));
        let key = r2_chunk_object_key(
            key_prefix,
            &manifest.organization_id,
            &manifest.snapshot_id,
            desc.chunk_index,
        )?;
        store.put_object(&key, sealed).await?;
        uploaded_chunks += 1;
    }

    Ok(UploadSnapshotR2Response {
        snapshot_id: manifest.snapshot_id.clone(),
        organization_id: manifest.organization_id.clone(),
        key_prefix: key_prefix.trim().trim_matches('/').to_owned(),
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
}
