//! Chunked content-addressed parent-delta disk snapshot format (`CWDS02\0\0`)
//! with XFS `FS_IOC_FIEMAP` extent comparison and parallel compression/AEAD
//! (#9047).
//!
//! Wire format (`CWDS02\0\0`):
//! - Fixed 48-byte header:
//!   - `[0..8]`:   magic `b"CWDS02\0\0"`
//!   - `[8..16]`:  `logical_size_bytes: u64` (LE, capped at `MAX_LOGICAL_DISK_BYTES`)
//!   - `[16..20]`: `chunk_size_bytes: u32` (LE, `MIN_DISK_CHUNK_BYTES..=MAX_DISK_CHUNK_BYTES`)
//!   - `[20..28]`: `base_nonce: [u8; 8]`
//!   - `[28..32]`: `flags: u32` (LE; bit 0 = `CWDS02_FLAG_HAS_PARENT`, others must be 0)
//!   - `[32..36]`: `parent_capture_len: u32` (LE; `0` unless `HAS_PARENT`)
//!   - `[36..48]`: reserved `[0u8; 12]` (must be zero)
//! - Variable header suffix: `parent_capture_name` UTF-8 bytes (`parent_capture_len`).
//! - Sequence of framed records, each prefixed by a 49-byte record header:
//!   - `[0..8]`:   `disk_offset: u64` (LE)
//!   - `[8..12]`:  `plaintext_len: u32` (LE)
//!   - `[12..16]`: `compressed_len: u32` (LE)
//!   - `[16]`:     `record_flags: u8` (`DATA=0x00`, `EOF=0x01`, `PARENT_REF=0x02`, `ZERO=0x03`)
//!   - `[17..49]`: `content_digest: [u8; 32]` (keyed SHA-256 content digest, or zeros for
//!     unhashed FIEMAP parent refs / EOF / ZERO)
//!   - followed by `compressed_len + 16` bytes of AES-256-GCM ciphertext+tag.
//!
//! Security invariants:
//! - Every record (including `PARENT_REF`, `ZERO`, and `EOF`) is authenticated
//!   with AES-256-GCM using `base_nonce (8B) || record_index.to_be_bytes() (4B)`
//!   and canonical AAD binding `(domain, org_id, capture_name, parent_capture_name,
//!   logical_size_bytes, record_index, disk_offset, plaintext_len, compressed_len,
//!   record_flags, content_digest)`.
//! - Content digests are keyed by `(organization_id, dek)` so cross-tenant
//!   deduplication side-channels are impossible.
//! - Sparse holes and all-zero 4 KiB blocks are omitted on upload and preserved
//!   as sparse extents on hydration.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Read, Write};
use std::os::unix::fs::{FileExt as _, MetadataExt as _, PermissionsExt as _};
use std::path::Path;

#[cfg(target_os = "linux")]
use std::os::unix::fs::OpenOptionsExt as _;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use rand::RngCore as _;
use sha2::{Digest as _, Sha256};

use crate::disk_io::{HolePunchCoalescer, punch_hole_or_zero};
use crate::disk_snapshot_r2::{
    HashingReader, HashingWriter, HydratedDiskStats, MAX_DISK_CHUNK_BYTES, MAX_LOGICAL_DISK_BYTES,
    MIN_DISK_CHUNK_BYTES, derive_record_nonce, is_all_zero,
};
use crate::error::WorkerError;
use crate::migration_disk_diff::{
    DiskDiffKind, FIEMAP_EXTENT_UNWRITTEN, FileExtent, diff_file_extents, read_file_extents,
};
use crate::types::validate_vm_id;
use crate::uffd_r2::{
    R2_AEAD_TAG_BYTES, R2_AES_256_KEY_BYTES, R2_BASE_NONCE_BYTES, validate_org_id,
};
use crate::uffd_zstd::{compress_zstd_level1, decompress_zstd_bounded};

/// Fixed 8-byte binary header magic for `CWDS02` incremental disk snapshots.
pub const DISK_SNAPSHOT_MAGIC_V2: [u8; 8] = *b"CWDS02\0\0";
/// Fixed `CWDS02` file header size in bytes (excluding optional parent name).
pub const CWDS02_HEADER_BYTES: usize = 48;
/// Fixed per-record frame header size in bytes (`17B` metadata + `32B` digest).
pub const CWDS02_RECORD_HEADER_BYTES: usize = 49;
/// Header flag bit indicating `parent_capture_name` is present.
pub const CWDS02_FLAG_HAS_PARENT: u32 = 0x0000_0001;

const CWDS02_RECORD_DATA: u8 = 0x00;
const CWDS02_RECORD_EOF: u8 = 0x01;
const CWDS02_RECORD_PARENT_REF: u8 = 0x02;
const CWDS02_RECORD_ZERO: u8 = 0x03;

const CWDS02_AAD_DOMAIN: &[u8] = b"cwdisksnap-v2\0";
const CWDS02_DIGEST_DOMAIN: &[u8] = b"cwds02-chunk-digest-v1\0";
const SPARSE_ZERO_BLOCK_BYTES: usize = 4096;
const MAX_PARENT_CAPTURE_NAME_BYTES: usize = 128;
const MAX_PARALLEL_WORKERS: usize = 8;

/// Optional parent metadata supplied when sealing a `CWDS02` parent-delta disk snapshot.
pub struct Cwds02ParentInput<'a> {
    pub parent_capture_name: &'a str,
    /// Local kept parent capture's `state.raw` on the same filesystem for O(1)
    /// XFS `FS_IOC_FIEMAP` physical extent comparison.
    pub parent_disk_path: Option<&'a Path>,
    /// Optional content-addressed chunk digest index
    /// (`(disk_offset, plaintext_len) -> keyed_digest`) used to deduplicate
    /// unchanged chunks when FIEMAP is unavailable or extents were rewritten
    /// with identical content, and to stamp verified digests only on matching
    /// `(disk_offset, plaintext_len)` `PARENT_REF` records.
    pub parent_chunk_digests: Option<&'a HashMap<(u64, u32), [u8; 32]>>,
}

/// Optional parent disk source supplied when hydrating a `CWDS02` parent-delta snapshot.
pub struct Cwds02ParentHydrateSource<'a> {
    pub parent_disk_path: &'a Path,
    /// Optional key used to verify non-zero `content_digest` values on
    /// `PARENT_REF` records when parent and child share a digest key.
    pub digest_verify_key: Option<&'a [u8; R2_AES_256_KEY_BYTES]>,
}

/// Summary produced when sealing a sparse disk image into `CWDS02\0\0`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cwds02SealedStats {
    pub logical_size_bytes: u64,
    pub ciphertext_bytes: u64,
    pub sha256_hex: String,
    pub data_chunk_count: u32,
    /// Total plaintext bytes written across non-hole, non-parent-ref `DATA`
    /// records (excludes sparse holes, all-zero 4 KiB blocks, and unchanged
    /// `PARENT_REF` extents).
    pub data_bytes_written: u64,
    pub parent_ref_chunk_count: u32,
    pub delta_bytes_skipped: u64,
    pub used_fiemap_delta: bool,
    pub chunk_digests: Vec<((u64, u32), [u8; 32])>,
}

/// Compute a tenant-isolated keyed content digest for one plaintext chunk.
pub fn compute_keyed_chunk_digest(
    organization_id: &str,
    key: &[u8; R2_AES_256_KEY_BYTES],
    plaintext: &[u8],
) -> [u8; 32] {
    let org_bytes = organization_id.as_bytes();
    let org_len = u32::try_from(org_bytes.len()).unwrap_or(u32::MAX);
    let plain_len = u64::try_from(plaintext.len()).unwrap_or(u64::MAX);
    let mut hasher = Sha256::new();
    hasher.update(CWDS02_DIGEST_DOMAIN);
    hasher.update(org_len.to_le_bytes());
    hasher.update(org_bytes);
    hasher.update(key);
    hasher.update(plain_len.to_le_bytes());
    hasher.update(plaintext);
    hasher.finalize().into()
}

#[allow(clippy::too_many_arguments)]
fn encode_cwds02_record_aad(
    organization_id: &str,
    capture_name: &str,
    parent_capture_name: &str,
    logical_size_bytes: u64,
    record_index: u32,
    disk_offset: u64,
    plaintext_len: u32,
    compressed_len: u32,
    record_flags: u8,
    content_digest: &[u8; 32],
) -> Result<Vec<u8>, WorkerError> {
    let org_bytes = organization_id.as_bytes();
    let cap_bytes = capture_name.as_bytes();
    let parent_bytes = parent_capture_name.as_bytes();
    let org_len = u32::try_from(org_bytes.len())
        .map_err(|_| WorkerError::InvalidRequest("organization_id too long".into()))?;
    let cap_len = u32::try_from(cap_bytes.len())
        .map_err(|_| WorkerError::InvalidRequest("capture_name too long".into()))?;
    let parent_len = u32::try_from(parent_bytes.len())
        .map_err(|_| WorkerError::InvalidRequest("parent_capture_name too long".into()))?;

    let mut out = Vec::with_capacity(
        CWDS02_AAD_DOMAIN.len()
            + 12
            + org_bytes.len()
            + cap_bytes.len()
            + parent_bytes.len()
            + 29
            + 32,
    );
    out.extend_from_slice(CWDS02_AAD_DOMAIN);
    out.extend_from_slice(&org_len.to_le_bytes());
    out.extend_from_slice(org_bytes);
    out.extend_from_slice(&cap_len.to_le_bytes());
    out.extend_from_slice(cap_bytes);
    out.extend_from_slice(&parent_len.to_le_bytes());
    out.extend_from_slice(parent_bytes);
    out.extend_from_slice(&logical_size_bytes.to_le_bytes());
    out.extend_from_slice(&record_index.to_le_bytes());
    out.extend_from_slice(&disk_offset.to_le_bytes());
    out.extend_from_slice(&plaintext_len.to_le_bytes());
    out.extend_from_slice(&compressed_len.to_le_bytes());
    out.push(record_flags);
    out.extend_from_slice(content_digest);
    Ok(out)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PlannedChunk {
    ParentRef {
        disk_offset: u64,
        plaintext_len: u32,
        content_digest: [u8; 32],
    },
    DataWindow {
        disk_offset: u64,
        len: u32,
    },
}

enum PreparedRecord {
    Data {
        disk_offset: u64,
        plaintext_len: u32,
        content_digest: [u8; 32],
        compressed: Vec<u8>,
    },
    ParentRef {
        disk_offset: u64,
        plaintext_len: u32,
        content_digest: [u8; 32],
    },
}

struct SealedFrame {
    header: [u8; CWDS02_RECORD_HEADER_BYTES],
    ciphertext: Vec<u8>,
    is_parent_ref: bool,
    plaintext_len: u32,
    disk_offset: u64,
    content_digest: [u8; 32],
}

fn open_regular_readonly(path: &Path) -> Result<File, WorkerError> {
    let meta = fs::symlink_metadata(path).map_err(WorkerError::Io)?;
    if !meta.file_type().is_file() {
        return Err(WorkerError::InvalidRequest(format!(
            "refusing non-regular disk file {}",
            path.display()
        )));
    }
    #[cfg(target_os = "linux")]
    {
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .map_err(WorkerError::Io)
    }
    #[cfg(not(target_os = "linux"))]
    {
        File::open(path).map_err(WorkerError::Io)
    }
}

fn push_chunked_range(
    out: &mut Vec<PlannedChunk>,
    start: u64,
    end: u64,
    chunk_size_bytes: u32,
    is_parent_ref: bool,
    parent_digests: Option<&HashMap<(u64, u32), [u8; 32]>>,
) {
    let step = u64::from(chunk_size_bytes);
    let mut pos = start;
    while pos < end {
        let len_u64 = (end - pos).min(step);
        let len = u32::try_from(len_u64).unwrap_or(chunk_size_bytes);
        if is_parent_ref {
            let content_digest = parent_digests
                .and_then(|map| map.get(&(pos, len)).copied())
                .unwrap_or([0u8; 32]);
            out.push(PlannedChunk::ParentRef {
                disk_offset: pos,
                plaintext_len: len,
                content_digest,
            });
        } else {
            out.push(PlannedChunk::DataWindow {
                disk_offset: pos,
                len,
            });
        }
        pos = pos.saturating_add(len_u64);
    }
}

/// Build a chunk plan from two sorted FIEMAP extent lists (`parent` and `src`).
///
/// Unchanged allocated extents become `PlannedChunk::ParentRef` (zero NVMe
/// reads required). Unchanged holes and newly zeroed ranges are omitted.
/// Diverged/new extents become `PlannedChunk::DataWindow`.
pub(crate) fn plan_chunks_from_fiemap(
    parent_extents: &[FileExtent],
    src_extents: &[FileExtent],
    logical_size_bytes: u64,
    chunk_size_bytes: u32,
    parent_digests: Option<&HashMap<(u64, u32), [u8; 32]>>,
) -> Vec<PlannedChunk> {
    if logical_size_bytes == 0 {
        return Vec::new();
    }
    let diffs = diff_file_extents(parent_extents, src_extents, logical_size_bytes);
    let mut plan = Vec::new();
    let mut diff_idx = 0usize;

    for ext in src_extents {
        if ext.length == 0 || ext.logical >= logical_size_bytes {
            continue;
        }
        if (ext.flags & FIEMAP_EXTENT_UNWRITTEN) != 0 {
            continue;
        }
        let ext_start = ext.logical;
        let ext_end = ext.end().min(logical_size_bytes);
        let mut cursor = ext_start;

        while diff_idx < diffs.len() && diffs[diff_idx].end <= ext_start {
            diff_idx += 1;
        }

        let mut scan = diff_idx;
        while cursor < ext_end {
            if scan >= diffs.len() || diffs[scan].start >= ext_end {
                push_chunked_range(
                    &mut plan,
                    cursor,
                    ext_end,
                    chunk_size_bytes,
                    true,
                    parent_digests,
                );
                break;
            }
            let d = diffs[scan];
            if d.start > cursor {
                let unchanged_end = d.start.min(ext_end);
                push_chunked_range(
                    &mut plan,
                    cursor,
                    unchanged_end,
                    chunk_size_bytes,
                    true,
                    parent_digests,
                );
                cursor = unchanged_end;
            }
            let overlap_end = d.end.min(ext_end);
            if overlap_end > cursor {
                if d.kind == DiskDiffKind::Dirty {
                    push_chunked_range(
                        &mut plan,
                        cursor,
                        overlap_end,
                        chunk_size_bytes,
                        false,
                        parent_digests,
                    );
                }
                cursor = overlap_end;
            }
            if d.end <= overlap_end {
                scan += 1;
            }
        }
    }

    plan
}

fn plan_chunks_full_scan(
    src_file: &File,
    logical_size_bytes: u64,
    chunk_size_bytes: u32,
) -> Result<Vec<PlannedChunk>, WorkerError> {
    let mut plan = Vec::new();
    #[cfg(target_os = "linux")]
    {
        let mut offset = 0u64;
        while offset < logical_size_bytes {
            let Some(start) =
                crate::disk_snapshot_r2::seek_sparse(src_file, offset, libc::SEEK_DATA)
                    .map_err(WorkerError::Io)?
            else {
                break;
            };
            let end = crate::disk_snapshot_r2::seek_sparse(src_file, start, libc::SEEK_HOLE)
                .map_err(WorkerError::Io)?
                .unwrap_or(logical_size_bytes)
                .min(logical_size_bytes);
            push_chunked_range(&mut plan, start, end, chunk_size_bytes, false, None);
            offset = end;
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = src_file;
        push_chunked_range(
            &mut plan,
            0,
            logical_size_bytes,
            chunk_size_bytes,
            false,
            None,
        );
    }
    Ok(plan)
}

fn plan_cwds02_chunks(
    src_file: &File,
    logical_size_bytes: u64,
    chunk_size_bytes: u32,
    parent: Option<&Cwds02ParentInput<'_>>,
) -> Result<(Vec<PlannedChunk>, bool), WorkerError> {
    if let Some(parent_in) = parent
        && let Some(parent_path) = parent_in.parent_disk_path
        && let Ok(src_meta) = src_file.metadata()
        && let Ok(parent_file) = open_regular_readonly(parent_path)
        && let Ok(parent_meta) = parent_file.metadata()
        && src_meta.dev() == parent_meta.dev()
    {
        let parent_len = parent_meta.len().min(logical_size_bytes);
        if let (Ok(parent_extents), Ok(src_extents)) = (
            read_file_extents(&parent_file, parent_len),
            read_file_extents(src_file, logical_size_bytes),
        ) {
            let plan = plan_chunks_from_fiemap(
                &parent_extents,
                &src_extents,
                logical_size_bytes,
                chunk_size_bytes,
                parent_in.parent_chunk_digests,
            );
            return Ok((plan, true));
        }
    }
    let plan = plan_chunks_full_scan(src_file, logical_size_bytes, chunk_size_bytes)?;
    Ok((plan, false))
}

fn prepare_planned_chunk(
    src_file: &File,
    organization_id: &str,
    dek: &[u8; R2_AES_256_KEY_BYTES],
    parent_digests: Option<&HashMap<(u64, u32), [u8; 32]>>,
    chunk: &PlannedChunk,
) -> Result<Vec<PreparedRecord>, WorkerError> {
    match chunk {
        PlannedChunk::ParentRef {
            disk_offset,
            plaintext_len,
            content_digest,
        } => Ok(vec![PreparedRecord::ParentRef {
            disk_offset: *disk_offset,
            plaintext_len: *plaintext_len,
            content_digest: *content_digest,
        }]),
        PlannedChunk::DataWindow { disk_offset, len } => {
            let want = usize::try_from(*len)
                .map_err(|_| WorkerError::Vmm("chunk length overflow".into()))?;
            let mut buf = vec![0u8; want];
            src_file
                .read_exact_at(&mut buf, *disk_offset)
                .map_err(WorkerError::Io)?;

            let mut out = Vec::new();
            let mut cursor = 0usize;
            while cursor < want {
                let mut run_start = None;
                while cursor < want {
                    let block_end = (cursor + SPARSE_ZERO_BLOCK_BYTES).min(want);
                    if !is_all_zero(&buf[cursor..block_end]) {
                        run_start = Some(cursor);
                        cursor = block_end;
                        break;
                    }
                    cursor = block_end;
                }
                let Some(start_idx) = run_start else {
                    break;
                };
                let mut run_end = cursor;
                while cursor < want {
                    let block_end = (cursor + SPARSE_ZERO_BLOCK_BYTES).min(want);
                    if is_all_zero(&buf[cursor..block_end]) {
                        break;
                    }
                    run_end = block_end;
                    cursor = block_end;
                }
                let run_pos = disk_offset.saturating_add(u64::try_from(start_idx).unwrap_or(0));
                let run_bytes = &buf[start_idx..run_end];
                let plaintext_len = u32::try_from(run_bytes.len())
                    .map_err(|_| WorkerError::Vmm("disk chunk plaintext length overflow".into()))?;
                let digest = compute_keyed_chunk_digest(organization_id, dek, run_bytes);
                if parent_digests
                    .is_some_and(|map| map.get(&(run_pos, plaintext_len)) == Some(&digest))
                {
                    out.push(PreparedRecord::ParentRef {
                        disk_offset: run_pos,
                        plaintext_len,
                        content_digest: digest,
                    });
                } else {
                    let compressed = compress_zstd_level1(run_bytes);
                    out.push(PreparedRecord::Data {
                        disk_offset: run_pos,
                        plaintext_len,
                        content_digest: digest,
                        compressed,
                    });
                }
            }
            Ok(out)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn seal_prepared_record(
    cipher: &Aes256Gcm,
    organization_id: &str,
    capture_name: &str,
    parent_capture_name: &str,
    logical_size_bytes: u64,
    base_nonce: [u8; R2_BASE_NONCE_BYTES],
    record_index: u32,
    record: &PreparedRecord,
) -> Result<SealedFrame, WorkerError> {
    let (disk_offset, plaintext_len, compressed_len, record_flags, content_digest, msg): (
        u64,
        u32,
        u32,
        u8,
        [u8; 32],
        &[u8],
    ) = match record {
        PreparedRecord::Data {
            disk_offset,
            plaintext_len,
            content_digest,
            compressed,
        } => {
            let comp_len = u32::try_from(compressed.len())
                .map_err(|_| WorkerError::Vmm("disk chunk compressed length overflow".into()))?;
            (
                *disk_offset,
                *plaintext_len,
                comp_len,
                CWDS02_RECORD_DATA,
                *content_digest,
                compressed.as_slice(),
            )
        }
        PreparedRecord::ParentRef {
            disk_offset,
            plaintext_len,
            content_digest,
        } => (
            *disk_offset,
            *plaintext_len,
            0,
            CWDS02_RECORD_PARENT_REF,
            *content_digest,
            b"",
        ),
    };

    let aad = encode_cwds02_record_aad(
        organization_id,
        capture_name,
        parent_capture_name,
        logical_size_bytes,
        record_index,
        disk_offset,
        plaintext_len,
        compressed_len,
        record_flags,
        &content_digest,
    )?;
    let nonce = derive_record_nonce(base_nonce, record_index);
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce), Payload { msg, aad: &aad })
        .map_err(|_| WorkerError::Vmm("CWDS02 AEAD encryption failed".into()))?;

    let mut header = [0u8; CWDS02_RECORD_HEADER_BYTES];
    header[0..8].copy_from_slice(&disk_offset.to_le_bytes());
    header[8..12].copy_from_slice(&plaintext_len.to_le_bytes());
    header[12..16].copy_from_slice(&compressed_len.to_le_bytes());
    header[16] = record_flags;
    header[17..49].copy_from_slice(&content_digest);

    Ok(SealedFrame {
        header,
        ciphertext,
        is_parent_ref: record_flags == CWDS02_RECORD_PARENT_REF,
        plaintext_len,
        disk_offset,
        content_digest,
    })
}

struct SealBatchContext<'a> {
    src_file: &'a File,
    organization_id: &'a str,
    capture_name: &'a str,
    parent_capture_name: &'a str,
    logical_size_bytes: u64,
    dek: &'a [u8; R2_AES_256_KEY_BYTES],
    base_nonce: [u8; R2_BASE_NONCE_BYTES],
    parent_digests: Option<&'a HashMap<(u64, u32), [u8; 32]>>,
}

fn parallel_seal_batch(
    ctx: &SealBatchContext<'_>,
    batch: &[PlannedChunk],
    start_record_index: u32,
    worker_count: usize,
) -> Result<Vec<SealedFrame>, WorkerError> {
    if batch.is_empty() {
        return Ok(Vec::new());
    }

    // Phase 1: parallel read + 4 KiB sparse scan + keyed digest + zstd compression.
    let prepared_per_chunk: Vec<Vec<PreparedRecord>> = if worker_count <= 1 || batch.len() == 1 {
        let mut out = Vec::with_capacity(batch.len());
        for item in batch {
            out.push(prepare_planned_chunk(
                ctx.src_file,
                ctx.organization_id,
                ctx.dek,
                ctx.parent_digests,
                item,
            )?);
        }
        out
    } else {
        let threads = worker_count.min(batch.len());
        let chunk_len = batch.len().div_ceil(threads);
        std::thread::scope(|scope| -> Result<Vec<Vec<PreparedRecord>>, WorkerError> {
            let mut handles = Vec::with_capacity(threads);
            for slice in batch.chunks(chunk_len) {
                handles.push(scope.spawn(move || {
                    let mut local = Vec::with_capacity(slice.len());
                    for item in slice {
                        local.push(prepare_planned_chunk(
                            ctx.src_file,
                            ctx.organization_id,
                            ctx.dek,
                            ctx.parent_digests,
                            item,
                        )?);
                    }
                    Ok::<_, WorkerError>(local)
                }));
            }
            let mut merged = Vec::with_capacity(batch.len());
            for handle in handles {
                let part = handle
                    .join()
                    .map_err(|_| WorkerError::Vmm("CWDS02 prepare worker panicked".into()))??;
                merged.extend(part);
            }
            Ok(merged)
        })?
    };

    // Flatten with deterministic sequential record indices.
    let total_records: usize = prepared_per_chunk.iter().map(Vec::len).sum();
    let mut indexed: Vec<(u32, PreparedRecord)> = Vec::with_capacity(total_records);
    let mut next_idx = start_record_index;
    for chunk_recs in prepared_per_chunk {
        for rec in chunk_recs {
            indexed.push((next_idx, rec));
            next_idx = next_idx
                .checked_add(1)
                .ok_or_else(|| WorkerError::Vmm("CWDS02 record count overflow".into()))?;
        }
    }

    if indexed.is_empty() {
        return Ok(Vec::new());
    }

    // Phase 2: parallel AES-256-GCM sealing.
    if worker_count <= 1 || indexed.len() == 1 {
        let cipher = Aes256Gcm::new_from_slice(ctx.dek)
            .map_err(|_| WorkerError::Vmm("failed to initialize AES-256-GCM cipher".into()))?;
        let mut frames = Vec::with_capacity(indexed.len());
        for (idx, rec) in &indexed {
            frames.push(seal_prepared_record(
                &cipher,
                ctx.organization_id,
                ctx.capture_name,
                ctx.parent_capture_name,
                ctx.logical_size_bytes,
                ctx.base_nonce,
                *idx,
                rec,
            )?);
        }
        return Ok(frames);
    }

    let threads = worker_count.min(indexed.len());
    let slice_len = indexed.len().div_ceil(threads);
    std::thread::scope(|scope| -> Result<Vec<SealedFrame>, WorkerError> {
        let mut handles = Vec::with_capacity(threads);
        for slice in indexed.chunks(slice_len) {
            handles.push(scope.spawn(move || {
                let cipher = Aes256Gcm::new_from_slice(ctx.dek).map_err(|_| {
                    WorkerError::Vmm("failed to initialize AES-256-GCM cipher".into())
                })?;
                let mut local = Vec::with_capacity(slice.len());
                for (idx, rec) in slice {
                    local.push(seal_prepared_record(
                        &cipher,
                        ctx.organization_id,
                        ctx.capture_name,
                        ctx.parent_capture_name,
                        ctx.logical_size_bytes,
                        ctx.base_nonce,
                        *idx,
                        rec,
                    )?);
                }
                Ok::<_, WorkerError>(local)
            }));
        }
        let mut frames = Vec::with_capacity(indexed.len());
        for handle in handles {
            let part = handle
                .join()
                .map_err(|_| WorkerError::Vmm("CWDS02 seal worker panicked".into()))??;
            frames.extend(part);
        }
        Ok(frames)
    })
}

/// Seal a sparse regular disk image at `src_disk_path` into `CWDS02\0\0` format
/// written to `dst_writer` using optional FIEMAP parent-delta comparison and
/// bounded parallel compression/AEAD.
pub fn seal_cwds02_to_writer<W: Write>(
    src_disk_path: &Path,
    organization_id: &str,
    capture_name: &str,
    dek: &[u8; R2_AES_256_KEY_BYTES],
    chunk_size_bytes: u32,
    parent: Option<&Cwds02ParentInput<'_>>,
    dst_writer: W,
) -> Result<Cwds02SealedStats, WorkerError> {
    validate_org_id(organization_id)?;
    validate_vm_id(capture_name).map_err(WorkerError::InvalidRequest)?;
    if !(MIN_DISK_CHUNK_BYTES..=MAX_DISK_CHUNK_BYTES).contains(&chunk_size_bytes) {
        return Err(WorkerError::InvalidRequest(format!(
            "chunk_size_bytes {chunk_size_bytes} out of bounds ({MIN_DISK_CHUNK_BYTES}..={MAX_DISK_CHUNK_BYTES})"
        )));
    }
    let parent_capture_name = match parent {
        Some(p) => {
            validate_vm_id(p.parent_capture_name).map_err(WorkerError::InvalidRequest)?;
            if p.parent_capture_name.len() > MAX_PARENT_CAPTURE_NAME_BYTES {
                return Err(WorkerError::InvalidRequest(
                    "parent_capture_name too long".into(),
                ));
            }
            p.parent_capture_name
        }
        None => "",
    };

    let src_file = open_regular_readonly(src_disk_path)?;
    let logical_size_bytes = src_file.metadata().map_err(WorkerError::Io)?.len();

    let mut base_nonce = [0u8; R2_BASE_NONCE_BYTES];
    rand::rngs::OsRng.fill_bytes(&mut base_nonce);

    let (plan, used_fiemap_delta) =
        plan_cwds02_chunks(&src_file, logical_size_bytes, chunk_size_bytes, parent)?;

    let mut writer = HashingWriter::new(BufWriter::new(dst_writer));
    let flags = if parent_capture_name.is_empty() {
        0u32
    } else {
        CWDS02_FLAG_HAS_PARENT
    };
    let parent_name_len = u32::try_from(parent_capture_name.len())
        .map_err(|_| WorkerError::InvalidRequest("parent_capture_name length overflow".into()))?;
    let mut header = [0u8; CWDS02_HEADER_BYTES];
    header[0..8].copy_from_slice(&DISK_SNAPSHOT_MAGIC_V2);
    header[8..16].copy_from_slice(&logical_size_bytes.to_le_bytes());
    header[16..20].copy_from_slice(&chunk_size_bytes.to_le_bytes());
    header[20..28].copy_from_slice(&base_nonce);
    header[28..32].copy_from_slice(&flags.to_le_bytes());
    header[32..36].copy_from_slice(&parent_name_len.to_le_bytes());
    writer.write_all(&header).map_err(WorkerError::Io)?;
    if !parent_capture_name.is_empty() {
        writer
            .write_all(parent_capture_name.as_bytes())
            .map_err(WorkerError::Io)?;
    }

    let worker_count = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1)
        .clamp(1, MAX_PARALLEL_WORKERS);
    let batch_size = worker_count.saturating_mul(2).max(2);
    let parent_digests = parent.and_then(|p| p.parent_chunk_digests);

    let mut record_index: u32 = 0;
    let mut data_chunk_count: u32 = 0;
    let mut data_bytes_written: u64 = 0;
    let mut parent_ref_chunk_count: u32 = 0;
    let mut delta_bytes_skipped: u64 = 0;
    let mut chunk_digests = Vec::new();

    let batch_ctx = SealBatchContext {
        src_file: &src_file,
        organization_id,
        capture_name,
        parent_capture_name,
        logical_size_bytes,
        dek,
        base_nonce,
        parent_digests,
    };

    for batch in plan.chunks(batch_size) {
        let frames = parallel_seal_batch(&batch_ctx, batch, record_index, worker_count)?;
        for frame in frames {
            writer.write_all(&frame.header).map_err(WorkerError::Io)?;
            writer
                .write_all(&frame.ciphertext)
                .map_err(WorkerError::Io)?;
            if frame.is_parent_ref {
                parent_ref_chunk_count = parent_ref_chunk_count.saturating_add(1);
                delta_bytes_skipped =
                    delta_bytes_skipped.saturating_add(u64::from(frame.plaintext_len));
            } else {
                data_chunk_count = data_chunk_count.saturating_add(1);
                data_bytes_written =
                    data_bytes_written.saturating_add(u64::from(frame.plaintext_len));
            }
            if frame.content_digest != [0u8; 32] {
                chunk_digests.push((
                    (frame.disk_offset, frame.plaintext_len),
                    frame.content_digest,
                ));
            }
            record_index = record_index
                .checked_add(1)
                .ok_or_else(|| WorkerError::Vmm("CWDS02 record count overflow".into()))?;
        }
    }

    // Write mandatory authenticated EOF sentinel record.
    let cipher = Aes256Gcm::new_from_slice(dek)
        .map_err(|_| WorkerError::Vmm("failed to initialize AES-256-GCM cipher".into()))?;
    let zero_digest = [0u8; 32];
    let eof_aad = encode_cwds02_record_aad(
        organization_id,
        capture_name,
        parent_capture_name,
        logical_size_bytes,
        record_index,
        logical_size_bytes,
        0,
        0,
        CWDS02_RECORD_EOF,
        &zero_digest,
    )?;
    let eof_nonce = derive_record_nonce(base_nonce, record_index);
    let eof_tag = cipher
        .encrypt(
            Nonce::from_slice(&eof_nonce),
            Payload {
                msg: b"",
                aad: &eof_aad,
            },
        )
        .map_err(|_| WorkerError::Vmm("CWDS02 EOF AEAD encryption failed".into()))?;
    let mut eof_hdr = [0u8; CWDS02_RECORD_HEADER_BYTES];
    eof_hdr[0..8].copy_from_slice(&logical_size_bytes.to_le_bytes());
    eof_hdr[16] = CWDS02_RECORD_EOF;
    writer.write_all(&eof_hdr).map_err(WorkerError::Io)?;
    writer.write_all(&eof_tag).map_err(WorkerError::Io)?;

    let (ciphertext_bytes, sha256_hex) = writer.finish().map_err(WorkerError::Io)?;
    Ok(Cwds02SealedStats {
        logical_size_bytes,
        ciphertext_bytes,
        sha256_hex,
        data_chunk_count,
        data_bytes_written,
        parent_ref_chunk_count,
        delta_bytes_skipped,
        used_fiemap_delta,
        chunk_digests,
    })
}

struct ParsedCwds02Header {
    logical_size_bytes: u64,
    chunk_size_bytes: u32,
    base_nonce: [u8; R2_BASE_NONCE_BYTES],
    parent_capture_name: String,
}

fn read_cwds02_header<R: Read>(
    reader: &mut HashingReader<R>,
) -> Result<ParsedCwds02Header, WorkerError> {
    let mut rest = [0u8; CWDS02_HEADER_BYTES - 8];
    reader.read_exact(&mut rest).map_err(|err| {
        WorkerError::EpochFencingViolation(format!("truncated CWDS02 header: {err}"))
    })?;
    let logical_size_bytes = u64::from_le_bytes(rest[0..8].try_into().expect("8 bytes"));
    if logical_size_bytes > MAX_LOGICAL_DISK_BYTES {
        return Err(WorkerError::EpochFencingViolation(format!(
            "CWDS02 logical_size_bytes {logical_size_bytes} exceeds cap {MAX_LOGICAL_DISK_BYTES}"
        )));
    }
    let chunk_size_bytes = u32::from_le_bytes(rest[8..12].try_into().expect("4 bytes"));
    if !(MIN_DISK_CHUNK_BYTES..=MAX_DISK_CHUNK_BYTES).contains(&chunk_size_bytes) {
        return Err(WorkerError::EpochFencingViolation(format!(
            "CWDS02 chunk_size_bytes {chunk_size_bytes} out of bounds"
        )));
    }
    let mut base_nonce = [0u8; R2_BASE_NONCE_BYTES];
    base_nonce.copy_from_slice(&rest[12..20]);
    let flags = u32::from_le_bytes(rest[20..24].try_into().expect("4 bytes"));
    if (flags & !CWDS02_FLAG_HAS_PARENT) != 0 {
        return Err(WorkerError::EpochFencingViolation(format!(
            "unsupported CWDS02 header flags {flags:#x}"
        )));
    }
    let parent_len = u32::from_le_bytes(rest[24..28].try_into().expect("4 bytes"));
    if rest[28..40] != [0u8; 12] {
        return Err(WorkerError::EpochFencingViolation(
            "non-zero reserved bytes in CWDS02 header".into(),
        ));
    }

    let has_parent = (flags & CWDS02_FLAG_HAS_PARENT) != 0;
    let parent_capture_name = if has_parent {
        let len_usize = usize::try_from(parent_len).unwrap_or(usize::MAX);
        if len_usize == 0 || len_usize > MAX_PARENT_CAPTURE_NAME_BYTES {
            return Err(WorkerError::EpochFencingViolation(format!(
                "invalid CWDS02 parent_capture_len {parent_len}"
            )));
        }
        let mut name_bytes = vec![0u8; len_usize];
        reader.read_exact(&mut name_bytes).map_err(|err| {
            WorkerError::EpochFencingViolation(format!(
                "truncated CWDS02 parent_capture_name: {err}"
            ))
        })?;
        let name = String::from_utf8(name_bytes).map_err(|_| {
            WorkerError::EpochFencingViolation("invalid UTF-8 CWDS02 parent_capture_name".into())
        })?;
        validate_vm_id(&name).map_err(WorkerError::EpochFencingViolation)?;
        name
    } else {
        if parent_len != 0 {
            return Err(WorkerError::EpochFencingViolation(
                "CWDS02 parent_capture_len non-zero without HAS_PARENT flag".into(),
            ));
        }
        String::new()
    };

    Ok(ParsedCwds02Header {
        logical_size_bytes,
        chunk_size_bytes,
        base_nonce,
        parent_capture_name,
    })
}

/// Hydrate a `CWDS02\0\0` stream whose 8-byte magic has already been consumed
/// from `reader`.
pub(crate) fn hydrate_cwds02_after_magic<R: Read>(
    mut reader: HashingReader<R>,
    dst_disk_path: &Path,
    organization_id: &str,
    capture_name: &str,
    dek: &[u8; R2_AES_256_KEY_BYTES],
    parent: Option<&Cwds02ParentHydrateSource<'_>>,
    expected_sha256_hex: Option<&str>,
) -> Result<HydratedDiskStats, WorkerError> {
    let hdr = read_cwds02_header(&mut reader)?;

    if let Some(dir) = dst_disk_path.parent() {
        fs::create_dir_all(dir).map_err(WorkerError::Io)?;
    }
    let dst_file = {
        #[cfg(target_os = "linux")]
        {
            OpenOptions::new()
                .create_new(true)
                .write(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(dst_disk_path)
                .map_err(WorkerError::Io)?
        }
        #[cfg(not(target_os = "linux"))]
        {
            OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(dst_disk_path)
                .map_err(WorkerError::Io)?
        }
    };

    let hydrate_res = hydrate_cwds02_records(
        &mut reader,
        &dst_file,
        &hdr,
        organization_id,
        capture_name,
        dek,
        parent,
    );

    let chunk_count = match hydrate_res {
        Ok(count) => count,
        Err(err) => {
            drop(dst_file);
            // Best-effort cleanup of partially hydrated output file on failure.
            let _ = fs::remove_file(dst_disk_path);
            return Err(err);
        }
    };
    drop(dst_file);

    let (ciphertext_bytes, sha256_hex) = reader.finish();
    if let Some(expected) = expected_sha256_hex {
        let expected_trimmed = expected.trim().to_ascii_lowercase();
        if sha256_hex != expected_trimmed {
            // Remove file whose stream SHA-256 did not match expected digest.
            let _ = fs::remove_file(dst_disk_path);
            return Err(WorkerError::EpochFencingViolation(format!(
                "disk snapshot SHA-256 mismatch: expected {expected_trimmed}, got {sha256_hex}"
            )));
        }
    }

    Ok(HydratedDiskStats {
        logical_size_bytes: hdr.logical_size_bytes,
        ciphertext_bytes,
        sha256_hex,
        chunk_count,
    })
}

fn hydrate_cwds02_records<R: Read>(
    reader: &mut HashingReader<R>,
    dst_file: &File,
    hdr: &ParsedCwds02Header,
    organization_id: &str,
    capture_name: &str,
    dek: &[u8; R2_AES_256_KEY_BYTES],
    parent: Option<&Cwds02ParentHydrateSource<'_>>,
) -> Result<u32, WorkerError> {
    dst_file
        .set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(WorkerError::Io)?;
    dst_file
        .set_len(hdr.logical_size_bytes)
        .map_err(WorkerError::Io)?;

    let parent_file = match parent {
        Some(src) => Some(open_regular_readonly(src.parent_disk_path)?),
        None => None,
    };
    let parent_len = match &parent_file {
        Some(f) => f.metadata().map_err(WorkerError::Io)?.len(),
        None => 0,
    };
    let parent_verify_key = parent.and_then(|p| p.digest_verify_key);

    let cipher = Aes256Gcm::new_from_slice(dek)
        .map_err(|_| WorkerError::Vmm("failed to initialize AES-256-GCM cipher".into()))?;
    let max_compressed_len = (hdr.chunk_size_bytes as usize).saturating_add(64 * 1024);

    let mut record_index: u32 = 0;
    let mut rec_hdr = [0u8; CWDS02_RECORD_HEADER_BYTES];
    let mut pending_holes = HolePunchCoalescer::default();

    loop {
        match reader.read_exact(&mut rec_hdr) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => {
                return Err(WorkerError::EpochFencingViolation(
                    "CWDS02 stream truncated before authenticated EOF sentinel".into(),
                ));
            }
            Err(err) => return Err(WorkerError::Io(err)),
        }

        let disk_offset = u64::from_le_bytes(rec_hdr[0..8].try_into().expect("8 bytes"));
        let plaintext_len = u32::from_le_bytes(rec_hdr[8..12].try_into().expect("4 bytes"));
        let compressed_len = u32::from_le_bytes(rec_hdr[12..16].try_into().expect("4 bytes"));
        let record_flags = rec_hdr[16];
        let mut content_digest = [0u8; 32];
        content_digest.copy_from_slice(&rec_hdr[17..49]);

        let aad = encode_cwds02_record_aad(
            organization_id,
            capture_name,
            &hdr.parent_capture_name,
            hdr.logical_size_bytes,
            record_index,
            disk_offset,
            plaintext_len,
            compressed_len,
            record_flags,
            &content_digest,
        )?;
        let nonce = derive_record_nonce(hdr.base_nonce, record_index);

        match record_flags {
            CWDS02_RECORD_EOF => {
                if disk_offset != hdr.logical_size_bytes
                    || plaintext_len != 0
                    || compressed_len != 0
                    || content_digest != [0u8; 32]
                {
                    return Err(WorkerError::EpochFencingViolation(
                        "malformed CWDS02 EOF sentinel metadata".into(),
                    ));
                }
                let mut eof_tag = [0u8; R2_AEAD_TAG_BYTES];
                reader.read_exact(&mut eof_tag).map_err(|err| {
                    WorkerError::EpochFencingViolation(format!("truncated CWDS02 EOF tag: {err}"))
                })?;
                let plain = cipher
                    .decrypt(
                        Nonce::from_slice(&nonce),
                        Payload {
                            msg: &eof_tag,
                            aad: &aad,
                        },
                    )
                    .map_err(|_| {
                        WorkerError::EpochFencingViolation(
                            "CWDS02 EOF sentinel AEAD authentication failed".into(),
                        )
                    })?;
                if !plain.is_empty() {
                    return Err(WorkerError::EpochFencingViolation(
                        "CWDS02 EOF sentinel had non-empty payload".into(),
                    ));
                }
                pending_holes.flush_to(dst_file).map_err(WorkerError::Io)?;
                break;
            }
            CWDS02_RECORD_DATA => {
                validate_record_bounds(
                    record_index,
                    disk_offset,
                    plaintext_len,
                    hdr.chunk_size_bytes,
                    hdr.logical_size_bytes,
                )?;
                if (compressed_len as usize) > max_compressed_len {
                    return Err(WorkerError::EpochFencingViolation(format!(
                        "CWDS02 record {record_index} compressed_len {compressed_len} exceeds cap"
                    )));
                }
                let ct_len = (compressed_len as usize)
                    .checked_add(R2_AEAD_TAG_BYTES)
                    .ok_or_else(|| {
                        WorkerError::EpochFencingViolation("ciphertext length overflow".into())
                    })?;
                let mut ciphertext = vec![0u8; ct_len];
                reader.read_exact(&mut ciphertext).map_err(|err| {
                    WorkerError::EpochFencingViolation(format!(
                        "truncated CWDS02 data record {record_index}: {err}"
                    ))
                })?;
                let compressed = cipher
                    .decrypt(
                        Nonce::from_slice(&nonce),
                        Payload {
                            msg: &ciphertext,
                            aad: &aad,
                        },
                    )
                    .map_err(|_| {
                        WorkerError::EpochFencingViolation(format!(
                            "CWDS02 AEAD authentication failed at record {record_index}"
                        ))
                    })?;
                if compressed.len() != compressed_len as usize {
                    return Err(WorkerError::EpochFencingViolation(format!(
                        "CWDS02 record {record_index} decrypted length mismatch"
                    )));
                }
                let plaintext = decompress_zstd_bounded(&compressed, plaintext_len as usize)?;
                if plaintext.len() != plaintext_len as usize {
                    return Err(WorkerError::EpochFencingViolation(format!(
                        "CWDS02 record {record_index} decompressed length mismatch"
                    )));
                }
                let actual_digest = compute_keyed_chunk_digest(organization_id, dek, &plaintext);
                if actual_digest != content_digest {
                    return Err(WorkerError::EpochFencingViolation(format!(
                        "CWDS02 record {record_index} keyed content digest mismatch"
                    )));
                }
                pending_holes.flush_to(dst_file).map_err(WorkerError::Io)?;
                dst_file
                    .write_all_at(&plaintext, disk_offset)
                    .map_err(WorkerError::Io)?;
            }
            CWDS02_RECORD_PARENT_REF => {
                validate_record_bounds(
                    record_index,
                    disk_offset,
                    plaintext_len,
                    hdr.chunk_size_bytes,
                    hdr.logical_size_bytes,
                )?;
                if compressed_len != 0 {
                    return Err(WorkerError::EpochFencingViolation(format!(
                        "CWDS02 PARENT_REF record {record_index} had non-zero compressed_len"
                    )));
                }
                let mut tag = [0u8; R2_AEAD_TAG_BYTES];
                reader.read_exact(&mut tag).map_err(|err| {
                    WorkerError::EpochFencingViolation(format!(
                        "truncated CWDS02 PARENT_REF tag at record {record_index}: {err}"
                    ))
                })?;
                cipher
                    .decrypt(
                        Nonce::from_slice(&nonce),
                        Payload {
                            msg: &tag,
                            aad: &aad,
                        },
                    )
                    .map_err(|_| {
                        WorkerError::EpochFencingViolation(format!(
                            "CWDS02 PARENT_REF AEAD authentication failed at record {record_index}"
                        ))
                    })?;
                let pfile = parent_file.as_ref().ok_or_else(|| {
                    WorkerError::EpochFencingViolation(format!(
                        "CWDS02 delta record {record_index} requires parent capture {}",
                        hdr.parent_capture_name
                    ))
                })?;
                let end_offset = disk_offset.saturating_add(u64::from(plaintext_len));
                if end_offset > parent_len {
                    return Err(WorkerError::EpochFencingViolation(format!(
                        "CWDS02 PARENT_REF record {record_index} exceeds parent disk length"
                    )));
                }
                let mut buf = vec![0u8; plaintext_len as usize];
                pfile
                    .read_exact_at(&mut buf, disk_offset)
                    .map_err(WorkerError::Io)?;
                if content_digest != [0u8; 32]
                    && let Some(verify_key) = parent_verify_key
                {
                    let actual = compute_keyed_chunk_digest(organization_id, verify_key, &buf);
                    if actual != content_digest {
                        return Err(WorkerError::EpochFencingViolation(format!(
                            "CWDS02 PARENT_REF record {record_index} parent content digest mismatch"
                        )));
                    }
                }
                pending_holes.flush_to(dst_file).map_err(WorkerError::Io)?;
                dst_file
                    .write_all_at(&buf, disk_offset)
                    .map_err(WorkerError::Io)?;
            }
            CWDS02_RECORD_ZERO => {
                validate_record_bounds(
                    record_index,
                    disk_offset,
                    plaintext_len,
                    hdr.chunk_size_bytes,
                    hdr.logical_size_bytes,
                )?;
                if compressed_len != 0 {
                    return Err(WorkerError::EpochFencingViolation(format!(
                        "CWDS02 ZERO record {record_index} had non-zero compressed_len"
                    )));
                }
                let mut tag = [0u8; R2_AEAD_TAG_BYTES];
                reader.read_exact(&mut tag).map_err(|err| {
                    WorkerError::EpochFencingViolation(format!(
                        "truncated CWDS02 ZERO tag at record {record_index}: {err}"
                    ))
                })?;
                cipher
                    .decrypt(
                        Nonce::from_slice(&nonce),
                        Payload {
                            msg: &tag,
                            aad: &aad,
                        },
                    )
                    .map_err(|_| {
                        WorkerError::EpochFencingViolation(format!(
                            "CWDS02 ZERO AEAD authentication failed at record {record_index}"
                        ))
                    })?;
                if let Some((hole_off, hole_len)) =
                    pending_holes.push(disk_offset, u64::from(plaintext_len))
                {
                    punch_hole_or_zero(dst_file, hole_off, hole_len).map_err(WorkerError::Io)?;
                }
            }
            other => {
                return Err(WorkerError::EpochFencingViolation(format!(
                    "unknown CWDS02 record flag {other:#x}"
                )));
            }
        }

        record_index = record_index
            .checked_add(1)
            .ok_or_else(|| WorkerError::Vmm("CWDS02 record count overflow".into()))?;
    }

    let mut trailing = [0u8; 1];
    if reader.read(&mut trailing).map_err(WorkerError::Io)? != 0 {
        return Err(WorkerError::EpochFencingViolation(
            "CWDS02 stream contains trailing bytes after EOF sentinel".into(),
        ));
    }

    dst_file.sync_all().map_err(WorkerError::Io)?;
    Ok(record_index)
}

fn validate_record_bounds(
    record_index: u32,
    disk_offset: u64,
    plaintext_len: u32,
    chunk_size_bytes: u32,
    logical_size_bytes: u64,
) -> Result<(), WorkerError> {
    if plaintext_len == 0 || plaintext_len > chunk_size_bytes {
        return Err(WorkerError::EpochFencingViolation(format!(
            "CWDS02 record {record_index} invalid plaintext_len {plaintext_len}"
        )));
    }
    let end_offset = disk_offset
        .checked_add(u64::from(plaintext_len))
        .ok_or_else(|| WorkerError::EpochFencingViolation("CWDS02 offset overflow".into()))?;
    if end_offset > logical_size_bytes {
        return Err(WorkerError::EpochFencingViolation(format!(
            "CWDS02 record {record_index} exceeds logical_size_bytes"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
