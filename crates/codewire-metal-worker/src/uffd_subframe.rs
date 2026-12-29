//! Sub-frame zstd+AEAD packed chunk format (`CWUFD03\0`) with a compact
//! authenticated mini-index for bounded HTTP `Range:` demand-fault reads
//! inside 16 MiB R2 UFFD checkpoint objects (#9047).
//!
//! Wire format (`CWUFD03\0`):
//! - `[0..8]`:   magic `b"CWUFD03\0"`
//! - `[8..16]`:  `base_nonce` (8 bytes; unique per snapshot)
//! - `[16..20]`: `packed_chunk_id: u32` (big-endian; matches `ChunkDescriptor::chunk_index`)
//! - `[20..24]`: `subframe_size_bytes: u32` (big-endian; power of two in `64 KiB..=256 KiB`)
//! - `[24..28]`: `logical_byte_len: u32` (big-endian; matches `ChunkDescriptor::byte_len`)
//! - `[28..30]`: `subframe_count: u16` (big-endian; `1..=256`)
//! - `[30..32]`: `flags: u16` (big-endian; reserved, must be `0`)
//! - `[32..36]`: `mini_index_ciphertext_len: u32` (big-endian; `subframe_count * 12 + 16`)
//! - `[36 .. 36 + mini_index_ciphertext_len]`: AES-256-GCM sealed mini-index
//!   table (`subframe_count` entries of `(file_offset: u32, sealed_len: u32,
//!   uncompressed_len: u32)` in big-endian; all-zero sub-frames encode `(0, 0, 0)`)
//! - `[36 + mini_index_ciphertext_len ..]`: contiguous AES-256-GCM sealed
//!   sub-frames, each compressing zero-page-stripped `[page_count][guest_pfn...][pages...]`
//!   at zstd level 1.
//!
//! Security invariants:
//! - Nonce derivation maps `(base_nonce, packed_chunk_id, subframe_id)`
//!   injectively to 96-bit AES-GCM nonces with `MINI_INDEX_SUBFRAME_ID = u16::MAX`
//!   disjoint from sub-frame indices `0..256`.
//! - Both the mini-index AAD and every sub-frame AAD bind `(organization_id,
//!   snapshot_id, packed_chunk_id, descriptor.sha256_hex)` plus exact offsets
//!   and lengths so cross-tenant, cross-snapshot, cross-chunk, and intra-chunk
//!   sub-frame substitution or length tampering fail authentication before
//!   decompression runs.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};

use crate::error::WorkerError;
use crate::types::validate_vm_id;
use crate::uffd::{ChunkDescriptor, HOST_PAGE_SIZE, MAX_CHUNK_BYTES, MIN_CHUNK_BYTES, sha256_hex};
use crate::uffd_packed::{
    compress_zstd_level1, decompress_zstd_bounded, is_zero_page, max_packed_bytes_for_chunk,
};
use crate::uffd_r2::{
    R2_AEAD_TAG_BYTES, R2_AES_256_KEY_BYTES, R2_BASE_NONCE_BYTES, validate_org_id,
};

/// Fixed 8-byte binary header magic for sub-frame indexed AEAD chunks.
pub const R2_CHUNK_MAGIC_V3: [u8; 8] = *b"CWUFD03\0";
/// Minimum permitted logical sub-frame size (64 KiB).
pub const MIN_SUBFRAME_BYTES: u32 = 64 * 1024;
/// Default logical sub-frame size (128 KiB -> 128 sub-frames per 16 MiB chunk).
pub const DEFAULT_SUBFRAME_BYTES: u32 = 128 * 1024;
/// Maximum permitted logical sub-frame size (256 KiB).
pub const MAX_SUBFRAME_BYTES: u32 = 256 * 1024;
/// Hard upper bound on sub-frames per chunk (`16 MiB / 64 KiB = 256`).
pub const MAX_SUBFRAMES_PER_CHUNK: usize = (MAX_CHUNK_BYTES / MIN_SUBFRAME_BYTES) as usize;
/// Fixed outer header size in bytes for `CWUFD03\0`.
pub const R2_CHUNK_V3_HEADER_BYTES: usize = 36;
/// Serialized size of one mini-index entry (`file_offset + sealed_len + uncompressed_len`).
pub const CWUFD03_INDEX_ENTRY_BYTES: usize = 12;
/// Maximum total byte size of the header plus authenticated mini-index (`3,124` bytes).
pub const MAX_MINI_INDEX_PREFIX_BYTES: usize = R2_CHUNK_V3_HEADER_BYTES
    + MAX_SUBFRAMES_PER_CHUNK * CWUFD03_INDEX_ENTRY_BYTES
    + R2_AEAD_TAG_BYTES;
/// Initial bounded HTTP `Range:` prefix size fetched to read header + mini-index
/// in a single small request (`4 KiB >= MAX_MINI_INDEX_PREFIX_BYTES`).
pub const CWUFD03_INDEX_PREFIX_FETCH_BYTES: u64 = 4096;

const AAD_DOMAIN_PREFIX_V3_INDEX: &[u8] = b"cwuffd-r2-v3-idx\0";
const AAD_DOMAIN_PREFIX_V3_SUBFRAME: &[u8] = b"cwuffd-r2-v3-sf\0";
const MINI_INDEX_SUBFRAME_ID: u16 = u16::MAX;
const MAX_SUBFRAME_ZSTD_OVERHEAD_BYTES: usize = 8 * 1024;

/// Parsed fixed 36-byte `CWUFD03\0` object header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cwufd03Header {
    pub base_nonce: [u8; R2_BASE_NONCE_BYTES],
    pub packed_chunk_id: u32,
    pub subframe_size_bytes: u32,
    pub logical_byte_len: u32,
    pub subframe_count: u16,
    pub flags: u16,
    pub mini_index_ciphertext_len: u32,
}

/// One authenticated sub-frame directory entry inside a `CWUFD03\0` mini-index.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SubframeIndexEntry {
    /// Byte offset from start of the R2 object (`0` when all-zero).
    pub file_offset: u32,
    /// Ciphertext length including 16-byte AES-GCM tag (`0` when all-zero).
    pub sealed_len: u32,
    /// Exact uncompressed packed payload length (`0` when all-zero).
    pub uncompressed_len: u32,
}

impl SubframeIndexEntry {
    /// Returns `true` when this sub-frame contains only zero pages.
    #[inline]
    pub fn is_zero(&self) -> bool {
        self.sealed_len == 0
    }

    /// Inclusive HTTP `Range: bytes=start-end` bounds for this sub-frame, or
    /// `None` if the sub-frame is all-zero and needs no network fetch.
    pub fn http_byte_range(&self) -> Option<(u64, u64)> {
        if self.sealed_len == 0 {
            return None;
        }
        let start = u64::from(self.file_offset);
        let end = start.checked_add(u64::from(self.sealed_len) - 1)?;
        Some((start, end))
    }
}

/// Authenticated `CWUFD03\0` mini-index mapping sub-frame indices to exact
/// byte ranges inside the parent R2 object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cwufd03MiniIndex {
    pub header: Cwufd03Header,
    pub entries: Vec<SubframeIndexEntry>,
    pub total_sealed_bytes: u32,
}

impl Cwufd03MiniIndex {
    /// Map a byte offset within the logical chunk to its owning sub-frame index.
    pub fn subframe_index_for_offset(&self, offset_in_chunk: usize) -> Result<u16, WorkerError> {
        let logical_len = usize::try_from(self.header.logical_byte_len)
            .map_err(|_| WorkerError::Uffd("CWUFD03 logical_byte_len exceeds usize".into()))?;
        if offset_in_chunk >= logical_len {
            return Err(WorkerError::Uffd(format!(
                "sub-frame offset {offset_in_chunk} exceeds chunk logical length {logical_len}"
            )));
        }
        let sf_size = usize::try_from(self.header.subframe_size_bytes)
            .map_err(|_| WorkerError::Uffd("CWUFD03 subframe_size_bytes exceeds usize".into()))?;
        let idx = offset_in_chunk / sf_size;
        u16::try_from(idx)
            .map_err(|_| WorkerError::Uffd("CWUFD03 subframe index exceeds u16".into()))
    }

    /// Return `(byte_offset_in_chunk, logical_len)` for `subframe_index`.
    pub fn subframe_logical_range(
        &self,
        subframe_index: u16,
    ) -> Result<(usize, usize), WorkerError> {
        if usize::from(subframe_index) >= self.entries.len() {
            return Err(WorkerError::Uffd(format!(
                "subframe_index {subframe_index} out of range (subframe_count={})",
                self.entries.len()
            )));
        }
        let sf_size = usize::try_from(self.header.subframe_size_bytes)
            .map_err(|_| WorkerError::Uffd("CWUFD03 subframe_size_bytes exceeds usize".into()))?;
        let logical_len = usize::try_from(self.header.logical_byte_len)
            .map_err(|_| WorkerError::Uffd("CWUFD03 logical_byte_len exceeds usize".into()))?;
        let start = usize::from(subframe_index)
            .checked_mul(sf_size)
            .ok_or_else(|| WorkerError::Uffd("CWUFD03 subframe byte offset overflow".into()))?;
        let len = logical_len.saturating_sub(start).min(sf_size);
        Ok((start, len))
    }

    /// Look up the [`SubframeIndexEntry`] for `subframe_index`.
    pub fn entry(&self, subframe_index: u16) -> Option<&SubframeIndexEntry> {
        self.entries.get(usize::from(subframe_index))
    }
}

/// Authenticated sub-frame returned by a bounded demand-fault fetch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SubframeSlice {
    /// Non-zero sub-frame decrypted and unpacked to its exact logical byte range.
    Data {
        offset_in_chunk: usize,
        subframe_size_bytes: u32,
        subframe_index: u16,
        data: Vec<u8>,
    },
    /// All-zero sub-frame resolved locally via `UFFDIO_ZEROPAGE` without a body fetch.
    Zero {
        offset_in_chunk: usize,
        subframe_size_bytes: u32,
        subframe_index: u16,
        byte_len: usize,
    },
}

/// Fixed-size 256-bit coverage bitmap tracking which sub-frames of a logical
/// chunk have already been demand-faulted into guest RAM so background prefetch
/// copies only the remaining unresolved sub-frame runs.
#[derive(Clone, Debug)]
pub(crate) struct SubframeCoverage {
    subframe_size_bytes: u32,
    total_subframes: u16,
    resolved_count: u16,
    bits: [u64; 4],
}

impl SubframeCoverage {
    pub(crate) fn new(chunk_byte_len: usize, subframe_size_bytes: u32) -> Self {
        let sf_size =
            usize::try_from(subframe_size_bytes).unwrap_or(DEFAULT_SUBFRAME_BYTES as usize);
        let total = chunk_byte_len
            .div_ceil(sf_size)
            .min(MAX_SUBFRAMES_PER_CHUNK);
        let total_subframes = u16::try_from(total).unwrap_or(u16::MAX);
        Self {
            subframe_size_bytes,
            total_subframes,
            resolved_count: 0,
            bits: [0u64; 4],
        }
    }

    pub(crate) fn is_resolved(&self, subframe_index: u16) -> bool {
        let idx = usize::from(subframe_index);
        let word = idx / 64;
        let bit = idx % 64;
        self.bits
            .get(word)
            .is_some_and(|w| (*w & (1u64 << bit)) != 0)
    }

    pub(crate) fn is_offset_resolved(&self, offset_in_chunk: usize) -> bool {
        let sf_size = usize::try_from(self.subframe_size_bytes).unwrap_or(1);
        let Ok(idx) = u16::try_from(offset_in_chunk / sf_size) else {
            return false;
        };
        self.is_resolved(idx)
    }

    /// Mark `subframe_index` resolved and return `true` once every sub-frame in
    /// the chunk is resolved.
    pub(crate) fn mark_resolved(&mut self, subframe_index: u16) -> bool {
        let idx = usize::from(subframe_index);
        if subframe_index < self.total_subframes {
            let word = idx / 64;
            let bit = idx % 64;
            if let Some(slot) = self.bits.get_mut(word) {
                let mask = 1u64 << bit;
                if (*slot & mask) == 0 {
                    *slot |= mask;
                    self.resolved_count = self.resolved_count.saturating_add(1);
                }
            }
        }
        self.resolved_count >= self.total_subframes
    }

    /// Return coalesced contiguous `(offset_in_chunk, byte_len)` slices for all
    /// sub-frames not yet resolved by demand faults.
    pub(crate) fn unresolved_byte_ranges(&self, chunk_byte_len: usize) -> Vec<(usize, usize)> {
        let sf_size =
            usize::try_from(self.subframe_size_bytes).unwrap_or(DEFAULT_SUBFRAME_BYTES as usize);
        let mut ranges: Vec<(usize, usize)> = Vec::new();
        let mut run_start: Option<usize> = None;
        let mut run_end: usize = 0;

        for sf_idx in 0..self.total_subframes {
            let start = usize::from(sf_idx).saturating_mul(sf_size);
            if start >= chunk_byte_len {
                break;
            }
            let end = start.saturating_add(sf_size).min(chunk_byte_len);
            if self.is_resolved(sf_idx) {
                if let Some(rs) = run_start.take() {
                    ranges.push((rs, run_end - rs));
                }
            } else {
                if run_start.is_none() {
                    run_start = Some(start);
                }
                run_end = end;
            }
        }
        if let Some(rs) = run_start {
            ranges.push((rs, run_end - rs));
        }
        ranges
    }
}

/// Validate `subframe_size_bytes` is a power of two within `64 KiB..=256 KiB`.
pub fn validate_subframe_size(subframe_size_bytes: u32) -> Result<(), WorkerError> {
    if !(MIN_SUBFRAME_BYTES..=MAX_SUBFRAME_BYTES).contains(&subframe_size_bytes)
        || !subframe_size_bytes.is_power_of_two()
    {
        return Err(WorkerError::InvalidRequest(format!(
            "subframe_size_bytes {subframe_size_bytes} must be a power of two in {MIN_SUBFRAME_BYTES}..={MAX_SUBFRAME_BYTES}"
        )));
    }
    Ok(())
}

fn validate_chunk_size(chunk_size_bytes: u32) -> Result<(), WorkerError> {
    if !(MIN_CHUNK_BYTES..=MAX_CHUNK_BYTES).contains(&chunk_size_bytes)
        || !chunk_size_bytes.is_power_of_two()
    {
        return Err(WorkerError::InvalidRequest(format!(
            "chunk_size_bytes {chunk_size_bytes} must be a power of two in {MIN_CHUNK_BYTES}..={MAX_CHUNK_BYTES}"
        )));
    }
    Ok(())
}

fn derive_subframe_nonce_v3(
    base_nonce: [u8; R2_BASE_NONCE_BYTES],
    packed_chunk_id: u32,
    subframe_id: u16,
) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[..6].copy_from_slice(&base_nonce[..6]);
    nonce[6..10].copy_from_slice(&packed_chunk_id.to_be_bytes());
    let sf = subframe_id.to_be_bytes();
    nonce[10] = base_nonce[6] ^ sf[0];
    nonce[11] = base_nonce[7] ^ sf[1];
    nonce
}

fn encode_mini_index_aad_v3(
    organization_id: &str,
    snapshot_id: &str,
    header: &Cwufd03Header,
    uncompressed_sha256: &str,
) -> Result<Vec<u8>, WorkerError> {
    validate_org_id(organization_id)?;
    validate_vm_id(snapshot_id).map_err(WorkerError::InvalidRequest)?;
    let org = organization_id.as_bytes();
    let snap = snapshot_id.as_bytes();
    let sha = uncompressed_sha256.as_bytes();
    let org_len = u32::try_from(org.len())
        .map_err(|_| WorkerError::InvalidRequest("organization_id too long".into()))?;
    let snap_len = u32::try_from(snap.len())
        .map_err(|_| WorkerError::InvalidRequest("snapshot_id too long".into()))?;
    let sha_len = u32::try_from(sha.len())
        .map_err(|_| WorkerError::InvalidRequest("uncompressed_sha256 too long".into()))?;

    let mut out = Vec::with_capacity(
        AAD_DOMAIN_PREFIX_V3_INDEX.len() + 30 + org.len() + snap.len() + sha.len(),
    );
    out.extend_from_slice(AAD_DOMAIN_PREFIX_V3_INDEX);
    out.extend_from_slice(&org_len.to_le_bytes());
    out.extend_from_slice(org);
    out.extend_from_slice(&snap_len.to_le_bytes());
    out.extend_from_slice(snap);
    out.extend_from_slice(&header.packed_chunk_id.to_le_bytes());
    out.extend_from_slice(&header.subframe_size_bytes.to_le_bytes());
    out.extend_from_slice(&header.logical_byte_len.to_le_bytes());
    out.extend_from_slice(&header.subframe_count.to_le_bytes());
    out.extend_from_slice(&header.flags.to_le_bytes());
    out.extend_from_slice(&sha_len.to_le_bytes());
    out.extend_from_slice(sha);
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn encode_subframe_aad_v3(
    organization_id: &str,
    snapshot_id: &str,
    packed_chunk_id: u32,
    subframe_index: u16,
    file_offset: u32,
    compressed_len: u32,
    uncompressed_len: u32,
    uncompressed_sha256: &str,
) -> Result<Vec<u8>, WorkerError> {
    validate_org_id(organization_id)?;
    validate_vm_id(snapshot_id).map_err(WorkerError::InvalidRequest)?;
    let org = organization_id.as_bytes();
    let snap = snapshot_id.as_bytes();
    let sha = uncompressed_sha256.as_bytes();
    let org_len = u32::try_from(org.len())
        .map_err(|_| WorkerError::InvalidRequest("organization_id too long".into()))?;
    let snap_len = u32::try_from(snap.len())
        .map_err(|_| WorkerError::InvalidRequest("snapshot_id too long".into()))?;
    let sha_len = u32::try_from(sha.len())
        .map_err(|_| WorkerError::InvalidRequest("uncompressed_sha256 too long".into()))?;

    let mut out = Vec::with_capacity(
        AAD_DOMAIN_PREFIX_V3_SUBFRAME.len() + 34 + org.len() + snap.len() + sha.len(),
    );
    out.extend_from_slice(AAD_DOMAIN_PREFIX_V3_SUBFRAME);
    out.extend_from_slice(&org_len.to_le_bytes());
    out.extend_from_slice(org);
    out.extend_from_slice(&snap_len.to_le_bytes());
    out.extend_from_slice(snap);
    out.extend_from_slice(&packed_chunk_id.to_le_bytes());
    out.extend_from_slice(&subframe_index.to_le_bytes());
    out.extend_from_slice(&file_offset.to_le_bytes());
    out.extend_from_slice(&compressed_len.to_le_bytes());
    out.extend_from_slice(&uncompressed_len.to_le_bytes());
    out.extend_from_slice(&sha_len.to_le_bytes());
    out.extend_from_slice(sha);
    Ok(out)
}

fn subframe_pfn_bounds(
    packed_chunk_id: u32,
    chunk_size_bytes: u32,
    subframe_byte_offset: usize,
    subframe_logical_len: usize,
) -> Result<(u32, usize), WorkerError> {
    validate_chunk_size(chunk_size_bytes)?;
    if subframe_logical_len == 0
        || !subframe_logical_len.is_multiple_of(HOST_PAGE_SIZE)
        || !subframe_byte_offset.is_multiple_of(HOST_PAGE_SIZE)
    {
        return Err(WorkerError::InvalidRequest(format!(
            "sub-frame offset {subframe_byte_offset} and length {subframe_logical_len} must be {HOST_PAGE_SIZE}-byte aligned"
        )));
    }
    let pages_per_chunk = u64::from(chunk_size_bytes) / (HOST_PAGE_SIZE as u64);
    let chunk_start_pfn = u64::from(packed_chunk_id)
        .checked_mul(pages_per_chunk)
        .ok_or_else(|| WorkerError::Uffd("CWUFD03 chunk start PFN overflow".into()))?;
    let sf_start_pfn_u64 = chunk_start_pfn
        .checked_add((subframe_byte_offset / HOST_PAGE_SIZE) as u64)
        .ok_or_else(|| WorkerError::Uffd("CWUFD03 sub-frame start PFN overflow".into()))?;
    let page_count = subframe_logical_len / HOST_PAGE_SIZE;
    let sf_end_pfn_u64 = sf_start_pfn_u64
        .checked_add(page_count as u64)
        .ok_or_else(|| WorkerError::Uffd("CWUFD03 sub-frame end PFN overflow".into()))?;
    if sf_end_pfn_u64 > u64::from(u32::MAX) {
        return Err(WorkerError::Uffd(
            "CWUFD03 sub-frame guest PFN exceeds u32::MAX".into(),
        ));
    }
    let sf_start_pfn = u32::try_from(sf_start_pfn_u64)
        .map_err(|_| WorkerError::Uffd("CWUFD03 sub-frame start PFN exceeds u32::MAX".into()))?;
    Ok((sf_start_pfn, page_count))
}

fn pack_subframe_nonzero_pages(
    sf_start_pfn: u32,
    subframe_slice: &[u8],
) -> Result<Option<Vec<u8>>, WorkerError> {
    let total_pages = subframe_slice.len() / HOST_PAGE_SIZE;
    let mut pfns: Vec<u32> = Vec::new();
    for page_idx in 0..total_pages {
        let off = page_idx * HOST_PAGE_SIZE;
        let page = &subframe_slice[off..off + HOST_PAGE_SIZE];
        if !is_zero_page(page) {
            let rel = u32::try_from(page_idx)
                .map_err(|_| WorkerError::Uffd("sub-frame page index exceeds u32".into()))?;
            pfns.push(sf_start_pfn + rel);
        }
    }
    if pfns.is_empty() {
        return Ok(None);
    }

    let page_count = u32::try_from(pfns.len())
        .map_err(|_| WorkerError::Uffd("sub-frame page count exceeds u32".into()))?;
    let mut out = Vec::with_capacity(4 + pfns.len() * (4 + HOST_PAGE_SIZE));
    out.extend_from_slice(&page_count.to_le_bytes());
    for &pfn in &pfns {
        out.extend_from_slice(&pfn.to_le_bytes());
    }
    for &pfn in &pfns {
        let rel = (pfn - sf_start_pfn) as usize;
        let off = rel * HOST_PAGE_SIZE;
        out.extend_from_slice(&subframe_slice[off..off + HOST_PAGE_SIZE]);
    }
    Ok(Some(out))
}

fn unpack_subframe_nonzero_pages_into(
    packed_chunk_id: u32,
    subframe_index: u16,
    sf_start_pfn: u32,
    total_pages: usize,
    packed: &[u8],
    dst: &mut [u8],
) -> Result<(), WorkerError> {
    if packed.len() < 4 {
        return Err(WorkerError::EpochFencingViolation(format!(
            "CWUFD03 chunk {packed_chunk_id} subframe {subframe_index} truncated before page_count"
        )));
    }
    let page_count = u32::from_le_bytes([packed[0], packed[1], packed[2], packed[3]]) as usize;
    if page_count == 0 || page_count > total_pages {
        return Err(WorkerError::EpochFencingViolation(format!(
            "CWUFD03 chunk {packed_chunk_id} subframe {subframe_index} page_count {page_count} outside 1..={total_pages}"
        )));
    }
    let index_bytes = page_count.checked_mul(4).ok_or_else(|| {
        WorkerError::EpochFencingViolation("sub-frame index length overflow".into())
    })?;
    let pages_bytes = page_count.checked_mul(HOST_PAGE_SIZE).ok_or_else(|| {
        WorkerError::EpochFencingViolation("sub-frame pages length overflow".into())
    })?;
    let expected_len = 4usize
        .checked_add(index_bytes)
        .and_then(|n| n.checked_add(pages_bytes))
        .ok_or_else(|| {
            WorkerError::EpochFencingViolation("sub-frame payload length overflow".into())
        })?;
    if packed.len() != expected_len {
        return Err(WorkerError::EpochFencingViolation(format!(
            "CWUFD03 chunk {packed_chunk_id} subframe {subframe_index} payload len {} != expected {expected_len}",
            packed.len()
        )));
    }

    let end_pfn = sf_start_pfn + u32::try_from(total_pages).unwrap_or(0);
    let pfn_table = &packed[4..4 + index_bytes];
    let page_data = &packed[4 + index_bytes..];
    let mut prev_pfn: Option<u32> = None;

    for i in 0..page_count {
        let pfn_off = i * 4;
        let pfn = u32::from_le_bytes([
            pfn_table[pfn_off],
            pfn_table[pfn_off + 1],
            pfn_table[pfn_off + 2],
            pfn_table[pfn_off + 3],
        ]);
        if pfn < sf_start_pfn || pfn >= end_pfn {
            return Err(WorkerError::EpochFencingViolation(format!(
                "CWUFD03 chunk {packed_chunk_id} subframe {subframe_index} PFN {pfn} outside {sf_start_pfn}..{end_pfn}"
            )));
        }
        if let Some(prev) = prev_pfn
            && pfn <= prev
        {
            return Err(WorkerError::EpochFencingViolation(format!(
                "CWUFD03 chunk {packed_chunk_id} subframe {subframe_index} has non-ascending PFN {pfn}"
            )));
        }
        prev_pfn = Some(pfn);

        let dst_off = (pfn - sf_start_pfn) as usize * HOST_PAGE_SIZE;
        let src_off = i * HOST_PAGE_SIZE;
        dst[dst_off..dst_off + HOST_PAGE_SIZE]
            .copy_from_slice(&page_data[src_off..src_off + HOST_PAGE_SIZE]);
    }
    Ok(())
}

/// Parse and structurally validate the fixed 36-byte `CWUFD03\0` header.
pub fn parse_cwufd03_header(bytes: &[u8]) -> Result<Cwufd03Header, WorkerError> {
    if bytes.len() < R2_CHUNK_V3_HEADER_BYTES {
        return Err(WorkerError::EpochFencingViolation(format!(
            "CWUFD03 header truncated ({} bytes)",
            bytes.len()
        )));
    }
    if bytes[..R2_CHUNK_MAGIC_V3.len()] != R2_CHUNK_MAGIC_V3 {
        return Err(WorkerError::EpochFencingViolation(
            "CWUFD03 header has invalid magic".into(),
        ));
    }
    let mut base_nonce = [0u8; R2_BASE_NONCE_BYTES];
    base_nonce.copy_from_slice(&bytes[8..16]);
    let packed_chunk_id = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
    let subframe_size_bytes = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
    let logical_byte_len = u32::from_be_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);
    let subframe_count = u16::from_be_bytes([bytes[28], bytes[29]]);
    let flags = u16::from_be_bytes([bytes[30], bytes[31]]);
    let mini_index_ciphertext_len =
        u32::from_be_bytes([bytes[32], bytes[33], bytes[34], bytes[35]]);

    if flags != 0 {
        return Err(WorkerError::EpochFencingViolation(format!(
            "CWUFD03 unsupported header flags {flags}"
        )));
    }
    validate_subframe_size(subframe_size_bytes)
        .map_err(|err| WorkerError::EpochFencingViolation(err.to_string()))?;
    if logical_byte_len == 0
        || logical_byte_len > MAX_CHUNK_BYTES
        || !logical_byte_len.is_multiple_of(u32::try_from(HOST_PAGE_SIZE).unwrap_or(4096))
    {
        return Err(WorkerError::EpochFencingViolation(format!(
            "CWUFD03 invalid logical_byte_len {logical_byte_len}"
        )));
    }
    let expected_subframes = logical_byte_len.div_ceil(subframe_size_bytes);
    if u32::from(subframe_count) != expected_subframes
        || usize::from(subframe_count) > MAX_SUBFRAMES_PER_CHUNK
    {
        return Err(WorkerError::EpochFencingViolation(format!(
            "CWUFD03 subframe_count {subframe_count} does not match expected {expected_subframes}"
        )));
    }
    let expected_idx_ct =
        usize::from(subframe_count) * CWUFD03_INDEX_ENTRY_BYTES + R2_AEAD_TAG_BYTES;
    if mini_index_ciphertext_len as usize != expected_idx_ct {
        return Err(WorkerError::EpochFencingViolation(format!(
            "CWUFD03 mini_index_ciphertext_len {mini_index_ciphertext_len} != expected {expected_idx_ct}"
        )));
    }

    Ok(Cwufd03Header {
        base_nonce,
        packed_chunk_id,
        subframe_size_bytes,
        logical_byte_len,
        subframe_count,
        flags,
        mini_index_ciphertext_len,
    })
}

/// Seal a logical RAM chunk into a `CWUFD03\0` object using
/// [`DEFAULT_SUBFRAME_BYTES`] (128 KiB) zstd+AEAD sub-frames and a compact
/// authenticated mini-index.
pub fn encrypt_r2_chunk_v3(
    dek: &[u8; R2_AES_256_KEY_BYTES],
    base_nonce: [u8; R2_BASE_NONCE_BYTES],
    organization_id: &str,
    snapshot_id: &str,
    chunk_size_bytes: u32,
    descriptor: &ChunkDescriptor,
    plaintext: &[u8],
) -> Result<Vec<u8>, WorkerError> {
    encrypt_r2_chunk_v3_with_subframe_size(
        dek,
        base_nonce,
        organization_id,
        snapshot_id,
        chunk_size_bytes,
        DEFAULT_SUBFRAME_BYTES,
        descriptor,
        plaintext,
    )
}

/// Seal a logical RAM chunk into a `CWUFD03\0` object with an explicit
/// power-of-two `subframe_size_bytes` in `64 KiB..=256 KiB`.
#[allow(clippy::too_many_arguments)]
pub fn encrypt_r2_chunk_v3_with_subframe_size(
    dek: &[u8; R2_AES_256_KEY_BYTES],
    base_nonce: [u8; R2_BASE_NONCE_BYTES],
    organization_id: &str,
    snapshot_id: &str,
    chunk_size_bytes: u32,
    subframe_size_bytes: u32,
    descriptor: &ChunkDescriptor,
    plaintext: &[u8],
) -> Result<Vec<u8>, WorkerError> {
    validate_chunk_size(chunk_size_bytes)?;
    validate_subframe_size(subframe_size_bytes)?;
    let expected_len = usize::try_from(descriptor.byte_len)
        .map_err(|_| WorkerError::InvalidRequest("chunk byte_len exceeds usize".into()))?;
    if plaintext.len() != expected_len {
        return Err(WorkerError::InvalidRequest(format!(
            "chunk {} plaintext length {} does not match descriptor {}",
            descriptor.chunk_index,
            plaintext.len(),
            descriptor.byte_len
        )));
    }
    if sha256_hex(plaintext) != descriptor.sha256_hex {
        return Err(WorkerError::InvalidRequest(format!(
            "chunk {} plaintext SHA-256 does not match descriptor",
            descriptor.chunk_index
        )));
    }

    let subframe_count_u32 = descriptor.byte_len.div_ceil(subframe_size_bytes);
    let subframe_count = u16::try_from(subframe_count_u32)
        .map_err(|_| WorkerError::InvalidRequest("CWUFD03 subframe_count exceeds u16".into()))?;
    let mini_index_plain_len = usize::from(subframe_count) * CWUFD03_INDEX_ENTRY_BYTES;
    let mini_index_ct_len = u32::try_from(mini_index_plain_len + R2_AEAD_TAG_BYTES)
        .map_err(|_| WorkerError::Uffd("CWUFD03 mini-index length exceeds u32".into()))?;
    let header = Cwufd03Header {
        base_nonce,
        packed_chunk_id: descriptor.chunk_index,
        subframe_size_bytes,
        logical_byte_len: descriptor.byte_len,
        subframe_count,
        flags: 0,
        mini_index_ciphertext_len: mini_index_ct_len,
    };

    let cipher = Aes256Gcm::new_from_slice(dek)
        .map_err(|_| WorkerError::Uffd("failed to initialize AES-256-GCM cipher".into()))?;

    let mut body = Vec::new();
    let mut entries = Vec::with_capacity(usize::from(subframe_count));
    let mut cursor = u32::try_from(R2_CHUNK_V3_HEADER_BYTES)
        .ok()
        .and_then(|n| n.checked_add(mini_index_ct_len))
        .ok_or_else(|| WorkerError::Uffd("CWUFD03 body offset overflow".into()))?;
    let sf_size_usize = usize::try_from(subframe_size_bytes)
        .map_err(|_| WorkerError::Uffd("subframe_size_bytes exceeds usize".into()))?;

    for sf_idx in 0..subframe_count {
        let sf_off = usize::from(sf_idx) * sf_size_usize;
        let sf_len = expected_len.saturating_sub(sf_off).min(sf_size_usize);
        let sf_slice = &plaintext[sf_off..sf_off + sf_len];
        let (sf_start_pfn, _pages) =
            subframe_pfn_bounds(descriptor.chunk_index, chunk_size_bytes, sf_off, sf_len)?;

        let Some(packed) = pack_subframe_nonzero_pages(sf_start_pfn, sf_slice)? else {
            entries.push(SubframeIndexEntry {
                file_offset: 0,
                sealed_len: 0,
                uncompressed_len: 0,
            });
            continue;
        };

        let uncompressed_len = u32::try_from(packed.len()).map_err(|_| {
            WorkerError::Uffd("CWUFD03 subframe uncompressed_len exceeds u32".into())
        })?;
        let compressed = compress_zstd_level1(&packed);
        let max_comp = max_packed_bytes_for_chunk(sf_len) + MAX_SUBFRAME_ZSTD_OVERHEAD_BYTES;
        if compressed.len() > max_comp {
            return Err(WorkerError::Uffd(format!(
                "CWUFD03 subframe {sf_idx} compressed length {} exceeds cap {max_comp}",
                compressed.len()
            )));
        }
        let compressed_len = u32::try_from(compressed.len())
            .map_err(|_| WorkerError::Uffd("CWUFD03 subframe compressed_len exceeds u32".into()))?;

        let aad = encode_subframe_aad_v3(
            organization_id,
            snapshot_id,
            descriptor.chunk_index,
            sf_idx,
            cursor,
            compressed_len,
            uncompressed_len,
            &descriptor.sha256_hex,
        )?;
        let nonce_bytes = derive_subframe_nonce_v3(base_nonce, descriptor.chunk_index, sf_idx);
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &compressed,
                    aad: &aad,
                },
            )
            .map_err(|_| WorkerError::Uffd("CWUFD03 subframe AEAD encryption failed".into()))?;

        let sealed_len = u32::try_from(ct.len()).map_err(|_| {
            WorkerError::Uffd("CWUFD03 subframe ciphertext length exceeds u32".into())
        })?;
        entries.push(SubframeIndexEntry {
            file_offset: cursor,
            sealed_len,
            uncompressed_len,
        });
        cursor = cursor
            .checked_add(sealed_len)
            .ok_or_else(|| WorkerError::Uffd("CWUFD03 sealed chunk exceeds u32 size".into()))?;
        body.extend_from_slice(&ct);
    }

    let mut index_plain = Vec::with_capacity(mini_index_plain_len);
    for entry in &entries {
        index_plain.extend_from_slice(&entry.file_offset.to_be_bytes());
        index_plain.extend_from_slice(&entry.sealed_len.to_be_bytes());
        index_plain.extend_from_slice(&entry.uncompressed_len.to_be_bytes());
    }
    let idx_aad = encode_mini_index_aad_v3(
        organization_id,
        snapshot_id,
        &header,
        &descriptor.sha256_hex,
    )?;
    let idx_nonce =
        derive_subframe_nonce_v3(base_nonce, descriptor.chunk_index, MINI_INDEX_SUBFRAME_ID);
    let idx_ct = cipher
        .encrypt(
            Nonce::from_slice(&idx_nonce),
            Payload {
                msg: &index_plain,
                aad: &idx_aad,
            },
        )
        .map_err(|_| WorkerError::Uffd("CWUFD03 mini-index AEAD encryption failed".into()))?;

    let mut sealed = Vec::with_capacity(R2_CHUNK_V3_HEADER_BYTES + idx_ct.len() + body.len());
    sealed.extend_from_slice(&R2_CHUNK_MAGIC_V3);
    sealed.extend_from_slice(&header.base_nonce);
    sealed.extend_from_slice(&header.packed_chunk_id.to_be_bytes());
    sealed.extend_from_slice(&header.subframe_size_bytes.to_be_bytes());
    sealed.extend_from_slice(&header.logical_byte_len.to_be_bytes());
    sealed.extend_from_slice(&header.subframe_count.to_be_bytes());
    sealed.extend_from_slice(&header.flags.to_be_bytes());
    sealed.extend_from_slice(&header.mini_index_ciphertext_len.to_be_bytes());
    sealed.extend_from_slice(&idx_ct);
    sealed.extend_from_slice(&body);
    Ok(sealed)
}

/// Authenticate and decrypt the `CWUFD03\0` mini-index from an initial prefix
/// slice (typically a 4 KiB HTTP `Range: bytes=0-4095` response or a full object).
pub fn decrypt_mini_index_v3(
    dek: &[u8; R2_AES_256_KEY_BYTES],
    organization_id: &str,
    snapshot_id: &str,
    descriptor: &ChunkDescriptor,
    prefix_bytes: &[u8],
) -> Result<Cwufd03MiniIndex, WorkerError> {
    let header = parse_cwufd03_header(prefix_bytes)?;
    if header.packed_chunk_id != descriptor.chunk_index {
        return Err(WorkerError::EpochFencingViolation(format!(
            "CWUFD03 chunk index mismatch: header={}, expected={}",
            header.packed_chunk_id, descriptor.chunk_index
        )));
    }
    if header.logical_byte_len != descriptor.byte_len {
        return Err(WorkerError::EpochFencingViolation(format!(
            "CWUFD03 logical_byte_len mismatch: header={}, expected={}",
            header.logical_byte_len, descriptor.byte_len
        )));
    }
    let idx_end = R2_CHUNK_V3_HEADER_BYTES
        .checked_add(header.mini_index_ciphertext_len as usize)
        .ok_or_else(|| WorkerError::Uffd("CWUFD03 mini-index end overflow".into()))?;
    if prefix_bytes.len() < idx_end {
        return Err(WorkerError::EpochFencingViolation(format!(
            "CWUFD03 prefix truncated: got {} bytes, need {idx_end}",
            prefix_bytes.len()
        )));
    }

    let idx_aad = encode_mini_index_aad_v3(
        organization_id,
        snapshot_id,
        &header,
        &descriptor.sha256_hex,
    )?;
    let idx_nonce = derive_subframe_nonce_v3(
        header.base_nonce,
        descriptor.chunk_index,
        MINI_INDEX_SUBFRAME_ID,
    );
    let cipher = Aes256Gcm::new_from_slice(dek)
        .map_err(|_| WorkerError::Uffd("failed to initialize AES-256-GCM cipher".into()))?;
    let plain = cipher
        .decrypt(
            Nonce::from_slice(&idx_nonce),
            Payload {
                msg: &prefix_bytes[R2_CHUNK_V3_HEADER_BYTES..idx_end],
                aad: &idx_aad,
            },
        )
        .map_err(|_| {
            WorkerError::EpochFencingViolation(format!(
                "CWUFD03 mini-index AEAD authentication failed for org={organization_id} snapshot={snapshot_id} chunk={}",
                descriptor.chunk_index
            ))
        })?;

    let expected_plain_len = usize::from(header.subframe_count) * CWUFD03_INDEX_ENTRY_BYTES;
    if plain.len() != expected_plain_len {
        return Err(WorkerError::EpochFencingViolation(format!(
            "CWUFD03 mini-index plaintext len {} != expected {expected_plain_len}",
            plain.len()
        )));
    }

    let mut entries = Vec::with_capacity(usize::from(header.subframe_count));
    let mut cursor = u32::try_from(idx_end)
        .map_err(|_| WorkerError::Uffd("CWUFD03 body start exceeds u32".into()))?;
    let sf_size_usize = usize::try_from(header.subframe_size_bytes)
        .map_err(|_| WorkerError::Uffd("CWUFD03 subframe_size_bytes exceeds usize".into()))?;
    let logical_len_usize = usize::try_from(header.logical_byte_len)
        .map_err(|_| WorkerError::Uffd("CWUFD03 logical_byte_len exceeds usize".into()))?;

    for sf_idx in 0..header.subframe_count {
        let base = usize::from(sf_idx) * CWUFD03_INDEX_ENTRY_BYTES;
        let file_offset = u32::from_be_bytes([
            plain[base],
            plain[base + 1],
            plain[base + 2],
            plain[base + 3],
        ]);
        let sealed_len = u32::from_be_bytes([
            plain[base + 4],
            plain[base + 5],
            plain[base + 6],
            plain[base + 7],
        ]);
        let uncompressed_len = u32::from_be_bytes([
            plain[base + 8],
            plain[base + 9],
            plain[base + 10],
            plain[base + 11],
        ]);

        if sealed_len == 0 {
            if file_offset != 0 || uncompressed_len != 0 {
                return Err(WorkerError::EpochFencingViolation(format!(
                    "CWUFD03 zero subframe {sf_idx} has non-zero offset/length"
                )));
            }
        } else {
            let sf_off = usize::from(sf_idx) * sf_size_usize;
            let sf_len = logical_len_usize.saturating_sub(sf_off).min(sf_size_usize);
            let max_uncomp = max_packed_bytes_for_chunk(sf_len);
            let max_comp = max_uncomp + MAX_SUBFRAME_ZSTD_OVERHEAD_BYTES;
            let sealed_usize = sealed_len as usize;
            if sealed_usize < R2_AEAD_TAG_BYTES
                || sealed_usize - R2_AEAD_TAG_BYTES > max_comp
                || uncompressed_len as usize > max_uncomp
            {
                return Err(WorkerError::EpochFencingViolation(format!(
                    "CWUFD03 subframe {sf_idx} lengths exceed bounds"
                )));
            }
            if file_offset != cursor {
                return Err(WorkerError::EpochFencingViolation(format!(
                    "CWUFD03 subframe {sf_idx} offset {file_offset} != expected contiguous {cursor}"
                )));
            }
            cursor = cursor.checked_add(sealed_len).ok_or_else(|| {
                WorkerError::EpochFencingViolation("CWUFD03 mini-index offset overflow".into())
            })?;
        }

        entries.push(SubframeIndexEntry {
            file_offset,
            sealed_len,
            uncompressed_len,
        });
    }

    Ok(Cwufd03MiniIndex {
        header,
        entries,
        total_sealed_bytes: cursor,
    })
}

/// Authenticate, decrypt, bounded-decompress, and unpack a single `CWUFD03\0`
/// sub-frame fetched via bounded HTTP `Range:` GET.
#[allow(clippy::too_many_arguments)]
pub fn decrypt_subframe_v3(
    dek: &[u8; R2_AES_256_KEY_BYTES],
    organization_id: &str,
    snapshot_id: &str,
    chunk_size_bytes: u32,
    descriptor: &ChunkDescriptor,
    mini_index: &Cwufd03MiniIndex,
    subframe_index: u16,
    sealed_subframe: &[u8],
) -> Result<Vec<u8>, WorkerError> {
    let (sf_off, sf_len) = mini_index.subframe_logical_range(subframe_index)?;
    let entry = mini_index.entry(subframe_index).ok_or_else(|| {
        WorkerError::Uffd(format!("CWUFD03 missing mini-index entry {subframe_index}"))
    })?;
    if entry.is_zero() {
        if !sealed_subframe.is_empty() {
            return Err(WorkerError::EpochFencingViolation(format!(
                "CWUFD03 zero subframe {subframe_index} received {} unexpected bytes",
                sealed_subframe.len()
            )));
        }
        return Ok(vec![0u8; sf_len]);
    }
    if sealed_subframe.len() != entry.sealed_len as usize {
        return Err(WorkerError::EpochFencingViolation(format!(
            "CWUFD03 subframe {subframe_index} length {} != indexed {}",
            sealed_subframe.len(),
            entry.sealed_len
        )));
    }

    let compressed_len = entry
        .sealed_len
        .checked_sub(u32::try_from(R2_AEAD_TAG_BYTES).unwrap_or(16))
        .ok_or_else(|| {
            WorkerError::EpochFencingViolation("CWUFD03 subframe shorter than AEAD tag".into())
        })?;
    let aad = encode_subframe_aad_v3(
        organization_id,
        snapshot_id,
        descriptor.chunk_index,
        subframe_index,
        entry.file_offset,
        compressed_len,
        entry.uncompressed_len,
        &descriptor.sha256_hex,
    )?;
    let nonce_bytes = derive_subframe_nonce_v3(
        mini_index.header.base_nonce,
        descriptor.chunk_index,
        subframe_index,
    );
    let cipher = Aes256Gcm::new_from_slice(dek)
        .map_err(|_| WorkerError::Uffd("failed to initialize AES-256-GCM cipher".into()))?;
    let compressed = cipher
        .decrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: sealed_subframe,
                aad: &aad,
            },
        )
        .map_err(|_| {
            WorkerError::EpochFencingViolation(format!(
                "CWUFD03 subframe AEAD authentication failed for org={organization_id} snapshot={snapshot_id} chunk={} subframe={subframe_index}",
                descriptor.chunk_index
            ))
        })?;

    if compressed.len() != compressed_len as usize {
        return Err(WorkerError::EpochFencingViolation(format!(
            "CWUFD03 subframe {subframe_index} decrypted len {} != expected {compressed_len}",
            compressed.len()
        )));
    }

    let max_uncomp = max_packed_bytes_for_chunk(sf_len);
    let packed = decompress_zstd_bounded(&compressed, max_uncomp)?;
    if packed.len() != entry.uncompressed_len as usize {
        return Err(WorkerError::EpochFencingViolation(format!(
            "CWUFD03 subframe {subframe_index} decompressed len {} != indexed {}",
            packed.len(),
            entry.uncompressed_len
        )));
    }

    let (sf_start_pfn, total_pages) =
        subframe_pfn_bounds(descriptor.chunk_index, chunk_size_bytes, sf_off, sf_len)?;
    let mut out = vec![0u8; sf_len];
    unpack_subframe_nonzero_pages_into(
        descriptor.chunk_index,
        subframe_index,
        sf_start_pfn,
        total_pages,
        &packed,
        &mut out,
    )?;
    Ok(out)
}

/// Authenticate, decrypt, bounded-decompress, unpack, and SHA-256-verify a
/// complete `CWUFD03\0` R2 chunk object (used by whole-chunk background prefetch).
pub fn decrypt_r2_chunk_v3(
    dek: &[u8; R2_AES_256_KEY_BYTES],
    organization_id: &str,
    snapshot_id: &str,
    chunk_size_bytes: u32,
    descriptor: &ChunkDescriptor,
    sealed: &[u8],
) -> Result<Vec<u8>, WorkerError> {
    let mini_index = decrypt_mini_index_v3(dek, organization_id, snapshot_id, descriptor, sealed)?;
    if sealed.len() != mini_index.total_sealed_bytes as usize {
        return Err(WorkerError::EpochFencingViolation(format!(
            "CWUFD03 chunk {snapshot_id}:chunk:{} length {} != indexed total {}",
            descriptor.chunk_index,
            sealed.len(),
            mini_index.total_sealed_bytes
        )));
    }

    let expected_logical_len = usize::try_from(descriptor.byte_len)
        .map_err(|_| WorkerError::Uffd("chunk byte_len exceeds usize".into()))?;
    let mut logical = vec![0u8; expected_logical_len];

    for (idx, entry) in mini_index.entries.iter().enumerate() {
        if entry.is_zero() {
            continue;
        }
        let sf_idx = u16::try_from(idx)
            .map_err(|_| WorkerError::Uffd("CWUFD03 subframe index exceeds u16".into()))?;
        let (sf_off, sf_len) = mini_index.subframe_logical_range(sf_idx)?;
        let start = entry.file_offset as usize;
        let end = start
            .checked_add(entry.sealed_len as usize)
            .ok_or_else(|| WorkerError::EpochFencingViolation("CWUFD03 range overflow".into()))?;
        let sf_bytes = decrypt_subframe_v3(
            dek,
            organization_id,
            snapshot_id,
            chunk_size_bytes,
            descriptor,
            &mini_index,
            sf_idx,
            &sealed[start..end],
        )?;
        logical[sf_off..sf_off + sf_len].copy_from_slice(&sf_bytes);
    }

    if sha256_hex(&logical) != descriptor.sha256_hex {
        return Err(WorkerError::Uffd(format!(
            "unpacked CWUFD03 chunk {snapshot_id}:chunk:{} failed SHA-256 verification",
            descriptor.chunk_index
        )));
    }
    Ok(logical)
}

#[cfg(test)]
#[path = "uffd_subframe_tests.rs"]
mod tests;
