//! Zero-page-stripped, zstd-compressed, AEAD-sealed packed 16 MiB chunk format
//! (`CWUFD02\0`) for cold R2 UFFD wakes (#8539).
//!
//! Wire format (`CWUFD02\0`):
//! - `[0..8]`:   magic `b"CWUFD02\0"`
//! - `[8..16]`:  `base_nonce` (8 bytes; 96-bit AES-GCM nonce is `base_nonce || packed_chunk_id.to_be_bytes()`)
//! - `[16..20]`: `packed_chunk_id: u32` (big-endian; matches `ChunkDescriptor::chunk_index`)
//! - `[20..24]`: `compressed_len: u32` (big-endian; exact zstd frame byte length)
//! - `[24..28]`: `uncompressed_len: u32` (big-endian; exact packed plaintext byte length, strictly capped)
//! - `[28..]`:   AES-256-GCM ciphertext (`compressed_len + 16` bytes including auth tag)
//!
//! AEAD AAD binds `(domain_prefix, org_id, snapshot_id, packed_chunk_id,
//! compressed_len, uncompressed_sha256)` with length-prefixed fields so
//! cross-tenant substitution, cross-snapshot substitution, chunk reordering,
//! and length tampering fail authentication before decompression runs.
//!
//! Uncompressed packed payload (inside the zstd frame):
//! - `[0..4]`: `page_count: u32` (little-endian)
//! - `[4 .. 4 + page_count * 4]`: strictly ascending `[guest_pfn: u32]` (little-endian),
//!   each bounded to this logical chunk's PFN range
//! - `[4 + page_count * 4 ..]`: contiguous non-zero 4 KiB pages (`page_count * 4096` bytes)

use std::io::Read as _;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use ruzstd::decoding::StreamingDecoder;
use ruzstd::encoding::{CompressionLevel, compress_to_vec};

use crate::error::WorkerError;
use crate::types::validate_vm_id;
use crate::uffd::{ChunkDescriptor, HOST_PAGE_SIZE, MAX_CHUNK_BYTES, MIN_CHUNK_BYTES, sha256_hex};
use crate::uffd_r2::{
    R2_AEAD_TAG_BYTES, R2_AES_256_KEY_BYTES, R2_BASE_NONCE_BYTES, validate_org_id,
};

/// Fixed 8-byte binary header magic for zero-stripped zstd-packed AEAD chunks.
pub const R2_CHUNK_MAGIC_V2: [u8; 8] = *b"CWUFD02\0";
/// Default logical chunk size for `CWUFD02\0` packed R2 uploads (16 MiB).
pub const DEFAULT_PACKED_CHUNK_BYTES: u32 = 16 * 1024 * 1024;
/// Fixed header size for `CWUFD02\0`:
/// 8B magic + 8B base_nonce + 4B packed_chunk_id + 4B compressed_len + 4B uncompressed_len.
pub const R2_CHUNK_V2_HEADER_BYTES: usize = R2_CHUNK_MAGIC_V2.len() + R2_BASE_NONCE_BYTES + 12;
/// Hard upper bound on any uncompressed packed `CWUFD02\0` payload (16 MiB
/// logical chunk with all 4,096 pages non-zero + 4-byte count + 4-byte PFN per page).
pub const MAX_PACKED_UNCOMPRESSED_BYTES: usize =
    4 + (MAX_CHUNK_BYTES as usize / HOST_PAGE_SIZE) * (4 + HOST_PAGE_SIZE);
/// Hard upper bound on compressed payload size accepted for a single `CWUFD02\0` object
/// (allows slight zstd framing overhead on incompressible 16 MiB chunks).
pub const MAX_PACKED_COMPRESSED_BYTES: usize = MAX_PACKED_UNCOMPRESSED_BYTES + 64 * 1024;

const AAD_DOMAIN_PREFIX_V2: &[u8] = b"cwuffd-r2-v2\0";

/// R2 wire chunk encoding format.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum R2ChunkFormat {
    /// Legacy `CWUFD01\0` raw uncompressed AEAD chunk.
    V1Raw,
    /// `CWUFD02\0` 4 KiB zero-page-stripped, zstd level 1 compressed, AEAD chunk.
    #[default]
    V2PackedZstd,
}

/// Fast word-aligned check for an all-zero 4 KiB page.
#[inline]
pub fn is_zero_page(page: &[u8]) -> bool {
    let (chunks, remainder) = page.as_chunks::<8>();
    if chunks.iter().any(|&chunk| u64::from_ne_bytes(chunk) != 0) {
        return false;
    }
    remainder.iter().all(|&b| b == 0)
}

/// Validate `chunk_size_bytes` is a power of two within `MIN_CHUNK_BYTES..=MAX_CHUNK_BYTES`.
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

/// Compute `(start_pfn, page_count)` for a logical chunk.
fn chunk_pfn_bounds(
    packed_chunk_id: u32,
    chunk_size_bytes: u32,
    logical_byte_len: usize,
) -> Result<(u32, usize), WorkerError> {
    validate_chunk_size(chunk_size_bytes)?;
    if logical_byte_len == 0
        || !logical_byte_len.is_multiple_of(HOST_PAGE_SIZE)
        || logical_byte_len > chunk_size_bytes as usize
    {
        return Err(WorkerError::InvalidRequest(format!(
            "logical chunk byte_len {logical_byte_len} must be non-zero, {HOST_PAGE_SIZE}-byte aligned, and <= {chunk_size_bytes}"
        )));
    }
    let pages_per_chunk = u64::from(chunk_size_bytes) / (HOST_PAGE_SIZE as u64);
    let start_pfn_u64 = u64::from(packed_chunk_id)
        .checked_mul(pages_per_chunk)
        .ok_or_else(|| WorkerError::Uffd("packed chunk start PFN overflow".into()))?;
    let page_count = logical_byte_len / HOST_PAGE_SIZE;
    let end_pfn_u64 = start_pfn_u64
        .checked_add(page_count as u64)
        .ok_or_else(|| WorkerError::Uffd("packed chunk end PFN overflow".into()))?;
    if end_pfn_u64 > u64::from(u32::MAX) {
        return Err(WorkerError::Uffd(
            "packed chunk guest PFN exceeds u32::MAX".into(),
        ));
    }
    let start_pfn = u32::try_from(start_pfn_u64)
        .map_err(|_| WorkerError::Uffd("packed chunk start PFN exceeds u32::MAX".into()))?;
    Ok((start_pfn, page_count))
}

/// Maximum valid uncompressed packed payload size for a logical chunk of
/// `logical_byte_len` bytes.
pub fn max_packed_bytes_for_chunk(logical_byte_len: usize) -> usize {
    let max_pages = logical_byte_len / HOST_PAGE_SIZE;
    4 + max_pages * (4 + HOST_PAGE_SIZE)
}

/// Strip all-zero 4 KiB pages from `logical_chunk` and pack the non-zero pages
/// alongside their `[guest_pfn: u32]` index.
pub fn pack_nonzero_pages(
    packed_chunk_id: u32,
    chunk_size_bytes: u32,
    logical_chunk: &[u8],
) -> Result<(Vec<u8>, u32), WorkerError> {
    let (start_pfn, total_pages) =
        chunk_pfn_bounds(packed_chunk_id, chunk_size_bytes, logical_chunk.len())?;

    let mut pfns: Vec<u32> = Vec::new();
    for page_idx in 0..total_pages {
        let off = page_idx * HOST_PAGE_SIZE;
        let page = &logical_chunk[off..off + HOST_PAGE_SIZE];
        if !is_zero_page(page) {
            let rel = u32::try_from(page_idx)
                .map_err(|_| WorkerError::Uffd("page index exceeds u32".into()))?;
            pfns.push(start_pfn + rel);
        }
    }

    let page_count = u32::try_from(pfns.len())
        .map_err(|_| WorkerError::Uffd("packed page count exceeds u32".into()))?;
    let total_len = 4 + pfns.len() * (4 + HOST_PAGE_SIZE);
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&page_count.to_le_bytes());
    for &pfn in &pfns {
        out.extend_from_slice(&pfn.to_le_bytes());
    }
    for &pfn in &pfns {
        let rel = (pfn - start_pfn) as usize;
        let off = rel * HOST_PAGE_SIZE;
        out.extend_from_slice(&logical_chunk[off..off + HOST_PAGE_SIZE]);
    }
    Ok((out, page_count))
}

/// Pack a pre-filtered list of `(guest_pfn, page_bytes)` pairs (e.g. produced
/// directly by scanning `SEEK_DATA` extents at 4 KiB granularity) into the
/// `CWUFD02\0` uncompressed packed payload format.
pub fn pack_sparse_page_entries(
    packed_chunk_id: u32,
    chunk_size_bytes: u32,
    logical_byte_len: usize,
    pages: &[(u32, &[u8])],
) -> Result<Vec<u8>, WorkerError> {
    let (start_pfn, total_pages) =
        chunk_pfn_bounds(packed_chunk_id, chunk_size_bytes, logical_byte_len)?;
    let end_pfn = start_pfn + u32::try_from(total_pages).unwrap_or(0);

    let mut prev_pfn: Option<u32> = None;
    for &(pfn, bytes) in pages {
        if bytes.len() != HOST_PAGE_SIZE {
            return Err(WorkerError::InvalidRequest(format!(
                "packed page for PFN {pfn} must be {HOST_PAGE_SIZE} bytes, got {}",
                bytes.len()
            )));
        }
        if pfn < start_pfn || pfn >= end_pfn {
            return Err(WorkerError::InvalidRequest(format!(
                "packed PFN {pfn} outside chunk {packed_chunk_id} range {start_pfn}..{end_pfn}"
            )));
        }
        if let Some(prev) = prev_pfn
            && pfn <= prev
        {
            return Err(WorkerError::InvalidRequest(format!(
                "packed PFNs must be strictly ascending ({pfn} after {prev})"
            )));
        }
        prev_pfn = Some(pfn);
    }

    let page_count = u32::try_from(pages.len())
        .map_err(|_| WorkerError::Uffd("packed page count exceeds u32".into()))?;
    let mut out = Vec::with_capacity(4 + pages.len() * (4 + HOST_PAGE_SIZE));
    out.extend_from_slice(&page_count.to_le_bytes());
    for &(pfn, _) in pages {
        out.extend_from_slice(&pfn.to_le_bytes());
    }
    for &(_, bytes) in pages {
        out.extend_from_slice(bytes);
    }
    Ok(out)
}

/// Unpack a `CWUFD02\0` uncompressed packed payload into a zero-filled logical
/// chunk of `expected_byte_len` bytes, strictly validating PFN bounds and ordering.
pub fn unpack_nonzero_pages(
    packed_chunk_id: u32,
    chunk_size_bytes: u32,
    expected_byte_len: usize,
    packed: &[u8],
) -> Result<Vec<u8>, WorkerError> {
    let (start_pfn, total_pages) =
        chunk_pfn_bounds(packed_chunk_id, chunk_size_bytes, expected_byte_len)?;
    let end_pfn = start_pfn + u32::try_from(total_pages).unwrap_or(0);

    if packed.len() < 4 {
        return Err(WorkerError::EpochFencingViolation(format!(
            "packed chunk {packed_chunk_id} truncated before page_count"
        )));
    }
    let page_count = u32::from_le_bytes([packed[0], packed[1], packed[2], packed[3]]) as usize;
    if page_count > total_pages {
        return Err(WorkerError::EpochFencingViolation(format!(
            "packed chunk {packed_chunk_id} page_count {page_count} exceeds logical chunk capacity {total_pages}"
        )));
    }
    let index_bytes = page_count
        .checked_mul(4)
        .ok_or_else(|| WorkerError::EpochFencingViolation("packed index length overflow".into()))?;
    let pages_bytes = page_count
        .checked_mul(HOST_PAGE_SIZE)
        .ok_or_else(|| WorkerError::EpochFencingViolation("packed pages length overflow".into()))?;
    let expected_packed_len = 4usize
        .checked_add(index_bytes)
        .and_then(|n| n.checked_add(pages_bytes))
        .ok_or_else(|| {
            WorkerError::EpochFencingViolation("packed payload length overflow".into())
        })?;
    if packed.len() != expected_packed_len {
        return Err(WorkerError::EpochFencingViolation(format!(
            "packed chunk {packed_chunk_id} payload length {} does not match expected {expected_packed_len} for {page_count} pages",
            packed.len()
        )));
    }

    let mut logical = vec![0u8; expected_byte_len];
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
        if pfn < start_pfn || pfn >= end_pfn {
            return Err(WorkerError::EpochFencingViolation(format!(
                "packed chunk {packed_chunk_id} contains out-of-range guest PFN {pfn} (expected {start_pfn}..{end_pfn})"
            )));
        }
        if let Some(prev) = prev_pfn
            && pfn <= prev
        {
            return Err(WorkerError::EpochFencingViolation(format!(
                "packed chunk {packed_chunk_id} contains non-ascending or duplicate guest PFN {pfn}"
            )));
        }
        prev_pfn = Some(pfn);

        let dst_off = (pfn - start_pfn) as usize * HOST_PAGE_SIZE;
        let src_off = i * HOST_PAGE_SIZE;
        logical[dst_off..dst_off + HOST_PAGE_SIZE]
            .copy_from_slice(&page_data[src_off..src_off + HOST_PAGE_SIZE]);
    }

    Ok(logical)
}

/// Compress bytes using pure-Rust Zstandard level 1 (`CompressionLevel::Fastest`).
pub fn compress_zstd_level1(input: &[u8]) -> Vec<u8> {
    compress_to_vec(input, CompressionLevel::Fastest)
}

/// Decompress a Zstandard frame with a strict maximum output byte cap
/// (zip-bomb defense). Fails closed immediately if decoded output exceeds
/// `max_bytes` or if the frame is malformed.
pub fn decompress_zstd_bounded(
    compressed: &[u8],
    max_bytes: usize,
) -> Result<Vec<u8>, WorkerError> {
    let cap = max_bytes.min(MAX_PACKED_UNCOMPRESSED_BYTES);
    let mut decoder = StreamingDecoder::new(compressed).map_err(|err| {
        WorkerError::EpochFencingViolation(format!("invalid zstd frame header: {err}"))
    })?;
    let limit = u64::try_from(cap.saturating_add(1)).unwrap_or(u64::MAX);
    let mut out = Vec::new();
    let mut limited = (&mut decoder).take(limit);
    limited.read_to_end(&mut out).map_err(|err| {
        WorkerError::EpochFencingViolation(format!("zstd decompression failed: {err}"))
    })?;
    if out.len() > cap {
        return Err(WorkerError::EpochFencingViolation(format!(
            "decompressed CWUFD02 payload exceeds strict cap of {cap} bytes (zip-bomb defense)"
        )));
    }
    Ok(out)
}

/// Encode canonical length-prefixed AAD for `CWUFD02\0` binding
/// `(org_id, snapshot_id, packed_chunk_id, compressed_len, uncompressed_sha256)`.
pub fn encode_r2_chunk_aad_v2(
    organization_id: &str,
    snapshot_id: &str,
    packed_chunk_id: u32,
    compressed_len: u32,
    uncompressed_sha256: &str,
) -> Result<Vec<u8>, WorkerError> {
    validate_org_id(organization_id)?;
    validate_vm_id(snapshot_id).map_err(WorkerError::InvalidRequest)?;
    let org_bytes = organization_id.as_bytes();
    let snap_bytes = snapshot_id.as_bytes();
    let sha_bytes = uncompressed_sha256.as_bytes();
    let org_len = u32::try_from(org_bytes.len())
        .map_err(|_| WorkerError::InvalidRequest("organization_id too long".into()))?;
    let snap_len = u32::try_from(snap_bytes.len())
        .map_err(|_| WorkerError::InvalidRequest("snapshot_id too long".into()))?;
    let sha_len = u32::try_from(sha_bytes.len())
        .map_err(|_| WorkerError::InvalidRequest("uncompressed_sha256 too long".into()))?;

    let mut out = Vec::with_capacity(
        AAD_DOMAIN_PREFIX_V2.len()
            + 4
            + org_bytes.len()
            + 4
            + snap_bytes.len()
            + 4
            + 4
            + 4
            + sha_bytes.len(),
    );
    out.extend_from_slice(AAD_DOMAIN_PREFIX_V2);
    out.extend_from_slice(&org_len.to_le_bytes());
    out.extend_from_slice(org_bytes);
    out.extend_from_slice(&snap_len.to_le_bytes());
    out.extend_from_slice(snap_bytes);
    out.extend_from_slice(&packed_chunk_id.to_le_bytes());
    out.extend_from_slice(&compressed_len.to_le_bytes());
    out.extend_from_slice(&sha_len.to_le_bytes());
    out.extend_from_slice(sha_bytes);
    Ok(out)
}

fn derive_chunk_nonce_v2(base_nonce: [u8; R2_BASE_NONCE_BYTES], packed_chunk_id: u32) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[..R2_BASE_NONCE_BYTES].copy_from_slice(&base_nonce);
    nonce[R2_BASE_NONCE_BYTES..].copy_from_slice(&packed_chunk_id.to_be_bytes());
    nonce
}

/// Strip all-zero 4 KiB pages from a logical chunk, pack `[guest_pfn: u32]` +
/// non-zero pages, compress with zstd level 1, and seal into a `CWUFD02\0`
/// AES-256-GCM object.
pub fn encrypt_r2_chunk_v2(
    dek: &[u8; R2_AES_256_KEY_BYTES],
    base_nonce: [u8; R2_BASE_NONCE_BYTES],
    organization_id: &str,
    snapshot_id: &str,
    chunk_size_bytes: u32,
    descriptor: &ChunkDescriptor,
    plaintext: &[u8],
) -> Result<Vec<u8>, WorkerError> {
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

    let (packed, _page_count) =
        pack_nonzero_pages(descriptor.chunk_index, chunk_size_bytes, plaintext)?;
    seal_packed_payload_v2(
        dek,
        base_nonce,
        organization_id,
        snapshot_id,
        descriptor.chunk_index,
        &descriptor.sha256_hex,
        &packed,
    )
}

/// Compress an already-packed `[page_count][guest_pfn...][pages...]` payload
/// with zstd level 1 and seal it into a `CWUFD02\0` AES-256-GCM object.
pub fn seal_packed_payload_v2(
    dek: &[u8; R2_AES_256_KEY_BYTES],
    base_nonce: [u8; R2_BASE_NONCE_BYTES],
    organization_id: &str,
    snapshot_id: &str,
    packed_chunk_id: u32,
    uncompressed_sha256: &str,
    packed_payload: &[u8],
) -> Result<Vec<u8>, WorkerError> {
    if packed_payload.len() > MAX_PACKED_UNCOMPRESSED_BYTES {
        return Err(WorkerError::InvalidRequest(format!(
            "packed payload length {} exceeds max {MAX_PACKED_UNCOMPRESSED_BYTES}",
            packed_payload.len()
        )));
    }
    let uncompressed_len = u32::try_from(packed_payload.len()).map_err(|_| {
        WorkerError::InvalidRequest("uncompressed packed length exceeds u32".into())
    })?;
    let compressed = compress_zstd_level1(packed_payload);
    if compressed.len() > MAX_PACKED_COMPRESSED_BYTES {
        return Err(WorkerError::Uffd(format!(
            "compressed CWUFD02 chunk {packed_chunk_id} length {} exceeds max {MAX_PACKED_COMPRESSED_BYTES}",
            compressed.len()
        )));
    }
    let compressed_len = u32::try_from(compressed.len())
        .map_err(|_| WorkerError::Uffd("compressed CWUFD02 length exceeds u32".into()))?;

    let aad = encode_r2_chunk_aad_v2(
        organization_id,
        snapshot_id,
        packed_chunk_id,
        compressed_len,
        uncompressed_sha256,
    )?;
    let nonce_bytes = derive_chunk_nonce_v2(base_nonce, packed_chunk_id);
    let cipher = Aes256Gcm::new_from_slice(dek)
        .map_err(|_| WorkerError::Uffd("failed to initialize AES-256-GCM cipher".into()))?;
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: &compressed,
                aad: &aad,
            },
        )
        .map_err(|_| WorkerError::Uffd("CWUFD02 AEAD encryption failed".into()))?;

    let mut sealed = Vec::with_capacity(R2_CHUNK_V2_HEADER_BYTES + ciphertext.len());
    sealed.extend_from_slice(&R2_CHUNK_MAGIC_V2);
    sealed.extend_from_slice(&base_nonce);
    sealed.extend_from_slice(&packed_chunk_id.to_be_bytes());
    sealed.extend_from_slice(&compressed_len.to_be_bytes());
    sealed.extend_from_slice(&uncompressed_len.to_be_bytes());
    sealed.extend_from_slice(&ciphertext);
    Ok(sealed)
}

/// Authenticate, decrypt, bounded-decompress, unpack, and SHA-256-verify a
/// `CWUFD02\0` sealed R2 chunk object.
pub fn decrypt_r2_chunk_v2(
    dek: &[u8; R2_AES_256_KEY_BYTES],
    organization_id: &str,
    snapshot_id: &str,
    chunk_size_bytes: u32,
    descriptor: &ChunkDescriptor,
    sealed: &[u8],
) -> Result<Vec<u8>, WorkerError> {
    let expected_logical_len = usize::try_from(descriptor.byte_len)
        .map_err(|_| WorkerError::Uffd("chunk byte_len exceeds usize".into()))?;
    if sealed.len() < R2_CHUNK_V2_HEADER_BYTES + R2_AEAD_TAG_BYTES {
        return Err(WorkerError::EpochFencingViolation(format!(
            "sealed CWUFD02 chunk {snapshot_id}:chunk:{} truncated ({} bytes)",
            descriptor.chunk_index,
            sealed.len()
        )));
    }
    if sealed[..R2_CHUNK_MAGIC_V2.len()] != R2_CHUNK_MAGIC_V2 {
        return Err(WorkerError::EpochFencingViolation(format!(
            "sealed CWUFD02 chunk {snapshot_id}:chunk:{} has invalid magic",
            descriptor.chunk_index
        )));
    }

    let mut base_nonce = [0u8; R2_BASE_NONCE_BYTES];
    base_nonce.copy_from_slice(&sealed[8..16]);
    let header_chunk_id = u32::from_be_bytes([sealed[16], sealed[17], sealed[18], sealed[19]]);
    let compressed_len = u32::from_be_bytes([sealed[20], sealed[21], sealed[22], sealed[23]]);
    let uncompressed_len = u32::from_be_bytes([sealed[24], sealed[25], sealed[26], sealed[27]]);

    if header_chunk_id != descriptor.chunk_index {
        return Err(WorkerError::EpochFencingViolation(format!(
            "sealed CWUFD02 chunk index mismatch: header={header_chunk_id}, expected={}",
            descriptor.chunk_index
        )));
    }
    let compressed_len_usize = compressed_len as usize;
    if compressed_len_usize > MAX_PACKED_COMPRESSED_BYTES {
        return Err(WorkerError::EpochFencingViolation(format!(
            "sealed CWUFD02 chunk {snapshot_id}:chunk:{} compressed_len {compressed_len} exceeds cap",
            descriptor.chunk_index
        )));
    }
    let expected_sealed_len = R2_CHUNK_V2_HEADER_BYTES
        .checked_add(compressed_len_usize)
        .and_then(|n| n.checked_add(R2_AEAD_TAG_BYTES))
        .ok_or_else(|| WorkerError::Uffd("sealed CWUFD02 length overflow".into()))?;
    if sealed.len() != expected_sealed_len {
        return Err(WorkerError::EpochFencingViolation(format!(
            "sealed CWUFD02 chunk {snapshot_id}:chunk:{} length {} does not match header expected {expected_sealed_len}",
            descriptor.chunk_index,
            sealed.len()
        )));
    }

    let max_uncompressed =
        max_packed_bytes_for_chunk(expected_logical_len).min(MAX_PACKED_UNCOMPRESSED_BYTES);
    let uncompressed_len_usize = uncompressed_len as usize;
    if uncompressed_len_usize > max_uncompressed {
        return Err(WorkerError::EpochFencingViolation(format!(
            "sealed CWUFD02 chunk {snapshot_id}:chunk:{} uncompressed_len {uncompressed_len} exceeds cap {max_uncompressed}",
            descriptor.chunk_index
        )));
    }

    let aad = encode_r2_chunk_aad_v2(
        organization_id,
        snapshot_id,
        descriptor.chunk_index,
        compressed_len,
        &descriptor.sha256_hex,
    )?;
    let nonce_bytes = derive_chunk_nonce_v2(base_nonce, descriptor.chunk_index);
    let cipher = Aes256Gcm::new_from_slice(dek)
        .map_err(|_| WorkerError::Uffd("failed to initialize AES-256-GCM cipher".into()))?;
    let compressed = cipher
        .decrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: &sealed[R2_CHUNK_V2_HEADER_BYTES..],
                aad: &aad,
            },
        )
        .map_err(|_| {
            WorkerError::EpochFencingViolation(format!(
                "CWUFD02 AEAD authentication failed for org={organization_id} snapshot={snapshot_id} chunk={}",
                descriptor.chunk_index
            ))
        })?;

    if compressed.len() != compressed_len_usize {
        return Err(WorkerError::EpochFencingViolation(format!(
            "decrypted CWUFD02 compressed length {} does not match header {compressed_len_usize}",
            compressed.len()
        )));
    }

    let packed = decompress_zstd_bounded(&compressed, max_uncompressed)?;
    if packed.len() != uncompressed_len_usize {
        return Err(WorkerError::EpochFencingViolation(format!(
            "decompressed CWUFD02 chunk {snapshot_id}:chunk:{} length {} does not match header {uncompressed_len_usize}",
            descriptor.chunk_index,
            packed.len()
        )));
    }

    let logical = unpack_nonzero_pages(
        descriptor.chunk_index,
        chunk_size_bytes,
        expected_logical_len,
        &packed,
    )?;
    if logical.len() != expected_logical_len || sha256_hex(&logical) != descriptor.sha256_hex {
        return Err(WorkerError::Uffd(format!(
            "unpacked CWUFD02 chunk {snapshot_id}:chunk:{} failed SHA-256 verification",
            descriptor.chunk_index
        )));
    }
    Ok(logical)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::uffd_r2::{generate_r2_base_nonce, generate_r2_dek};

    #[test]
    fn pack_and_unpack_strips_zero_pages_and_roundtrips() {
        let chunk_size: u32 = 64 * 1024; // 16 pages
        let mut logical = vec![0u8; chunk_size as usize];
        // Populate pages 1, 7, 15; leave all other 13 pages zero.
        logical[HOST_PAGE_SIZE..HOST_PAGE_SIZE * 2].fill(0x11);
        logical[HOST_PAGE_SIZE * 7..HOST_PAGE_SIZE * 8].fill(0x77);
        logical[HOST_PAGE_SIZE * 15..HOST_PAGE_SIZE * 16].fill(0xEE);

        let (packed, page_count) =
            pack_nonzero_pages(3, chunk_size, &logical).expect("pack non-zero pages");
        assert_eq!(page_count, 3);
        assert_eq!(packed.len(), 4 + 3 * (4 + HOST_PAGE_SIZE));

        let unpacked =
            unpack_nonzero_pages(3, chunk_size, logical.len(), &packed).expect("unpack pages");
        assert_eq!(unpacked, logical);
    }

    #[test]
    fn unpack_rejects_out_of_range_and_duplicate_pfns() {
        let chunk_size: u32 = 16 * 1024; // 4 pages (chunk 1 => PFNs 4..8)
        let page = vec![0xABu8; HOST_PAGE_SIZE];

        // Out-of-range PFN (PFN 3 belongs to chunk 0).
        let mut bad_range = Vec::new();
        bad_range.extend_from_slice(&1u32.to_le_bytes());
        bad_range.extend_from_slice(&3u32.to_le_bytes());
        bad_range.extend_from_slice(&page);
        let err = unpack_nonzero_pages(1, chunk_size, chunk_size as usize, &bad_range)
            .expect_err("out-of-range PFN must fail");
        assert!(matches!(err, WorkerError::EpochFencingViolation(_)));

        // Duplicate PFN (4, 4).
        let mut dup_pfn = Vec::new();
        dup_pfn.extend_from_slice(&2u32.to_le_bytes());
        dup_pfn.extend_from_slice(&4u32.to_le_bytes());
        dup_pfn.extend_from_slice(&4u32.to_le_bytes());
        dup_pfn.extend_from_slice(&page);
        dup_pfn.extend_from_slice(&page);
        let err = unpack_nonzero_pages(1, chunk_size, chunk_size as usize, &dup_pfn)
            .expect_err("duplicate PFN must fail");
        assert!(matches!(err, WorkerError::EpochFencingViolation(_)));
    }

    #[test]
    fn zstd_zip_bomb_exceeding_cap_is_rejected() {
        let huge_zeros = vec![0u8; 512 * 1024];
        let compressed = compress_zstd_level1(&huge_zeros);
        assert!(compressed.len() < 4096);

        let err = decompress_zstd_bounded(&compressed, 64 * 1024)
            .expect_err("decompression past cap must fail closed");
        assert!(matches!(err, WorkerError::EpochFencingViolation(_)));
    }

    #[test]
    fn cwufd02_roundtrip_tamper_and_cross_tenant_rejection() {
        let chunk_size: u32 = 64 * 1024;
        let mut logical = vec![0u8; chunk_size as usize];
        for (i, b) in logical[HOST_PAGE_SIZE * 2..HOST_PAGE_SIZE * 4]
            .iter_mut()
            .enumerate()
        {
            *b = u8::try_from((i % 251) + 1).expect("byte");
        }
        let desc = ChunkDescriptor {
            chunk_index: 5,
            byte_len: chunk_size,
            sha256_hex: sha256_hex(&logical),
        };
        let dek = generate_r2_dek();
        let nonce = generate_r2_base_nonce();

        let sealed = encrypt_r2_chunk_v2(
            &dek,
            nonce,
            "org-alpha",
            "snap-v2",
            chunk_size,
            &desc,
            &logical,
        )
        .expect("encrypt CWUFD02");
        assert_eq!(&sealed[..8], &R2_CHUNK_MAGIC_V2);
        assert!(sealed.len() < logical.len() / 2);

        let decrypted =
            decrypt_r2_chunk_v2(&dek, "org-alpha", "snap-v2", chunk_size, &desc, &sealed)
                .expect("decrypt CWUFD02");
        assert_eq!(decrypted, logical);

        // Cross-tenant AAD substitution fails.
        assert!(matches!(
            decrypt_r2_chunk_v2(&dek, "org-beta", "snap-v2", chunk_size, &desc, &sealed),
            Err(WorkerError::EpochFencingViolation(_))
        ));

        // Cross-snapshot AAD substitution fails.
        assert!(matches!(
            decrypt_r2_chunk_v2(&dek, "org-alpha", "snap-other", chunk_size, &desc, &sealed),
            Err(WorkerError::EpochFencingViolation(_))
        ));

        // Reordered chunk index fails.
        let mut wrong_idx = desc.clone();
        wrong_idx.chunk_index = 6;
        assert!(matches!(
            decrypt_r2_chunk_v2(
                &dek,
                "org-alpha",
                "snap-v2",
                chunk_size,
                &wrong_idx,
                &sealed
            ),
            Err(WorkerError::EpochFencingViolation(_))
        ));

        // Tampered header uncompressed_len above cap fails before decompression.
        let mut oversize_hdr = sealed.clone();
        let huge =
            u32::try_from(max_packed_bytes_for_chunk(chunk_size as usize) + 4096).expect("u32");
        oversize_hdr[24..28].copy_from_slice(&huge.to_be_bytes());
        assert!(matches!(
            decrypt_r2_chunk_v2(
                &dek,
                "org-alpha",
                "snap-v2",
                chunk_size,
                &desc,
                &oversize_hdr
            ),
            Err(WorkerError::EpochFencingViolation(_))
        ));

        // Ciphertext bitflip fails AEAD authentication.
        let mut bitflip = sealed.clone();
        let last = bitflip.len() - 1;
        bitflip[last] ^= 0x01;
        assert!(matches!(
            decrypt_r2_chunk_v2(&dek, "org-alpha", "snap-v2", chunk_size, &desc, &bitflip),
            Err(WorkerError::EpochFencingViolation(_))
        ));
    }
}
