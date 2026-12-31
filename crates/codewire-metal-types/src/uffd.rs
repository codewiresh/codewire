//! Shared UFFD lazy-paging manifest, stats, and digest types (#8109 Milestone 3).

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::error::WorkerError;
use crate::types::validate_vm_id;

/// Standard Linux host page size (4 KiB).
pub const HOST_PAGE_SIZE: usize = 4096;
/// Minimum permitted sparse RAM chunk size (4 KiB).
pub const MIN_CHUNK_BYTES: u32 = 4 * 1024;
/// Default sparse RAM chunk size (1 MiB), aligned with `ram_blob.rs`.
pub const DEFAULT_CHUNK_BYTES: u32 = 1024 * 1024;
/// Maximum permitted sparse RAM chunk size (16 MiB).
pub const MAX_CHUNK_BYTES: u32 = 16 * 1024 * 1024;
/// Default bounded concurrency for background UFFD prefetch workers (#8539).
pub const DEFAULT_PREFETCH_CONCURRENCY: usize = 8;
/// Maximum permitted concurrency for background UFFD prefetch workers.
pub const MAX_PREFETCH_CONCURRENCY: usize = 16;
/// HTTP header carrying the caller's organization ID on peer chunk fetches.
pub const SNAPSHOT_ORG_HEADER: &str = "x-codewire-org-id";
/// HTTP response header carrying the hex-encoded SHA-256 of the returned chunk.
pub const CHUNK_SHA256_HEADER: &str = "x-codewire-chunk-sha256";

/// Compute lowercase hex SHA-256 of a byte slice.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Return `true` when `hex` is a 64-character lowercase hexadecimal SHA-256 digest.
pub fn is_valid_sha256_hex(hex: &str) -> bool {
    hex.len() == 64
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Integrity descriptor for one non-zero chunk in a sparse [`ChunkManifest`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkDescriptor {
    pub chunk_index: u32,
    pub byte_len: u32,
    pub sha256_hex: String,
}

/// Compute REAP background prefetch order: valid present `hot_chunks` in
/// recorded access order first, followed by remaining present chunks ascending.
pub fn compute_reap_prefetch_order(
    present_chunks: &[ChunkDescriptor],
    hot_chunks: &[u32],
) -> Vec<u32> {
    let present_set: HashSet<u32> = present_chunks.iter().map(|d| d.chunk_index).collect();
    let mut seen = HashSet::with_capacity(present_chunks.len());
    let mut order = Vec::with_capacity(present_chunks.len());

    for &idx in hot_chunks {
        if present_set.contains(&idx) && seen.insert(idx) {
            order.push(idx);
        }
    }

    let mut remaining: Vec<u32> = present_chunks
        .iter()
        .map(|d| d.chunk_index)
        .filter(|idx| seen.insert(*idx))
        .collect();
    remaining.sort_unstable();
    order.extend(remaining);
    order
}

/// Sparse guest-RAM layout manifest for a snapshot or cross-node fork.
///
/// Chunks omitted from `present_chunks` are sparse zero ranges and are resolved
/// locally via `UFFDIO_ZEROPAGE` without fetching bytes over the network.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkManifest {
    pub snapshot_id: String,
    pub organization_id: String,
    pub total_memory_bytes: u64,
    pub chunk_size_bytes: u32,
    pub present_chunks: Vec<ChunkDescriptor>,
    /// REAP working-set chunk IDs (demand-faulted order + dirty chunks from
    /// last run) front-loaded by background prefetch ahead of ascending chunks.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hot_chunks: Vec<u32>,
}

impl ChunkManifest {
    /// Validate manifest invariants (bounds, alignment, uniqueness, digests).
    pub fn validate(&self) -> Result<(), WorkerError> {
        validate_vm_id(&self.snapshot_id).map_err(WorkerError::InvalidRequest)?;
        if self.organization_id.trim().is_empty()
            || self
                .organization_id
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b == 0)
        {
            return Err(WorkerError::InvalidRequest(
                "manifest organization_id must be non-empty without whitespace or NUL".into(),
            ));
        }
        if self.chunk_size_bytes < MIN_CHUNK_BYTES
            || self.chunk_size_bytes > MAX_CHUNK_BYTES
            || !self.chunk_size_bytes.is_power_of_two()
        {
            return Err(WorkerError::InvalidRequest(format!(
                "chunk_size_bytes {} must be a power of two in {}..={}",
                self.chunk_size_bytes, MIN_CHUNK_BYTES, MAX_CHUNK_BYTES
            )));
        }
        if self.total_memory_bytes == 0
            || !self
                .total_memory_bytes
                .is_multiple_of(HOST_PAGE_SIZE as u64)
        {
            return Err(WorkerError::InvalidRequest(format!(
                "total_memory_bytes {} must be non-zero and {HOST_PAGE_SIZE}-byte aligned",
                self.total_memory_bytes
            )));
        }
        let total = self.total_chunks()?;
        let mut seen = HashMap::with_capacity(self.present_chunks.len());
        for desc in &self.present_chunks {
            if desc.chunk_index >= total {
                return Err(WorkerError::InvalidRequest(format!(
                    "chunk_index {} out of range (total_chunks={total})",
                    desc.chunk_index
                )));
            }
            if seen.insert(desc.chunk_index, ()).is_some() {
                return Err(WorkerError::InvalidRequest(format!(
                    "duplicate chunk_index {} in manifest",
                    desc.chunk_index
                )));
            }
            let (_, expected_len) = self.chunk_offset_and_len(desc.chunk_index)?;
            if usize::try_from(desc.byte_len).unwrap_or(0) != expected_len {
                return Err(WorkerError::InvalidRequest(format!(
                    "chunk {} byte_len {} does not match expected length {expected_len}",
                    desc.chunk_index, desc.byte_len
                )));
            }
            if !is_valid_sha256_hex(&desc.sha256_hex) {
                return Err(WorkerError::InvalidRequest(format!(
                    "chunk {} has invalid sha256_hex",
                    desc.chunk_index
                )));
            }
        }
        for &hot_idx in &self.hot_chunks {
            if hot_idx >= total {
                return Err(WorkerError::InvalidRequest(format!(
                    "hot_chunks index {hot_idx} out of range (total_chunks={total})"
                )));
            }
        }
        Ok(())
    }

    /// Total number of chunks (present + sparse zero) covering `total_memory_bytes`.
    pub fn total_chunks(&self) -> Result<u32, WorkerError> {
        let cs = u64::from(self.chunk_size_bytes);
        if cs == 0 {
            return Err(WorkerError::InvalidRequest(
                "chunk_size_bytes must be non-zero".into(),
            ));
        }
        let count = self.total_memory_bytes.div_ceil(cs);
        u32::try_from(count)
            .map_err(|_| WorkerError::InvalidRequest("chunk count exceeds u32::MAX".into()))
    }

    /// Number of non-zero chunks present in the backing store.
    pub fn present_chunk_count(&self) -> usize {
        self.present_chunks.len()
    }

    /// Number of sparse zero chunks resolved locally without network I/O.
    pub fn zero_chunk_count(&self) -> Result<u32, WorkerError> {
        let total = self.total_chunks()?;
        let present = u32::try_from(self.present_chunks.len()).unwrap_or(u32::MAX);
        Ok(total.saturating_sub(present))
    }

    /// Map a guest-RAM byte offset to its owning chunk index.
    pub fn chunk_for_offset(&self, guest_offset: u64) -> Result<u32, WorkerError> {
        if guest_offset >= self.total_memory_bytes {
            return Err(WorkerError::Uffd(format!(
                "fault offset {guest_offset} exceeds total_memory_bytes {}",
                self.total_memory_bytes
            )));
        }
        let idx = guest_offset / u64::from(self.chunk_size_bytes);
        u32::try_from(idx)
            .map_err(|_| WorkerError::Uffd("chunk index overflow for guest offset".into()))
    }

    /// Return `(byte_offset, byte_len)` for `chunk_index`.
    pub fn chunk_offset_and_len(&self, chunk_index: u32) -> Result<(u64, usize), WorkerError> {
        let cs = u64::from(self.chunk_size_bytes);
        let offset = u64::from(chunk_index)
            .checked_mul(cs)
            .ok_or_else(|| WorkerError::Uffd("chunk offset overflow".into()))?;
        if offset >= self.total_memory_bytes {
            return Err(WorkerError::Uffd(format!(
                "chunk_index {chunk_index} starts at {offset} >= total_memory_bytes {}",
                self.total_memory_bytes
            )));
        }
        let remaining = self.total_memory_bytes - offset;
        let len = remaining.min(cs);
        let len_usize = usize::try_from(len)
            .map_err(|_| WorkerError::Uffd("chunk length exceeds usize".into()))?;
        Ok((offset, len_usize))
    }

    /// Look up the [`ChunkDescriptor`] for `chunk_index`, returning `None` for
    /// sparse zero chunks.
    pub fn descriptor(&self, chunk_index: u32) -> Option<&ChunkDescriptor> {
        self.present_chunks
            .iter()
            .find(|c| c.chunk_index == chunk_index)
    }

    /// Background prefetch order: valid present `hot_chunks` in recorded REAP
    /// access order first, followed by remaining present chunks ascending.
    pub fn prefetch_order(&self) -> Vec<u32> {
        compute_reap_prefetch_order(&self.present_chunks, &self.hot_chunks)
    }
}

/// Outcome of handling a single on-demand page fault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultResolution {
    /// Non-zero chunk fetched (from cache or remote source), SHA-256 verified,
    /// and copied via `UFFDIO_COPY`.
    CopiedChunk { chunk_index: u32, byte_len: usize },
    /// Sparse zero chunk resolved locally via `UFFDIO_ZEROPAGE` (0 network bytes).
    ZeroPage { chunk_index: u32, byte_len: usize },
    /// Chunk was already populated by an earlier demand fault or prefetch.
    AlreadyResolved { chunk_index: u32 },
}

/// Telemetry snapshot for a UFFD pager session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UffdPagerStats {
    pub snapshot_id: String,
    pub total_chunks: u32,
    pub present_chunks: usize,
    pub resolved_chunks: u64,
    pub demand_faults: u64,
    pub zero_page_faults: u64,
    pub prefetch_chunks: u64,
    pub cache_hits: u64,
    pub remote_fetches: u64,
    pub remote_bytes_fetched: u64,
    pub coalesced_waiters: u64,
    pub integrity_failures: u64,
    pub background_complete: bool,
    pub cancelled: bool,
}
