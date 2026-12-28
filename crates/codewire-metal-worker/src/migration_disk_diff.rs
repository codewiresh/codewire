//! Zero-scan Pass-2 live-migration disk diffing via Linux `FS_IOC_FIEMAP`
//! (XFS/btrfs reflink) and `dm-thin` `thin_delta` XML metadata diffs (#9044).
//!
//! During Pass 1, the source worker keeps its read-only Pass-1 snapshot
//! (reflink file or `dm-thin` snapshot LV) alive until Pass 2 finishes.
//! Because the Pass-1 snapshot pins every physical extent it references, any
//! logical range whose physical mapping is identical in the paused live disk
//! is guaranteed byte-identical without reading NVMe or computing SHA-256.

use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use sha2::{Digest as _, Sha256};

use crate::disk_io::{CloneMode, copy_regular_reflink_or_sparse};
use crate::dm_thin::DmThinPool;
use crate::error::WorkerError;

/// RAII guard ensuring temporary Pass-1 / Pass-2 snapshots (XFS reflink file or
/// LVM `dm-thin` snapshot) are unconditionally deleted on drop.
pub(crate) enum Pass1SnapshotGuard {
    File(PathBuf),
    DmThin {
        pool: Arc<DmThinPool>,
        lv_name: String,
    },
}

impl Drop for Pass1SnapshotGuard {
    fn drop(&mut self) {
        match self {
            Self::File(path) => {
                // Best-effort cleanup of temporary migration snapshot file.
                let _ = fs::remove_file(path);
            }
            Self::DmThin { pool, lv_name } => {
                // Best-effort cleanup of temporary dm-thin snapshot LV.
                let _ = pool.remove_lv(lv_name);
            }
        }
    }
}

pub(crate) struct CreatedPass1Snapshot {
    pub path: PathBuf,
    pub guard: Pass1SnapshotGuard,
    pub kind: CreatedPass1SnapshotKind,
}

pub(crate) enum CreatedPass1SnapshotKind {
    ReflinkFile,
    SparseCopy,
    DmThin {
        pool: Arc<DmThinPool>,
        vm_id: String,
        pass1_lv: String,
    },
}

/// Retained Pass-1 snapshot state held open across Pass 1 -> Pass 2 so Pass 2
/// can diff physical extents via `FS_IOC_FIEMAP` (XFS/btrfs reflink) or
/// `thin_delta` (`dm-thin`) without re-reading unchanged blocks.
pub(crate) enum RetainedPass1Snapshot {
    ReflinkFile {
        file: File,
        _guard: Pass1SnapshotGuard,
    },
    SparseCopy,
    DmThin {
        pool: Arc<DmThinPool>,
        vm_id: String,
        pass1_lv: String,
        _guard: Pass1SnapshotGuard,
    },
}

impl RetainedPass1Snapshot {
    pub(crate) fn from_created(created: CreatedPass1Snapshot, snap_file: File) -> Self {
        match created.kind {
            CreatedPass1SnapshotKind::ReflinkFile => Self::ReflinkFile {
                file: snap_file,
                _guard: created.guard,
            },
            CreatedPass1SnapshotKind::SparseCopy => {
                // Non-reflink sparse copy shares no physical extents; drop immediately.
                drop(snap_file);
                drop(created.guard);
                Self::SparseCopy
            }
            CreatedPass1SnapshotKind::DmThin {
                pool,
                vm_id,
                pass1_lv,
            } => {
                drop(snap_file);
                Self::DmThin {
                    pool,
                    vm_id,
                    pass1_lv,
                    _guard: created.guard,
                }
            }
        }
    }

    pub(crate) fn resolve_pass2_block_actions(
        &self,
        live_file: &File,
        logical_bytes: u64,
        block_size: usize,
        migration_id: &str,
        vm_id_ctx: &str,
    ) -> (Pass2DiffStrategy, Option<Vec<(u64, DiskDiffKind)>>) {
        match self {
            Self::ReflinkFile {
                file: snap_file, ..
            } => match (
                read_file_extents(snap_file, logical_bytes),
                read_file_extents(live_file, logical_bytes),
            ) {
                (Ok(pass1_extents), Ok(pass2_extents)) => {
                    let diff_ranges =
                        diff_file_extents(&pass1_extents, &pass2_extents, logical_bytes);
                    let actions =
                        diff_ranges_to_block_actions(&diff_ranges, logical_bytes, block_size);
                    (Pass2DiffStrategy::Fiemap, Some(actions))
                }
                (Err(err), _) | (_, Err(err)) => {
                    tracing::warn!(
                        migration_id = %migration_id,
                        vm_id = %vm_id_ctx,
                        error = %err,
                        "FS_IOC_FIEMAP unavailable during pass 2; falling back to full scan"
                    );
                    (Pass2DiffStrategy::FullScan, None)
                }
            },
            Self::DmThin {
                pool,
                vm_id,
                pass1_lv,
                ..
            } => match compute_dm_thin_pass2_actions(
                pool,
                vm_id,
                pass1_lv,
                migration_id,
                logical_bytes,
                block_size,
            ) {
                Ok(actions) => (Pass2DiffStrategy::ThinDelta, Some(actions)),
                Err(err) => {
                    tracing::warn!(
                        migration_id = %migration_id,
                        vm_id = %vm_id_ctx,
                        error = %err,
                        "dm-thin thin_delta unavailable during pass 2; falling back to full scan"
                    );
                    (Pass2DiffStrategy::FullScan, None)
                }
            },
            Self::SparseCopy => (Pass2DiffStrategy::FullScan, None),
        }
    }
}

pub(crate) fn dm_thin_pass_lv_name(prefix: &str, vm_id: &str, migration_id: &str) -> String {
    let digest = Sha256::digest(format!("{vm_id}:{migration_id}").as_bytes());
    let mut suffix = String::with_capacity(12);
    for b in &digest[..6] {
        use std::fmt::Write as _;
        let _ = write!(&mut suffix, "{b:02x}"); // Writing into String is infallible.
    }
    format!("{prefix}{suffix}")
}

pub(crate) fn create_pass1_snapshot(
    source_disk_path: &Path,
    is_block_device: bool,
    dm_thin: Option<(&Arc<DmThinPool>, &str)>,
    migration_id: &str,
) -> Result<CreatedPass1Snapshot, WorkerError> {
    if let Some((pool, vm_id)) = dm_thin
        && is_block_device
    {
        let snap_lv = dm_thin_pass_lv_name("cw-mig-", vm_id, migration_id);
        let src_lv = crate::dm_thin::vm_lv_name(vm_id)?;
        let snap_path = pool.clone_thin_snapshot(&src_lv, &snap_lv, true)?;
        return Ok(CreatedPass1Snapshot {
            path: snap_path,
            guard: Pass1SnapshotGuard::DmThin {
                pool: Arc::clone(pool),
                lv_name: snap_lv.clone(),
            },
            kind: CreatedPass1SnapshotKind::DmThin {
                pool: Arc::clone(pool),
                vm_id: vm_id.to_owned(),
                pass1_lv: snap_lv,
            },
        });
    }

    let parent = source_disk_path.parent().ok_or_else(|| {
        WorkerError::Migration(format!(
            "source disk {} has no parent directory",
            source_disk_path.display()
        ))
    })?;
    let digest = Sha256::digest(migration_id.as_bytes());
    let mut suffix = String::with_capacity(12);
    for b in &digest[..6] {
        use std::fmt::Write as _;
        let _ = write!(&mut suffix, "{b:02x}"); // Writing into String is infallible.
    }
    let snap_path = parent.join(format!(".mig-pass1-{suffix}.raw"));
    if snap_path.exists() {
        // Best-effort cleanup of stale snapshot from a prior crashed attempt.
        let _ = fs::remove_file(&snap_path);
    }
    let (_len, clone_mode) =
        copy_regular_reflink_or_sparse(source_disk_path, &snap_path, 0o600, false)
            .map_err(WorkerError::Io)?;
    let kind = match clone_mode {
        CloneMode::Reflink => CreatedPass1SnapshotKind::ReflinkFile,
        CloneMode::SparseCopy => CreatedPass1SnapshotKind::SparseCopy,
    };
    Ok(CreatedPass1Snapshot {
        path: snap_path.clone(),
        guard: Pass1SnapshotGuard::File(snap_path),
        kind,
    })
}

fn compute_dm_thin_pass2_actions(
    pool: &Arc<DmThinPool>,
    vm_id: &str,
    pass1_lv: &str,
    migration_id: &str,
    logical_bytes: u64,
    block_size: usize,
) -> Result<Vec<(u64, DiskDiffKind)>, WorkerError> {
    let src_lv = crate::dm_thin::vm_lv_name(vm_id)?;
    let pass2_lv = dm_thin_pass_lv_name("cw-mig2-", vm_id, migration_id);
    let _ = pool.clone_thin_snapshot(&src_lv, &pass2_lv, true)?;
    let _pass2_guard = Pass1SnapshotGuard::DmThin {
        pool: Arc::clone(pool),
        lv_name: pass2_lv.clone(),
    };
    let xml = pool.thin_delta_xml(pass1_lv, &pass2_lv)?;
    let diff_ranges = parse_thin_delta_xml(&xml, logical_bytes)
        .map_err(|err| WorkerError::Migration(format!("parse thin_delta output: {err}")))?;
    Ok(diff_ranges_to_block_actions(
        &diff_ranges,
        logical_bytes,
        block_size,
    ))
}

/// Strategy used by Pass 2 to locate dirty or zeroed blocks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pass2DiffStrategy {
    /// Linux `FS_IOC_FIEMAP` physical extent comparison between the pinned
    /// Pass-1 reflink snapshot and the paused live disk.
    Fiemap,
    /// LVM `dm-thin` `thin_delta` metadata diff between Pass-1 and Pass-2
    /// thin snapshot LVs.
    ThinDelta,
    /// Full allocated-range read + SHA-256 fallback (non-reflink FS, missing
    /// `thin_delta`, or unsupported extent flags).
    FullScan,
}

impl Pass2DiffStrategy {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fiemap => "fiemap",
            Self::ThinDelta => "thin_delta",
            Self::FullScan => "full_scan",
        }
    }
}

/// Physical extent record returned by Linux `FS_IOC_FIEMAP`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileExtent {
    pub logical: u64,
    pub physical: u64,
    pub length: u64,
    pub flags: u32,
}

impl FileExtent {
    pub const fn end(&self) -> u64 {
        self.logical.saturating_add(self.length)
    }
}

/// Classification of a logical byte range that changed between Pass 1 and Pass 2.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiskDiffKind {
    /// Range was written, newly allocated, or has an uncertain extent mapping;
    /// caller must read `live_file` and send `BLOCK_WRITE` (or `BLOCK_ZERO` if
    /// the block is all-zero).
    Dirty,
    /// Range existed in Pass 1 and is completely unmapped/hole in Pass 2;
    /// full-block coverage can emit `BLOCK_ZERO` without reading `live_file`.
    Zeroed,
}

/// Logical byte range `[start, end)` that differs between Pass 1 and Pass 2.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiskDiffRange {
    pub start: u64,
    pub end: u64,
    pub kind: DiskDiffKind,
}

/// Linux `FIEMAP_FLAG_SYNC`: flush dirty data/delayed allocations before mapping.
pub const FIEMAP_FLAG_SYNC: u32 = 0x0000_0001;
/// Linux `FIEMAP_EXTENT_LAST`: last extent in the file.
pub const FIEMAP_EXTENT_LAST: u32 = 0x0000_0001;
/// Linux `FIEMAP_EXTENT_UNKNOWN`: physical location unknown.
pub const FIEMAP_EXTENT_UNKNOWN: u32 = 0x0000_0002;
/// Linux `FIEMAP_EXTENT_DELALLOC`: delayed allocation pending.
pub const FIEMAP_EXTENT_DELALLOC: u32 = 0x0000_0004;
/// Linux `FIEMAP_EXTENT_ENCODED`: filesystem-encoded/compressed extent.
pub const FIEMAP_EXTENT_ENCODED: u32 = 0x0000_0008;
/// Linux `FIEMAP_EXTENT_NOT_ALIGNED`: extent offsets may not be block-aligned.
pub const FIEMAP_EXTENT_NOT_ALIGNED: u32 = 0x0000_0100;
/// Linux `FIEMAP_EXTENT_DATA_INLINE`: data stored inline in metadata.
pub const FIEMAP_EXTENT_DATA_INLINE: u32 = 0x0000_0200;
/// Linux `FIEMAP_EXTENT_DATA_TAIL`: multiple files share tail block.
pub const FIEMAP_EXTENT_DATA_TAIL: u32 = 0x0000_0400;
/// Linux `FIEMAP_EXTENT_UNWRITTEN`: preallocated unwritten extent (reads as zero).
pub const FIEMAP_EXTENT_UNWRITTEN: u32 = 0x0000_0800;
/// Linux `FIEMAP_EXTENT_SHARED`: physical extent shared with another file.
pub const FIEMAP_EXTENT_SHARED: u32 = 0x0000_2000;

/// Extent flags for which physical-offset equality cannot guarantee byte-for-byte
/// identity; any extent carrying these flags is treated conservatively as `Dirty`.
const FIEMAP_UNSAFE_FLAGS: u32 = FIEMAP_EXTENT_UNKNOWN
    | FIEMAP_EXTENT_DELALLOC
    | FIEMAP_EXTENT_ENCODED
    | FIEMAP_EXTENT_NOT_ALIGNED
    | FIEMAP_EXTENT_DATA_INLINE
    | FIEMAP_EXTENT_DATA_TAIL;

/// Linux `FS_IOC_FIEMAP` ioctl (`_IOWR('f', 11, struct fiemap)` = `0xC020_660B`).
#[cfg(target_os = "linux")]
const FS_IOC_FIEMAP: libc::c_ulong = 0xC020_660B;

/// Number of `fiemap_extent` entries requested per `ioctl(FS_IOC_FIEMAP)` call.
#[cfg(target_os = "linux")]
const FIEMAP_BATCH_EXTENTS: usize = 256;

#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Clone, Copy)]
struct FiemapHeader {
    fm_start: u64,
    fm_length: u64,
    fm_flags: u32,
    fm_mapped_extents: u32,
    fm_extent_count: u32,
    fm_reserved: u32,
}

#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Clone, Copy)]
struct FiemapExtentRaw {
    fe_logical: u64,
    fe_physical: u64,
    fe_length: u64,
    fe_reserved64: [u64; 2],
    fe_flags: u32,
    fe_reserved: [u32; 3],
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct FiemapRequest {
    header: FiemapHeader,
    extents: [FiemapExtentRaw; FIEMAP_BATCH_EXTENTS],
}

#[cfg(target_os = "linux")]
const _: () = {
    assert!(std::mem::size_of::<FiemapHeader>() == 32);
    assert!(std::mem::size_of::<FiemapExtentRaw>() == 56);
};

/// Query the complete physical extent map of `file` over `[0, logical_bytes)`
/// using Linux `ioctl(FS_IOC_FIEMAP)` with `FIEMAP_FLAG_SYNC` on the first batch.
#[cfg(target_os = "linux")]
pub fn read_file_extents(file: &File, logical_bytes: u64) -> io::Result<Vec<FileExtent>> {
    use std::os::unix::io::AsRawFd as _;

    if logical_bytes == 0 {
        return Ok(Vec::new());
    }

    let mut req = Box::new(FiemapRequest {
        header: FiemapHeader {
            fm_start: 0,
            fm_length: logical_bytes,
            fm_flags: FIEMAP_FLAG_SYNC,
            fm_mapped_extents: 0,
            fm_extent_count: u32::try_from(FIEMAP_BATCH_EXTENTS).unwrap_or(256),
            fm_reserved: 0,
        },
        extents: [FiemapExtentRaw {
            fe_logical: 0,
            fe_physical: 0,
            fe_length: 0,
            fe_reserved64: [0; 2],
            fe_flags: 0,
            fe_reserved: [0; 3],
        }; FIEMAP_BATCH_EXTENTS],
    });

    let mut out = Vec::new();
    let mut cursor = 0u64;
    let mut first_batch = true;

    while cursor < logical_bytes {
        req.header.fm_start = cursor;
        req.header.fm_length = logical_bytes.saturating_sub(cursor);
        req.header.fm_flags = if first_batch { FIEMAP_FLAG_SYNC } else { 0 };
        req.header.fm_mapped_extents = 0;
        req.header.fm_extent_count = u32::try_from(FIEMAP_BATCH_EXTENTS).unwrap_or(256);
        req.header.fm_reserved = 0;
        first_batch = false;

        // SAFETY: `file` is a live open descriptor and `req` points to a valid
        // `#[repr(C)]` `struct fiemap` header immediately followed by
        // `fm_extent_count` `struct fiemap_extent` slots matching the Linux ABI.
        let rc = unsafe { libc::ioctl(file.as_raw_fd(), FS_IOC_FIEMAP as _, &mut *req) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }

        let mapped = usize::try_from(req.header.fm_mapped_extents)
            .unwrap_or(0)
            .min(FIEMAP_BATCH_EXTENTS);
        if mapped == 0 {
            break;
        }

        let mut saw_last = false;
        let mut last_end = cursor;
        for raw in &req.extents[..mapped] {
            if (raw.fe_flags & FIEMAP_EXTENT_LAST) != 0 {
                saw_last = true;
            }
            if raw.fe_length == 0 || raw.fe_logical >= logical_bytes {
                continue;
            }
            let clamped_end = raw
                .fe_logical
                .saturating_add(raw.fe_length)
                .min(logical_bytes);
            if clamped_end > raw.fe_logical {
                out.push(FileExtent {
                    logical: raw.fe_logical,
                    physical: raw.fe_physical,
                    length: clamped_end - raw.fe_logical,
                    flags: raw.fe_flags,
                });
                last_end = last_end.max(clamped_end);
            }
        }

        if saw_last || last_end <= cursor || last_end >= logical_bytes {
            break;
        }
        cursor = last_end;
    }

    if !out.windows(2).all(|w| w[0].logical <= w[1].logical) {
        out.sort_unstable_by_key(|e| e.logical);
    }
    Ok(out)
}

/// Non-Linux stub returning `Unsupported` so callers fall back to full scan.
#[cfg(not(target_os = "linux"))]
pub fn read_file_extents(_file: &File, _logical_bytes: u64) -> io::Result<Vec<FileExtent>> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "FS_IOC_FIEMAP is only supported on Linux",
    ))
}

/// Compare Pass-1 (pinned reflink snapshot) and Pass-2 (paused live disk)
/// sorted extent maps over `[0, logical_bytes)`, returning coalesced logical
/// byte ranges that may differ.
///
/// Any logical segment where both files map to the exact same physical offset
/// (with identical `UNWRITTEN` status and no unsafe/unknown extent flags) is
/// skipped in O(1) because the open Pass-1 reflink snapshot pins those physical
/// blocks against in-place mutation.
pub fn diff_file_extents(
    pass1: &[FileExtent],
    pass2: &[FileExtent],
    logical_bytes: u64,
) -> Vec<DiskDiffRange> {
    if logical_bytes == 0 {
        return Vec::new();
    }

    let mut out: Vec<DiskDiffRange> = Vec::new();
    let mut i = 0usize;
    let mut j = 0usize;
    let mut pos = 0u64;

    while pos < logical_bytes {
        while i < pass1.len() && pass1[i].end() <= pos {
            i += 1;
        }
        while j < pass2.len() && pass2[j].end() <= pos {
            j += 1;
        }

        let e1 = pass1.get(i).copied();
        let e2 = pass2.get(j).copied();
        let in1 = e1.filter(|e| e.logical <= pos);
        let in2 = e2.filter(|e| e.logical <= pos);

        let next1 = match (in1, e1) {
            (Some(a), _) => a.end(),
            (None, Some(a)) => a.logical,
            (None, None) => logical_bytes,
        };
        let next2 = match (in2, e2) {
            (Some(b), _) => b.end(),
            (None, Some(b)) => b.logical,
            (None, None) => logical_bytes,
        };
        let next_pos = next1.min(next2).min(logical_bytes);
        if next_pos <= pos {
            break;
        }

        let diff_kind = classify_extent_pair(in1, in2, pos);
        if let Some(kind) = diff_kind {
            push_coalesced(&mut out, pos, next_pos, kind);
        }
        pos = next_pos;
    }

    out
}

fn classify_extent_pair(
    in1: Option<FileExtent>,
    in2: Option<FileExtent>,
    pos: u64,
) -> Option<DiskDiffKind> {
    match (in1, in2) {
        (None, None) => None,
        (Some(a), None) => {
            if is_known_unwritten(a) {
                None
            } else {
                Some(DiskDiffKind::Zeroed)
            }
        }
        (None, Some(b)) => {
            if is_known_unwritten(b) {
                None
            } else {
                Some(DiskDiffKind::Dirty)
            }
        }
        (Some(a), Some(b)) => {
            if extents_guaranteed_identical(a, b, pos) {
                None
            } else {
                Some(DiskDiffKind::Dirty)
            }
        }
    }
}

fn is_known_unwritten(ext: FileExtent) -> bool {
    (ext.flags & FIEMAP_UNSAFE_FLAGS) == 0 && (ext.flags & FIEMAP_EXTENT_UNWRITTEN) != 0
}

fn extents_guaranteed_identical(a: FileExtent, b: FileExtent, pos: u64) -> bool {
    if (a.flags & FIEMAP_UNSAFE_FLAGS) != 0 || (b.flags & FIEMAP_UNSAFE_FLAGS) != 0 {
        return false;
    }
    let a_unwritten = (a.flags & FIEMAP_EXTENT_UNWRITTEN) != 0;
    let b_unwritten = (b.flags & FIEMAP_EXTENT_UNWRITTEN) != 0;
    if a_unwritten && b_unwritten {
        return true;
    }
    if a_unwritten != b_unwritten {
        return false;
    }
    let phys_a = a.physical.checked_add(pos.saturating_sub(a.logical));
    let phys_b = b.physical.checked_add(pos.saturating_sub(b.logical));
    phys_a.is_some() && phys_a == phys_b
}

/// Convert logical byte diff ranges into sorted, deduplicated per-block actions
/// aligned to `block_size`.
///
/// A block is classified as [`DiskDiffKind::Zeroed`] ONLY when the entire block
/// `[offset, offset + len)` is covered by `Zeroed` ranges (and never touched by
/// a `Dirty` range). Partial-block holes are promoted to [`DiskDiffKind::Dirty`]
/// so the caller reads the live block and preserves its non-hole bytes.
pub fn diff_ranges_to_block_actions(
    ranges: &[DiskDiffRange],
    logical_bytes: u64,
    block_size: usize,
) -> Vec<(u64, DiskDiffKind)> {
    if logical_bytes == 0 || block_size == 0 || ranges.is_empty() {
        return Vec::new();
    }
    let block_u64 = u64::try_from(block_size).unwrap_or(u64::MAX);
    let mut actions: Vec<(u64, DiskDiffKind)> = Vec::new();

    for range in ranges {
        let start = range.start.min(logical_bytes);
        let end = range.end.min(logical_bytes);
        if end <= start {
            continue;
        }
        let first_block = start / block_u64;
        let last_block = end.saturating_sub(1) / block_u64;
        for block_idx in first_block..=last_block {
            let blk_start = block_idx.saturating_mul(block_u64);
            let blk_end = blk_start.saturating_add(block_u64).min(logical_bytes);
            let block_kind = match range.kind {
                DiskDiffKind::Dirty => DiskDiffKind::Dirty,
                DiskDiffKind::Zeroed => {
                    if start <= blk_start && end >= blk_end {
                        DiskDiffKind::Zeroed
                    } else {
                        // Partial-block hole: must read live block to preserve
                        // unchanged bytes within the same 64 KiB block.
                        DiskDiffKind::Dirty
                    }
                }
            };
            if let Some(last) = actions.last_mut()
                && last.0 == block_idx
            {
                if block_kind == DiskDiffKind::Dirty {
                    last.1 = DiskDiffKind::Dirty;
                }
                continue;
            }
            actions.push((block_idx, block_kind));
        }
    }

    if !actions.windows(2).all(|w| w[0].0 < w[1].0) {
        actions.sort_unstable_by_key(|(idx, _)| *idx);
        let mut merged: Vec<(u64, DiskDiffKind)> = Vec::with_capacity(actions.len());
        for (idx, kind) in actions {
            if let Some(last) = merged.last_mut()
                && last.0 == idx
            {
                if kind == DiskDiffKind::Dirty {
                    last.1 = DiskDiffKind::Dirty;
                }
            } else {
                merged.push((idx, kind));
            }
        }
        return merged;
    }

    actions
}

/// Parse `thin_delta` XML output into coalesced logical byte [`DiskDiffRange`]s
/// clamped to `logical_bytes`.
///
/// Expected format (from `thin_delta --metadata-snap --thin1 L --thin2 R <tmeta>`):
/// ```xml
/// <superblock uuid="" time="1" transaction="2" data_block_size="128" nr_data_blocks="1024">
///   <diff left="1" right="2">
///     <same begin="0" length="10"/>
///     <different begin="10" length="2"/>
///     <right_only begin="20" length="3"/>
///     <left_only begin="30" length="1"/>
///   </diff>
/// </superblock>
/// ```
/// `data_block_size` is measured in 512-byte sectors.
pub fn parse_thin_delta_xml(xml: &str, logical_bytes: u64) -> Result<Vec<DiskDiffRange>, String> {
    let mut block_bytes: Option<u64> = None;
    let mut saw_diff = false;
    let mut ranges: Vec<DiskDiffRange> = Vec::new();

    for raw_tag in xml.split('<').skip(1) {
        let Some(tag_body) = raw_tag.split('>').next() else {
            continue;
        };
        let trimmed = tag_body.trim();
        if trimmed.is_empty()
            || trimmed.starts_with('/')
            || trimmed.starts_with('?')
            || trimmed.starts_with('!')
        {
            continue;
        }
        let trimmed = trimmed.trim_end_matches('/').trim();
        let (name, attrs) = match trimmed.split_once(char::is_whitespace) {
            Some((n, a)) => (n, a),
            None => (trimmed, ""),
        };

        match name {
            "superblock" => {
                let sectors = parse_xml_u64_attr(attrs, "data_block_size")
                    .ok_or_else(|| "thin_delta XML missing data_block_size".to_owned())?;
                if sectors == 0 {
                    return Err("thin_delta XML data_block_size must be > 0".to_owned());
                }
                block_bytes = Some(
                    sectors
                        .checked_mul(512)
                        .ok_or_else(|| "thin_delta data_block_size overflow".to_owned())?,
                );
            }
            "diff" => {
                saw_diff = true;
            }
            "same" => {}
            "different" | "right_only" | "left_only" => {
                if !saw_diff {
                    return Err(format!("thin_delta <{name}> appeared outside <diff>"));
                }
                let blk_bytes = block_bytes
                    .ok_or_else(|| "thin_delta diff entry before <superblock>".to_owned())?;
                let begin = parse_xml_u64_attr(attrs, "begin")
                    .ok_or_else(|| format!("thin_delta <{name}> missing begin attribute"))?;
                let length = parse_xml_u64_attr(attrs, "length")
                    .ok_or_else(|| format!("thin_delta <{name}> missing length attribute"))?;
                if length == 0 {
                    continue;
                }
                let byte_start = begin
                    .checked_mul(blk_bytes)
                    .ok_or_else(|| "thin_delta byte_start overflow".to_owned())?;
                let byte_len = length
                    .checked_mul(blk_bytes)
                    .ok_or_else(|| "thin_delta byte_len overflow".to_owned())?;
                let byte_end = byte_start
                    .checked_add(byte_len)
                    .ok_or_else(|| "thin_delta byte_end overflow".to_owned())?
                    .min(logical_bytes);
                if byte_start >= logical_bytes || byte_end <= byte_start {
                    continue;
                }
                let kind = if name == "left_only" {
                    DiskDiffKind::Zeroed
                } else {
                    DiskDiffKind::Dirty
                };
                push_coalesced(&mut ranges, byte_start, byte_end, kind);
            }
            other => {
                return Err(format!("unexpected thin_delta XML element <{other}>"));
            }
        }
    }

    if block_bytes.is_none() || !saw_diff {
        return Err("thin_delta XML missing <superblock> or <diff>".to_owned());
    }
    Ok(ranges)
}

fn parse_xml_u64_attr(attrs: &str, key: &str) -> Option<u64> {
    let needle = format!("{key}=\"");
    let mut rest = attrs;
    while let Some(idx) = rest.find(&needle) {
        let valid_boundary = idx == 0 || rest.as_bytes()[idx - 1].is_ascii_whitespace();
        let after = &rest[idx + needle.len()..];
        if valid_boundary {
            let end = after.find('"')?;
            return after[..end].parse::<u64>().ok();
        }
        rest = after;
    }
    None
}

fn push_coalesced(out: &mut Vec<DiskDiffRange>, start: u64, end: u64, kind: DiskDiffKind) {
    if let Some(last) = out.last_mut()
        && last.end == start
        && last.kind == kind
    {
        last.end = end;
        return;
    }
    out.push(DiskDiffRange { start, end, kind });
}

#[cfg(test)]
mod tests {
    use super::*;

    const BLK: u64 = 64 * 1024;

    #[test]
    fn fiemap_diff_skips_identical_shared_extents_and_flags_cow_writes_and_holes() {
        let pass1 = vec![
            FileExtent {
                logical: 0,
                physical: 1000 * BLK,
                length: 4 * BLK,
                flags: FIEMAP_EXTENT_SHARED,
            },
            FileExtent {
                logical: 10 * BLK,
                physical: 2000 * BLK,
                length: 2 * BLK,
                flags: FIEMAP_EXTENT_SHARED,
            },
        ];
        // Pass 2:
        // - [0, 1*BLK): unchanged (still physical 1000*BLK)
        // - [1*BLK, 2*BLK): CoW write -> new physical 5000*BLK
        // - [2*BLK, 4*BLK): unchanged (split extent, physical 1002*BLK == 1000*BLK + 2*BLK!)
        // - [6*BLK, 7*BLK): newly allocated extent
        // - [10*BLK, 12*BLK): punched hole (missing in pass2)
        let pass2 = vec![
            FileExtent {
                logical: 0,
                physical: 1000 * BLK,
                length: BLK,
                flags: FIEMAP_EXTENT_SHARED,
            },
            FileExtent {
                logical: BLK,
                physical: 5000 * BLK,
                length: BLK,
                flags: 0,
            },
            FileExtent {
                logical: 2 * BLK,
                physical: 1002 * BLK,
                length: 2 * BLK,
                flags: FIEMAP_EXTENT_SHARED,
            },
            FileExtent {
                logical: 6 * BLK,
                physical: 6000 * BLK,
                length: BLK,
                flags: 0,
            },
        ];

        let diff = diff_file_extents(&pass1, &pass2, 16 * BLK);
        assert_eq!(
            diff,
            vec![
                DiskDiffRange {
                    start: BLK,
                    end: 2 * BLK,
                    kind: DiskDiffKind::Dirty,
                },
                DiskDiffRange {
                    start: 6 * BLK,
                    end: 7 * BLK,
                    kind: DiskDiffKind::Dirty,
                },
                DiskDiffRange {
                    start: 10 * BLK,
                    end: 12 * BLK,
                    kind: DiskDiffKind::Zeroed,
                },
            ]
        );
    }

    #[test]
    fn fiemap_diff_treats_unsafe_flags_and_unwritten_transitions_conservatively() {
        let pass1 = vec![
            // Same physical offset, but DELALLOC in pass2 -> must be Dirty.
            FileExtent {
                logical: 0,
                physical: 100 * BLK,
                length: BLK,
                flags: FIEMAP_EXTENT_SHARED,
            },
            // Unwritten in pass1, written in pass2 at same physical -> must be Dirty.
            FileExtent {
                logical: BLK,
                physical: 200 * BLK,
                length: BLK,
                flags: FIEMAP_EXTENT_UNWRITTEN,
            },
            // Unwritten in both -> unchanged.
            FileExtent {
                logical: 2 * BLK,
                physical: 300 * BLK,
                length: BLK,
                flags: FIEMAP_EXTENT_UNWRITTEN,
            },
        ];
        let pass2 = vec![
            FileExtent {
                logical: 0,
                physical: 100 * BLK,
                length: BLK,
                flags: FIEMAP_EXTENT_DELALLOC,
            },
            FileExtent {
                logical: BLK,
                physical: 200 * BLK,
                length: BLK,
                flags: 0,
            },
            FileExtent {
                logical: 2 * BLK,
                physical: 999 * BLK,
                length: BLK,
                flags: FIEMAP_EXTENT_UNWRITTEN,
            },
        ];

        let diff = diff_file_extents(&pass1, &pass2, 4 * BLK);
        assert_eq!(
            diff,
            vec![DiskDiffRange {
                start: 0,
                end: 2 * BLK,
                kind: DiskDiffKind::Dirty,
            }]
        );
    }

    #[test]
    fn partial_block_hole_promotes_to_dirty_while_full_block_hole_stays_zeroed() {
        let ranges = vec![
            // Partial hole: only first 4 KiB of block 0 punched.
            DiskDiffRange {
                start: 0,
                end: 4096,
                kind: DiskDiffKind::Zeroed,
            },
            // Full hole covering blocks 2 and 3.
            DiskDiffRange {
                start: 2 * BLK,
                end: 4 * BLK,
                kind: DiskDiffKind::Zeroed,
            },
        ];
        let actions = diff_ranges_to_block_actions(&ranges, 4 * BLK, usize::try_from(BLK).unwrap());
        assert_eq!(
            actions,
            vec![
                (0, DiskDiffKind::Dirty),
                (2, DiskDiffKind::Zeroed),
                (3, DiskDiffKind::Zeroed),
            ]
        );
    }

    #[test]
    fn parse_thin_delta_xml_handles_same_different_right_only_and_left_only() {
        // data_block_size="128" -> 128 * 512 = 65536 (64 KiB)
        let xml = r#"
<superblock uuid="" time="1" transaction="4" data_block_size="128" nr_data_blocks="1024">
  <diff left="1" right="2">
    <same begin="0" length="10"/>
    <different begin="10" length="2"/>
    <right_only begin="12" length="3"/>
    <left_only begin="20" length="1"/>
  </diff>
</superblock>
"#;
        let diff = parse_thin_delta_xml(xml, 32 * BLK).expect("parse thin_delta");
        assert_eq!(
            diff,
            vec![
                // adjacent different + right_only coalesce into one Dirty range
                DiskDiffRange {
                    start: 10 * BLK,
                    end: 15 * BLK,
                    kind: DiskDiffKind::Dirty,
                },
                DiskDiffRange {
                    start: 20 * BLK,
                    end: 21 * BLK,
                    kind: DiskDiffKind::Zeroed,
                },
            ]
        );
    }

    #[test]
    fn parse_thin_delta_xml_rejects_malformed_or_unknown_tags() {
        assert!(parse_thin_delta_xml("<superblock/>", BLK).is_err());
        let unknown = r#"
<superblock data_block_size="128">
  <diff left="1" right="2">
    <bogus begin="0" length="1"/>
  </diff>
</superblock>
"#;
        assert!(parse_thin_delta_xml(unknown, 4 * BLK).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn read_file_extents_maps_real_sparse_file_on_linux() {
        use std::fs::OpenOptions;
        use std::os::unix::fs::FileExt as _;

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("sparse.raw");
        let file = OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&path)
            .expect("create sparse");
        file.set_len(4 * BLK).expect("set_len");
        file.write_all_at(&[0x5A; 4096], 0).expect("write block 0");
        file.write_all_at(&[0xA5; 4096], 2 * BLK)
            .expect("write block 2");

        // On filesystems supporting FIEMAP (ext4/xfs/btrfs/tmpfs on modern kernels),
        // read_file_extents returns non-empty extents covering our writes.
        match read_file_extents(&file, 4 * BLK) {
            Ok(extents) => {
                assert!(
                    extents.iter().any(|e| e.logical == 0 && e.length >= 4096),
                    "expected extent covering offset 0, got {extents:?}"
                );
                assert!(
                    extents
                        .iter()
                        .any(|e| e.logical <= 2 * BLK && e.end() >= 2 * BLK + 4096),
                    "expected extent covering offset 2*BLK, got {extents:?}"
                );
            }
            Err(err)
                if matches!(
                    err.raw_os_error(),
                    Some(libc::EOPNOTSUPP | libc::ENOTTY | libc::EINVAL)
                ) =>
            {
                // Acceptable on tmpfs kernels without FIEMAP support.
            }
            Err(err) => panic!("unexpected FIEMAP error: {err}"),
        }
    }
}
