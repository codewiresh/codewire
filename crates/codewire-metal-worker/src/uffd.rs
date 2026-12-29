//! Userspace `userfaultfd` (UFFD) lazy memory paging for cross-node forks and
//! cold R2 wakes (#8109 Milestone 3).
//!
//! Architecture & security invariants:
//! - Runs inside the host `cw-metal-worker` daemon, keeping `SYS_userfaultfd`
//!   strictly denied inside confined guest VMM processes (`codewire-confinement`).
//! - Sparse [`ChunkManifest`] describes guest RAM as fixed-size, page-aligned
//!   chunks (default 1 MiB). Unallocated zero chunks are resolved locally via
//!   `UFFDIO_ZEROPAGE` with zero network I/O.
//! - Every present chunk fetched from a peer `cw-metal-worker` or chunked R2
//!   object store is verified against its pinned SHA-256 digest before being
//!   copied into guest RAM (`UFFDIO_COPY`).
//! - Every manifest and chunk lookup is scoped to `(organization_id, snapshot_id)`
//!   so one tenant can never read another tenant's memory chunks.
//! - Concurrent demand faults and background prefetch coalesce per chunk
//!   (single-flight) and populate a bounded read-through cache.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};

use async_trait::async_trait;
use futures::future::try_join_all;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use tokio::sync::watch;

use crate::error::WorkerError;
use crate::types::validate_vm_id;
use crate::uffd_scheduler::{DownloadScheduler, ReapAccessRecorder, compute_reap_prefetch_order};
use crate::uffd_subframe::{SubframeCoverage, SubframeSlice};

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

/// Integrity descriptor for one non-zero chunk in a sparse [`ChunkManifest`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkDescriptor {
    pub chunk_index: u32,
    pub byte_len: u32,
    pub sha256_hex: String,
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

fn is_valid_sha256_hex(hex: &str) -> bool {
    hex.len() == 64
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// One contiguous guest-RAM virtual memory region in a VMM process, mapped to
/// a byte range in the snapshot's `memory-ranges` / [`ChunkManifest`] stream.
///
/// Guests with >3 GiB RAM have multiple regions (split around the 32-bit PCI
/// hole) that map contiguously into the snapshot stream via `snapshot_offset`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UffdRegionMapping {
    /// Page-aligned host virtual address in the VMM's address space.
    pub host_addr: u64,
    /// Page-aligned non-zero region length in bytes.
    pub len: u64,
    /// Page-aligned byte offset in the snapshot's guest-RAM stream.
    pub snapshot_offset: u64,
}

/// Validate a set of external VMM [`UffdRegionMapping`]s against
/// `total_memory_bytes`: non-empty, page-aligned, non-zero lengths, no
/// arithmetic overflow, no overlapping host or snapshot ranges, and all
/// snapshot ranges bounded within `total_memory_bytes`.
pub fn validate_uffd_regions(
    regions: &[UffdRegionMapping],
    total_memory_bytes: u64,
) -> Result<(), WorkerError> {
    if regions.is_empty() {
        return Err(WorkerError::Uffd(
            "UFFD handover reported zero guest memory regions".into(),
        ));
    }
    let page = u64::try_from(HOST_PAGE_SIZE).unwrap_or(4096);
    let mut host_ranges: Vec<(u64, u64)> = Vec::with_capacity(regions.len());
    let mut snap_ranges: Vec<(u64, u64)> = Vec::with_capacity(regions.len());
    for (idx, r) in regions.iter().enumerate() {
        if r.host_addr == 0
            || !r.host_addr.is_multiple_of(page)
            || r.len == 0
            || !r.len.is_multiple_of(page)
            || !r.snapshot_offset.is_multiple_of(page)
        {
            return Err(WorkerError::Uffd(format!(
                "UFFD region[{idx}] must have non-zero page-aligned host_addr/len/snapshot_offset"
            )));
        }
        let host_end = r
            .host_addr
            .checked_add(r.len)
            .ok_or_else(|| WorkerError::Uffd(format!("UFFD region[{idx}] host_addr overflow")))?;
        let snap_end = r.snapshot_offset.checked_add(r.len).ok_or_else(|| {
            WorkerError::Uffd(format!("UFFD region[{idx}] snapshot_offset overflow"))
        })?;
        if snap_end > total_memory_bytes {
            return Err(WorkerError::Uffd(format!(
                "UFFD region[{idx}] snapshot range {}..{snap_end} exceeds total_memory_bytes {total_memory_bytes}",
                r.snapshot_offset
            )));
        }
        host_ranges.push((r.host_addr, host_end));
        snap_ranges.push((r.snapshot_offset, snap_end));
    }
    host_ranges.sort_unstable_by_key(|(start, _)| *start);
    for pair in host_ranges.windows(2) {
        if pair[0].1 > pair[1].0 {
            return Err(WorkerError::Uffd(
                "UFFD handover reported overlapping host virtual address ranges".into(),
            ));
        }
    }
    snap_ranges.sort_unstable_by_key(|(start, _)| *start);
    for pair in snap_ranges.windows(2) {
        if pair[0].1 > pair[1].0 {
            return Err(WorkerError::Uffd(
                "UFFD handover reported overlapping snapshot offset ranges".into(),
            ));
        }
    }
    Ok(())
}

/// Host kernel `userfaultfd` capability probe result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UffdCapability {
    pub supported: bool,
    pub reason: String,
}

/// Probe whether this host kernel permits `cw-metal-worker` to create and
/// initialize a `userfaultfd` descriptor (`SYS_userfaultfd` + `UFFDIO_API`).
pub fn probe_uffd_capability() -> UffdCapability {
    #[cfg(target_os = "linux")]
    {
        match linux_uffd::probe_kernel_uffd() {
            Ok(linux_uffd::UffdOpenBackend::DevUserfaultfd) => UffdCapability {
                supported: true,
                reason: "kernel userfaultfd API ready via /dev/userfaultfd".into(),
            },
            Ok(linux_uffd::UffdOpenBackend::Syscall) => UffdCapability {
                supported: true,
                reason: "kernel userfaultfd API ready via SYS_userfaultfd".into(),
            },
            Err(reason) => UffdCapability {
                supported: false,
                reason,
            },
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        UffdCapability {
            supported: false,
            reason: "userfaultfd requires Linux".into(),
        }
    }
}

/// Target memory resolver abstraction (`LinuxUffdSession` on real Linux hosts,
/// `InMemoryPageResolver` for deterministic tests and control-plane benchmarks).
pub trait PageResolver: Send + Sync {
    /// Populate `[guest_offset, guest_offset + data.len())` with `data`
    /// (`UFFDIO_COPY`).
    fn copy_chunk(&self, guest_offset: u64, data: &[u8]) -> Result<(), WorkerError>;

    /// Zero-fill `[guest_offset, guest_offset + len)` locally (`UFFDIO_ZEROPAGE`).
    fn zero_chunk(&self, guest_offset: u64, len: usize) -> Result<(), WorkerError>;
}

/// In-memory [`PageResolver`] backed by a guest-RAM byte buffer for tests.
#[derive(Debug)]
pub struct InMemoryPageResolver {
    memory: Mutex<Vec<u8>>,
    copy_ops: AtomicU64,
    zero_ops: AtomicU64,
}

impl InMemoryPageResolver {
    pub fn new(total_memory_bytes: usize) -> Self {
        Self {
            memory: Mutex::new(vec![0u8; total_memory_bytes]),
            copy_ops: AtomicU64::new(0),
            zero_ops: AtomicU64::new(0),
        }
    }

    pub fn read_slice(&self, offset: usize, len: usize) -> Option<Vec<u8>> {
        let mem = self.memory.lock().unwrap_or_else(PoisonError::into_inner);
        let end = offset.checked_add(len)?;
        mem.get(offset..end).map(|s| s.to_vec())
    }

    pub fn copy_ops(&self) -> u64 {
        self.copy_ops.load(Ordering::Acquire)
    }

    pub fn zero_ops(&self) -> u64 {
        self.zero_ops.load(Ordering::Acquire)
    }
}

impl PageResolver for InMemoryPageResolver {
    fn copy_chunk(&self, guest_offset: u64, data: &[u8]) -> Result<(), WorkerError> {
        let offset = usize::try_from(guest_offset)
            .map_err(|_| WorkerError::Uffd("guest_offset exceeds usize".into()))?;
        let end = offset
            .checked_add(data.len())
            .ok_or_else(|| WorkerError::Uffd("copy range overflow".into()))?;
        let mut mem = self.memory.lock().unwrap_or_else(PoisonError::into_inner);
        if end > mem.len() {
            return Err(WorkerError::Uffd(format!(
                "copy range {offset}..{end} exceeds guest memory {}",
                mem.len()
            )));
        }
        mem[offset..end].copy_from_slice(data);
        self.copy_ops.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }

    fn zero_chunk(&self, guest_offset: u64, len: usize) -> Result<(), WorkerError> {
        let offset = usize::try_from(guest_offset)
            .map_err(|_| WorkerError::Uffd("guest_offset exceeds usize".into()))?;
        let end = offset
            .checked_add(len)
            .ok_or_else(|| WorkerError::Uffd("zero range overflow".into()))?;
        let mut mem = self.memory.lock().unwrap_or_else(PoisonError::into_inner);
        if end > mem.len() {
            return Err(WorkerError::Uffd(format!(
                "zero range {offset}..{end} exceeds guest memory {}",
                mem.len()
            )));
        }
        mem[offset..end].fill(0);
        self.zero_ops.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }
}

/// Real Linux `userfaultfd` kernel bindings (`SYS_userfaultfd` + `UFFDIO_*`).
#[cfg(target_os = "linux")]
pub mod linux_uffd {
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::{HOST_PAGE_SIZE, PageResolver, UffdRegionMapping, validate_uffd_regions};
    use crate::error::WorkerError;

    const UFFD_API: u64 = 0xAA;
    const UFFDIO_REGISTER_MODE_MISSING: u64 = 1 << 0;
    const UFFD_EVENT_PAGEFAULT: u8 = 0x12;

    // Exact Linux `linux/userfaultfd.h` ioctl request codes:
    //   USERFAULTFD_IOC_NEW = _IO  (0xAA, 0x00)
    //   UFFDIO_API          = _IOWR(0xAA, 0x3F, struct uffdio_api [24])
    //   UFFDIO_REGISTER     = _IOWR(0xAA, 0x00, struct uffdio_register [32])
    //   UFFDIO_UNREGISTER   = _IOR (0xAA, 0x01, struct uffdio_range [16])
    //   UFFDIO_COPY         = _IOWR(0xAA, 0x03, struct uffdio_copy [40])
    //   UFFDIO_ZEROPAGE     = _IOWR(0xAA, 0x04, struct uffdio_zeropage [32])
    const USERFAULTFD_IOC_NEW: libc::Ioctl = 0x0000_AA00_u32 as libc::Ioctl;
    const UFFDIO_API: libc::Ioctl = 0xC018_AA3F_u32 as libc::Ioctl;
    const UFFDIO_REGISTER: libc::Ioctl = 0xC020_AA00_u32 as libc::Ioctl;
    const UFFDIO_UNREGISTER: libc::Ioctl = 0x8010_AA01_u32 as libc::Ioctl;
    const UFFDIO_COPY: libc::Ioctl = 0xC028_AA03_u32 as libc::Ioctl;
    const UFFDIO_ZEROPAGE: libc::Ioctl = 0xC020_AA04_u32 as libc::Ioctl;

    #[repr(C)]
    #[derive(Clone, Copy, Debug)]
    struct UffdioApi {
        api: u64,
        features: u64,
        ioctls: u64,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Debug)]
    struct UffdioRange {
        start: u64,
        len: u64,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Debug)]
    struct UffdioRegister {
        range: UffdioRange,
        mode: u64,
        ioctls: u64,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Debug)]
    struct UffdioCopy {
        dst: u64,
        src: u64,
        len: u64,
        mode: u64,
        copy: i64,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Debug)]
    struct UffdioZeropage {
        range: UffdioRange,
        mode: u64,
        zeropage: i64,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Debug)]
    struct UffdPagefaultArg {
        flags: u64,
        address: u64,
        feat_ptid: u32,
        pad: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Debug)]
    pub(crate) struct UffdMsg {
        event: u8,
        reserved1: u8,
        reserved2: u16,
        reserved3: u32,
        arg: UffdPagefaultArg,
    }

    /// How the Linux `userfaultfd` descriptor was opened.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum UffdOpenBackend {
        DevUserfaultfd,
        Syscall,
    }

    /// Open `/dev/userfaultfd` (`O_RDWR | O_CLOEXEC`) on Linux 6.1+ hosts.
    ///
    /// Used by `cw-metal-worker` both for local probing and for passing a
    /// `/dev/userfaultfd` descriptor to a confined VMM during external UFFD
    /// handover so the VMM can call `USERFAULTFD_IOC_NEW` while `SYS_userfaultfd`
    /// stays denied in seccomp.
    pub fn open_dev_userfaultfd() -> io::Result<OwnedFd> {
        let path = c"/dev/userfaultfd";
        // SAFETY: `path` is a valid NUL-terminated C string; `O_RDWR | O_CLOEXEC`
        // opens the Linux 6.1+ `/dev/userfaultfd` device node when permitted.
        let dev_raw = unsafe { libc::open(path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
        if dev_raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `dev_raw` is a freshly opened valid file descriptor.
        Ok(unsafe { OwnedFd::from_raw_fd(dev_raw) })
    }

    fn open_via_dev_userfaultfd() -> io::Result<OwnedFd> {
        let dev_fd = open_dev_userfaultfd()?;
        let flags = (libc::O_CLOEXEC | libc::O_NONBLOCK) as libc::c_ulong;
        // SAFETY: `USERFAULTFD_IOC_NEW` takes the uffd flags integer and returns
        // a new userfaultfd descriptor or `-1` with `errno` set.
        let raw = unsafe { libc::ioctl(dev_fd.as_raw_fd(), USERFAULTFD_IOC_NEW, flags) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw` is a freshly created, valid userfaultfd file descriptor.
        Ok(unsafe { OwnedFd::from_raw_fd(raw) })
    }

    fn open_via_syscall() -> io::Result<OwnedFd> {
        // SAFETY: `SYS_userfaultfd` takes a single flags argument and returns
        // a new file descriptor or `-1` with `errno` set.
        let raw = unsafe {
            libc::syscall(
                libc::SYS_userfaultfd,
                (libc::O_CLOEXEC | libc::O_NONBLOCK) as libc::c_long,
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = libc::c_int::try_from(raw)
            .map_err(|_| io::Error::other("userfaultfd returned out-of-range fd"))?;
        // SAFETY: `fd` is a freshly created, valid file descriptor owned exclusively here.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    fn open_uffd() -> io::Result<(OwnedFd, UffdOpenBackend)> {
        let (owned, backend) = match open_via_dev_userfaultfd() {
            Ok(fd) => (fd, UffdOpenBackend::DevUserfaultfd),
            Err(dev_err) => match open_via_syscall() {
                Ok(fd) => (fd, UffdOpenBackend::Syscall),
                Err(sys_err) => {
                    return Err(io::Error::new(
                        sys_err.kind(),
                        format!("/dev/userfaultfd: {dev_err}; SYS_userfaultfd: {sys_err}"),
                    ));
                }
            },
        };

        let mut api = UffdioApi {
            api: UFFD_API,
            features: 0,
            ioctls: 0,
        };
        // SAFETY: `owned` is a valid userfaultfd descriptor and `api` matches
        // the kernel `struct uffdio_api` ABI.
        let rc = unsafe { libc::ioctl(owned.as_raw_fd(), UFFDIO_API, &mut api) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((owned, backend))
    }

    pub(crate) fn probe_kernel_uffd() -> Result<UffdOpenBackend, String> {
        open_uffd()
            .map(|(_fd, backend)| backend)
            .map_err(|err| err.to_string())
    }

    /// Active Linux `userfaultfd` session registered over one or more
    /// page-aligned anonymous `mmap` guest-memory regions (either local to this
    /// process or owned by an external Cloud Hypervisor VMM via `SCM_RIGHTS`).
    #[derive(Debug)]
    pub struct LinuxUffdSession {
        fd: OwnedFd,
        regions: Vec<UffdRegionMapping>,
        unregistered: AtomicBool,
    }

    impl LinuxUffdSession {
        /// Create a `userfaultfd` descriptor and register `[base_addr, base_addr + region_len)`
        /// in `UFFDIO_REGISTER_MODE_MISSING` mode.
        ///
        /// # Safety
        /// `base_addr` must point to a valid, page-aligned anonymous mapping of
        /// at least `region_len` bytes that outlives this `LinuxUffdSession`.
        pub unsafe fn register_region(
            base_addr: usize,
            region_len: usize,
        ) -> Result<Self, WorkerError> {
            let region = UffdRegionMapping {
                host_addr: base_addr as u64,
                len: region_len as u64,
                snapshot_offset: 0,
            };
            validate_uffd_regions(&[region], region.len)?;
            let (fd, _backend) =
                open_uffd().map_err(|err| WorkerError::Uffd(format!("open uffd: {err}")))?;
            Self::register_regions_on_fd(fd, vec![region])
        }

        /// Attach to an externally created `userfaultfd` descriptor (received
        /// from a confined Cloud Hypervisor VMM over `SCM_RIGHTS`), negotiate
        /// `UFFDIO_API`, and register every guest RAM region in
        /// `UFFDIO_REGISTER_MODE_MISSING` mode.
        pub fn attach_external(
            fd: OwnedFd,
            regions: Vec<UffdRegionMapping>,
            total_memory_bytes: u64,
        ) -> Result<Self, WorkerError> {
            validate_uffd_regions(&regions, total_memory_bytes)?;
            // Ensure `O_NONBLOCK` is set so Tokio `AsyncFd` never blocks the
            // reactor thread even if an external VMM passed a blocking fd.
            // SAFETY: `fd` is a valid owned descriptor; `F_GETFL`/`F_SETFL`
            // toggle only the non-blocking status flag.
            let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
            if flags < 0 {
                return Err(WorkerError::Uffd(format!(
                    "fcntl(F_GETFL) on external uffd failed: {}",
                    io::Error::last_os_error()
                )));
            }
            if (flags & libc::O_NONBLOCK) == 0 {
                // SAFETY: `fd` is a valid owned descriptor and `flags | O_NONBLOCK`
                // preserves all existing status flags.
                let set_rc =
                    unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) };
                if set_rc < 0 {
                    return Err(WorkerError::Uffd(format!(
                        "fcntl(F_SETFL, O_NONBLOCK) on external uffd failed: {}",
                        io::Error::last_os_error()
                    )));
                }
            }
            let mut api = UffdioApi {
                api: UFFD_API,
                features: 0,
                ioctls: 0,
            };
            // SAFETY: `fd` is an owned userfaultfd descriptor and `api` matches
            // the kernel `struct uffdio_api` ABI.
            let rc = unsafe { libc::ioctl(fd.as_raw_fd(), UFFDIO_API, &mut api) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                // EINVAL can indicate UFFDIO_API was already negotiated by the
                // sender before handover; fail closed on all other errors.
                if err.raw_os_error() != Some(libc::EINVAL) {
                    return Err(WorkerError::Uffd(format!(
                        "external UFFDIO_API failed: {err}"
                    )));
                }
            }
            Self::register_regions_on_fd(fd, regions)
        }

        fn register_regions_on_fd(
            fd: OwnedFd,
            regions: Vec<UffdRegionMapping>,
        ) -> Result<Self, WorkerError> {
            let mut registered: Vec<UffdRegionMapping> = Vec::with_capacity(regions.len());
            for region in &regions {
                let mut reg = UffdioRegister {
                    range: UffdioRange {
                        start: region.host_addr,
                        len: region.len,
                    },
                    mode: UFFDIO_REGISTER_MODE_MISSING,
                    ioctls: 0,
                };
                // SAFETY: `fd` is a valid initialized uffd and `region` was
                // validated as non-zero, page-aligned, and non-overlapping.
                let rc = unsafe { libc::ioctl(fd.as_raw_fd(), UFFDIO_REGISTER, &mut reg) };
                if rc < 0 {
                    let err = io::Error::last_os_error();
                    for prev in &registered {
                        let mut range = UffdioRange {
                            start: prev.host_addr,
                            len: prev.len,
                        };
                        // SAFETY: Roll back previously registered ranges on failure.
                        let _ =
                            unsafe { libc::ioctl(fd.as_raw_fd(), UFFDIO_UNREGISTER, &mut range) };
                    }
                    return Err(WorkerError::Uffd(format!("UFFDIO_REGISTER failed: {err}")));
                }
                registered.push(*region);
            }
            Ok(Self {
                fd,
                regions,
                unregistered: AtomicBool::new(false),
            })
        }

        /// Idempotently unregister all UFFD regions so any vCPU/thread blocked
        /// in kernel `handle_userfault()` is woken immediately instead of
        /// hanging forever after an unrecoverable fault-loop error.
        pub fn unregister(&self) {
            if self.unregistered.swap(true, Ordering::AcqRel) {
                return;
            }
            for region in &self.regions {
                let mut range = UffdioRange {
                    start: region.host_addr,
                    len: region.len,
                };
                // SAFETY: Best-effort unregister of a region registered on `self.fd`.
                let _ = unsafe { libc::ioctl(self.fd.as_raw_fd(), UFFDIO_UNREGISTER, &mut range) };
            }
        }

        pub fn is_unregistered(&self) -> bool {
            self.unregistered.load(Ordering::Acquire)
        }

        pub fn raw_fd(&self) -> libc::c_int {
            self.fd.as_raw_fd()
        }

        pub fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
            std::os::fd::AsFd::as_fd(&self.fd)
        }

        pub fn regions(&self) -> &[UffdRegionMapping] {
            &self.regions
        }

        pub fn base_addr(&self) -> usize {
            self.regions
                .first()
                .and_then(|r| usize::try_from(r.host_addr).ok())
                .unwrap_or(0)
        }

        pub fn region_len(&self) -> usize {
            let total: u64 = self.regions.iter().map(|r| r.len).sum();
            usize::try_from(total).unwrap_or(usize::MAX)
        }

        /// Non-blocking batch read of up to `max_batch` pending
        /// `UFFD_EVENT_PAGEFAULT` messages in a single `read(2)` syscall.
        ///
        /// Returns `Err(io::ErrorKind::WouldBlock)` when no faults are queued so
        /// `tokio::io::unix::AsyncFd::readable()` + `try_io` clears epoll
        /// readiness cleanly. Returns `Ok(Err(WorkerError))` on any protocol,
        /// alignment, or I/O error so the caller can fail closed.
        pub fn try_read_pagefault_batch(
            &self,
            out: &mut Vec<u64>,
            max_batch: usize,
        ) -> io::Result<Result<usize, WorkerError>> {
            const STACK_BATCH_CAP: usize = 32;
            let cap = max_batch.clamp(1, STACK_BATCH_CAP);
            let msg_size = std::mem::size_of::<UffdMsg>();
            let mut msgs = [std::mem::MaybeUninit::<UffdMsg>::zeroed(); STACK_BATCH_CAP];
            // SAFETY: `self.fd` is a valid non-blocking userfaultfd descriptor
            // and `msgs[..cap]` is writable memory of `cap * sizeof(UffdMsg)` bytes.
            let n = unsafe {
                libc::read(
                    self.fd.as_raw_fd(),
                    msgs.as_mut_ptr().cast::<libc::c_void>(),
                    cap * msg_size,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::WouldBlock {
                    return Err(err);
                }
                return Ok(Err(WorkerError::Uffd(format!(
                    "read uffd_msg batch failed: {err}"
                ))));
            }
            let n_usize = usize::try_from(n).unwrap_or(0);
            if n_usize == 0 || !n_usize.is_multiple_of(msg_size) {
                return Ok(Err(WorkerError::Uffd(format!(
                    "short uffd_msg batch read: got {n} bytes (expected non-zero multiple of {msg_size})"
                ))));
            }
            let count = n_usize / msg_size;
            for slot in msgs.iter().take(count) {
                // SAFETY: Kernel wrote `count` complete `UffdMsg` structs.
                let msg = unsafe { slot.assume_init() };
                match self.resolve_pagefault_msg(msg) {
                    Ok(offset) => out.push(offset),
                    Err(err) => return Ok(Err(err)),
                }
            }
            Ok(Ok(count))
        }

        fn resolve_pagefault_msg(&self, msg: UffdMsg) -> Result<u64, WorkerError> {
            if msg.event != UFFD_EVENT_PAGEFAULT {
                return Err(WorkerError::Uffd(format!(
                    "unexpected userfaultfd event code {}",
                    msg.event
                )));
            }
            let addr = msg.arg.address;
            for region in &self.regions {
                let end = region.host_addr.saturating_add(region.len);
                if addr >= region.host_addr && addr < end {
                    return Ok(region.snapshot_offset + (addr - region.host_addr));
                }
            }
            Err(WorkerError::Uffd(format!(
                "UFFD fault address 0x{addr:x} outside registered regions"
            )))
        }

        /// Non-blocking read of one pending `UFFD_EVENT_PAGEFAULT` from the
        /// kernel, returning the fault's snapshot guest-RAM offset (`Ok(None)`
        /// on `EAGAIN`/`EWOULDBLOCK`).
        pub fn try_read_pagefault_offset(&self) -> Result<Option<u64>, WorkerError> {
            let mut batch = Vec::with_capacity(1);
            match self.try_read_pagefault_batch(&mut batch, 1) {
                Ok(Ok(_)) => Ok(batch.pop()),
                Ok(Err(err)) => Err(err),
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => Ok(None),
                Err(err) => Err(WorkerError::Uffd(format!("read uffd_msg failed: {err}"))),
            }
        }

        /// Poll the `userfaultfd` descriptor for readability up to `timeout_ms`.
        pub fn poll_readable(&self, timeout_ms: libc::c_int) -> Result<bool, WorkerError> {
            let mut pfd = libc::pollfd {
                fd: self.fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: `pfd` points to a single valid `pollfd` struct.
            let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    return Ok(false);
                }
                return Err(WorkerError::Uffd(format!("poll uffd failed: {err}")));
            }
            Ok(rc > 0 && (pfd.revents & libc::POLLIN) != 0)
        }

        /// Map `[guest_offset, guest_offset + len)` into one or more
        /// `(host_dst, slice_offset, seg_len)` segments across registered regions.
        fn map_snapshot_range(
            &self,
            guest_offset: u64,
            len: usize,
        ) -> Result<Vec<(u64, usize, usize)>, WorkerError> {
            let page = u64::try_from(HOST_PAGE_SIZE).unwrap_or(4096);
            if !guest_offset.is_multiple_of(page) || len == 0 || !len.is_multiple_of(HOST_PAGE_SIZE)
            {
                return Err(WorkerError::Uffd(
                    "UFFD target offset and length must be page-aligned".into(),
                ));
            }
            let len_u64 = u64::try_from(len)
                .map_err(|_| WorkerError::Uffd("UFFD target length exceeds u64".into()))?;
            let end = guest_offset
                .checked_add(len_u64)
                .ok_or_else(|| WorkerError::Uffd("UFFD target range overflow".into()))?;

            let mut cursor = guest_offset;
            let mut slice_off: usize = 0;
            let mut segments = Vec::with_capacity(2);
            while cursor < end {
                let region = self
                    .regions
                    .iter()
                    .find(|r| {
                        cursor >= r.snapshot_offset
                            && cursor < r.snapshot_offset.saturating_add(r.len)
                    })
                    .ok_or_else(|| {
                        WorkerError::Uffd(format!(
                            "UFFD snapshot offset {cursor} is not covered by any registered region"
                        ))
                    })?;
                let in_region = cursor - region.snapshot_offset;
                let avail = region.len - in_region;
                let seg_u64 = (end - cursor).min(avail);
                let seg_len = usize::try_from(seg_u64)
                    .map_err(|_| WorkerError::Uffd("UFFD segment length exceeds usize".into()))?;
                let dst = region
                    .host_addr
                    .checked_add(in_region)
                    .ok_or_else(|| WorkerError::Uffd("UFFD host_addr + offset overflow".into()))?;
                segments.push((dst, slice_off, seg_len));
                cursor += seg_u64;
                slice_off += seg_len;
            }
            Ok(segments)
        }
    }

    impl Drop for LinuxUffdSession {
        fn drop(&mut self) {
            self.unregister();
        }
    }

    impl PageResolver for LinuxUffdSession {
        fn copy_chunk(&self, guest_offset: u64, data: &[u8]) -> Result<(), WorkerError> {
            for (dst, slice_off, seg_len) in self.map_snapshot_range(guest_offset, data.len())? {
                let seg = &data[slice_off..slice_off + seg_len];
                let mut copy = UffdioCopy {
                    dst,
                    src: seg.as_ptr() as u64,
                    len: seg.len() as u64,
                    mode: 0,
                    copy: 0,
                };
                // SAFETY: `dst..dst+len` is bounds- and page-alignment-checked within
                // a registered region; `src..src+len` is the valid `seg` slice.
                let rc = unsafe { libc::ioctl(self.fd.as_raw_fd(), UFFDIO_COPY, &mut copy) };
                if rc < 0 {
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() == Some(libc::EEXIST) {
                        continue;
                    }
                    return Err(WorkerError::Uffd(format!("UFFDIO_COPY failed: {err}")));
                }
            }
            Ok(())
        }

        fn zero_chunk(&self, guest_offset: u64, len: usize) -> Result<(), WorkerError> {
            for (start, _slice_off, seg_len) in self.map_snapshot_range(guest_offset, len)? {
                let mut zp = UffdioZeropage {
                    range: UffdioRange {
                        start,
                        len: seg_len as u64,
                    },
                    mode: 0,
                    zeropage: 0,
                };
                // SAFETY: `start..start+len` is bounds- and page-alignment-checked
                // within a registered region.
                let rc = unsafe { libc::ioctl(self.fd.as_raw_fd(), UFFDIO_ZEROPAGE, &mut zp) };
                if rc < 0 {
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() == Some(libc::EEXIST) {
                        continue;
                    }
                    return Err(WorkerError::Uffd(format!("UFFDIO_ZEROPAGE failed: {err}")));
                }
            }
            Ok(())
        }
    }
}

/// Async backing source for snapshot/fork RAM chunks (peer `cw-metal-worker`
/// over mTLS/WireGuard or chunked R2 object store).
#[async_trait]
pub trait ChunkSource: Send + Sync {
    async fn fetch_chunk(
        &self,
        organization_id: &str,
        snapshot_id: &str,
        chunk_index: u32,
    ) -> Result<Vec<u8>, WorkerError>;

    /// Optional bounded sub-frame demand-fault read (e.g. `CWUFD03\0` HTTP
    /// `Range:` GET). Returns `Ok(None)` when unsupported so callers fall back
    /// to whole-chunk [`Self::fetch_chunk`].
    async fn fetch_subframe(
        &self,
        _organization_id: &str,
        _snapshot_id: &str,
        _chunk_index: u32,
        _offset_in_chunk: usize,
    ) -> Result<Option<SubframeSlice>, WorkerError> {
        Ok(None)
    }
}

struct StoredSnapshot {
    manifest: ChunkManifest,
    chunks: HashMap<u32, Vec<u8>>,
}

/// Worker-local sparse snapshot chunk store with strict tenant isolation.
///
/// Serves peer workers over `GET /v1/snapshots/{id}/manifest` and
/// `GET /v1/snapshots/{id}/chunks/{index}` and implements [`ChunkSource`].
#[derive(Default)]
pub struct InMemoryChunkStore {
    snapshots: Mutex<HashMap<String, StoredSnapshot>>,
    fetch_count: AtomicU64,
}

impl std::fmt::Debug for InMemoryChunkStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = self
            .snapshots
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len();
        f.debug_struct("InMemoryChunkStore")
            .field("snapshot_count", &count)
            .field("fetch_count", &self.fetch_count.load(Ordering::Acquire))
            .finish()
    }
}

impl InMemoryChunkStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a sparse snapshot manifest and its present chunk payloads,
    /// verifying every chunk's length and SHA-256 digest before admitting it.
    pub fn register_snapshot(
        &self,
        manifest: ChunkManifest,
        chunks: HashMap<u32, Vec<u8>>,
    ) -> Result<(), WorkerError> {
        manifest.validate()?;
        if chunks.len() != manifest.present_chunks.len() {
            return Err(WorkerError::InvalidRequest(format!(
                "chunk map count {} does not match manifest present_chunks count {}",
                chunks.len(),
                manifest.present_chunks.len()
            )));
        }
        for desc in &manifest.present_chunks {
            let data = chunks.get(&desc.chunk_index).ok_or_else(|| {
                WorkerError::InvalidRequest(format!(
                    "missing chunk {} declared in manifest",
                    desc.chunk_index
                ))
            })?;
            if usize::try_from(desc.byte_len).unwrap_or(0) != data.len() {
                return Err(WorkerError::InvalidRequest(format!(
                    "chunk {} length {} does not match descriptor {}",
                    desc.chunk_index,
                    data.len(),
                    desc.byte_len
                )));
            }
            let actual = sha256_hex(data);
            if actual != desc.sha256_hex {
                return Err(WorkerError::InvalidRequest(format!(
                    "chunk {} sha256 mismatch at registration",
                    desc.chunk_index
                )));
            }
        }
        self.snapshots
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
                manifest.snapshot_id.clone(),
                StoredSnapshot { manifest, chunks },
            );
        Ok(())
    }

    /// Fetch a snapshot's manifest, failing closed on cross-tenant access.
    pub fn get_manifest(
        &self,
        organization_id: &str,
        snapshot_id: &str,
    ) -> Result<ChunkManifest, WorkerError> {
        validate_vm_id(snapshot_id).map_err(WorkerError::InvalidRequest)?;
        let guard = self
            .snapshots
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let stored = guard
            .get(snapshot_id)
            .ok_or_else(|| WorkerError::NotFound(snapshot_id.to_owned()))?;
        if stored.manifest.organization_id != organization_id {
            return Err(WorkerError::EpochFencingViolation(format!(
                "cross-tenant snapshot manifest access denied for snapshot {snapshot_id}"
            )));
        }
        Ok(stored.manifest.clone())
    }

    /// Fetch a single verified chunk and its SHA-256 hex digest, failing closed
    /// on cross-tenant access.
    pub fn get_chunk(
        &self,
        organization_id: &str,
        snapshot_id: &str,
        chunk_index: u32,
    ) -> Result<(Vec<u8>, String), WorkerError> {
        validate_vm_id(snapshot_id).map_err(WorkerError::InvalidRequest)?;
        let guard = self
            .snapshots
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let stored = guard
            .get(snapshot_id)
            .ok_or_else(|| WorkerError::NotFound(snapshot_id.to_owned()))?;
        if stored.manifest.organization_id != organization_id {
            return Err(WorkerError::EpochFencingViolation(format!(
                "cross-tenant snapshot chunk access denied for snapshot {snapshot_id}"
            )));
        }
        let desc = stored
            .manifest
            .descriptor(chunk_index)
            .ok_or_else(|| WorkerError::NotFound(format!("{snapshot_id}:chunk:{chunk_index}")))?;
        let data = stored
            .chunks
            .get(&chunk_index)
            .ok_or_else(|| WorkerError::NotFound(format!("{snapshot_id}:chunk:{chunk_index}")))?;
        self.fetch_count.fetch_add(1, Ordering::AcqRel);
        Ok((data.clone(), desc.sha256_hex.clone()))
    }

    /// Total number of chunk reads served by this store.
    pub fn fetch_count(&self) -> u64 {
        self.fetch_count.load(Ordering::Acquire)
    }

    /// Remove a snapshot from the in-memory chunk store, if present.
    pub fn remove_snapshot(&self, snapshot_id: &str) {
        self.snapshots
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(snapshot_id);
    }
}

#[async_trait]
impl ChunkSource for InMemoryChunkStore {
    async fn fetch_chunk(
        &self,
        organization_id: &str,
        snapshot_id: &str,
        chunk_index: u32,
    ) -> Result<Vec<u8>, WorkerError> {
        let (bytes, _) = self.get_chunk(organization_id, snapshot_id, chunk_index)?;
        Ok(bytes)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct CacheKey {
    organization_id: String,
    snapshot_id: String,
    chunk_index: u32,
}

#[derive(Default)]
struct CacheState {
    entries: HashMap<CacheKey, (String, Arc<Vec<u8>>)>,
    by_digest: HashMap<(String, String), Arc<Vec<u8>>>,
    order: VecDeque<CacheKey>,
    total_bytes: usize,
    inflight: HashMap<CacheKey, watch::Receiver<bool>>,
}

/// Host-wide bounded RAM chunk cache shared across concurrent UFFD wakes and
/// forks on a worker node, enforcing strict per-tenant isolation while
/// deduplicating both by `(organization_id, snapshot_id, chunk_index)` and by
/// content-addressed `(organization_id, sha256_hex)`.
pub struct SharedChunkCache {
    max_cached_bytes: usize,
    state: Mutex<CacheState>,
}

impl std::fmt::Debug for SharedChunkCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let total_bytes = self
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .total_bytes;
        f.debug_struct("SharedChunkCache")
            .field("max_cached_bytes", &self.max_cached_bytes)
            .field("total_bytes", &total_bytes)
            .finish()
    }
}

impl SharedChunkCache {
    pub fn new(max_cached_bytes: usize) -> Self {
        Self {
            max_cached_bytes,
            state: Mutex::new(CacheState::default()),
        }
    }

    pub fn max_cached_bytes(&self) -> usize {
        self.max_cached_bytes
    }

    /// Evict all cached chunks from RAM (e.g. under host memory pressure or in
    /// tests verifying read-through fallback to NVMe/peer storage).
    pub fn clear(&self) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.entries.clear();
        guard.by_digest.clear();
        guard.order.clear();
        guard.total_bytes = 0;
    }

    fn insert_locked(
        &self,
        state: &mut CacheState,
        key: CacheKey,
        sha256_hex: String,
        chunk: Arc<Vec<u8>>,
    ) {
        if self.max_cached_bytes == 0 || chunk.len() > self.max_cached_bytes {
            return;
        }
        if state.entries.contains_key(&key) {
            return;
        }
        while state.total_bytes.saturating_add(chunk.len()) > self.max_cached_bytes {
            if let Some(evicted_key) = state.order.pop_front() {
                if let Some((evicted_sha, evicted)) = state.entries.remove(&evicted_key) {
                    state.total_bytes = state.total_bytes.saturating_sub(evicted.len());
                    state
                        .by_digest
                        .remove(&(evicted_key.organization_id, evicted_sha));
                }
            } else {
                break;
            }
        }
        state.total_bytes = state.total_bytes.saturating_add(chunk.len());
        state.by_digest.insert(
            (key.organization_id.clone(), sha256_hex.clone()),
            Arc::clone(&chunk),
        );
        state.order.push_back(key.clone());
        state.entries.insert(key, (sha256_hex, chunk));
    }
}

/// RAII guard owning a single-flight slot in [`CacheState::inflight`].
///
/// Guarantees that if the leader future is cancelled, dropped, or panics while
/// awaiting upstream I/O, the `inflight` entry is removed and all coalesced
/// waiters are woken immediately instead of deadlocking forever.
struct InflightGuard<'a> {
    shared: &'a SharedChunkCache,
    key: Option<CacheKey>,
    tx: Option<watch::Sender<bool>>,
}

impl<'a> InflightGuard<'a> {
    fn new(shared: &'a SharedChunkCache, key: CacheKey, tx: watch::Sender<bool>) -> Self {
        Self {
            shared,
            key: Some(key),
            tx: Some(tx),
        }
    }

    fn finish(mut self, sha256_hex: &str, chunk: Option<Arc<Vec<u8>>>) {
        if let Some(key) = self.key.take() {
            let mut guard = self
                .shared
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(chunk) = chunk {
                self.shared
                    .insert_locked(&mut guard, key.clone(), sha256_hex.to_owned(), chunk);
            }
            guard.inflight.remove(&key);
        }
        if let Some(tx) = self.tx.take() {
            let _ = tx.send_replace(true);
        }
    }
}

impl Drop for InflightGuard<'_> {
    fn drop(&mut self) {
        if let Some(key) = self.key.take() {
            let mut guard = self
                .shared
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            guard.inflight.remove(&key);
        }
        if let Some(tx) = self.tx.take() {
            let _ = tx.send_replace(true);
        }
    }
}

/// Bounded read-through chunk cache with single-flight deduplication and
/// mandatory SHA-256 verification against [`ChunkDescriptor`].
pub struct CachedChunkSource {
    upstream: Arc<dyn ChunkSource>,
    shared: Arc<SharedChunkCache>,
    cache_hits: AtomicU64,
    remote_fetches: AtomicU64,
    remote_bytes_fetched: AtomicU64,
    coalesced_waiters: AtomicU64,
    integrity_failures: AtomicU64,
}

impl std::fmt::Debug for CachedChunkSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CachedChunkSource")
            .field("max_cached_bytes", &self.shared.max_cached_bytes)
            .field("cache_hits", &self.cache_hits.load(Ordering::Acquire))
            .field(
                "remote_fetches",
                &self.remote_fetches.load(Ordering::Acquire),
            )
            .finish()
    }
}

impl CachedChunkSource {
    pub fn new(upstream: Arc<dyn ChunkSource>, max_cached_bytes: usize) -> Self {
        Self::with_shared_cache(upstream, Arc::new(SharedChunkCache::new(max_cached_bytes)))
    }

    pub fn with_shared_cache(
        upstream: Arc<dyn ChunkSource>,
        shared: Arc<SharedChunkCache>,
    ) -> Self {
        Self {
            upstream,
            shared,
            cache_hits: AtomicU64::new(0),
            remote_fetches: AtomicU64::new(0),
            remote_bytes_fetched: AtomicU64::new(0),
            coalesced_waiters: AtomicU64::new(0),
            integrity_failures: AtomicU64::new(0),
        }
    }

    /// Fast RAM-cache lookup without touching upstream or acquiring a download permit.
    pub fn get_cached(
        &self,
        organization_id: &str,
        snapshot_id: &str,
        chunk_index: u32,
    ) -> Option<Arc<Vec<u8>>> {
        let key = CacheKey {
            organization_id: organization_id.to_owned(),
            snapshot_id: snapshot_id.to_owned(),
            chunk_index,
        };
        let guard = self
            .shared
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let hit = guard.entries.get(&key).map(|(_, chunk)| Arc::clone(chunk));
        if hit.is_some() {
            self.cache_hits.fetch_add(1, Ordering::AcqRel);
        }
        hit
    }

    /// Fetch a chunk verified against `descriptor`, coalescing concurrent
    /// requests for the same `(organization_id, snapshot_id, chunk_index)` and
    /// deduplicating identical content within the same tenant.
    pub async fn fetch_verified(
        &self,
        organization_id: &str,
        snapshot_id: &str,
        descriptor: &ChunkDescriptor,
    ) -> Result<Arc<Vec<u8>>, WorkerError> {
        let key = CacheKey {
            organization_id: organization_id.to_owned(),
            snapshot_id: snapshot_id.to_owned(),
            chunk_index: descriptor.chunk_index,
        };
        let digest_key = (organization_id.to_owned(), descriptor.sha256_hex.clone());

        loop {
            let inflight_guard = {
                let mut guard = self
                    .shared
                    .state
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                if let Some((_, hit)) = guard.entries.get(&key) {
                    self.cache_hits.fetch_add(1, Ordering::AcqRel);
                    return Ok(Arc::clone(hit));
                }
                if let Some(hit) = guard.by_digest.get(&digest_key) {
                    let hit = Arc::clone(hit);
                    self.cache_hits.fetch_add(1, Ordering::AcqRel);
                    return Ok(hit);
                }
                if let Some(rx) = guard.inflight.get(&key) {
                    self.coalesced_waiters.fetch_add(1, Ordering::AcqRel);
                    Err(rx.clone())
                } else {
                    let (tx, rx) = watch::channel(false);
                    guard.inflight.insert(key.clone(), rx);
                    Ok(InflightGuard::new(&self.shared, key.clone(), tx))
                }
            };

            let guard = match inflight_guard {
                Ok(guard) => guard,
                Err(mut rx) => {
                    // Wait until the leader completes or is cancelled/dropped.
                    // `watch::Receiver::changed` returns immediately if the
                    // leader already finished or dropped before we awaited.
                    if !*rx.borrow() {
                        // Drop/close of the leader's sender wakes us cleanly.
                        let _ = rx.changed().await;
                    }
                    continue;
                }
            };

            // We own the single-flight slot for `key`; `guard` guarantees cleanup
            // even if this future is cancelled or panics during upstream I/O.
            let fetched = self
                .upstream
                .fetch_chunk(organization_id, snapshot_id, descriptor.chunk_index)
                .await;

            let verified = match fetched {
                Ok(bytes) => {
                    self.remote_fetches.fetch_add(1, Ordering::AcqRel);
                    self.remote_bytes_fetched
                        .fetch_add(bytes.len() as u64, Ordering::AcqRel);
                    let expected_len = usize::try_from(descriptor.byte_len).unwrap_or(0);
                    if bytes.len() != expected_len || sha256_hex(&bytes) != descriptor.sha256_hex {
                        self.integrity_failures.fetch_add(1, Ordering::AcqRel);
                        Err(WorkerError::Uffd(format!(
                            "chunk integrity verification failed for {snapshot_id}:chunk:{}",
                            descriptor.chunk_index
                        )))
                    } else {
                        Ok(Arc::new(bytes))
                    }
                }
                Err(err) => Err(err),
            };

            guard.finish(
                &descriptor.sha256_hex,
                verified.as_ref().ok().map(Arc::clone),
            );
            return verified;
        }
    }

    /// Fetch one authenticated sub-frame for demand faults when supported by
    /// the upstream source (e.g. `CWUFD03\0` over HTTP `Range:` GET).
    pub async fn fetch_subframe_verified(
        &self,
        organization_id: &str,
        snapshot_id: &str,
        descriptor: &ChunkDescriptor,
        offset_in_chunk: usize,
    ) -> Result<Option<SubframeSlice>, WorkerError> {
        match self
            .upstream
            .fetch_subframe(
                organization_id,
                snapshot_id,
                descriptor.chunk_index,
                offset_in_chunk,
            )
            .await
        {
            Ok(Some(slice)) => {
                if let SubframeSlice::Data { ref data, .. } = slice {
                    self.remote_fetches.fetch_add(1, Ordering::AcqRel);
                    self.remote_bytes_fetched
                        .fetch_add(data.len() as u64, Ordering::AcqRel);
                }
                Ok(Some(slice))
            }
            Ok(None) => Ok(None),
            Err(err) => {
                self.integrity_failures.fetch_add(1, Ordering::AcqRel);
                Err(err)
            }
        }
    }

    pub fn cache_hits(&self) -> u64 {
        self.cache_hits.load(Ordering::Acquire)
    }

    pub fn remote_fetches(&self) -> u64 {
        self.remote_fetches.load(Ordering::Acquire)
    }

    pub fn remote_bytes_fetched(&self) -> u64 {
        self.remote_bytes_fetched.load(Ordering::Acquire)
    }

    pub fn coalesced_waiters(&self) -> u64 {
        self.coalesced_waiters.load(Ordering::Acquire)
    }

    pub fn integrity_failures(&self) -> u64 {
        self.integrity_failures.load(Ordering::Acquire)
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

/// Telemetry snapshot for a [`UffdPager`] session.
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

/// RAII guard tracking an in-flight demand fault so background prefetch
/// workers immediately yield and pause launching new fetches while any demand
/// fault is active.
struct DemandFaultGuard<'a> {
    active: &'a AtomicU64,
    tx: &'a watch::Sender<u64>,
}

impl<'a> DemandFaultGuard<'a> {
    fn enter(active: &'a AtomicU64, tx: &'a watch::Sender<u64>) -> Self {
        let next = active.fetch_add(1, Ordering::AcqRel) + 1;
        let _ = tx.send_replace(next);
        Self { active, tx }
    }
}

impl Drop for DemandFaultGuard<'_> {
    fn drop(&mut self) {
        let prev = self.active.fetch_sub(1, Ordering::AcqRel);
        let _ = self.tx.send_replace(prev.saturating_sub(1));
    }
}

/// Coordinates on-demand UFFD page-fault resolution and parallel background
/// streaming prefetch for one cross-node fork or cold R2 wake.
pub struct UffdPager {
    manifest: ChunkManifest,
    descriptors: HashMap<u32, ChunkDescriptor>,
    present_order: Vec<u32>,
    source: Arc<CachedChunkSource>,
    resolver: Arc<dyn PageResolver>,
    vm_id: String,
    scheduler: Option<Arc<DownloadScheduler>>,
    reap_recorder: ReapAccessRecorder,
    /// Per-chunk completion bitmap (`true` once resolved in guest RAM).
    resolved: Vec<AtomicBool>,
    /// Per-chunk partial sub-frame coverage for `CWUFD03\0` demand faults.
    partial_subframes: Mutex<HashMap<u32, SubframeCoverage>>,
    cancelled: AtomicBool,
    cancel_tx: watch::Sender<bool>,
    background_complete: AtomicBool,
    prefetch_concurrency: usize,
    active_demand_faults: AtomicU64,
    demand_fault_tx: watch::Sender<u64>,
    resolved_count: AtomicU64,
    demand_faults: AtomicU64,
    zero_page_faults: AtomicU64,
    prefetch_chunks: AtomicU64,
}

impl UffdPager {
    pub fn new(
        manifest: ChunkManifest,
        source: Arc<CachedChunkSource>,
        resolver: Arc<dyn PageResolver>,
    ) -> Result<Self, WorkerError> {
        manifest.validate()?;
        let total = manifest.total_chunks()? as usize;
        let mut descriptors = HashMap::with_capacity(manifest.present_chunks.len());
        for desc in &manifest.present_chunks {
            descriptors.insert(desc.chunk_index, desc.clone());
        }
        let present_order = manifest.prefetch_order();
        let resolved = (0..total).map(|_| AtomicBool::new(false)).collect();
        let (demand_fault_tx, _rx) = watch::channel(0u64);
        let (cancel_tx, _cancel_rx) = watch::channel(false);
        let vm_id = manifest.snapshot_id.clone();
        Ok(Self {
            manifest,
            descriptors,
            present_order,
            source,
            resolver,
            vm_id,
            scheduler: None,
            reap_recorder: ReapAccessRecorder::default(),
            resolved,
            partial_subframes: Mutex::new(HashMap::new()),
            cancelled: AtomicBool::new(false),
            cancel_tx,
            background_complete: AtomicBool::new(false),
            prefetch_concurrency: DEFAULT_PREFETCH_CONCURRENCY,
            active_demand_faults: AtomicU64::new(0),
            demand_fault_tx,
            resolved_count: AtomicU64::new(0),
            demand_faults: AtomicU64::new(0),
            zero_page_faults: AtomicU64::new(0),
            prefetch_chunks: AtomicU64::new(0),
        })
    }

    /// Attach a host-wide [`DownloadScheduler`] for fair-share concurrency and
    /// memory backpressure across concurrently waking VMs.
    pub fn with_scheduler(
        mut self,
        vm_id: impl Into<String>,
        scheduler: Arc<DownloadScheduler>,
    ) -> Self {
        self.vm_id = vm_id.into();
        self.scheduler = Some(scheduler);
        self
    }

    /// Override bounded background prefetch worker concurrency (clamped to `1..=16`).
    pub fn with_prefetch_concurrency(mut self, concurrency: usize) -> Self {
        self.prefetch_concurrency = concurrency.clamp(1, MAX_PREFETCH_CONCURRENCY);
        self
    }

    pub fn manifest(&self) -> &ChunkManifest {
        &self.manifest
    }

    /// Ordered non-zero chunk indices demand-faulted during this wake (REAP).
    pub fn recorded_hot_chunks(&self) -> Vec<u32> {
        self.reap_recorder.snapshot()
    }

    /// Cancel background prefetch (e.g. when the VM stops or is destroyed).
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        let _ = self.cancel_tx.send_replace(true);
        if let Some(scheduler) = &self.scheduler {
            scheduler.forget_vm(&self.vm_id);
        }
        // Wake any prefetch worker waiting on demand-fault preemption so it exits immediately.
        let current = self.active_demand_faults.load(Ordering::Acquire);
        let _ = self.demand_fault_tx.send_replace(current);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    fn copy_unresolved_chunk_runs(
        &self,
        chunk_index: u32,
        chunk_offset: u64,
        data: &[u8],
    ) -> Result<(), WorkerError> {
        let partial = self
            .partial_subframes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&chunk_index);
        if let Some(cov) = partial {
            for (run_off, run_len) in cov.unresolved_byte_ranges(data.len()) {
                self.resolver.copy_chunk(
                    chunk_offset + run_off as u64,
                    &data[run_off..run_off + run_len],
                )?;
            }
            Ok(())
        } else {
            self.resolver.copy_chunk(chunk_offset, data)
        }
    }

    fn record_subframe_resolved(
        &self,
        chunk_index: u32,
        chunk_len: usize,
        subframe_size_bytes: u32,
        subframe_index: u16,
    ) {
        let all_done = {
            let mut guard = self
                .partial_subframes
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let cov = guard
                .entry(chunk_index)
                .or_insert_with(|| SubframeCoverage::new(chunk_len, subframe_size_bytes));
            let done = cov.mark_resolved(subframe_index);
            if done {
                guard.remove(&chunk_index);
            }
            done
        };
        if all_done && !self.resolved[chunk_index as usize].swap(true, Ordering::AcqRel) {
            self.resolved_count.fetch_add(1, Ordering::AcqRel);
        }
    }

    /// Resolve a guest-RAM page fault at `guest_offset` with demand priority.
    pub async fn handle_demand_fault(
        &self,
        guest_offset: u64,
    ) -> Result<FaultResolution, WorkerError> {
        if self.is_cancelled() {
            return Err(WorkerError::Uffd("UFFD pager session is cancelled".into()));
        }
        let _demand_guard =
            DemandFaultGuard::enter(&self.active_demand_faults, &self.demand_fault_tx);
        let chunk_index = self.manifest.chunk_for_offset(guest_offset)?;
        let idx = chunk_index as usize;
        if self.resolved[idx].load(Ordering::Acquire) {
            return Ok(FaultResolution::AlreadyResolved { chunk_index });
        }

        let (offset, len) = self.manifest.chunk_offset_and_len(chunk_index)?;
        let offset_in_chunk = usize::try_from(guest_offset - offset)
            .map_err(|_| WorkerError::Uffd("fault offset within chunk exceeds usize".into()))?;
        if self
            .partial_subframes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&chunk_index)
            .is_some_and(|cov| cov.is_offset_resolved(offset_in_chunk))
        {
            return Ok(FaultResolution::AlreadyResolved { chunk_index });
        }

        if let Some(desc) = self.descriptors.get(&chunk_index) {
            self.reap_recorder.record(chunk_index);
            if let Some(hit) = self.source.get_cached(
                &self.manifest.organization_id,
                &self.manifest.snapshot_id,
                chunk_index,
            ) {
                self.copy_unresolved_chunk_runs(chunk_index, offset, &hit)?;
                if !self.resolved[idx].swap(true, Ordering::AcqRel) {
                    self.resolved_count.fetch_add(1, Ordering::AcqRel);
                }
                self.demand_faults.fetch_add(1, Ordering::AcqRel);
                return Ok(FaultResolution::CopiedChunk {
                    chunk_index,
                    byte_len: len,
                });
            }

            let _permit = match &self.scheduler {
                Some(scheduler) => Some(scheduler.acquire_demand(&self.vm_id).await),
                None => None,
            };

            if let Some(slice) = self
                .source
                .fetch_subframe_verified(
                    &self.manifest.organization_id,
                    &self.manifest.snapshot_id,
                    desc,
                    offset_in_chunk,
                )
                .await?
            {
                return match slice {
                    SubframeSlice::Data {
                        offset_in_chunk: sf_off,
                        subframe_size_bytes,
                        subframe_index,
                        data,
                    } => {
                        let byte_len = data.len();
                        self.resolver.copy_chunk(offset + sf_off as u64, &data)?;
                        self.record_subframe_resolved(
                            chunk_index,
                            len,
                            subframe_size_bytes,
                            subframe_index,
                        );
                        self.demand_faults.fetch_add(1, Ordering::AcqRel);
                        Ok(FaultResolution::CopiedChunk {
                            chunk_index,
                            byte_len,
                        })
                    }
                    SubframeSlice::Zero {
                        offset_in_chunk: sf_off,
                        subframe_size_bytes,
                        subframe_index,
                        byte_len,
                    } => {
                        self.resolver.zero_chunk(offset + sf_off as u64, byte_len)?;
                        self.record_subframe_resolved(
                            chunk_index,
                            len,
                            subframe_size_bytes,
                            subframe_index,
                        );
                        self.zero_page_faults.fetch_add(1, Ordering::AcqRel);
                        Ok(FaultResolution::ZeroPage {
                            chunk_index,
                            byte_len,
                        })
                    }
                };
            }

            let data = self
                .source
                .fetch_verified(
                    &self.manifest.organization_id,
                    &self.manifest.snapshot_id,
                    desc,
                )
                .await?;
            self.copy_unresolved_chunk_runs(chunk_index, offset, &data)?;
            if !self.resolved[idx].swap(true, Ordering::AcqRel) {
                self.resolved_count.fetch_add(1, Ordering::AcqRel);
            }
            self.demand_faults.fetch_add(1, Ordering::AcqRel);
            Ok(FaultResolution::CopiedChunk {
                chunk_index,
                byte_len: len,
            })
        } else {
            self.resolver.zero_chunk(offset, len)?;
            if !self.resolved[idx].swap(true, Ordering::AcqRel) {
                self.resolved_count.fetch_add(1, Ordering::AcqRel);
            }
            self.zero_page_faults.fetch_add(1, Ordering::AcqRel);
            Ok(FaultResolution::ZeroPage {
                chunk_index,
                byte_len: len,
            })
        }
    }

    async fn wait_for_demand_faults_to_clear(&self) {
        if self.active_demand_faults.load(Ordering::Acquire) == 0 {
            return;
        }
        let mut rx = self.demand_fault_tx.subscribe();
        while !self.is_cancelled() && self.active_demand_faults.load(Ordering::Acquire) > 0 {
            if rx.changed().await.is_err() {
                break;
            }
        }
    }

    async fn prefetch_worker(&self, next_pos: &AtomicUsize) -> Result<(), WorkerError> {
        loop {
            if self.is_cancelled() {
                return Ok(());
            }
            self.wait_for_demand_faults_to_clear().await;
            if self.is_cancelled() {
                return Ok(());
            }
            let pos = next_pos.fetch_add(1, Ordering::AcqRel);
            let Some(&chunk_index) = self.present_order.get(pos) else {
                return Ok(());
            };
            let idx = chunk_index as usize;
            if self.resolved[idx].load(Ordering::Acquire) {
                continue;
            }
            let Some(desc) = self.descriptors.get(&chunk_index) else {
                continue;
            };
            let (offset, _len) = self.manifest.chunk_offset_and_len(chunk_index)?;
            let data = if let Some(hit) = self.source.get_cached(
                &self.manifest.organization_id,
                &self.manifest.snapshot_id,
                chunk_index,
            ) {
                hit
            } else {
                let _permit = match &self.scheduler {
                    Some(scheduler) => {
                        let Some(permit) = scheduler
                            .acquire_prefetch(&self.vm_id, Some(self.cancel_tx.subscribe()))
                            .await
                        else {
                            return Ok(());
                        };
                        Some(permit)
                    }
                    None => None,
                };
                if self.is_cancelled() || self.resolved[idx].load(Ordering::Acquire) {
                    continue;
                }
                self.source
                    .fetch_verified(
                        &self.manifest.organization_id,
                        &self.manifest.snapshot_id,
                        desc,
                    )
                    .await?
            };
            if self.is_cancelled() {
                return Ok(());
            }
            if !self.resolved[idx].load(Ordering::Acquire) {
                self.copy_unresolved_chunk_runs(chunk_index, offset, &data)?;
                if !self.resolved[idx].swap(true, Ordering::AcqRel) {
                    self.resolved_count.fetch_add(1, Ordering::AcqRel);
                    self.prefetch_chunks.fetch_add(1, Ordering::AcqRel);
                }
            }
            tokio::task::yield_now().await;
        }
    }

    /// Stream all remaining unresolved present chunks into guest RAM in
    /// parallel with bounded concurrency, strictly preempting new prefetch
    /// launches whenever any demand fault is in flight.
    pub async fn run_background_prefetch(&self) -> Result<UffdPagerStats, WorkerError> {
        let worker_count = self
            .prefetch_concurrency
            .min(self.present_order.len().max(1));
        let next_pos = AtomicUsize::new(0);
        let workers = (0..worker_count).map(|_| self.prefetch_worker(&next_pos));
        try_join_all(workers).await?;
        if !self.is_cancelled() {
            self.background_complete.store(true, Ordering::Release);
        }
        Ok(self.stats())
    }

    /// Snapshot current paging telemetry.
    pub fn stats(&self) -> UffdPagerStats {
        UffdPagerStats {
            snapshot_id: self.manifest.snapshot_id.clone(),
            total_chunks: self.manifest.total_chunks().unwrap_or(0),
            present_chunks: self.manifest.present_chunk_count(),
            resolved_chunks: self.resolved_count.load(Ordering::Acquire),
            demand_faults: self.demand_faults.load(Ordering::Acquire),
            zero_page_faults: self.zero_page_faults.load(Ordering::Acquire),
            prefetch_chunks: self.prefetch_chunks.load(Ordering::Acquire),
            cache_hits: self.source.cache_hits(),
            remote_fetches: self.source.remote_fetches(),
            remote_bytes_fetched: self.source.remote_bytes_fetched(),
            coalesced_waiters: self.source.coalesced_waiters(),
            integrity_failures: self.source.integrity_failures(),
            background_complete: self.background_complete.load(Ordering::Acquire),
            cancelled: self.is_cancelled(),
        }
    }
}
