//! Safe Linux `bpf(2)` syscall wrappers for `BPF_MAP_TYPE_RINGBUF` creation,
//! `BPF_PROG_TYPE_SCHED_CLS` program loading, and host capability probing
//! (#8109 Slice 8B).
//!
//! Uses only standard upstream Linux 6.x `bpf(2)` UAPI (Secure Boot ON, zero
//! custom host kernel modules, zero external crate dependencies).

use std::ffi::CStr;
use std::io;
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd, RawFd};
use std::sync::atomic::{AtomicU64, Ordering};

use super::bytecode::BpfInsn;

const BPF_MAP_CREATE: libc::c_int = 0;
const BPF_PROG_LOAD: libc::c_int = 5;
const BPF_LINK_CREATE: libc::c_int = 28;

/// `BPF_MAP_TYPE_RINGBUF` (Linux 5.8+).
pub const BPF_MAP_TYPE_RINGBUF: u32 = 27;
/// `BPF_PROG_TYPE_SCHED_CLS` (TC ingress/egress classifier).
pub const BPF_PROG_TYPE_SCHED_CLS: u32 = 3;
/// `BPF_TCX_INGRESS` attach type (Linux 6.6+ TCX link).
pub const BPF_TCX_INGRESS: u32 = 49;

const BPF_RINGBUF_BUSY_BIT: u32 = 1 << 31;
const BPF_RINGBUF_DISCARD_BIT: u32 = 1 << 30;
const BPF_RINGBUF_HDR_SZ: usize = 8;

/// Default ring buffer size per TAP isolation enforcer (256 KiB, power-of-two
/// multiple of 4 KiB page size).
pub const DEFAULT_RINGBUF_BYTES: u32 = 256 * 1024;

/// Subset of `union bpf_attr` for `BPF_MAP_CREATE`.
#[repr(C)]
struct BpfMapCreateAttr {
    map_type: u32,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
    map_flags: u32,
}

/// Subset of `union bpf_attr` for `BPF_PROG_LOAD` (matching Linux UAPI layout).
#[repr(C)]
struct BpfProgLoadAttr {
    prog_type: u32,
    insn_cnt: u32,
    insns: u64,
    license: u64,
    log_level: u32,
    log_size: u32,
    log_buf: u64,
    kern_version: u32,
    prog_flags: u32,
    prog_name: [u8; 16],
}

/// Subset of `union bpf_attr` for `BPF_LINK_CREATE` (`BPF_TCX_INGRESS`).
#[repr(C)]
struct BpfLinkCreateAttr {
    prog_fd: u32,
    target_ifindex: u32,
    attach_type: u32,
    flags: u32,
}

/// Attach a loaded `BPF_PROG_TYPE_SCHED_CLS` program to `ifindex` at the
/// `BPF_TCX_INGRESS` hook (Linux 6.6+ on Talos). Dropping the returned
/// `OwnedFd` automatically detaches the kernel TCX link.
pub fn attach_tcx_ingress(ifindex: u32, prog_fd: RawFd) -> io::Result<OwnedFd> {
    if ifindex == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ifindex must be non-zero for BPF_TCX_INGRESS",
        ));
    }
    let prog_fd_u32 = u32::try_from(prog_fd)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid negative prog_fd"))?;
    let attr = BpfLinkCreateAttr {
        prog_fd: prog_fd_u32,
        target_ifindex: ifindex,
        attach_type: BPF_TCX_INGRESS,
        flags: 0,
    };
    let attr_size = u32::try_from(std::mem::size_of::<BpfLinkCreateAttr>()).unwrap_or(16);
    // SAFETY: `attr` is a `#[repr(C)]` struct matching the kernel's
    // `BPF_LINK_CREATE` prefix and lives for the duration of `SYS_bpf`.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_LINK_CREATE,
            std::ptr::from_ref(&attr),
            attr_size,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let raw_fd = libc::c_int::try_from(fd)
        .map_err(|_| io::Error::other("bpf(BPF_LINK_CREATE) returned out-of-range fd"))?;
    // SAFETY: `SYS_bpf(BPF_LINK_CREATE)` returned a fresh, valid link fd.
    Ok(unsafe { OwnedFd::from_raw_fd(raw_fd) })
}

/// Zero-dependency userspace reader for a Linux `BPF_MAP_TYPE_RINGBUF` map.
///
/// Maps the consumer page (RW) and producer + double-mapped data pages (RO)
/// per Linux `kernel/bpf/ringbuf.c` UAPI so `drain_samples` reads every
/// submitted drop record without copying or external crate dependencies.
pub struct KernelRingbufReader {
    map_fd: OwnedFd,
    consumer_ptr: *mut libc::c_void,
    producer_ptr: *mut libc::c_void,
    page_size: usize,
    ring_size: usize,
    producer_mmap_len: usize,
}

// SAFETY: `KernelRingbufReader` exclusively owns its mmap regions and map FD;
// concurrent access is serialized by the caller's `Mutex`.
unsafe impl Send for KernelRingbufReader {}

impl KernelRingbufReader {
    /// Create a new `BPF_MAP_TYPE_RINGBUF` of `size_bytes` and mmap its
    /// consumer and producer/data pages.
    pub fn create(size_bytes: u32) -> io::Result<Self> {
        let map_fd = create_ringbuf_map(size_bytes)?;
        // SAFETY: `_SC_PAGESIZE` is a standard `sysconf` key.
        let page_size_raw = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        let page_size = usize::try_from(page_size_raw)
            .ok()
            .filter(|&n| n > 0)
            .ok_or_else(|| io::Error::other("invalid host page size"))?;
        let ring_size = usize::try_from(size_bytes)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "ringbuf size overflow"))?;
        if !ring_size.is_multiple_of(page_size) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ringbuf size must be a multiple of host page size",
            ));
        }

        // Page 0: writable consumer position page.
        // SAFETY: `map_fd` is a valid BPF ringbuf fd; offset 0 maps the consumer page.
        let consumer_ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                page_size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                map_fd.as_raw_fd(),
                0,
            )
        };
        if consumer_ptr == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }

        // Pages 1..(1 + 2*ring_size/page_size): read-only producer page +
        // double-mapped ring data pages so records never wrap across slices.
        let producer_mmap_len = page_size + 2 * ring_size;
        let producer_offset = libc::off_t::try_from(page_size)
            .map_err(|_| io::Error::other("page_size off_t overflow"))?;
        // SAFETY: `map_fd` is valid; offset `page_size` maps producer + double data.
        let producer_ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                producer_mmap_len,
                libc::PROT_READ,
                libc::MAP_SHARED,
                map_fd.as_raw_fd(),
                producer_offset,
            )
        };
        if producer_ptr == libc::MAP_FAILED {
            let err = io::Error::last_os_error();
            // SAFETY: `consumer_ptr` was mapped above with length `page_size`.
            unsafe {
                libc::munmap(consumer_ptr, page_size);
            }
            return Err(err);
        }

        Ok(Self {
            map_fd,
            consumer_ptr,
            producer_ptr,
            page_size,
            ring_size,
            producer_mmap_len,
        })
    }

    pub fn map_fd(&self) -> RawFd {
        self.map_fd.as_raw_fd()
    }

    /// Drain all currently committed ringbuf records, invoking `on_sample` for
    /// each non-discarded payload. Returns the number of delivered samples.
    pub fn drain_samples<F>(&mut self, mut on_sample: F) -> usize
    where
        F: FnMut(&[u8]),
    {
        // SAFETY: `consumer_ptr` points to the page-aligned kernel ringbuf
        // consumer position counter (8-byte aligned `u64`).
        let cons_atomic = unsafe { &*(self.consumer_ptr.cast::<AtomicU64>()) };
        // SAFETY: `producer_ptr` points to the page-aligned kernel ringbuf
        // producer position counter (8-byte aligned `u64`).
        let prod_atomic = unsafe { &*(self.producer_ptr.cast::<AtomicU64>()) };
        // SAFETY: `producer_ptr` is mapped with length `page_size + 2 * ring_size`,
        // so advancing by `page_size` yields the start of the ring data region.
        let data_base = unsafe { self.producer_ptr.cast::<u8>().add(self.page_size) };
        let mask = self.ring_size - 1;

        let mut cons_pos = cons_atomic.load(Ordering::Relaxed);
        let prod_pos = prod_atomic.load(Ordering::Acquire);
        let mut delivered = 0usize;

        while cons_pos < prod_pos {
            let offset = usize::try_from(cons_pos).unwrap_or(0) & mask;
            // SAFETY: `data_base` is double-mapped to `2 * ring_size`, so
            // `offset + BPF_RINGBUF_HDR_SZ + len` is always contiguous in bounds.
            let hdr_ptr = unsafe { data_base.add(offset).cast::<u32>() };
            // SAFETY: `hdr_ptr` is 8-byte aligned within the read-only ring data
            // mapping and read volatile to observe the kernel's busy/discard bits.
            let raw_len = unsafe { std::ptr::read_volatile(hdr_ptr) };
            if raw_len & BPF_RINGBUF_BUSY_BIT != 0 {
                break;
            }
            let data_len =
                usize::try_from(raw_len & !(BPF_RINGBUF_BUSY_BIT | BPF_RINGBUF_DISCARD_BIT))
                    .unwrap_or(0);
            let record_len = (BPF_RINGBUF_HDR_SZ + data_len + 7) & !7;
            if raw_len & BPF_RINGBUF_DISCARD_BIT == 0 && data_len <= self.ring_size {
                // SAFETY: `offset + BPF_RINGBUF_HDR_SZ..+data_len` lies within
                // the double-mapped read-only ring buffer.
                let payload = unsafe {
                    std::slice::from_raw_parts(data_base.add(offset + BPF_RINGBUF_HDR_SZ), data_len)
                };
                on_sample(payload);
                delivered = delivered.saturating_add(1);
            }
            cons_pos = cons_pos.saturating_add(u64::try_from(record_len).unwrap_or(8));
            cons_atomic.store(cons_pos, Ordering::Release);
        }

        delivered
    }
}

impl Drop for KernelRingbufReader {
    fn drop(&mut self) {
        // SAFETY: both pointers were mapped by `Self::create` with these exact lengths.
        unsafe {
            libc::munmap(self.producer_ptr, self.producer_mmap_len);
            libc::munmap(self.consumer_ptr, self.page_size);
        }
    }
}

/// Capability report for host Linux eBPF TC + RingBuf support.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EbpfCapability {
    pub supported: bool,
    pub detail: String,
}

/// Create a Linux `BPF_MAP_TYPE_RINGBUF` map of `size_bytes` (must be a
/// non-zero power-of-two multiple of the system page size).
pub fn create_ringbuf_map(size_bytes: u32) -> io::Result<OwnedFd> {
    if size_bytes == 0 || !size_bytes.is_power_of_two() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("ringbuf size {size_bytes} must be a non-zero power of two"),
        ));
    }
    let attr = BpfMapCreateAttr {
        map_type: BPF_MAP_TYPE_RINGBUF,
        key_size: 0,
        value_size: 0,
        max_entries: size_bytes,
        map_flags: 0,
    };
    let attr_size = u32::try_from(std::mem::size_of::<BpfMapCreateAttr>()).unwrap_or(20);
    // SAFETY: `attr` is a `#[repr(C)]` struct matching the kernel's
    // `BPF_MAP_CREATE` `bpf_attr` prefix and lives for the duration of the
    // `SYS_bpf` syscall. On success (`fd >= 0`), ownership transfers to `OwnedFd`.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_MAP_CREATE,
            std::ptr::from_ref(&attr),
            attr_size,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let raw_fd = libc::c_int::try_from(fd)
        .map_err(|_| io::Error::other("bpf(BPF_MAP_CREATE) returned out-of-range fd"))?;
    // SAFETY: `SYS_bpf(BPF_MAP_CREATE)` returned a fresh, valid file descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(raw_fd) })
}

/// Load a `BPF_PROG_TYPE_SCHED_CLS` program into the Linux kernel verifier.
/// On verifier rejection, returns an `io::Error` containing the kernel
/// verifier log for immediate diagnosis.
pub fn load_sched_cls_program(insns: &[BpfInsn], name: &str) -> io::Result<OwnedFd> {
    if insns.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "cannot load empty eBPF program",
        ));
    }
    let license = c"GPL";
    let mut verifier_log = vec![0_u8; 64 * 1024];
    let mut prog_name = [0_u8; 16];
    let name_bytes = name.as_bytes();
    let copy_len = name_bytes.len().min(15);
    prog_name[..copy_len].copy_from_slice(&name_bytes[..copy_len]);

    let attr = BpfProgLoadAttr {
        prog_type: BPF_PROG_TYPE_SCHED_CLS,
        insn_cnt: u32::try_from(insns.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "too many eBPF insns"))?,
        insns: insns.as_ptr() as u64,
        license: license.as_ptr() as u64,
        log_level: 1,
        log_size: u32::try_from(verifier_log.len()).unwrap_or(0),
        log_buf: verifier_log.as_mut_ptr() as u64,
        kern_version: 0,
        prog_flags: 0,
        prog_name,
    };
    let attr_size = u32::try_from(std::mem::size_of::<BpfProgLoadAttr>()).unwrap_or(64);
    // SAFETY: `attr`, `insns`, `license`, and `verifier_log` all remain valid
    // and pinned in memory for the duration of `SYS_bpf(BPF_PROG_LOAD)`.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_PROG_LOAD,
            std::ptr::from_ref(&attr),
            attr_size,
        )
    };
    if fd < 0 {
        let err = io::Error::last_os_error();
        let log_str = CStr::from_bytes_until_nul(&verifier_log)
            .ok()
            .and_then(|s| s.to_str().ok())
            .unwrap_or("")
            .trim();
        if log_str.is_empty() {
            return Err(err);
        }
        return Err(io::Error::new(
            err.kind(),
            format!("bpf(BPF_PROG_LOAD) failed ({err}): {log_str}"),
        ));
    }
    let raw_fd = libc::c_int::try_from(fd)
        .map_err(|_| io::Error::other("bpf(BPF_PROG_LOAD) returned out-of-range fd"))?;
    // SAFETY: `SYS_bpf(BPF_PROG_LOAD)` returned a fresh, valid program fd.
    Ok(unsafe { OwnedFd::from_raw_fd(raw_fd) })
}

/// Probe whether the current process has kernel permission (`CAP_BPF`) to
/// create a `BPF_MAP_TYPE_RINGBUF` and load a `BPF_PROG_TYPE_SCHED_CLS` program.
pub fn probe_ebpf_tc_capability() -> EbpfCapability {
    let ringbuf = match create_ringbuf_map(4096) {
        Ok(fd) => fd,
        Err(err) => {
            return EbpfCapability {
                supported: false,
                detail: format!("BPF_MAP_TYPE_RINGBUF unavailable: {err}"),
            };
        }
    };
    // Minimal 2-instruction `TC_ACT_OK` program to verify `BPF_PROG_TYPE_SCHED_CLS`.
    let probe_insns = [
        BpfInsn::new(0xb7, 0, 0, 0, 0), // r0 = TC_ACT_OK
        BpfInsn::new(0x95, 0, 0, 0, 0), // exit
    ];
    match load_sched_cls_program(&probe_insns, "cw_tap_probe") {
        Ok(prog_fd) => {
            let _ = (ringbuf.as_raw_fd(), prog_fd.as_raw_fd());
            EbpfCapability {
                supported: true,
                detail: "BPF_MAP_TYPE_RINGBUF + BPF_PROG_TYPE_SCHED_CLS verified".into(),
            }
        }
        Err(err) => EbpfCapability {
            supported: false,
            detail: format!("BPF_PROG_TYPE_SCHED_CLS unavailable: {err}"),
        },
    }
}
