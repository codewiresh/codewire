//! Safe Linux `bpf(2)` syscall wrappers for `BPF_MAP_TYPE_RINGBUF` creation,
//! `BPF_PROG_TYPE_SCHED_CLS` program loading, and host capability probing
//! (#8109 Slice 8B).
//!
//! Uses only standard upstream Linux 6.x `bpf(2)` UAPI (Secure Boot ON, zero
//! custom host kernel modules, zero external crate dependencies).

use std::ffi::CStr;
use std::io;
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};

use super::bytecode::BpfInsn;

const BPF_MAP_CREATE: libc::c_int = 0;
const BPF_PROG_LOAD: libc::c_int = 5;

/// `BPF_MAP_TYPE_RINGBUF` (Linux 5.8+).
pub const BPF_MAP_TYPE_RINGBUF: u32 = 27;
/// `BPF_PROG_TYPE_SCHED_CLS` (TC ingress/egress classifier).
pub const BPF_PROG_TYPE_SCHED_CLS: u32 = 3;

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
