//! Direct Linux `AF_NETLINK` (`NETLINK_ROUTE`) traffic control qdisc wrappers
//! for installing per-VM `tbf` + `fq_codel` egress shaping on TAP interfaces.
//!
//! Uses only standard upstream Linux 6.x rtnetlink UAPI (`RTM_NEWQDISC` /
//! `RTM_DELQDISC`, `TCA_TBF_RATE64`, `TCA_TBF_BURST`, `fq_codel`) with zero
//! external `tc` binary or `PATH` dependency.

use std::io;

use super::EffectiveEgressShaping;

// Linux `netlink.h` constants.
const NLMSG_ERROR: u16 = 2;
const NLM_F_REQUEST: u16 = 0x0001;
const NLM_F_ACK: u16 = 0x0004;
const NLM_F_REPLACE: u16 = 0x0100;
const NLM_F_CREATE: u16 = 0x0400;
const NLA_F_NESTED: u16 = 0x8000;

// Linux `rtnetlink.h` constants.
const RTM_NEWQDISC: u16 = 36;
const RTM_DELQDISC: u16 = 37;
const TCA_KIND: u16 = 1;
const TCA_OPTIONS: u16 = 2;

// Linux `pkt_sched.h` constants.
pub(crate) const TC_H_ROOT: u32 = 0xFFFF_FFFF;
pub(crate) const TBF_ROOT_HANDLE: u32 = 0x0001_0000; // 1:0
pub(crate) const TBF_CHILD_PARENT: u32 = 0x0001_0001; // 1:1
pub(crate) const FQ_CODEL_LEAF_HANDLE: u32 = 0x0010_0000; // 10:0

const TC_LINKLAYER_ETHERNET: u8 = 1;

const TCA_TBF_PARMS: u16 = 1;
const TCA_TBF_RATE64: u16 = 4;
const TCA_TBF_BURST: u16 = 6;

const TCA_FQ_CODEL_TARGET: u16 = 1;
const TCA_FQ_CODEL_LIMIT: u16 = 2;
const TCA_FQ_CODEL_INTERVAL: u16 = 3;
const TCA_FQ_CODEL_ECN: u16 = 4;

const NLMSG_HDR_LEN: usize = 16;
const TCMSG_LEN: usize = 20;
const NLA_HDR_LEN: usize = 4;

const fn align4(len: usize) -> usize {
    (len + 3) & !3
}

/// Append a netlink attribute (`rtattr`) with 4-byte trailing padding.
fn push_nla(buf: &mut Vec<u8>, rta_type: u16, payload: &[u8]) -> io::Result<()> {
    let total = NLA_HDR_LEN
        .checked_add(payload.len())
        .and_then(|n| u16::try_from(n).ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "netlink attribute overflow"))?;
    buf.extend_from_slice(&total.to_ne_bytes());
    buf.extend_from_slice(&rta_type.to_ne_bytes());
    buf.extend_from_slice(payload);
    let pad = align4(buf.len()) - buf.len();
    buf.resize(buf.len() + pad, 0);
    Ok(())
}

/// Append a nested netlink attribute whose payload is built by `f`.
fn push_nested_nla<F>(buf: &mut Vec<u8>, rta_type: u16, f: F) -> io::Result<()>
where
    F: FnOnce(&mut Vec<u8>) -> io::Result<()>,
{
    let start = buf.len();
    buf.extend_from_slice(&0u16.to_ne_bytes());
    buf.extend_from_slice(&(rta_type | NLA_F_NESTED).to_ne_bytes());
    f(buf)?;
    let nested_len = u16::try_from(buf.len() - start).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "nested netlink attribute overflow",
        )
    })?;
    buf[start..start + 2].copy_from_slice(&nested_len.to_ne_bytes());
    Ok(())
}

fn begin_tc_message(
    nlmsg_type: u16,
    nlmsg_flags: u16,
    seq: u32,
    ifindex: u32,
    handle: u32,
    parent: u32,
) -> io::Result<Vec<u8>> {
    let ifindex_i32 = i32::try_from(ifindex)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "ifindex out of i32 range"))?;
    if ifindex_i32 <= 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ifindex must be non-zero",
        ));
    }
    let mut buf = Vec::with_capacity(128);
    // nlmsghdr (16 bytes; nlmsg_len patched in finish_nlmsg).
    buf.extend_from_slice(&0u32.to_ne_bytes());
    buf.extend_from_slice(&nlmsg_type.to_ne_bytes());
    buf.extend_from_slice(&nlmsg_flags.to_ne_bytes());
    buf.extend_from_slice(&seq.to_ne_bytes());
    buf.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_pid = 0 (kernel assigns)
    // tcmsg (20 bytes): family(u8), pad1(u8), pad2(u16), ifindex(i32), handle(u32), parent(u32), info(u32).
    buf.push(0); // AF_UNSPEC
    buf.push(0);
    buf.extend_from_slice(&0u16.to_ne_bytes());
    buf.extend_from_slice(&ifindex_i32.to_ne_bytes());
    buf.extend_from_slice(&handle.to_ne_bytes());
    buf.extend_from_slice(&parent.to_ne_bytes());
    buf.extend_from_slice(&0u32.to_ne_bytes());
    debug_assert_eq!(buf.len(), NLMSG_HDR_LEN + TCMSG_LEN);
    Ok(buf)
}

fn finish_nlmsg(mut buf: Vec<u8>) -> io::Result<Vec<u8>> {
    let len = u32::try_from(buf.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "netlink message overflow"))?;
    buf[0..4].copy_from_slice(&len.to_ne_bytes());
    Ok(buf)
}

/// Encode a `struct tc_tbf_qopt` (36 bytes) matching Linux `pkt_sched.h`.
///
/// `buffer` is left `0` because `TCA_TBF_BURST` carries the exact byte burst
/// size directly (avoiding `/proc/net/psched` tick-rate lookups).
fn encode_tbf_qopt(shaping: EffectiveEgressShaping) -> [u8; 36] {
    let mut out = [0u8; 36];
    // rate: struct tc_ratespec (12 bytes) at offset 0.
    // cell_log = 0, linklayer = TC_LINKLAYER_ETHERNET, overhead = 0, cell_align = 0, mpu = 0.
    out[1] = TC_LINKLAYER_ETHERNET;
    let rate32 = u32::try_from(shaping.rate_bytes_per_sec).unwrap_or(u32::MAX);
    out[8..12].copy_from_slice(&rate32.to_ne_bytes());
    // peakrate: struct tc_ratespec (12 bytes) at offset 12..24 left zeroed.
    // limit (u32) at offset 24..28.
    out[24..28].copy_from_slice(&shaping.limit_bytes.to_ne_bytes());
    // buffer (u32) at offset 28..32 = 0 (TCA_TBF_BURST overrides).
    // mtu (u32) at offset 32..36 = 0.
    out
}

/// Build an `RTM_NEWQDISC` message installing/replacing the root `tbf` qdisc
/// (`1:0` on `TC_H_ROOT`) on `ifindex`.
pub(crate) fn build_tbf_root_qdisc_msg(
    ifindex: u32,
    shaping: EffectiveEgressShaping,
    seq: u32,
) -> io::Result<Vec<u8>> {
    let flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE;
    let mut buf = begin_tc_message(
        RTM_NEWQDISC,
        flags,
        seq,
        ifindex,
        TBF_ROOT_HANDLE,
        TC_H_ROOT,
    )?;
    push_nla(&mut buf, TCA_KIND, b"tbf\0")?;
    push_nested_nla(&mut buf, TCA_OPTIONS, |opts| {
        let qopt = encode_tbf_qopt(shaping);
        push_nla(opts, TCA_TBF_PARMS, &qopt)?;
        push_nla(
            opts,
            TCA_TBF_RATE64,
            &shaping.rate_bytes_per_sec.to_ne_bytes(),
        )?;
        push_nla(opts, TCA_TBF_BURST, &shaping.burst_bytes.to_ne_bytes())?;
        Ok(())
    })?;
    finish_nlmsg(buf)
}

/// Build an `RTM_NEWQDISC` message attaching/replacing the child `fq_codel`
/// leaf qdisc (`10:0` on parent `1:1`) under the root `tbf` qdisc.
pub(crate) fn build_fq_codel_leaf_qdisc_msg(
    ifindex: u32,
    shaping: EffectiveEgressShaping,
    seq: u32,
) -> io::Result<Vec<u8>> {
    let flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE;
    let mut buf = begin_tc_message(
        RTM_NEWQDISC,
        flags,
        seq,
        ifindex,
        FQ_CODEL_LEAF_HANDLE,
        TBF_CHILD_PARENT,
    )?;
    push_nla(&mut buf, TCA_KIND, b"fq_codel\0")?;
    push_nested_nla(&mut buf, TCA_OPTIONS, |opts| {
        push_nla(
            opts,
            TCA_FQ_CODEL_TARGET,
            &shaping.fq_codel_target_us.to_ne_bytes(),
        )?;
        push_nla(
            opts,
            TCA_FQ_CODEL_LIMIT,
            &shaping.fq_codel_limit_packets.to_ne_bytes(),
        )?;
        push_nla(
            opts,
            TCA_FQ_CODEL_INTERVAL,
            &shaping.fq_codel_interval_us.to_ne_bytes(),
        )?;
        push_nla(opts, TCA_FQ_CODEL_ECN, &1u32.to_ne_bytes())?;
        Ok(())
    })?;
    finish_nlmsg(buf)
}

/// Build an `RTM_DELQDISC` message removing the root `tbf` qdisc (`1:0` on
/// `TC_H_ROOT`), which also tears down its child `fq_codel` qdisc.
pub(crate) fn build_del_root_qdisc_msg(ifindex: u32, seq: u32) -> io::Result<Vec<u8>> {
    let flags = NLM_F_REQUEST | NLM_F_ACK;
    let buf = begin_tc_message(
        RTM_DELQDISC,
        flags,
        seq,
        ifindex,
        TBF_ROOT_HANDLE,
        TC_H_ROOT,
    )?;
    finish_nlmsg(buf)
}

/// Parse a kernel `NLMSG_ERROR` ACK reply, returning `Ok(())` when `error == 0`
/// or the corresponding `io::Error` when the kernel returned `-errno`.
pub(crate) fn parse_netlink_ack(reply: &[u8]) -> io::Result<()> {
    if reply.len() < NLMSG_HDR_LEN + 4 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("truncated netlink reply ({} bytes)", reply.len()),
        ));
    }
    let nlmsg_type = u16::from_ne_bytes([reply[4], reply[5]]);
    if nlmsg_type != NLMSG_ERROR {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unexpected netlink reply type {nlmsg_type}"),
        ));
    }
    let err_code = i32::from_ne_bytes([reply[16], reply[17], reply[18], reply[19]]);
    if err_code == 0 {
        return Ok(());
    }
    let os_err = err_code.checked_neg().unwrap_or(libc::EIO);
    Err(io::Error::from_raw_os_error(os_err))
}

#[cfg(target_os = "linux")]
pub(crate) fn resolve_ifindex(ifname: &str) -> io::Result<u32> {
    use std::ffi::CString;

    let c_name = CString::new(ifname).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid interface name {ifname:?}"),
        )
    })?;
    // SAFETY: `c_name` is a valid NUL-terminated C string.
    let idx = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
    if idx == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(idx)
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn resolve_ifindex(ifname: &str) -> io::Result<u32> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        format!("cannot resolve TAP interface {ifname:?} on non-Linux host"),
    ))
}

#[cfg(target_os = "linux")]
fn open_netlink_route_socket() -> io::Result<std::os::fd::OwnedFd> {
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};

    // SAFETY: `socket` with standard `AF_NETLINK`/`SOCK_RAW`/`NETLINK_ROUTE`
    // flags does not dereference pointers; returned fd is wrapped in `OwnedFd`.
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a freshly opened socket descriptor owned exclusively here.
    let sock = unsafe { OwnedFd::from_raw_fd(fd) };

    let timeout = libc::timeval {
        tv_sec: 2,
        tv_usec: 0,
    };
    let timeout_len = u32::try_from(std::mem::size_of::<libc::timeval>()).unwrap_or(16);
    for opt in [libc::SO_RCVTIMEO, libc::SO_SNDTIMEO] {
        // SAFETY: `sock` is open and `&timeout` points to a valid `timeval`.
        let rc = unsafe {
            libc::setsockopt(
                sock.as_raw_fd(),
                libc::SOL_SOCKET,
                opt,
                std::ptr::from_ref(&timeout).cast::<libc::c_void>(),
                timeout_len,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
    }

    let mut addr: libc::sockaddr_nl = unsafe {
        // SAFETY: `sockaddr_nl` is a C POD struct whose all-zeroes bit pattern
        // is valid before initializing its fields.
        std::mem::zeroed()
    };
    addr.nl_family = u16::try_from(libc::AF_NETLINK).unwrap_or(16);
    addr.nl_pid = 0;
    addr.nl_groups = 0;
    let addr_len = u32::try_from(std::mem::size_of::<libc::sockaddr_nl>()).unwrap_or(12);
    // SAFETY: `sock` is open and `&addr` points to a valid `sockaddr_nl`.
    let bind_rc = unsafe {
        libc::bind(
            sock.as_raw_fd(),
            std::ptr::from_ref(&addr).cast::<libc::sockaddr>(),
            addr_len,
        )
    };
    if bind_rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(sock)
}

#[cfg(target_os = "linux")]
fn send_and_ack(sock_fd: std::os::fd::RawFd, msg: &[u8]) -> io::Result<()> {
    let mut dst: libc::sockaddr_nl = unsafe {
        // SAFETY: `sockaddr_nl` is a C POD struct; zeroed `nl_pid = 0` addresses
        // the kernel netlink endpoint.
        std::mem::zeroed()
    };
    dst.nl_family = u16::try_from(libc::AF_NETLINK).unwrap_or(16);
    let dst_len = u32::try_from(std::mem::size_of::<libc::sockaddr_nl>()).unwrap_or(12);

    loop {
        // SAFETY: `sock_fd` is open, `msg` is readable for `msg.len()`, and
        // `&dst` is a valid `sockaddr_nl`.
        let sent = unsafe {
            libc::sendto(
                sock_fd,
                msg.as_ptr().cast::<libc::c_void>(),
                msg.len(),
                0,
                std::ptr::from_ref(&dst).cast::<libc::sockaddr>(),
                dst_len,
            )
        };
        if sent < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        break;
    }

    let mut reply = [0u8; 4096];
    let n = loop {
        // SAFETY: `sock_fd` is open and `reply` is writable for `reply.len()`.
        let got = unsafe {
            libc::recv(
                sock_fd,
                reply.as_mut_ptr().cast::<libc::c_void>(),
                reply.len(),
                0,
            )
        };
        if got < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        break usize::try_from(got).unwrap_or(0);
    };
    parse_netlink_ack(&reply[..n])
}

/// Install or replace `tbf` (root `1:0`) + `fq_codel` (child `10:0` on `1:1`)
/// on Linux interface `ifindex`.
#[cfg(target_os = "linux")]
pub(crate) fn install_tbf_fq_codel(
    ifindex: u32,
    shaping: EffectiveEgressShaping,
) -> io::Result<()> {
    use std::os::fd::AsRawFd as _;

    let sock = open_netlink_route_socket()?;
    let tbf_msg = build_tbf_root_qdisc_msg(ifindex, shaping, 1)?;
    send_and_ack(sock.as_raw_fd(), &tbf_msg)?;
    let fq_msg = build_fq_codel_leaf_qdisc_msg(ifindex, shaping, 2)?;
    if let Err(err) = send_and_ack(sock.as_raw_fd(), &fq_msg) {
        // Best-effort cleanup of root TBF qdisc if attaching fq_codel failed.
        if let Ok(del_msg) = build_del_root_qdisc_msg(ifindex, 3) {
            let _ = send_and_ack(sock.as_raw_fd(), &del_msg);
        }
        return Err(err);
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn install_tbf_fq_codel(
    _ifindex: u32,
    _shaping: EffectiveEgressShaping,
) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Linux TC qdisc shaping is only supported on Linux",
    ))
}

/// Remove the root `tbf` qdisc (and its child `fq_codel`) from `ifindex`.
/// Treats `ENOENT`/`ENODEV` as idempotent success when the TAP is already gone.
#[cfg(target_os = "linux")]
pub(crate) fn remove_root_qdisc(ifindex: u32) -> io::Result<()> {
    use std::os::fd::AsRawFd as _;

    let sock = open_netlink_route_socket()?;
    let del_msg = build_del_root_qdisc_msg(ifindex, 1)?;
    match send_and_ack(sock.as_raw_fd(), &del_msg) {
        Ok(()) => Ok(()),
        Err(err)
            if matches!(
                err.raw_os_error(),
                Some(libc::ENOENT | libc::ENODEV | libc::EINVAL)
            ) =>
        {
            Ok(())
        }
        Err(err) => Err(err),
    }
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn remove_root_qdisc(_ifindex: u32) -> io::Result<()> {
    Ok(())
}
