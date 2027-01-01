//! Direct Linux `AF_NETLINK` (`NETLINK_ROUTE`) traffic control wrappers for
//! per-VM network egress bandwidth policing (#8109).
//!
//! Uses only standard upstream Linux 6.x rtnetlink and `bpf(2)` UAPI with zero
//! external `tc` binary or extra kernel module (`ifb` / `act_mirred`)
//! dependency:
//!
//! - **Dedicated per-VM TAP devices** (`install_tap_egress_police` /
//!   `remove_tap_egress_police`): attaches a `clsact` qdisc and a `matchall` +
//!   `act_police` filter on **TAP ingress** (`TC_H_CLSACT_INGRESS`,
//!   `0xFFFF_FFF2`). On Linux TAP devices, packets sent *by the guest* arrive
//!   from the TAP character device into the host stack on TAP ingress
//!   (`guest -> host`, i.e., VM egress), whereas `TC_H_ROOT` shapes packets
//!   transmitted into the TAP (`host -> guest`, i.e., VM ingress).
//! - **Shared host/Pod egress netdevs** (`install_host_egress_uid_police` /
//!   `remove_host_egress_uid_police`): used by `HostedGuestVmmBackend` where
//!   each VM's `__network-worker` runs in the Pod netns under a unique
//!   `owner_uid`. Attaches a per-VM `cls_bpf` + `act_police` filter on
//!   **egress** (`TC_H_CLSACT_EGRESS`, `0xFFFF_FFF3`) matching
//!   `bpf_get_socket_uid(skb) == owner_uid`, so outbound VM egress is shaped
//!   per VM without throttling other VMs, inbound traffic, or UID 0 worker
//!   control traffic.

use std::io;

use super::EffectiveEgressShaping;

// Linux `netlink.h` constants.
const NLMSG_ERROR: u16 = 2;
const NLM_F_REQUEST: u16 = 0x0001;
const NLM_F_ACK: u16 = 0x0004;
const NLM_F_REPLACE: u16 = 0x0100;
const NLM_F_EXCL: u16 = 0x0200;
const NLM_F_CREATE: u16 = 0x0400;
const NLA_F_NESTED: u16 = 0x8000;

// Linux `rtnetlink.h` constants.
const RTM_NEWQDISC: u16 = 36;
const RTM_NEWTFILTER: u16 = 44;
const RTM_DELTFILTER: u16 = 45;
const TCA_KIND: u16 = 1;
const TCA_OPTIONS: u16 = 2;

// Linux `pkt_sched.h` constants.
/// Root egress qdisc parent (`TC_H_ROOT`). On a TAP device this shapes
/// `host -> guest` (VM ingress) and is intentionally never used for TAP
/// egress shaping.
#[cfg(test)]
pub(crate) const TC_H_ROOT: u32 = 0xFFFF_FFFF;
/// `clsact` qdisc parent (`TC_H_CLSACT == TC_H_INGRESS`).
pub(crate) const TC_H_CLSACT_PARENT: u32 = 0xFFFF_FFF1;
/// `clsact` qdisc handle (`TC_H_MAKE(TC_H_CLSACT, 0)`).
pub(crate) const TC_H_CLSACT_HANDLE: u32 = 0xFFFF_0000;
/// `clsact` ingress filter parent (`TC_H_MAKE(TC_H_CLSACT, TC_H_MIN_INGRESS)`).
/// On a TAP device, ingress receives `guest -> host` (VM egress) packets.
pub(crate) const TC_H_CLSACT_INGRESS: u32 = 0xFFFF_FFF2;
/// `clsact` egress filter parent (`TC_H_MAKE(TC_H_CLSACT, TC_H_MIN_EGRESS)`).
/// On a Pod/host uplink netdev, egress transmits outbound VM traffic.
pub(crate) const TC_H_CLSACT_EGRESS: u32 = 0xFFFF_FFF3;

/// `ETH_P_ALL` (`0x0003`) in host byte order.
pub(crate) const ETH_P_ALL: u16 = 0x0003;
/// Filter priority for dedicated TAP ingress (`guest -> host`) egress policing.
pub(crate) const TAP_EGRESS_FILTER_PRIO: u16 = 10;
/// Deterministic filter handle for dedicated TAP ingress egress policing.
pub(crate) const TAP_EGRESS_FILTER_HANDLE: u32 = 1;
/// Filter priority for per-VM UID-scoped host egress policing on shared Pod netdevs.
pub(crate) const HOST_EGRESS_UID_FILTER_PRIO: u16 = 20;

const TC_LINKLAYER_ETHERNET: u8 = 1;

// Linux `pkt_cls.h` constants.
const TCA_ACT_KIND: u16 = 1;
const TCA_ACT_OPTIONS: u16 = 2;
const TCA_ACT_PRIO_FIRST: u16 = 1;

const TCA_MATCHALL_ACT: u16 = 2;

const TCA_BPF_ACT: u16 = 1;
const TCA_BPF_FD: u16 = 6;
const TCA_BPF_NAME: u16 = 7;

const TCA_POLICE_TBF: u16 = 1;
const TCA_POLICE_RATE: u16 = 2;
const TCA_POLICE_RESULT: u16 = 5;
const TCA_POLICE_RATE64: u16 = 8;

/// Cell log for the 256-entry `TCA_POLICE_RATE` lookup table (`256 << 8 = 65536`
/// bytes, covering `POLICE_MTU_BYTES = 65535`).
const POLICE_RATE_CELL_LOG: u8 = 8;

/// Drop packets that exceed the token bucket (`TC_POLICE_SHOT == TC_ACT_SHOT`).
pub(crate) const TC_POLICE_SHOT: i32 = 2;
/// Pass packets that conform to the token bucket (`TC_POLICE_PIPE == TC_ACT_PIPE`).
pub(crate) const TC_POLICE_PIPE: i32 = 3;

/// Maximum packet/GSO segment size accepted by `act_police` without false drops.
const POLICE_MTU_BYTES: u32 = 65_535;

/// Default Linux 6.x `/proc/net/psched` parameters (`t2us = 1000`, `us2t = 64`,
/// `clock_res = 1_000_000` => 15,625,000 ticks/sec, 64 ns per tick).
const DEFAULT_PSCHED_T2US: u64 = 1_000;
const DEFAULT_PSCHED_US2T: u64 = 64;
const DEFAULT_PSCHED_CLOCK_RES: u64 = 1_000_000;

const NLMSG_HDR_LEN: usize = 16;
const TCMSG_LEN: usize = 20;
const NLA_HDR_LEN: usize = 4;

/// Single classic 8-byte eBPF instruction (`struct bpf_insn`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BpfInsn {
    pub code: u8,
    pub dst_src: u8,
    pub off: i16,
    pub imm: i32,
}

/// `BPF_FUNC_get_socket_uid` helper ID from Linux `uapi/linux/bpf.h`.
pub(crate) const BPF_FUNC_GET_SOCKET_UID: i32 = 47;

const fn align4(len: usize) -> usize {
    (len + 3) & !3
}

/// Encode `tcm_info` for a TC filter (`TC_H_MAKE(prio << 16, htons(proto))`).
pub(crate) const fn tc_filter_info(prio: u16, proto_host: u16) -> u32 {
    ((prio as u32) << 16) | (proto_host.to_be() as u32)
}

/// Deterministic `cls_bpf` filter handle for a VM's unique `owner_uid`.
pub(crate) const fn host_egress_uid_filter_handle(owner_uid: u32) -> u32 {
    if owner_uid == 0 { 1 } else { owner_uid }
}

/// Compile a minimal `BPF_PROG_TYPE_SCHED_CLS` classifier (non-direct-action
/// mode) matching packets whose socket UID equals `owner_uid`.
///
/// Classic `cls_bpf` return convention:
/// - `-1`: match and invoke attached `TCA_BPF_ACT` (`act_police`).
/// - `0`: no match; skip `TCA_BPF_ACT` so other VMs and UID 0 control traffic
///   pass unshaped.
pub(crate) fn compile_uid_match_cls_bpf(owner_uid: u32) -> [BpfInsn; 6] {
    let uid_imm = owner_uid as i32;
    [
        // r0 = bpf_get_socket_uid(skb)
        BpfInsn {
            code: 0x85,
            dst_src: 0x00,
            off: 0,
            imm: BPF_FUNC_GET_SOCKET_UID,
        },
        // if (u32)r0 != owner_uid goto +2 (insn 4)
        BpfInsn {
            code: 0x56,
            dst_src: 0x00,
            off: 2,
            imm: uid_imm,
        },
        // r0 = -1 (match -> invoke TCA_BPF_ACT police action)
        BpfInsn {
            code: 0xb7,
            dst_src: 0x00,
            off: 0,
            imm: -1,
        },
        // exit
        BpfInsn {
            code: 0x95,
            dst_src: 0x00,
            off: 0,
            imm: 0,
        },
        // r0 = 0 (no match -> skip police action)
        BpfInsn {
            code: 0xb7,
            dst_src: 0x00,
            off: 0,
            imm: 0,
        },
        // exit
        BpfInsn {
            code: 0x95,
            dst_src: 0x00,
            off: 0,
            imm: 0,
        },
    ]
}

/// Parse `/proc/net/psched` (`t2us us2t clock_res hz` in hex) into
/// `(t2us, us2t, clock_res)`.
pub(crate) fn parse_psched_params(contents: &str) -> Option<(u64, u64, u64)> {
    let mut parts = contents.split_whitespace();
    let t2us = u64::from_str_radix(parts.next()?, 16).ok()?;
    let us2t = u64::from_str_radix(parts.next()?, 16).ok()?;
    let clock_res = u64::from_str_radix(parts.next()?, 16).ok()?;
    if t2us == 0 || us2t == 0 || clock_res == 0 {
        return None;
    }
    Some((t2us, us2t, clock_res))
}

fn host_psched_params() -> (u64, u64, u64) {
    #[cfg(target_os = "linux")]
    if let Ok(raw) = std::fs::read_to_string("/proc/net/psched")
        && let Some(parsed) = parse_psched_params(&raw)
    {
        return parsed;
    }
    (
        DEFAULT_PSCHED_T2US,
        DEFAULT_PSCHED_US2T,
        DEFAULT_PSCHED_CLOCK_RES,
    )
}

/// Convert a byte burst size into Linux `psched` ticks for `struct tc_police.burst`.
pub(crate) fn burst_bytes_to_psched_ticks(
    burst_bytes: u32,
    rate_bytes_per_sec: u64,
    psched: (u64, u64, u64),
) -> u32 {
    if rate_bytes_per_sec == 0 {
        return 1;
    }
    let (t2us, us2t, clock_res) = psched;
    if us2t == 0 {
        return 1;
    }
    let num = u128::from(burst_bytes)
        .saturating_mul(u128::from(clock_res))
        .saturating_mul(u128::from(t2us));
    let den = u128::from(rate_bytes_per_sec).saturating_mul(u128::from(us2t));
    if den == 0 {
        return 1;
    }
    let ticks = num / den;
    u32::try_from(ticks.clamp(1, u128::from(u32::MAX))).unwrap_or(u32::MAX)
}

/// Parse `/proc/net/route` and return the first active non-loopback default
/// route interface (`Destination == "00000000"`, `Flags & RTF_UP != 0`).
pub(crate) fn parse_default_route_interface(proc_net_route: &str) -> Option<String> {
    const RTF_UP: u32 = 0x1;
    for line in proc_net_route.lines().skip(1) {
        let mut cols = line.split_whitespace();
        let (Some(iface), Some(dest), Some(_gateway), Some(flags_hex)) =
            (cols.next(), cols.next(), cols.next(), cols.next())
        else {
            continue;
        };
        let flags = u32::from_str_radix(flags_hex, 16).unwrap_or(0);
        if dest == "00000000" && (flags & RTF_UP) != 0 && iface != "lo" {
            return Some(iface.to_owned());
        }
    }
    None
}

/// Discover the host/Pod's default outbound network interface from
/// `CW_METAL_NET_EGRESS_IFACE` (when set) or `/proc/net/route`.
#[cfg_attr(not(feature = "hosted-guest"), allow(dead_code))]
pub(crate) fn discover_default_egress_interface() -> Option<String> {
    if let Ok(raw) = std::env::var(super::CW_METAL_NET_EGRESS_IFACE_ENV) {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_owned());
        }
    }
    #[cfg(target_os = "linux")]
    if let Ok(raw) = std::fs::read_to_string("/proc/net/route") {
        return parse_default_route_interface(&raw);
    }
    None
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
    info: u32,
) -> io::Result<Vec<u8>> {
    let ifindex_i32 = i32::try_from(ifindex)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "ifindex out of i32 range"))?;
    if ifindex_i32 <= 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ifindex must be non-zero",
        ));
    }
    let mut buf = Vec::with_capacity(256);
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
    buf.extend_from_slice(&info.to_ne_bytes());
    debug_assert_eq!(buf.len(), NLMSG_HDR_LEN + TCMSG_LEN);
    Ok(buf)
}

fn finish_nlmsg(mut buf: Vec<u8>) -> io::Result<Vec<u8>> {
    let len = u32::try_from(buf.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "netlink message overflow"))?;
    buf[0..4].copy_from_slice(&len.to_ne_bytes());
    Ok(buf)
}

/// Encode `struct tc_police` (56 bytes) matching Linux `pkt_cls.h`.
pub(crate) fn encode_tc_police(
    shaping: EffectiveEgressShaping,
    psched: (u64, u64, u64),
) -> [u8; 56] {
    let mut out = [0u8; 56];
    // index (u32) at 0..4 = 0 (kernel assigns).
    // action (i32) at 4..8 = TC_POLICE_SHOT (drop over-limit packets).
    out[4..8].copy_from_slice(&TC_POLICE_SHOT.to_ne_bytes());
    // limit (u32) at 8..12 = 0.
    // burst (u32) at 12..16 in psched ticks.
    let burst_ticks =
        burst_bytes_to_psched_ticks(shaping.burst_bytes, shaping.rate_bytes_per_sec, psched);
    out[12..16].copy_from_slice(&burst_ticks.to_ne_bytes());
    // mtu (u32) at 16..20 = 65535 (allow GSO/TSO segments without false drops).
    out[16..20].copy_from_slice(&POLICE_MTU_BYTES.to_ne_bytes());
    // rate: struct tc_ratespec (12 bytes) at 20..32:
    //   cell_log(u8), linklayer(u8), overhead(u16), cell_align(i16), mpu(u16), rate(u32).
    out[20] = POLICE_RATE_CELL_LOG;
    out[21] = TC_LINKLAYER_ETHERNET;
    out[24..26].copy_from_slice(&(-1i16).to_ne_bytes());
    let rate32 = u32::try_from(shaping.rate_bytes_per_sec).unwrap_or(u32::MAX);
    out[28..32].copy_from_slice(&rate32.to_ne_bytes());
    // peakrate (32..44), refcnt (44..48), bindcnt (48..52), capab (52..56) left zeroed.
    out
}

/// Build the 256-entry (`1024`-byte) `TCA_POLICE_RATE` transmission-time table
/// required by Linux `tcf_police_init` (`qdisc_get_rtab`).
fn encode_police_rate_table(rate_bytes_per_sec: u64, psched: (u64, u64, u64)) -> [u8; 256 * 4] {
    let mut table = [0u8; 256 * 4];
    for i in 0..256u32 {
        let packet_bytes = (i + 1) << POLICE_RATE_CELL_LOG;
        let ticks = burst_bytes_to_psched_ticks(packet_bytes, rate_bytes_per_sec, psched);
        let offset = (i as usize) * 4;
        table[offset..offset + 4].copy_from_slice(&ticks.to_ne_bytes());
    }
    table
}

fn push_police_action_list(
    buf: &mut Vec<u8>,
    act_list_attr: u16,
    shaping: EffectiveEgressShaping,
    psched: (u64, u64, u64),
) -> io::Result<()> {
    push_nested_nla(buf, act_list_attr, |acts| {
        push_nested_nla(acts, TCA_ACT_PRIO_FIRST, |act| {
            push_nla(act, TCA_ACT_KIND, b"police\0")?;
            push_nested_nla(act, TCA_ACT_OPTIONS, |opts| {
                let police = encode_tc_police(shaping, psched);
                let rtab = encode_police_rate_table(shaping.rate_bytes_per_sec, psched);
                push_nla(opts, TCA_POLICE_TBF, &police)?;
                push_nla(opts, TCA_POLICE_RATE, &rtab)?;
                push_nla(
                    opts,
                    TCA_POLICE_RATE64,
                    &shaping.rate_bytes_per_sec.to_ne_bytes(),
                )?;
                push_nla(opts, TCA_POLICE_RESULT, &TC_POLICE_PIPE.to_ne_bytes())?;
                Ok(())
            })
        })
    })
}

/// Build an `RTM_NEWQDISC` message creating the `clsact` qdisc on `ifindex`.
pub(crate) fn build_clsact_qdisc_msg(ifindex: u32, seq: u32) -> io::Result<Vec<u8>> {
    let flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL;
    let mut buf = begin_tc_message(
        RTM_NEWQDISC,
        flags,
        seq,
        ifindex,
        TC_H_CLSACT_HANDLE,
        TC_H_CLSACT_PARENT,
        0,
    )?;
    push_nla(&mut buf, TCA_KIND, b"clsact\0")?;
    finish_nlmsg(buf)
}

/// Build an `RTM_NEWTFILTER` message installing/replacing a `matchall` +
/// `act_police` filter on **TAP ingress** (`TC_H_CLSACT_INGRESS`) to shape
/// `guest -> host` (VM egress) traffic without throttling `host -> guest`
/// (VM ingress).
pub(crate) fn build_tap_ingress_police_filter_msg(
    ifindex: u32,
    shaping: EffectiveEgressShaping,
    seq: u32,
) -> io::Result<Vec<u8>> {
    build_tap_ingress_police_filter_msg_with_psched(ifindex, shaping, seq, host_psched_params())
}

pub(crate) fn build_tap_ingress_police_filter_msg_with_psched(
    ifindex: u32,
    shaping: EffectiveEgressShaping,
    seq: u32,
    psched: (u64, u64, u64),
) -> io::Result<Vec<u8>> {
    let flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE;
    let info = tc_filter_info(TAP_EGRESS_FILTER_PRIO, ETH_P_ALL);
    let mut buf = begin_tc_message(
        RTM_NEWTFILTER,
        flags,
        seq,
        ifindex,
        TAP_EGRESS_FILTER_HANDLE,
        TC_H_CLSACT_INGRESS,
        info,
    )?;
    push_nla(&mut buf, TCA_KIND, b"matchall\0")?;
    push_nested_nla(&mut buf, TCA_OPTIONS, |opts| {
        push_police_action_list(opts, TCA_MATCHALL_ACT, shaping, psched)
    })?;
    finish_nlmsg(buf)
}

/// Build an `RTM_DELTFILTER` message removing the `matchall` + `act_police`
/// filter from TAP ingress (`TC_H_CLSACT_INGRESS`), leaving `clsact` and any
/// sibling filters intact.
pub(crate) fn build_del_tap_ingress_police_filter_msg(
    ifindex: u32,
    seq: u32,
) -> io::Result<Vec<u8>> {
    let flags = NLM_F_REQUEST | NLM_F_ACK;
    let info = tc_filter_info(TAP_EGRESS_FILTER_PRIO, ETH_P_ALL);
    let mut buf = begin_tc_message(
        RTM_DELTFILTER,
        flags,
        seq,
        ifindex,
        TAP_EGRESS_FILTER_HANDLE,
        TC_H_CLSACT_INGRESS,
        info,
    )?;
    push_nla(&mut buf, TCA_KIND, b"matchall\0")?;
    finish_nlmsg(buf)
}

/// Build an `RTM_NEWTFILTER` message installing/replacing a per-VM `cls_bpf` +
/// `act_police` filter on **host/Pod egress** (`TC_H_CLSACT_EGRESS`) scoped to
/// `owner_uid`.
pub(crate) fn build_host_egress_uid_police_filter_msg(
    ifindex: u32,
    owner_uid: u32,
    prog_fd: u32,
    shaping: EffectiveEgressShaping,
    seq: u32,
) -> io::Result<Vec<u8>> {
    build_host_egress_uid_police_filter_msg_with_psched(
        ifindex,
        owner_uid,
        prog_fd,
        shaping,
        seq,
        host_psched_params(),
    )
}

pub(crate) fn build_host_egress_uid_police_filter_msg_with_psched(
    ifindex: u32,
    owner_uid: u32,
    prog_fd: u32,
    shaping: EffectiveEgressShaping,
    seq: u32,
    psched: (u64, u64, u64),
) -> io::Result<Vec<u8>> {
    let flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE;
    let handle = host_egress_uid_filter_handle(owner_uid);
    let info = tc_filter_info(HOST_EGRESS_UID_FILTER_PRIO, ETH_P_ALL);
    let mut buf = begin_tc_message(
        RTM_NEWTFILTER,
        flags,
        seq,
        ifindex,
        handle,
        TC_H_CLSACT_EGRESS,
        info,
    )?;
    push_nla(&mut buf, TCA_KIND, b"bpf\0")?;
    let name = format!("cw_eg_{owner_uid}\0");
    push_nested_nla(&mut buf, TCA_OPTIONS, |opts| {
        push_nla(opts, TCA_BPF_FD, &prog_fd.to_ne_bytes())?;
        push_nla(opts, TCA_BPF_NAME, name.as_bytes())?;
        push_police_action_list(opts, TCA_BPF_ACT, shaping, psched)
    })?;
    finish_nlmsg(buf)
}

/// Build an `RTM_DELTFILTER` message removing a single VM's `cls_bpf` +
/// `act_police` filter from host/Pod egress (`TC_H_CLSACT_EGRESS`), leaving
/// `clsact` and all other VMs' filters untouched.
pub(crate) fn build_del_host_egress_uid_police_filter_msg(
    ifindex: u32,
    owner_uid: u32,
    seq: u32,
) -> io::Result<Vec<u8>> {
    let flags = NLM_F_REQUEST | NLM_F_ACK;
    let handle = host_egress_uid_filter_handle(owner_uid);
    let info = tc_filter_info(HOST_EGRESS_UID_FILTER_PRIO, ETH_P_ALL);
    let mut buf = begin_tc_message(
        RTM_DELTFILTER,
        flags,
        seq,
        ifindex,
        handle,
        TC_H_CLSACT_EGRESS,
        info,
    )?;
    push_nla(&mut buf, TCA_KIND, b"bpf\0")?;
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
        format!("cannot resolve network interface {ifname:?} on non-Linux host"),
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

#[cfg(target_os = "linux")]
fn ensure_clsact_qdisc(sock_fd: std::os::fd::RawFd, ifindex: u32, seq: u32) -> io::Result<()> {
    let clsact_msg = build_clsact_qdisc_msg(ifindex, seq)?;
    match send_and_ack(sock_fd, &clsact_msg) {
        Ok(()) => Ok(()),
        Err(err) if err.raw_os_error() == Some(libc::EEXIST) => Ok(()),
        Err(err) => Err(err),
    }
}

#[cfg(target_os = "linux")]
fn load_uid_match_cls_bpf_prog(owner_uid: u32) -> io::Result<std::os::fd::OwnedFd> {
    use std::os::fd::{FromRawFd as _, OwnedFd};

    const BPF_PROG_LOAD: libc::c_int = 5;
    const BPF_PROG_TYPE_SCHED_CLS: u32 = 3;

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

    let insns = compile_uid_match_cls_bpf(owner_uid);
    let license = b"GPL\0";
    let mut prog_name = [0u8; 16];
    let name_str = format!("cw_eg_{owner_uid}");
    let copy_len = name_str.len().min(15);
    prog_name[..copy_len].copy_from_slice(&name_str.as_bytes()[..copy_len]);

    let attr = BpfProgLoadAttr {
        prog_type: BPF_PROG_TYPE_SCHED_CLS,
        insn_cnt: u32::try_from(insns.len()).unwrap_or(6),
        insns: insns.as_ptr() as u64,
        license: license.as_ptr() as u64,
        log_level: 0,
        log_size: 0,
        log_buf: 0,
        kern_version: 0,
        prog_flags: 0,
        prog_name,
    };
    let attr_size = u32::try_from(std::mem::size_of::<BpfProgLoadAttr>()).unwrap_or(64);
    // SAFETY: `attr` is a valid `#[repr(C)]` prefix of `union bpf_attr` and
    // `insns`/`license` remain valid for the duration of `SYS_bpf`.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_PROG_LOAD,
            std::ptr::from_ref(&attr),
            attr_size,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let raw_fd = libc::c_int::try_from(fd)
        .map_err(|_| io::Error::other("bpf(BPF_PROG_LOAD) returned out-of-range fd"))?;
    // SAFETY: `SYS_bpf(BPF_PROG_LOAD)` returned a fresh owned file descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(raw_fd) })
}

/// Install or replace `clsact` + `matchall` + `act_police` on **TAP ingress**
/// (`TC_H_CLSACT_INGRESS`) of `ifindex` to shape `guest -> host` VM egress.
#[cfg(target_os = "linux")]
pub(crate) fn install_tap_egress_police(
    ifindex: u32,
    shaping: EffectiveEgressShaping,
) -> io::Result<()> {
    use std::os::fd::AsRawFd as _;

    let sock = open_netlink_route_socket()?;
    ensure_clsact_qdisc(sock.as_raw_fd(), ifindex, 1)?;
    let filter_msg = build_tap_ingress_police_filter_msg(ifindex, shaping, 2)?;
    match send_and_ack(sock.as_raw_fd(), &filter_msg) {
        Ok(()) => Ok(()),
        // Linux `cls_matchall` rejects in-place replace on an existing handle
        // with `EEXIST`; delete the prior filter and install the updated one.
        Err(err) if err.raw_os_error() == Some(libc::EEXIST) => {
            let del_msg = build_del_tap_ingress_police_filter_msg(ifindex, 3)?;
            send_and_ack(sock.as_raw_fd(), &del_msg)?;
            let retry_msg = build_tap_ingress_police_filter_msg(ifindex, shaping, 4)?;
            send_and_ack(sock.as_raw_fd(), &retry_msg)
        }
        Err(err) => Err(err),
    }
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn install_tap_egress_police(
    _ifindex: u32,
    _shaping: EffectiveEgressShaping,
) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Linux TC egress policing is only supported on Linux",
    ))
}

/// Remove the `matchall` + `act_police` filter from TAP ingress
/// (`TC_H_CLSACT_INGRESS`) of `ifindex`.
/// Treats `ENOENT`/`ENODEV`/`EINVAL` as idempotent success.
#[cfg(target_os = "linux")]
pub(crate) fn remove_tap_egress_police(ifindex: u32) -> io::Result<()> {
    use std::os::fd::AsRawFd as _;

    let sock = open_netlink_route_socket()?;
    let del_msg = build_del_tap_ingress_police_filter_msg(ifindex, 1)?;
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
pub(crate) fn remove_tap_egress_police(_ifindex: u32) -> io::Result<()> {
    Ok(())
}

/// Install or replace a per-VM `cls_bpf` + `act_police` filter on **host/Pod
/// egress** (`TC_H_CLSACT_EGRESS`) of `ifindex` matching `owner_uid`.
#[cfg(target_os = "linux")]
pub(crate) fn install_host_egress_uid_police(
    ifindex: u32,
    owner_uid: u32,
    shaping: EffectiveEgressShaping,
) -> io::Result<()> {
    use std::os::fd::AsRawFd as _;

    let prog_fd = load_uid_match_cls_bpf_prog(owner_uid)?;
    let prog_fd_u32 = u32::try_from(prog_fd.as_raw_fd())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid bpf prog fd"))?;
    let sock = open_netlink_route_socket()?;
    ensure_clsact_qdisc(sock.as_raw_fd(), ifindex, 1)?;
    let filter_msg =
        build_host_egress_uid_police_filter_msg(ifindex, owner_uid, prog_fd_u32, shaping, 2)?;
    match send_and_ack(sock.as_raw_fd(), &filter_msg) {
        Ok(()) => Ok(()),
        Err(err) if err.raw_os_error() == Some(libc::EEXIST) => {
            let del_msg = build_del_host_egress_uid_police_filter_msg(ifindex, owner_uid, 3)?;
            send_and_ack(sock.as_raw_fd(), &del_msg)?;
            let retry_msg = build_host_egress_uid_police_filter_msg(
                ifindex,
                owner_uid,
                prog_fd_u32,
                shaping,
                4,
            )?;
            send_and_ack(sock.as_raw_fd(), &retry_msg)
        }
        Err(err) => Err(err),
    }
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn install_host_egress_uid_police(
    _ifindex: u32,
    _owner_uid: u32,
    _shaping: EffectiveEgressShaping,
) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Linux TC host egress UID policing is only supported on Linux",
    ))
}

/// Remove a single VM's `cls_bpf` + `act_police` filter for `owner_uid` from
/// host/Pod egress (`TC_H_CLSACT_EGRESS`) of `ifindex`.
/// Treats `ENOENT`/`ENODEV`/`EINVAL` as idempotent success.
#[cfg(target_os = "linux")]
pub(crate) fn remove_host_egress_uid_police(ifindex: u32, owner_uid: u32) -> io::Result<()> {
    use std::os::fd::AsRawFd as _;

    let sock = open_netlink_route_socket()?;
    let del_msg = build_del_host_egress_uid_police_filter_msg(ifindex, owner_uid, 1)?;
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
pub(crate) fn remove_host_egress_uid_police(_ifindex: u32, _owner_uid: u32) -> io::Result<()> {
    Ok(())
}
