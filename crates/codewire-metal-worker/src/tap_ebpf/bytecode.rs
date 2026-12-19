//! Zero-dependency Linux eBPF (`BPF_PROG_TYPE_SCHED_CLS`) bytecode compiler
//! and deterministic packet evaluator for per-VM TAP TC ingress isolation
//! (#8109 Slice 8B).
//!
//! Emits real, verifier-clean Linux eBPF instructions (`BpfInsn`) that:
//! 1. Bounds-check Ethernet + IPv4 + L4 headers against `skb->data_end`.
//! 2. Allow ARP (`0x0806`) for guest-to-gateway L2 resolution; drop IPv6
//!    (`0x86DD`) and unknown EtherTypes fail-closed.
//! 3. Enforce strict source-IP anti-spoofing (`src_ip == guest_ip || virtual_ip`).
//! 4. Permit ONLY the configured `cw-egress` proxy `(egress_proxy_ip, TCP,
//!    egress_proxy_port)` and optional return traffic from guest daemon/SSH
//!    ports to the node gateway.
//! 5. Block all lateral movement & protected destinations:
//!    - Cloud metadata (`169.254.169.254/32`)
//!    - Link-local (`169.254.0.0/16`)
//!    - Loopback (`127.0.0.0/8`)
//!    - Host / node IP (`node_ip/32`)
//!    - RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`)
//!    - Cross-tenant VM / CGNAT / overlay space (`100.64.0.0/10`)
//!    - Multicast / broadcast / unspecified (`224.0.0.0/4`, `255.255.255.255/32`, `0.0.0.0/8`)
//! 6. When `enforce_egress_only` is `true` (default), drop any direct public
//!    internet packet bypassing `cw-egress`.
//! 7. On every drop, emit a fixed-size `#[repr(C)] TapDropEvent` into
//!    `BPF_MAP_TYPE_RINGBUF` via `bpf_ringbuf_reserve` (#131) +
//!    `bpf_ringbuf_submit` (#132) and return `TC_ACT_SHOT (2)`.

use std::net::Ipv4Addr;

use super::{TapDropEvent, TapDropReason, TapFlowDirection, TapIsolationPolicy};
use crate::netns::{GUEST_DAEMON_PORT, GUEST_SSH_PORT};

/// Linux TC verdict: allow packet to continue normal processing.
pub const TC_ACT_OK: u32 = 0;
/// Linux TC verdict: drop packet immediately.
pub const TC_ACT_SHOT: u32 = 2;

/// Linux `__sk_buff` byte offsets (stable UAPI `include/uapi/linux/bpf.h`).
const SKB_DATA_OFF: i16 = 76;
const SKB_DATA_END_OFF: i16 = 80;

/// eBPF helper IDs (stable UAPI `enum bpf_func_id`).
const BPF_FUNC_KTIME_GET_NS: i32 = 5;
const BPF_FUNC_RINGBUF_RESERVE: i32 = 131;
const BPF_FUNC_RINGBUF_SUBMIT: i32 = 132;

/// eBPF instruction opcodes (RFC 9669 / Linux `include/uapi/linux/bpf_common.h`).
const BPF_LD_IMM64: u8 = 0x18;
const BPF_LDX_MEM_B: u8 = 0x71;
const BPF_LDX_MEM_H: u8 = 0x69;
const BPF_LDX_MEM_W: u8 = 0x61;
const BPF_STX_MEM_B: u8 = 0x73;
const BPF_STX_MEM_H: u8 = 0x6b;
const BPF_STX_MEM_W: u8 = 0x63;
const BPF_STX_MEM_DW: u8 = 0x7b;
const BPF_ALU64_IMM_ADD: u8 = 0x07;
const BPF_ALU64_IMM_AND: u8 = 0x57;
const BPF_ALU64_IMM_MOV: u8 = 0xb7;
const BPF_ALU64_REG_MOV: u8 = 0xbf;
const BPF_ALU32_IMM_AND: u8 = 0x54;
const BPF_ALU32_IMM_MOV: u8 = 0xb4;
const BPF_ALU32_REG_MOV: u8 = 0xbc;
const BPF_JMP_JA: u8 = 0x05;
const BPF_JMP_JEQ_IMM: u8 = 0x15;
const BPF_JMP32_JEQ_IMM: u8 = 0x16;
const BPF_JMP_JGT_REG: u8 = 0x2d;
const BPF_JMP32_JNE_IMM: u8 = 0x56;
const BPF_JMP_CALL: u8 = 0x85;
const BPF_JMP_EXIT: u8 = 0x95;

/// Pseudo-map-fd marker for `BPF_LD_IMM64` (`src_reg = BPF_PSEUDO_MAP_FD = 1`).
const BPF_PSEUDO_MAP_FD: u8 = 1;

/// Registers used by our TC program:
/// - `r0`: return value / ringbuf ptr
/// - `r1`..`r5`: scratch / helper args
/// - `r6`: `skb->data` (saved callee-saved)
/// - `r7`: `skb->data_end` (saved callee-saved)
/// - `r8`: packed `(proto << 24) | (src_port << 16)...` -> actually we store
///   `src_ip_be` in `r8`, `dst_ip_be` in `r9`, and spill `proto`/`ports`/`reason`
///   to the BPF stack (`r10 - 16..r10`) so every drop jump stays tiny and
///   verifier-clean!
const R0: u8 = 0;
const R1: u8 = 1;
const R2: u8 = 2;
const R3: u8 = 3;
const R6: u8 = 6;
const R7: u8 = 7;
const R8: u8 = 8;
const R9: u8 = 9;
const R10: u8 = 10;

/// Stack slot offsets (relative to `r10`, 8-byte aligned):
/// - `-4`: `proto: u8` (1 byte) + `reason: u8` (at `-3`)
/// - `-8`: `src_port_be: u16` (at `-8`), `dst_port_be: u16` (at `-6`)
const STACK_PROTO_OFF: i16 = -4;
const STACK_REASON_OFF: i16 = -3;
const STACK_SRC_PORT_OFF: i16 = -8;
const STACK_DST_PORT_OFF: i16 = -6;

/// Single 64-bit Linux eBPF instruction matching `struct bpf_insn`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BpfInsn {
    pub code: u8,
    pub dst_src: u8,
    pub off: i16,
    pub imm: i32,
}

impl BpfInsn {
    pub const fn new(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> Self {
        Self {
            code,
            dst_src: (dst & 0x0f) | ((src & 0x0f) << 4),
            off,
            imm,
        }
    }

    pub const fn dst_reg(self) -> u8 {
        self.dst_src & 0x0f
    }

    pub const fn src_reg(self) -> u8 {
        (self.dst_src >> 4) & 0x0f
    }
}

/// Compiled eBPF TC ingress program for one VM's TAP interface.
#[derive(Clone, Debug)]
pub struct CompiledTapProgram {
    pub instructions: Vec<BpfInsn>,
    pub ringbuf_map_fd: Option<i32>,
}

/// Result of executing a [`CompiledTapProgram`] against a raw Ethernet frame
/// in the deterministic in-process eBPF evaluator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvalVerdict {
    pub tc_action: u32,
    pub drop_event: Option<TapDropEvent>,
}

/// Compile a [`TapIsolationPolicy`] into Linux eBPF (`BPF_PROG_TYPE_SCHED_CLS`)
/// bytecode. When `ringbuf_map_fd` is `Some(fd)`, every drop path reserves and
/// submits a [`TapDropEvent`] into that `BPF_MAP_TYPE_RINGBUF` map.
pub fn compile_tap_ingress_program(
    policy: &TapIsolationPolicy,
    ringbuf_map_fd: Option<i32>,
) -> CompiledTapProgram {
    let mut b = Builder::new();

    // Load `r6 = skb->data`, `r7 = skb->data_end`.
    b.emit(BpfInsn::new(BPF_LDX_MEM_W, R6, R1, SKB_DATA_OFF, 0));
    b.emit(BpfInsn::new(BPF_LDX_MEM_W, R7, R1, SKB_DATA_END_OFF, 0));

    // Initialize metadata registers & stack slots so every drop path has
    // initialized fields for the ringbuf event (satisfies BPF verifier).
    b.emit(BpfInsn::new(BPF_ALU64_IMM_MOV, R8, 0, 0, 0));
    b.emit(BpfInsn::new(BPF_ALU64_IMM_MOV, R9, 0, 0, 0));
    b.emit(BpfInsn::new(BPF_ALU64_IMM_MOV, R1, 0, 0, 0));
    b.emit(BpfInsn::new(BPF_STX_MEM_DW, R10, R1, -8, 0));

    // Ethernet header bounds check: `r1 = r6 + 14; if r1 > r7 goto drop(MalformedPacket)`.
    b.emit(BpfInsn::new(BPF_ALU64_REG_MOV, R1, R6, 0, 0));
    b.emit(BpfInsn::new(BPF_ALU64_IMM_ADD, R1, 0, 0, 14));
    let j_short_eth = b.emit_jump_placeholder(BPF_JMP_JGT_REG, R1, R7, 0);

    // Load ethertype (big-endian u16 at offset 12).
    // On little-endian x86_64/arm64, `ldxh` loads raw wire bytes as LE u16:
    // - 0x0806 (ARP)  -> 0x0608
    // - 0x0800 (IPv4) -> 0x0008
    // - 0x86DD (IPv6) -> 0xDD86
    b.emit(BpfInsn::new(BPF_LDX_MEM_H, R1, R6, 12, 0));

    // Allow ARP (0x0806 wire -> 0x0608 LE).
    let j_allow_arp = b.emit_jump_placeholder(
        BPF_JMP32_JEQ_IMM,
        R1,
        0,
        i32::from(u16::from_ne_bytes([0x08, 0x06])),
    );

    // Drop IPv6 explicitly with `Ipv6Blocked`.
    let j_ipv6 = b.emit_jump_placeholder(
        BPF_JMP32_JEQ_IMM,
        R1,
        0,
        i32::from(u16::from_ne_bytes([0x86, 0xdd])),
    );

    // Non-IPv4 -> drop with `NonIpEthertype`.
    let j_non_ipv4 = b.emit_jump_placeholder(
        BPF_JMP32_JNE_IMM,
        R1,
        0,
        i32::from(u16::from_ne_bytes([0x08, 0x00])),
    );

    // IPv4 header bounds check: `r1 = r6 + 34; if r1 > r7 goto drop(MalformedPacket)`.
    b.emit(BpfInsn::new(BPF_ALU64_REG_MOV, R1, R6, 0, 0));
    b.emit(BpfInsn::new(BPF_ALU64_IMM_ADD, R1, 0, 0, 34));
    let j_short_ipv4 = b.emit_jump_placeholder(BPF_JMP_JGT_REG, R1, R7, 0);

    // Verify IPv4 version nibble == 4 (`(frame[14] & 0xF0) == 0x40`).
    b.emit(BpfInsn::new(BPF_LDX_MEM_B, R1, R6, 14, 0));
    b.emit(BpfInsn::new(BPF_ALU32_IMM_AND, R1, 0, 0, 0xf0));
    let j_bad_ipv4_ver = b.emit_jump_placeholder(BPF_JMP32_JNE_IMM, R1, 0, 0x40);

    // Drop all IPv4 fragments (MF bit `0x20` or non-zero 13-bit fragment offset
    // in big-endian bytes 20..22) fail-closed so fragmented payloads cannot
    // spoof L4 ports at offset 34..38.
    let frag_mask_wire = i32::from(u16::from_ne_bytes([0x3f, 0xff]));
    b.emit(BpfInsn::new(BPF_LDX_MEM_H, R1, R6, 20, 0));
    b.emit(BpfInsn::new(BPF_ALU32_IMM_AND, R1, 0, 0, frag_mask_wire));
    let j_ipv4_frag = b.emit_jump_placeholder(BPF_JMP32_JNE_IMM, R1, 0, 0);

    // Load IPv4 proto (offset 23), src_ip (offset 26), dst_ip (offset 30).
    b.emit(BpfInsn::new(BPF_LDX_MEM_B, R1, R6, 23, 0));
    b.emit(BpfInsn::new(BPF_STX_MEM_B, R10, R1, STACK_PROTO_OFF, 0));
    b.emit(BpfInsn::new(BPF_LDX_MEM_W, R8, R6, 26, 0));
    b.emit(BpfInsn::new(BPF_LDX_MEM_W, R9, R6, 30, 0));

    // Extract TCP/UDP ports if standard 20-byte IPv4 header (`ihl == 5`) and
    // packet contains L4 port header (`data + 38 <= data_end`).
    b.emit(BpfInsn::new(BPF_LDX_MEM_B, R2, R6, 14, 0));
    b.emit(BpfInsn::new(BPF_ALU64_IMM_AND, R2, 0, 0, 0x0f));
    let j_skip_l4_ihl = b.emit_jump_placeholder(BPF_JMP32_JNE_IMM, R2, 0, 5);
    b.emit(BpfInsn::new(BPF_ALU64_REG_MOV, R2, R6, 0, 0));
    b.emit(BpfInsn::new(BPF_ALU64_IMM_ADD, R2, 0, 0, 38));
    let j_skip_l4_len = b.emit_jump_placeholder(BPF_JMP_JGT_REG, R2, R7, 0);
    // Only extract ports for TCP (6) or UDP (17).
    let j_l4_tcp = b.emit_jump_placeholder(BPF_JMP32_JEQ_IMM, R1, 0, 6);
    let j_skip_l4_proto = b.emit_jump_placeholder(BPF_JMP32_JNE_IMM, R1, 0, 17);
    let lbl_read_ports = b.pos();
    b.patch_jump(j_l4_tcp, lbl_read_ports);
    b.emit(BpfInsn::new(BPF_LDX_MEM_H, R2, R6, 34, 0));
    b.emit(BpfInsn::new(BPF_STX_MEM_H, R10, R2, STACK_SRC_PORT_OFF, 0));
    b.emit(BpfInsn::new(BPF_LDX_MEM_H, R2, R6, 36, 0));
    b.emit(BpfInsn::new(BPF_STX_MEM_H, R10, R2, STACK_DST_PORT_OFF, 0));
    let lbl_after_l4 = b.pos();
    b.patch_jump(j_skip_l4_ihl, lbl_after_l4);
    b.patch_jump(j_skip_l4_len, lbl_after_l4);
    b.patch_jump(j_skip_l4_proto, lbl_after_l4);

    // Source-IP anti-spoofing: `r8` must equal `guest_ip` or `virtual_ip`.
    let guest_ip_wire = ipv4_to_wire_i32(policy.guest_ip);
    let vip_wire = ipv4_to_wire_i32(policy.virtual_ip);
    let j_src_ok_guest = b.emit_jump_placeholder(BPF_JMP32_JEQ_IMM, R8, 0, guest_ip_wire);
    let j_src_spoofed = b.emit_jump_placeholder(BPF_JMP32_JNE_IMM, R8, 0, vip_wire);
    let lbl_src_ok = b.pos();
    b.patch_jump(j_src_ok_guest, lbl_src_ok);

    // Explicit allowlist #1: `cw-egress` proxy `(egress_proxy_ip, TCP, egress_proxy_port)`.
    let egress_ip_wire = ipv4_to_wire_i32(policy.egress_proxy_ip);
    let egress_port_wire = port_to_wire_i32(policy.egress_proxy_port);
    let j_not_egress_ip = b.emit_jump_placeholder(BPF_JMP32_JNE_IMM, R9, 0, egress_ip_wire);
    b.emit(BpfInsn::new(BPF_LDX_MEM_B, R1, R10, STACK_PROTO_OFF, 0));
    let j_not_egress_tcp = b.emit_jump_placeholder(BPF_JMP32_JNE_IMM, R1, 0, 6);
    b.emit(BpfInsn::new(BPF_LDX_MEM_H, R1, R10, STACK_DST_PORT_OFF, 0));
    let j_allow_egress = b.emit_jump_placeholder(BPF_JMP32_JEQ_IMM, R1, 0, egress_port_wire);
    let lbl_after_egress_allow = b.pos();
    b.patch_jump(j_not_egress_ip, lbl_after_egress_allow);
    b.patch_jump(j_not_egress_tcp, lbl_after_egress_allow);

    // Explicit allowlist #2 (optional): established return TCP traffic from
    // guest daemon (7777) or SSH (2222) back to the node-local gateway IP.
    // Requires a full 20-byte TCP header (`data + 54 <= data_end`) with ACK
    // set and SYN clear (`(tcp_flags & 0x12) == 0x10`) so a guest cannot
    // initiate new TCP SYN connections from port 7777/2222 to arbitrary ports
    // on `gateway_return_ip`.
    let mut j_allow_daemon = None;
    let mut j_allow_ssh = None;
    if let Some(gw_ip) = policy.gateway_return_ip {
        let gw_wire = ipv4_to_wire_i32(gw_ip);
        let j_not_gw = b.emit_jump_placeholder(BPF_JMP32_JNE_IMM, R9, 0, gw_wire);
        b.emit(BpfInsn::new(BPF_LDX_MEM_B, R1, R10, STACK_PROTO_OFF, 0));
        let j_not_gw_tcp = b.emit_jump_placeholder(BPF_JMP32_JNE_IMM, R1, 0, 6);
        // Bounds-check full Ethernet (14) + IPv4 (20) + TCP (20) = 54 bytes
        // before loading TCP flags at offset 47.
        b.emit(BpfInsn::new(BPF_ALU64_REG_MOV, R2, R6, 0, 0));
        b.emit(BpfInsn::new(BPF_ALU64_IMM_ADD, R2, 0, 0, 54));
        let j_not_gw_tcp_len = b.emit_jump_placeholder(BPF_JMP_JGT_REG, R2, R7, 0);
        b.emit(BpfInsn::new(BPF_LDX_MEM_B, R1, R6, 47, 0));
        b.emit(BpfInsn::new(BPF_ALU32_IMM_AND, R1, 0, 0, 0x12));
        let j_not_gw_established = b.emit_jump_placeholder(BPF_JMP32_JNE_IMM, R1, 0, 0x10);
        b.emit(BpfInsn::new(BPF_LDX_MEM_H, R1, R10, STACK_SRC_PORT_OFF, 0));
        j_allow_daemon = Some(b.emit_jump_placeholder(
            BPF_JMP32_JEQ_IMM,
            R1,
            0,
            port_to_wire_i32(GUEST_DAEMON_PORT),
        ));
        j_allow_ssh = Some(b.emit_jump_placeholder(
            BPF_JMP32_JEQ_IMM,
            R1,
            0,
            port_to_wire_i32(GUEST_SSH_PORT),
        ));
        let lbl_after_gw = b.pos();
        b.patch_jump(j_not_gw, lbl_after_gw);
        b.patch_jump(j_not_gw_tcp, lbl_after_gw);
        b.patch_jump(j_not_gw_tcp_len, lbl_after_gw);
        b.patch_jump(j_not_gw_established, lbl_after_gw);
    }

    // Blocked destination checks (Cilium parity — fail-closed lateral movement):
    // 1. Cloud metadata: 169.254.169.254/32
    let j_drop_metadata = b.emit_jump_placeholder(
        BPF_JMP32_JEQ_IMM,
        R9,
        0,
        ipv4_to_wire_i32(Ipv4Addr::new(169, 254, 169, 254)),
    );

    // 2. Host / node IP: policy.node_ip/32
    let j_drop_node_ip =
        b.emit_jump_placeholder(BPF_JMP32_JEQ_IMM, R9, 0, ipv4_to_wire_i32(policy.node_ip));

    // 3. Link-local: 169.254.0.0/16
    let j_drop_link_local = b.emit_cidr_match_jump(R9, Ipv4Addr::new(169, 254, 0, 0), 16);

    // 4. Loopback: 127.0.0.0/8
    let j_drop_loopback = b.emit_cidr_match_jump(R9, Ipv4Addr::new(127, 0, 0, 0), 8);

    // 5. RFC 1918: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
    let j_drop_rfc1918_10 = b.emit_cidr_match_jump(R9, Ipv4Addr::new(10, 0, 0, 0), 8);
    let j_drop_rfc1918_172 = b.emit_cidr_match_jump(R9, Ipv4Addr::new(172, 16, 0, 0), 12);
    let j_drop_rfc1918_192 = b.emit_cidr_match_jump(R9, Ipv4Addr::new(192, 168, 0, 0), 16);

    // 6. Cross-tenant VM / CGNAT / overlay: 100.64.0.0/10
    let j_drop_cross_tenant = b.emit_cidr_match_jump(R9, Ipv4Addr::new(100, 64, 0, 0), 10);

    // 7. Reserved / multicast / broadcast / unspecified: 0.0.0.0/8, 224.0.0.0/4, 255.255.255.255/32
    let j_drop_unspec = b.emit_cidr_match_jump(R9, Ipv4Addr::new(0, 0, 0, 0), 8);
    let j_drop_multicast = b.emit_cidr_match_jump(R9, Ipv4Addr::new(224, 0, 0, 0), 4);
    let j_drop_broadcast = b.emit_jump_placeholder(
        BPF_JMP32_JEQ_IMM,
        R9,
        0,
        ipv4_to_wire_i32(Ipv4Addr::BROADCAST),
    );

    // 8. Non-bypassable cw-egress enforcement: block any direct public internet
    //    traffic that didn't go through `(egress_proxy_ip, TCP, egress_proxy_port)`.
    let j_drop_direct_egress = if policy.enforce_egress_only {
        Some(b.emit_jump_placeholder(BPF_JMP_JA, 0, 0, 0))
    } else {
        None
    };

    // ALLOW epilogue: `r0 = TC_ACT_OK; exit`.
    let lbl_allow = b.pos();
    b.patch_jump(j_allow_arp, lbl_allow);
    b.patch_jump(j_allow_egress, lbl_allow);
    if let Some(j) = j_allow_daemon {
        b.patch_jump(j, lbl_allow);
    }
    if let Some(j) = j_allow_ssh {
        b.patch_jump(j, lbl_allow);
    }
    b.emit(BpfInsn::new(
        BPF_ALU64_IMM_MOV,
        R0,
        0,
        0,
        i32::try_from(TC_ACT_OK).unwrap_or(0),
    ));
    b.emit(BpfInsn::new(BPF_JMP_EXIT, 0, 0, 0, 0));

    // Per-reason drop trampolines that store `reason` into `STACK_REASON_OFF`
    // and jump to the shared ringbuf drop epilogue.
    let mut jumps_to_drop_epilogue = Vec::new();
    let mut emit_drop_trampoline = |sources: &[usize], reason: TapDropReason| {
        let lbl = b.pos();
        for &src in sources {
            b.patch_jump(src, lbl);
        }
        b.emit(BpfInsn::new(
            BPF_ALU64_IMM_MOV,
            R1,
            0,
            0,
            i32::from(reason.code()),
        ));
        b.emit(BpfInsn::new(BPF_STX_MEM_B, R10, R1, STACK_REASON_OFF, 0));
        jumps_to_drop_epilogue.push(b.emit_jump_placeholder(BPF_JMP_JA, 0, 0, 0));
    };

    emit_drop_trampoline(
        &[j_short_eth, j_short_ipv4, j_bad_ipv4_ver, j_ipv4_frag],
        TapDropReason::MalformedPacket,
    );
    emit_drop_trampoline(&[j_ipv6], TapDropReason::Ipv6Blocked);
    emit_drop_trampoline(&[j_non_ipv4], TapDropReason::NonIpEthertype);
    emit_drop_trampoline(&[j_src_spoofed], TapDropReason::SpoofedSourceIp);
    emit_drop_trampoline(&[j_drop_metadata], TapDropReason::MetadataBlocked);
    emit_drop_trampoline(&[j_drop_node_ip], TapDropReason::NodeIpBlocked);
    emit_drop_trampoline(&[j_drop_link_local], TapDropReason::LinkLocalBlocked);
    emit_drop_trampoline(&[j_drop_loopback], TapDropReason::LoopbackBlocked);
    emit_drop_trampoline(
        &[j_drop_rfc1918_10, j_drop_rfc1918_172, j_drop_rfc1918_192],
        TapDropReason::Rfc1918LateralBlocked,
    );
    emit_drop_trampoline(&[j_drop_cross_tenant], TapDropReason::CrossTenantVmBlocked);
    emit_drop_trampoline(
        &[j_drop_unspec, j_drop_multicast, j_drop_broadcast],
        TapDropReason::ReservedAddressBlocked,
    );
    if let Some(j) = j_drop_direct_egress {
        emit_drop_trampoline(&[j], TapDropReason::DirectEgressBypassBlocked);
    }

    // Shared DROP epilogue: optionally emit `TapDropEvent` to `BPF_MAP_TYPE_RINGBUF`,
    // then return `TC_ACT_SHOT`.
    let lbl_drop_epilogue = b.pos();
    for j in jumps_to_drop_epilogue {
        b.patch_jump(j, lbl_drop_epilogue);
    }

    if let Some(map_fd) = ringbuf_map_fd {
        let event_size = i32::try_from(std::mem::size_of::<TapDropEvent>()).unwrap_or(32);
        // `r1 = map_fd` (64-bit pseudo map FD load takes 2 instructions).
        b.emit(BpfInsn::new(BPF_LD_IMM64, R1, BPF_PSEUDO_MAP_FD, 0, map_fd));
        b.emit(BpfInsn::new(0, 0, 0, 0, 0));
        // `r2 = sizeof(TapDropEvent)`, `r3 = 0` (flags).
        b.emit(BpfInsn::new(BPF_ALU64_IMM_MOV, R2, 0, 0, event_size));
        b.emit(BpfInsn::new(BPF_ALU64_IMM_MOV, R3, 0, 0, 0));
        // `r0 = bpf_ringbuf_reserve(r1, r2, r3)`
        b.emit(BpfInsn::new(
            BPF_JMP_CALL,
            0,
            0,
            0,
            BPF_FUNC_RINGBUF_RESERVE,
        ));
        // `if r0 == 0 goto done_shot`
        let j_ringbuf_full = b.emit_jump_placeholder(BPF_JMP_JEQ_IMM, R0, 0, 0);

        // Save ringbuf pointer in `r6` (no longer need `skb->data`).
        b.emit(BpfInsn::new(BPF_ALU64_REG_MOV, R6, R0, 0, 0));
        // `timestamp_ns = bpf_ktime_get_ns()` -> offset 0 (u64)
        b.emit(BpfInsn::new(BPF_JMP_CALL, 0, 0, 0, BPF_FUNC_KTIME_GET_NS));
        b.emit(BpfInsn::new(BPF_STX_MEM_DW, R6, R0, 0, 0));
        // `src_ip_be` (offset 8, u32) and `dst_ip_be` (offset 12, u32)
        b.emit(BpfInsn::new(BPF_STX_MEM_W, R6, R8, 8, 0));
        b.emit(BpfInsn::new(BPF_STX_MEM_W, R6, R9, 12, 0));
        // `tenant_vni` (offset 16, u32)
        let vni_i32 = i32::from_ne_bytes(policy.tenant_vni.to_ne_bytes());
        b.emit(BpfInsn::new(BPF_ALU32_IMM_MOV, R1, 0, 0, vni_i32));
        b.emit(BpfInsn::new(BPF_STX_MEM_W, R6, R1, 16, 0));
        // `src_port_be` (offset 20, u16) and `dst_port_be` (offset 22, u16)
        b.emit(BpfInsn::new(BPF_LDX_MEM_H, R1, R10, STACK_SRC_PORT_OFF, 0));
        b.emit(BpfInsn::new(BPF_STX_MEM_H, R6, R1, 20, 0));
        b.emit(BpfInsn::new(BPF_LDX_MEM_H, R1, R10, STACK_DST_PORT_OFF, 0));
        b.emit(BpfInsn::new(BPF_STX_MEM_H, R6, R1, 22, 0));
        // `proto` (offset 24, u8)
        b.emit(BpfInsn::new(BPF_LDX_MEM_B, R1, R10, STACK_PROTO_OFF, 0));
        b.emit(BpfInsn::new(BPF_STX_MEM_B, R6, R1, 24, 0));
        // `direction` (offset 25, u8) = Ingress
        b.emit(BpfInsn::new(
            BPF_ALU64_IMM_MOV,
            R1,
            0,
            0,
            i32::from(TapFlowDirection::Ingress.code()),
        ));
        b.emit(BpfInsn::new(BPF_STX_MEM_B, R6, R1, 25, 0));
        // `reason` (offset 26, u8)
        b.emit(BpfInsn::new(BPF_LDX_MEM_B, R1, R10, STACK_REASON_OFF, 0));
        b.emit(BpfInsn::new(BPF_STX_MEM_B, R6, R1, 26, 0));
        // `_pad` (offset 27..32 = 0)
        b.emit(BpfInsn::new(BPF_ALU64_IMM_MOV, R1, 0, 0, 0));
        b.emit(BpfInsn::new(BPF_STX_MEM_B, R6, R1, 27, 0));
        b.emit(BpfInsn::new(BPF_STX_MEM_W, R6, R1, 28, 0));

        // `bpf_ringbuf_submit(r6, 0)`
        b.emit(BpfInsn::new(BPF_ALU64_REG_MOV, R1, R6, 0, 0));
        b.emit(BpfInsn::new(BPF_ALU64_IMM_MOV, R2, 0, 0, 0));
        b.emit(BpfInsn::new(BPF_JMP_CALL, 0, 0, 0, BPF_FUNC_RINGBUF_SUBMIT));

        let lbl_shot = b.pos();
        b.patch_jump(j_ringbuf_full, lbl_shot);
    }

    b.emit(BpfInsn::new(
        BPF_ALU64_IMM_MOV,
        R0,
        0,
        0,
        i32::try_from(TC_ACT_SHOT).unwrap_or(2),
    ));
    b.emit(BpfInsn::new(BPF_JMP_EXIT, 0, 0, 0, 0));

    CompiledTapProgram {
        instructions: b.insns,
        ringbuf_map_fd,
    }
}

struct Builder {
    insns: Vec<BpfInsn>,
}

impl Builder {
    fn new() -> Self {
        Self {
            insns: Vec::with_capacity(128),
        }
    }

    fn pos(&self) -> usize {
        self.insns.len()
    }

    fn emit(&mut self, insn: BpfInsn) -> usize {
        let idx = self.insns.len();
        self.insns.push(insn);
        idx
    }

    fn emit_jump_placeholder(&mut self, code: u8, dst: u8, src: u8, imm: i32) -> usize {
        self.emit(BpfInsn::new(code, dst, src, 0, imm))
    }

    fn patch_jump(&mut self, jump_idx: usize, target_idx: usize) {
        let delta = i16::try_from(
            isize::try_from(target_idx).unwrap_or(0) - isize::try_from(jump_idx + 1).unwrap_or(0),
        )
        .expect("eBPF jump offset fits in i16");
        self.insns[jump_idx].off = delta;
    }

    /// Emit `r1 = reg & mask_wire; if r1 == net_wire goto target` and return the
    /// jump index to patch.
    fn emit_cidr_match_jump(&mut self, reg: u8, network: Ipv4Addr, prefix_len: u8) -> usize {
        let host_mask: u32 = if prefix_len == 0 {
            0
        } else {
            !0_u32 << (32 - u32::from(prefix_len))
        };
        let mask_wire = i32::from_ne_bytes(host_mask.to_be_bytes());
        let net_wire = i32::from_ne_bytes((u32::from(network) & host_mask).to_be_bytes());
        self.emit(BpfInsn::new(BPF_ALU32_REG_MOV, R1, reg, 0, 0));
        self.emit(BpfInsn::new(BPF_ALU32_IMM_AND, R1, 0, 0, mask_wire));
        self.emit_jump_placeholder(BPF_JMP32_JEQ_IMM, R1, 0, net_wire)
    }
}

fn ipv4_to_wire_i32(ip: Ipv4Addr) -> i32 {
    i32::from_ne_bytes(ip.octets())
}

fn port_to_wire_i32(port: u16) -> i32 {
    i32::from(u16::from_ne_bytes(port.to_be_bytes()))
}

/// Deterministic in-process eBPF bytecode evaluator that executes the exact
/// emitted [`BpfInsn`] instructions over a raw Ethernet frame and captures any
/// [`TapDropEvent`] submitted to `BPF_MAP_TYPE_RINGBUF`.
pub fn eval_tap_bytecode(
    program: &CompiledTapProgram,
    packet: &[u8],
) -> Result<EvalVerdict, String> {
    const SKB_BASE: u64 = 0x1000_0000;
    const PKT_BASE: u64 = 0x2000_0000;
    const STACK_BASE: u64 = 0x3000_0000;
    const STACK_SIZE: usize = 512;
    const RINGBUF_BASE: u64 = 0x4000_0000;
    const MAX_STEPS: usize = 4_096;

    let mut regs = [0_u64; 11];
    regs[1] = SKB_BASE;
    regs[10] = STACK_BASE + u64::try_from(STACK_SIZE).unwrap_or(512);

    let mut stack = [0_u8; STACK_SIZE];
    let mut ringbuf_slot: Option<Vec<u8>> = None;
    let mut submitted_event: Option<TapDropEvent> = None;

    let mut pc: usize = 0;
    for _ in 0..MAX_STEPS {
        let insn = *program
            .instructions
            .get(pc)
            .ok_or_else(|| format!("eBPF PC {pc} out of bounds"))?;
        let dst = usize::from(insn.dst_reg());
        let src = usize::from(insn.src_reg());
        if dst >= regs.len() || src >= regs.len() {
            return Err(format!("invalid register dst={dst} src={src}"));
        }

        match insn.code {
            BPF_LD_IMM64 => {
                let next = *program
                    .instructions
                    .get(pc + 1)
                    .ok_or_else(|| "truncated BPF_LD_IMM64".to_owned())?;
                let lo = u64::from(u32::from_ne_bytes(insn.imm.to_ne_bytes()));
                let hi = u64::from(u32::from_ne_bytes(next.imm.to_ne_bytes()));
                regs[dst] = lo | (hi << 32);
                pc += 2;
            }
            BPF_LDX_MEM_B | BPF_LDX_MEM_H | BPF_LDX_MEM_W => {
                let addr = regs[src].wrapping_add(i64::from(insn.off).cast_unsigned());
                let size = match insn.code {
                    BPF_LDX_MEM_B => 1,
                    BPF_LDX_MEM_H => 2,
                    _ => 4,
                };
                regs[dst] = read_mem(addr, size, packet, &stack, SKB_BASE, PKT_BASE, STACK_BASE)?;
                pc += 1;
            }
            BPF_STX_MEM_B | BPF_STX_MEM_H | BPF_STX_MEM_W | BPF_STX_MEM_DW => {
                let addr = regs[dst].wrapping_add(i64::from(insn.off).cast_unsigned());
                let size = match insn.code {
                    BPF_STX_MEM_B => 1,
                    BPF_STX_MEM_H => 2,
                    BPF_STX_MEM_W => 4,
                    _ => 8,
                };
                write_mem(
                    addr,
                    size,
                    regs[src],
                    &mut stack,
                    &mut ringbuf_slot,
                    STACK_BASE,
                    RINGBUF_BASE,
                )?;
                pc += 1;
            }
            BPF_ALU64_IMM_ADD => {
                regs[dst] = regs[dst].wrapping_add(i64::from(insn.imm).cast_unsigned());
                pc += 1;
            }
            BPF_ALU64_IMM_AND => {
                regs[dst] &= i64::from(insn.imm).cast_unsigned();
                pc += 1;
            }
            BPF_ALU64_IMM_MOV => {
                regs[dst] = i64::from(insn.imm).cast_unsigned();
                pc += 1;
            }
            BPF_ALU64_REG_MOV => {
                regs[dst] = regs[src];
                pc += 1;
            }
            BPF_ALU32_IMM_AND => {
                let lhs = u32::try_from(regs[dst] & 0xffff_ffff).unwrap_or(0);
                let rhs = u32::from_ne_bytes(insn.imm.to_ne_bytes());
                regs[dst] = u64::from(lhs & rhs);
                pc += 1;
            }
            BPF_ALU32_IMM_MOV => {
                regs[dst] = u64::from(u32::from_ne_bytes(insn.imm.to_ne_bytes()));
                pc += 1;
            }
            BPF_ALU32_REG_MOV => {
                regs[dst] = regs[src] & 0xffff_ffff;
                pc += 1;
            }
            BPF_JMP_JA => {
                pc = apply_jump(pc, insn.off)?;
            }
            BPF_JMP_JEQ_IMM => {
                let imm = i64::from(insn.imm).cast_unsigned();
                pc = if regs[dst] == imm {
                    apply_jump(pc, insn.off)?
                } else {
                    pc + 1
                };
            }
            BPF_JMP32_JEQ_IMM => {
                let lhs = u32::try_from(regs[dst] & 0xffff_ffff).unwrap_or(0);
                let rhs = u32::from_ne_bytes(insn.imm.to_ne_bytes());
                pc = if lhs == rhs {
                    apply_jump(pc, insn.off)?
                } else {
                    pc + 1
                };
            }
            BPF_JMP32_JNE_IMM => {
                let lhs = u32::try_from(regs[dst] & 0xffff_ffff).unwrap_or(0);
                let rhs = u32::from_ne_bytes(insn.imm.to_ne_bytes());
                pc = if lhs != rhs {
                    apply_jump(pc, insn.off)?
                } else {
                    pc + 1
                };
            }
            BPF_JMP_JGT_REG => {
                pc = if regs[dst] > regs[src] {
                    apply_jump(pc, insn.off)?
                } else {
                    pc + 1
                };
            }
            BPF_JMP_CALL => {
                match insn.imm {
                    BPF_FUNC_KTIME_GET_NS => {
                        regs[0] = 1_700_000_000_000_000_000;
                    }
                    BPF_FUNC_RINGBUF_RESERVE => {
                        let size = usize::try_from(regs[2]).unwrap_or(0);
                        ringbuf_slot = Some(vec![0_u8; size]);
                        regs[0] = RINGBUF_BASE;
                    }
                    BPF_FUNC_RINGBUF_SUBMIT => {
                        if let Some(buf) = ringbuf_slot.take() {
                            submitted_event = TapDropEvent::from_bytes(&buf);
                        }
                        regs[0] = 0;
                    }
                    other => return Err(format!("unsupported eBPF helper call {other}")),
                }
                pc += 1;
            }
            BPF_JMP_EXIT => {
                return Ok(EvalVerdict {
                    tc_action: u32::try_from(regs[0] & 0xffff_ffff).unwrap_or(TC_ACT_SHOT),
                    drop_event: submitted_event,
                });
            }
            other => return Err(format!("unsupported eBPF opcode 0x{other:02x} at pc={pc}")),
        }
    }

    Err("eBPF evaluator exceeded max step budget".into())
}

fn apply_jump(pc: usize, off: i16) -> Result<usize, String> {
    let next = isize::try_from(pc + 1)
        .map_err(|_| "pc overflow".to_owned())?
        .checked_add(isize::from(off))
        .ok_or_else(|| "jump offset overflow".to_owned())?;
    usize::try_from(next).map_err(|_| format!("negative jump target {next}"))
}

fn read_mem(
    addr: u64,
    size: usize,
    packet: &[u8],
    stack: &[u8],
    skb_base: u64,
    pkt_base: u64,
    stack_base: u64,
) -> Result<u64, String> {
    if addr == skb_base + u64::try_from(SKB_DATA_OFF).unwrap_or(76) && size == 4 {
        return Ok(pkt_base);
    }
    if addr == skb_base + u64::try_from(SKB_DATA_END_OFF).unwrap_or(80) && size == 4 {
        return Ok(pkt_base + u64::try_from(packet.len()).unwrap_or(0));
    }
    if addr >= pkt_base && addr < pkt_base + u64::try_from(packet.len()).unwrap_or(0) {
        let off = usize::try_from(addr - pkt_base).map_err(|_| "pkt offset".to_owned())?;
        let slice = packet
            .get(off..off + size)
            .ok_or_else(|| "packet read out of bounds".to_owned())?;
        return Ok(bytes_to_u64(slice));
    }
    if addr >= stack_base && addr < stack_base + u64::try_from(stack.len()).unwrap_or(0) {
        let off = usize::try_from(addr - stack_base).map_err(|_| "stack offset".to_owned())?;
        let slice = stack
            .get(off..off + size)
            .ok_or_else(|| "stack read out of bounds".to_owned())?;
        return Ok(bytes_to_u64(slice));
    }
    Err(format!(
        "invalid eBPF memory read at 0x{addr:x} size={size}"
    ))
}

fn write_mem(
    addr: u64,
    size: usize,
    value: u64,
    stack: &mut [u8],
    ringbuf_slot: &mut Option<Vec<u8>>,
    stack_base: u64,
    ringbuf_base: u64,
) -> Result<(), String> {
    let raw = value.to_ne_bytes();
    if addr >= stack_base && addr < stack_base + u64::try_from(stack.len()).unwrap_or(0) {
        let off = usize::try_from(addr - stack_base).map_err(|_| "stack offset".to_owned())?;
        let dst = stack
            .get_mut(off..off + size)
            .ok_or_else(|| "stack write out of bounds".to_owned())?;
        dst.copy_from_slice(&raw[..size]);
        return Ok(());
    }
    if let Some(buf) = ringbuf_slot.as_mut()
        && addr >= ringbuf_base
        && addr < ringbuf_base + u64::try_from(buf.len()).unwrap_or(0)
    {
        let off = usize::try_from(addr - ringbuf_base).map_err(|_| "ringbuf offset".to_owned())?;
        let dst = buf
            .get_mut(off..off + size)
            .ok_or_else(|| "ringbuf write out of bounds".to_owned())?;
        dst.copy_from_slice(&raw[..size]);
        return Ok(());
    }
    Err(format!(
        "invalid eBPF memory write at 0x{addr:x} size={size}"
    ))
}

fn bytes_to_u64(slice: &[u8]) -> u64 {
    let mut buf = [0_u8; 8];
    buf[..slice.len()].copy_from_slice(slice);
    u64::from_ne_bytes(buf)
}
