//! Slice 8B contract tests for compiled-in eBPF TC TAP isolation,
//! `BPF_MAP_TYPE_RINGBUF` flow/drop audit logging (Alloy -> Loki), and
//! Prometheus drop/conntrack counters (#8109 — Cilium parity).

#![allow(clippy::unwrap_used)]

use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::Arc;

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use codewire_metal_worker::admission::{ADMISSION_DECISIONS_METRIC, PROMETHEUS_CONTENT_TYPE};
use codewire_metal_worker::cgroup::InMemoryCgroupManager;
use codewire_metal_worker::manager::{MetalVmManager, WorkerConfig};
use codewire_metal_worker::netns::{GUEST_DAEMON_PORT, GUEST_SSH_PORT, InMemoryNetnsManager};
use codewire_metal_worker::overlay::derive_tenant_vni;
use codewire_metal_worker::server::{ServerState, build_metrics_router, build_router};
use codewire_metal_worker::tap_ebpf::bytecode::{TC_ACT_OK, TC_ACT_SHOT};
use codewire_metal_worker::tap_ebpf::{
    DEFAULT_EGRESS_PROXY_IP, DEFAULT_EGRESS_PROXY_PORT, InMemoryTapAuditSink,
    TAP_ACTIVE_PROGRAMS_METRIC, TAP_ALLOWS_METRIC, TAP_CONNTRACK_ENTRIES_METRIC, TAP_DROPS_METRIC,
    TAP_POLICY_NAME, TAP_RINGBUF_EVENTS_METRIC, TapDropEvent, TapDropReason, TapEbpfMetrics,
    TapFlowDirection, TapIsolationConfig, TapIsolationEnforcer,
};
use codewire_metal_worker::types::{CreateVmRequest, LaunchMode, VmResources};
use codewire_metal_worker::uid_pool::DEFAULT_UID_BASE;
use codewire_metal_worker::vmm::InProcessVmmBackend;
use tower::ServiceExt as _;

const TEST_AUTH_TOKEN: &str = "m8b-tap-ebpf-test-token-9a2e4c1b";
const GUEST_IP: Ipv4Addr = Ipv4Addr::new(100, 64, 1, 2);
const VIRTUAL_IP: Ipv4Addr = Ipv4Addr::new(100, 96, 0, 10);
const NODE_IP: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 10);

fn build_eth_frame(ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(14 + payload.len());
    frame.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]); // dst MAC
    frame.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x02]); // src MAC
    frame.extend_from_slice(&ethertype.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

fn build_ipv4_l4_frame(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    proto: u8,
    src_port: u16,
    dst_port: u16,
) -> Vec<u8> {
    build_ipv4_l4_frame_with_opts(
        src_ip, dst_ip, proto, src_port, dst_port, 0x45, 0x4000, 0x10,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_ipv4_l4_frame_with_opts(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    proto: u8,
    src_port: u16,
    dst_port: u16,
    version_ihl: u8,
    flags_frag_be: u16,
    tcp_flags: u8,
) -> Vec<u8> {
    let mut ipv4 = vec![0_u8; 40];
    ipv4[0] = version_ihl;
    ipv4[2..4].copy_from_slice(&40_u16.to_be_bytes());
    ipv4[6..8].copy_from_slice(&flags_frag_be.to_be_bytes());
    ipv4[8] = 64; // TTL
    ipv4[9] = proto;
    ipv4[12..16].copy_from_slice(&src_ip.octets());
    ipv4[16..20].copy_from_slice(&dst_ip.octets());
    // L4 ports (TCP/UDP) + full 20-byte TCP header (flags at byte 33 of IPv4 = frame offset 47)
    ipv4[20..22].copy_from_slice(&src_port.to_be_bytes());
    ipv4[22..24].copy_from_slice(&dst_port.to_be_bytes());
    ipv4[32] = 0x50; // TCP data offset = 5 (20 bytes)
    ipv4[33] = tcp_flags;
    build_eth_frame(0x0800, &ipv4)
}

fn setup_enforcer() -> (
    TapIsolationEnforcer,
    Arc<TapEbpfMetrics>,
    Arc<InMemoryTapAuditSink>,
) {
    let mut cfg = TapIsolationConfig::for_node("metal-node-tap-1");
    cfg.node_ip = NODE_IP;
    let metrics = Arc::new(TapEbpfMetrics::new().expect("metrics"));
    let sink = Arc::new(InMemoryTapAuditSink::default());
    let enforcer = TapIsolationEnforcer::with_sink(cfg, Arc::clone(&metrics), sink.clone());
    enforcer
        .attach_vm(
            "vm-alpha",
            "org-alpha",
            derive_tenant_vni("org-alpha"),
            GUEST_IP,
            VIRTUAL_IP,
        )
        .expect("attach vm-alpha");
    (enforcer, metrics, sink)
}

#[test]
fn allows_arp_cw_egress_proxy_and_daemon_return_traffic_with_conntrack_accounting() {
    let (enforcer, metrics, sink) = setup_enforcer();

    // 1. ARP frame -> TC_ACT_OK
    let arp = build_eth_frame(0x0806, &[0_u8; 28]);
    let (act, reason) = enforcer.evaluate_ingress_frame("vm-alpha", &arp).unwrap();
    assert_eq!(act, TC_ACT_OK);
    assert_eq!(reason, None);

    // 2. Guest -> cw-egress TCP proxy (using guest_ip) -> TC_ACT_OK
    let to_egress = build_ipv4_l4_frame(
        GUEST_IP,
        DEFAULT_EGRESS_PROXY_IP,
        6,
        41_234,
        DEFAULT_EGRESS_PROXY_PORT,
    );
    let (act, reason) = enforcer
        .evaluate_ingress_frame("vm-alpha", &to_egress)
        .unwrap();
    assert_eq!(act, TC_ACT_OK);
    assert_eq!(reason, None);

    // 3. Guest -> cw-egress TCP proxy (using stable virtual_ip) -> TC_ACT_OK
    let to_egress_vip = build_ipv4_l4_frame(
        VIRTUAL_IP,
        DEFAULT_EGRESS_PROXY_IP,
        6,
        41_235,
        DEFAULT_EGRESS_PROXY_PORT,
    );
    let (act, reason) = enforcer
        .evaluate_ingress_frame("vm-alpha", &to_egress_vip)
        .unwrap();
    assert_eq!(act, TC_ACT_OK);
    assert_eq!(reason, None);

    // 4. Guest daemon & SSH return traffic to gateway -> TC_ACT_OK
    let daemon_reply = build_ipv4_l4_frame(
        GUEST_IP,
        DEFAULT_EGRESS_PROXY_IP,
        6,
        GUEST_DAEMON_PORT,
        55_000,
    );
    let (act, reason) = enforcer
        .evaluate_ingress_frame("vm-alpha", &daemon_reply)
        .unwrap();
    assert_eq!(act, TC_ACT_OK);
    assert_eq!(reason, None);

    let ssh_reply =
        build_ipv4_l4_frame(GUEST_IP, DEFAULT_EGRESS_PROXY_IP, 6, GUEST_SSH_PORT, 55_001);
    let (act, reason) = enforcer
        .evaluate_ingress_frame("vm-alpha", &ssh_reply)
        .unwrap();
    assert_eq!(act, TC_ACT_OK);
    assert_eq!(reason, None);

    assert_eq!(metrics.allow_count(TapFlowDirection::Ingress), 5);
    assert_eq!(metrics.conntrack_entries(), 4);
    assert!(
        sink.events().is_empty(),
        "allowed flows must not emit drop audit events"
    );
}

#[test]
fn blocks_all_lateral_movement_protected_addresses_and_egress_bypass_with_ringbuf_audit() {
    let (enforcer, metrics, sink) = setup_enforcer();

    let cases: Vec<(&str, Vec<u8>, TapDropReason)> = vec![
        (
            "cloud metadata 169.254.169.254",
            build_ipv4_l4_frame(GUEST_IP, Ipv4Addr::new(169, 254, 169, 254), 6, 40_000, 80),
            TapDropReason::MetadataBlocked,
        ),
        (
            "link-local 169.254.10.20",
            build_ipv4_l4_frame(GUEST_IP, Ipv4Addr::new(169, 254, 10, 20), 6, 40_001, 80),
            TapDropReason::LinkLocalBlocked,
        ),
        (
            "loopback 127.0.0.1",
            build_ipv4_l4_frame(GUEST_IP, Ipv4Addr::LOCALHOST, 6, 40_002, 8080),
            TapDropReason::LoopbackBlocked,
        ),
        (
            "host node IP",
            build_ipv4_l4_frame(GUEST_IP, NODE_IP, 6, 40_003, 6443),
            TapDropReason::NodeIpBlocked,
        ),
        (
            "RFC1918 10.0.0.0/8",
            build_ipv4_l4_frame(GUEST_IP, Ipv4Addr::new(10, 42, 0, 5), 6, 40_004, 80),
            TapDropReason::Rfc1918LateralBlocked,
        ),
        (
            "RFC1918 172.16.0.0/12",
            build_ipv4_l4_frame(GUEST_IP, Ipv4Addr::new(172, 20, 1, 10), 6, 40_005, 443),
            TapDropReason::Rfc1918LateralBlocked,
        ),
        (
            "RFC1918 192.168.0.0/16",
            build_ipv4_l4_frame(GUEST_IP, Ipv4Addr::new(192, 168, 1, 50), 6, 40_006, 22),
            TapDropReason::Rfc1918LateralBlocked,
        ),
        (
            "cross-tenant VM in 100.64.0.0/10",
            build_ipv4_l4_frame(GUEST_IP, Ipv4Addr::new(100, 64, 1, 99), 6, 40_007, 7777),
            TapDropReason::CrossTenantVmBlocked,
        ),
        (
            "cross-tenant overlay VIP in 100.96.0.0/12",
            build_ipv4_l4_frame(GUEST_IP, Ipv4Addr::new(100, 96, 0, 42), 6, 40_008, 2222),
            TapDropReason::CrossTenantVmBlocked,
        ),
        (
            "egress proxy IP on non-egress port (22)",
            build_ipv4_l4_frame(GUEST_IP, DEFAULT_EGRESS_PROXY_IP, 6, 40_009, 22),
            TapDropReason::CrossTenantVmBlocked,
        ),
        (
            "egress proxy IP via UDP instead of TCP",
            build_ipv4_l4_frame(
                GUEST_IP,
                DEFAULT_EGRESS_PROXY_IP,
                17,
                40_010,
                DEFAULT_EGRESS_PROXY_PORT,
            ),
            TapDropReason::CrossTenantVmBlocked,
        ),
        (
            "multicast 224.0.0.251",
            build_ipv4_l4_frame(GUEST_IP, Ipv4Addr::new(224, 0, 0, 251), 17, 5353, 5353),
            TapDropReason::ReservedAddressBlocked,
        ),
        (
            "broadcast 255.255.255.255",
            build_ipv4_l4_frame(GUEST_IP, Ipv4Addr::BROADCAST, 17, 68, 67),
            TapDropReason::ReservedAddressBlocked,
        ),
        (
            "direct public internet TCP bypass (1.1.1.1:443)",
            build_ipv4_l4_frame(GUEST_IP, Ipv4Addr::new(1, 1, 1, 1), 6, 40_011, 443),
            TapDropReason::DirectEgressBypassBlocked,
        ),
        (
            "direct public internet UDP DNS bypass (8.8.8.8:53)",
            build_ipv4_l4_frame(GUEST_IP, Ipv4Addr::new(8, 8, 8, 8), 17, 40_012, 53),
            TapDropReason::DirectEgressBypassBlocked,
        ),
        (
            "spoofed source IP targeting cw-egress",
            build_ipv4_l4_frame(
                Ipv4Addr::new(100, 64, 9, 9),
                DEFAULT_EGRESS_PROXY_IP,
                6,
                40_013,
                DEFAULT_EGRESS_PROXY_PORT,
            ),
            TapDropReason::SpoofedSourceIp,
        ),
        (
            "IPv6 lateral bypass attempt",
            build_eth_frame(0x86dd, &[0x60; 40]),
            TapDropReason::Ipv6Blocked,
        ),
        (
            "non-IP LLDP frame",
            build_eth_frame(0x88cc, &[0_u8; 20]),
            TapDropReason::NonIpEthertype,
        ),
        (
            "truncated ethernet frame",
            vec![0_u8; 10],
            TapDropReason::MalformedPacket,
        ),
    ];

    for (label, frame, expected_reason) in &cases {
        let (act, reason) = enforcer
            .evaluate_ingress_frame("vm-alpha", frame)
            .unwrap_or_else(|err| panic!("eval failed for {label}: {err}"));
        assert_eq!(act, TC_ACT_SHOT, "expected TC_ACT_SHOT for {label}");
        assert_eq!(
            reason,
            Some(*expected_reason),
            "wrong drop reason for {label}"
        );
        assert!(
            metrics.drop_count(TapFlowDirection::Ingress, *expected_reason) >= 1,
            "missing prometheus drop counter for {label}"
        );
    }

    let events = sink.events();
    assert_eq!(events.len(), cases.len());
    let first_json = serde_json::to_value(&events[0]).unwrap();
    assert_eq!(first_json["event"], "tap_ebpf_drop");
    assert_eq!(first_json["policy"], TAP_POLICY_NAME);
    assert_eq!(first_json["action"], "drop");
    assert_eq!(first_json["direction"], "ingress");
    assert_eq!(first_json["reason"], "metadata_blocked");
    assert_eq!(first_json["vm_id"], "vm-alpha");
    assert_eq!(first_json["organization_id"], "org-alpha");
    assert_eq!(first_json["dst_ip"], "169.254.169.254");
    assert_eq!(first_json["dst_port"], 80);

    // Malformed ringbuf sample fails closed and increments malformed counter.
    let policy = enforcer.policy_for_vm("vm-alpha").unwrap();
    assert!(enforcer.ingest_ringbuf_sample(&policy, &[0_u8; 8]).is_err());
    assert_eq!(std::mem::size_of::<TapDropEvent>(), TapDropEvent::SIZE);
}

#[tokio::test]
async fn manager_lifecycle_attaches_detaches_tap_ebpf_and_exposes_prometheus_metrics() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg = WorkerConfig {
        node_name: "metal-node-m8b".into(),
        state_root: dir.path().to_path_buf(),
        kernel_path: PathBuf::from("/opt/codewire/vmlinux"),
        snapshot_root: dir.path().join("snapshots"),
        total_vcpus: 16,
        total_memory_mib: 16_384,
        max_vms: 16,
        uid_base: DEFAULT_UID_BASE,
    };
    let manager = Arc::new(
        MetalVmManager::new(
            cfg,
            Arc::new(InMemoryCgroupManager::default()),
            Arc::new(InMemoryNetnsManager::default()),
            Arc::new(InProcessVmmBackend::new()),
        )
        .expect("init manager"),
    );
    let state = ServerState {
        manager: Arc::clone(&manager),
        auth_token: Arc::new(TEST_AUTH_TOKEN.to_owned()),
    };
    let router = build_router(state.clone());
    let metrics_router = build_metrics_router(state);

    let req = CreateVmRequest {
        vm_id: "vm-tap-1".into(),
        environment_id: "env-tap-1".into(),
        organization_id: "org-tap".into(),
        claim_uid: "claim-tap-1".into(),
        operation_generation: 1,
        resources: VmResources {
            vcpus: 2,
            memory_mib: 1024,
            disk_gib: 10,
        },
        launch_mode: LaunchMode::ColdBoot,
        daemon_token: "daemon-tap-1".into(),
        egress_token: "egress-tap-1".into(),
        sandbox_api_token: None,
        image_digest: None,
        image_ref: None,
        virtual_ip: Some(VIRTUAL_IP),
        tenant_vni: None,
        migration_epoch: None,
        dedicated_cpu: false,
        inline_binding: None,
        confidential: None,
        nested_kvm: false,
        volumes: Vec::new(),
        vmm_backend: Default::default(),
    };
    let record = manager.create_vm(req).await.expect("create vm");
    assert!(manager.tap_isolation().policy_for_vm("vm-tap-1").is_some());
    assert_eq!(manager.tap_isolation().metrics().active_programs(), 0);
    let guest_ip: Ipv4Addr = record.guest_ip.parse().unwrap();

    // Exercise one allowed cw-egress flow and one blocked metadata probe.
    let allowed = build_ipv4_l4_frame(
        guest_ip,
        DEFAULT_EGRESS_PROXY_IP,
        6,
        50_000,
        DEFAULT_EGRESS_PROXY_PORT,
    );
    assert_eq!(
        manager
            .tap_isolation()
            .evaluate_ingress_frame("vm-tap-1", &allowed)
            .unwrap(),
        (TC_ACT_OK, None)
    );
    let blocked = build_ipv4_l4_frame(guest_ip, Ipv4Addr::new(169, 254, 169, 254), 6, 50_001, 80);
    assert_eq!(
        manager
            .tap_isolation()
            .evaluate_ingress_frame("vm-tap-1", &blocked)
            .unwrap(),
        (TC_ACT_SHOT, Some(TapDropReason::MetadataBlocked))
    );

    // GET /metrics is served on the dedicated metrics router (not control port).
    let control_metrics = router
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(control_metrics.status(), StatusCode::NOT_FOUND);

    let resp = metrics_router
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get(header::CONTENT_TYPE).unwrap(),
        PROMETHEUS_CONTENT_TYPE
    );
    let text = String::from_utf8(
        to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(
        text.contains(ADMISSION_DECISIONS_METRIC),
        "missing 8A metric:\n{text}"
    );
    assert!(
        text.contains(&format!(
            "{TAP_DROPS_METRIC}{{direction=\"ingress\",reason=\"metadata_blocked\"}} 1"
        )),
        "missing drop metric:\n{text}"
    );
    assert!(
        text.contains(&format!("{TAP_ALLOWS_METRIC}{{direction=\"ingress\"}} 1")),
        "missing allow metric:\n{text}"
    );
    assert!(
        text.contains(&format!("{TAP_ACTIVE_PROGRAMS_METRIC} 0")),
        "missing honest zero active programs gauge:\n{text}"
    );
    assert!(
        text.contains(&format!("{TAP_CONNTRACK_ENTRIES_METRIC} 1")),
        "missing conntrack gauge:\n{text}"
    );
    assert!(
        text.contains(&format!(
            "{TAP_RINGBUF_EVENTS_METRIC}{{status=\"decoded\"}} 1"
        )),
        "missing ringbuf decoded metric:\n{text}"
    );

    // Destroy detaches TAP program and clears conntrack entries.
    manager.destroy_vm("vm-tap-1").await.expect("destroy vm");
    assert_eq!(manager.tap_isolation().metrics().active_programs(), 0);
    assert_eq!(manager.tap_isolation().metrics().conntrack_entries(), 0);
}

#[cfg(target_os = "linux")]
#[test]
fn linux_kernel_bpf_verifier_accepts_compiled_tap_program_when_cap_bpf_permitted() {
    use std::os::fd::AsRawFd as _;

    use codewire_metal_worker::tap_ebpf::bytecode::compile_tap_ingress_program;
    use codewire_metal_worker::tap_ebpf::linux::{
        DEFAULT_RINGBUF_BYTES, create_ringbuf_map, load_sched_cls_program, probe_ebpf_tc_capability,
    };

    let cap = probe_ebpf_tc_capability();
    if !cap.supported {
        // Unprivileged CI/workstation environment without CAP_BPF: skip live
        // kernel load gracefully while bytecode evaluator tests still run.
        return;
    }

    let ringbuf = create_ringbuf_map(DEFAULT_RINGBUF_BYTES).expect("create ringbuf");
    let cfg = TapIsolationConfig::for_node("metal-node-kernel-verify");
    let policy = cfg.policy_for_vm("vm-verify", "org-verify", 42, GUEST_IP, VIRTUAL_IP);
    let compiled = compile_tap_ingress_program(&policy, Some(ringbuf.as_raw_fd()));
    let prog_fd = load_sched_cls_program(&compiled.instructions, "cw_tap_iso")
        .expect("Linux BPF verifier must accept compiled TAP isolation bytecode");
    assert!(prog_fd.as_raw_fd() >= 0);
}

#[test]
fn m4_p0_4_blocks_ipv4_fragmentation_bad_version_and_guest_syn_on_gateway_return_ports() {
    let (enforcer, _metrics, _sink) = setup_enforcer();

    // 1. Non-initial IPv4 fragment (frag_offset = 1) spoofing egress_proxy_port
    //    at offset 34..38 MUST be dropped as MalformedPacket.
    let non_initial_frag = build_ipv4_l4_frame_with_opts(
        GUEST_IP,
        DEFAULT_EGRESS_PROXY_IP,
        6,
        40_000,
        DEFAULT_EGRESS_PROXY_PORT,
        0x45,
        0x0001, // frag_offset = 1
        0x10,
    );
    let (act, reason) = enforcer
        .evaluate_ingress_frame("vm-alpha", &non_initial_frag)
        .unwrap();
    assert_eq!(act, TC_ACT_SHOT);
    assert_eq!(reason, Some(TapDropReason::MalformedPacket));

    // 2. First IPv4 fragment (MF = 1) targeting cw-egress MUST be dropped.
    let mf_frag = build_ipv4_l4_frame_with_opts(
        GUEST_IP,
        DEFAULT_EGRESS_PROXY_IP,
        6,
        40_000,
        DEFAULT_EGRESS_PROXY_PORT,
        0x45,
        0x2000, // MF bit set
        0x02,
    );
    let (act, reason) = enforcer
        .evaluate_ingress_frame("vm-alpha", &mf_frag)
        .unwrap();
    assert_eq!(act, TC_ACT_SHOT);
    assert_eq!(reason, Some(TapDropReason::MalformedPacket));

    // 3. Invalid IPv4 version nibble (version = 6 inside 0x0800 frame) MUST be dropped.
    let bad_ver = build_ipv4_l4_frame_with_opts(
        GUEST_IP,
        DEFAULT_EGRESS_PROXY_IP,
        6,
        40_000,
        DEFAULT_EGRESS_PROXY_PORT,
        0x65, // version 6, IHL 5
        0x4000,
        0x10,
    );
    let (act, reason) = enforcer
        .evaluate_ingress_frame("vm-alpha", &bad_ver)
        .unwrap();
    assert_eq!(act, TC_ACT_SHOT);
    assert_eq!(reason, Some(TapDropReason::MalformedPacket));

    // 4. Guest-initiated TCP SYN from port 7777 or 2222 to arbitrary port on
    //    gateway_return_ip MUST be dropped (cannot initiate new connections).
    for src_port in [GUEST_DAEMON_PORT, GUEST_SSH_PORT] {
        for forbidden_flags in [0x02_u8, 0x12_u8, 0x00_u8] {
            let syn_attempt = build_ipv4_l4_frame_with_opts(
                GUEST_IP,
                DEFAULT_EGRESS_PROXY_IP,
                6,
                src_port,
                9443,
                0x45,
                0x4000,
                forbidden_flags,
            );
            let (act, reason) = enforcer
                .evaluate_ingress_frame("vm-alpha", &syn_attempt)
                .unwrap();
            assert_eq!(
                act, TC_ACT_SHOT,
                "src_port={src_port} flags=0x{forbidden_flags:02x} must be dropped"
            );
            assert_eq!(reason, Some(TapDropReason::CrossTenantVmBlocked));
        }

        // Established return ACK (ACK=1, SYN=0) remains allowed.
        let ack_reply = build_ipv4_l4_frame_with_opts(
            GUEST_IP,
            DEFAULT_EGRESS_PROXY_IP,
            6,
            src_port,
            55_123,
            0x45,
            0x4000,
            0x10,
        );
        let (act, reason) = enforcer
            .evaluate_ingress_frame("vm-alpha", &ack_reply)
            .unwrap();
        assert_eq!(act, TC_ACT_OK);
        assert_eq!(reason, None);
    }
}
