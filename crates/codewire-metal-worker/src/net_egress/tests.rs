use std::sync::Arc;

use super::linux::{
    BPF_FUNC_GET_SOCKET_UID, ETH_P_ALL, HOST_EGRESS_UID_FILTER_PRIO, TAP_EGRESS_FILTER_HANDLE,
    TAP_EGRESS_FILTER_PRIO, TC_H_CLSACT_EGRESS, TC_H_CLSACT_HANDLE, TC_H_CLSACT_INGRESS,
    TC_H_CLSACT_PARENT, TC_H_ROOT, TC_POLICE_SHOT, build_clsact_qdisc_msg,
    build_del_host_egress_uid_police_filter_msg, build_del_tap_ingress_police_filter_msg,
    build_host_egress_uid_police_filter_msg_with_psched,
    build_tap_ingress_police_filter_msg_with_psched, burst_bytes_to_psched_ticks,
    compile_uid_match_cls_bpf, encode_tc_police, host_egress_uid_filter_handle,
    parse_default_route_interface, parse_netlink_ack, parse_psched_params, tc_filter_info,
};
use super::{
    CW_METAL_NET_EGRESS_BURST_BYTES_ENV, CW_METAL_NET_EGRESS_CEILING_MBPS_ENV,
    CW_METAL_NET_EGRESS_FAIL_CLOSED_ENV, CW_METAL_NET_EGRESS_LATENCY_MS_ENV,
    CW_METAL_NET_EGRESS_RATE_MBPS_ENV, DEFAULT_NET_EGRESS_BURST_BYTES,
    DEFAULT_NET_EGRESS_CEILING_MBPS, DEFAULT_NET_EGRESS_LATENCY_MS, DEFAULT_NET_EGRESS_RATE_MBPS,
    InMemoryTcBackend, MAX_NET_EGRESS_BURST_BYTES, MAX_NET_EGRESS_RATE_MBPS,
    MIN_NET_EGRESS_BURST_BYTES, MIN_NET_EGRESS_RATE_MBPS, NET_EGRESS_ALLOCATED_MBPS_METRIC,
    NET_EGRESS_KERNEL_QDISCS_METRIC, NET_EGRESS_OPERATIONS_METRIC, NET_EGRESS_SHAPED_VMS_METRIC,
    NetworkEgressConfig, NetworkEgressLimits, NetworkEgressShaper, parse_network_egress_config,
};
use crate::types::VmResources;

fn resources(vcpus: u32) -> VmResources {
    VmResources {
        vcpus,
        memory_mib: 1024,
        disk_gib: 10,
    }
}

#[test]
fn tier_scaled_egress_limits_scale_with_vcpu_and_respect_ceiling() {
    let base = NetworkEgressLimits::default();
    let tiny = base.tier_scaled(resources(1));
    let small = base.tier_scaled(resources(2));
    let medium = base.tier_scaled(resources(8));
    let large = base.tier_scaled(resources(32));
    let huge = base.tier_scaled(resources(128));

    // <= 2 vCPU stays at configured baseline (500 Mbps, 2 MiB burst).
    assert_eq!(tiny.rate_mbps, DEFAULT_NET_EGRESS_RATE_MBPS);
    assert_eq!(small.rate_mbps, DEFAULT_NET_EGRESS_RATE_MBPS);
    assert_eq!(small.rate_bytes_per_sec, 62_500_000);
    assert_eq!(small.burst_bytes, DEFAULT_NET_EGRESS_BURST_BYTES);

    // 8 vCPU scales 4x -> 2,000 Mbps, 8 MiB burst.
    assert_eq!(medium.rate_mbps, 2_000);
    assert_eq!(medium.rate_bytes_per_sec, 250_000_000);
    assert_eq!(medium.burst_bytes, 4 * DEFAULT_NET_EGRESS_BURST_BYTES);

    // 32 vCPU scales 16x -> 8,000 Mbps.
    assert_eq!(large.rate_mbps, 8_000);

    // 128 vCPU is clamped at configured ceiling_mbps (10 Gbps default),
    // preventing any single VM from saturating a 10/25 GbE host NIC.
    assert_eq!(huge.rate_mbps, DEFAULT_NET_EGRESS_CEILING_MBPS);
    assert_eq!(huge.burst_bytes, MAX_NET_EGRESS_BURST_BYTES);
    assert!(huge.limit_bytes >= huge.burst_bytes);
}

#[test]
fn tier_scaled_enforces_minimum_tick_burst_for_high_rate_small_burst() {
    let limits = NetworkEgressLimits {
        rate_mbps: 4_000, // 500 MB/s -> 4 ms tick burst = 2,000,000 B
        ceiling_mbps: 10_000,
        burst_bytes: MIN_NET_EGRESS_BURST_BYTES, // 64 KiB would stall TBF at 4 Gbps
        latency_ms: 20,
    };
    limits.validate().unwrap();
    let effective = limits.tier_scaled(resources(2));
    assert_eq!(effective.rate_mbps, 4_000);
    assert_eq!(effective.rate_bytes_per_sec, 500_000_000);
    assert_eq!(effective.burst_bytes, 2_000_000);
    // limit_bytes = 500_000_000 * 20 / 1000 + 2_000_000 = 12_000_000
    assert_eq!(effective.limit_bytes, 12_000_000);
}

#[test]
fn limits_validation_rejects_out_of_range_and_inverted_ceiling() {
    assert!(NetworkEgressLimits::default().validate().is_ok());

    let too_low_rate = NetworkEgressLimits {
        rate_mbps: MIN_NET_EGRESS_RATE_MBPS - 1,
        ..Default::default()
    };
    assert!(too_low_rate.validate().is_err());

    let too_high_ceiling = NetworkEgressLimits {
        ceiling_mbps: MAX_NET_EGRESS_RATE_MBPS + 1,
        ..Default::default()
    };
    assert!(too_high_ceiling.validate().is_err());

    let inverted_ceiling = NetworkEgressLimits {
        rate_mbps: 2_000,
        ceiling_mbps: 1_000,
        ..Default::default()
    };
    assert!(inverted_ceiling.validate().is_err());

    let too_small_burst = NetworkEgressLimits {
        burst_bytes: MIN_NET_EGRESS_BURST_BYTES - 1,
        ..Default::default()
    };
    assert!(too_small_burst.validate().is_err());

    let zero_latency = NetworkEgressLimits {
        latency_ms: 0,
        ..Default::default()
    };
    assert!(zero_latency.validate().is_err());
}

#[test]
fn parse_network_egress_config_defaults_and_overrides() {
    let defaults = parse_network_egress_config(None, None, None, None, None).unwrap();
    assert_eq!(defaults.limits, NetworkEgressLimits::default());
    assert!(defaults.fail_closed);

    let custom = parse_network_egress_config(
        Some(" 750 "),
        Some("15000"),
        Some("4194304"),
        Some("25"),
        Some("false"),
    )
    .unwrap();
    assert_eq!(custom.limits.rate_mbps, 750);
    assert_eq!(custom.limits.ceiling_mbps, 15_000);
    assert_eq!(custom.limits.burst_bytes, 4_194_304);
    assert_eq!(custom.limits.latency_ms, 25);
    assert!(!custom.fail_closed);

    let bad_rate = parse_network_egress_config(Some("abc"), None, None, None, None).unwrap_err();
    assert!(
        bad_rate
            .to_string()
            .contains(CW_METAL_NET_EGRESS_RATE_MBPS_ENV)
    );

    let bad_ceiling =
        parse_network_egress_config(None, Some("not-num"), None, None, None).unwrap_err();
    assert!(
        bad_ceiling
            .to_string()
            .contains(CW_METAL_NET_EGRESS_CEILING_MBPS_ENV)
    );

    let bad_burst = parse_network_egress_config(None, None, Some("-5"), None, None).unwrap_err();
    assert!(
        bad_burst
            .to_string()
            .contains(CW_METAL_NET_EGRESS_BURST_BYTES_ENV)
    );

    let bad_latency = parse_network_egress_config(None, None, None, Some("x"), None).unwrap_err();
    assert!(
        bad_latency
            .to_string()
            .contains(CW_METAL_NET_EGRESS_LATENCY_MS_ENV)
    );

    let bad_fc = parse_network_egress_config(None, None, None, None, Some("maybe")).unwrap_err();
    assert!(
        bad_fc
            .to_string()
            .contains(CW_METAL_NET_EGRESS_FAIL_CLOSED_ENV)
    );
}

#[test]
fn shaper_lifecycle_attach_kernel_resize_detach_and_metrics() {
    let backend = Arc::new(InMemoryTcBackend::new());
    let shaper = NetworkEgressShaper::new(
        NetworkEgressConfig::default(),
        Arc::clone(&backend) as Arc<dyn super::TcQdiscBackend>,
    )
    .unwrap();

    // 1. Attach 2-vCPU VM policy and install kernel TAP qdisc on ifindex 42.
    let initial = shaper.attach_vm("vm-a", resources(2)).unwrap();
    assert_eq!(initial.rate_mbps, 500);
    shaper.attach_vm_kernel_tap("vm-a", 42).unwrap();
    assert_eq!(backend.installed_for(42), Some(initial));
    assert!(shaper.attached_for("vm-a").unwrap().kernel_attached);

    // 2. Attach a second 8-vCPU VM without kernel TAP yet.
    let second = shaper.attach_vm("vm-b", resources(8)).unwrap();
    assert_eq!(second.rate_mbps, 2_000);
    assert!(!shaper.attached_for("vm-b").unwrap().kernel_attached);

    let prom = shaper.metrics().render_prometheus().unwrap();
    assert!(prom.contains(&format!("{NET_EGRESS_SHAPED_VMS_METRIC} 2")));
    assert!(prom.contains(&format!("{NET_EGRESS_KERNEL_QDISCS_METRIC} 1")));
    assert!(prom.contains(&format!("{NET_EGRESS_ALLOCATED_MBPS_METRIC} 2500")));
    assert!(prom.contains(NET_EGRESS_OPERATIONS_METRIC));

    // 3. Resize vm-a from 2 vCPU -> 8 vCPU and verify kernel qdisc is updated.
    let resized = shaper.update_vm("vm-a", resources(8)).unwrap();
    assert_eq!(resized.rate_mbps, 2_000);
    assert_eq!(backend.installed_for(42), Some(resized));

    let prom_resized = shaper.metrics().render_prometheus().unwrap();
    assert!(prom_resized.contains(&format!("{NET_EGRESS_ALLOCATED_MBPS_METRIC} 4000")));

    // 4. Detach vm-a removes kernel qdisc and decrements gauges.
    shaper.detach_vm("vm-a");
    assert_eq!(backend.installed_for(42), None);
    assert!(shaper.attached_for("vm-a").is_none());

    let prom_after = shaper.metrics().render_prometheus().unwrap();
    assert!(prom_after.contains(&format!("{NET_EGRESS_SHAPED_VMS_METRIC} 1")));
    assert!(prom_after.contains(&format!("{NET_EGRESS_KERNEL_QDISCS_METRIC} 0")));
    assert!(prom_after.contains(&format!("{NET_EGRESS_ALLOCATED_MBPS_METRIC} 2000")));

    // Detaching an already-removed VM is idempotent.
    shaper.detach_vm("vm-a");
    shaper.detach_vm("vm-b");
    assert_eq!(backend.installed_count(), 0);
}

#[test]
fn shaper_fail_closed_vs_degraded_semantics_on_kernel_error() {
    // Fail-closed rejects kernel TC failure.
    let backend_fc = Arc::new(InMemoryTcBackend::new());
    backend_fc.set_fail_install(Some("CAP_NET_ADMIN required".into()));
    let shaper_fc = NetworkEgressShaper::new(
        NetworkEgressConfig {
            limits: NetworkEgressLimits::default(),
            fail_closed: true,
            enabled: true,
        },
        Arc::clone(&backend_fc) as Arc<dyn super::TcQdiscBackend>,
    )
    .unwrap();
    shaper_fc.attach_vm("vm-fc", resources(4)).unwrap();
    let err = shaper_fc.attach_vm_kernel_tap("vm-fc", 99).unwrap_err();
    assert!(err.to_string().contains("CAP_NET_ADMIN"));
    assert!(!shaper_fc.attached_for("vm-fc").unwrap().kernel_attached);
    let prom_fc = shaper_fc.metrics().render_prometheus().unwrap();
    assert!(prom_fc.contains("op=\"attach\",result=\"error\"} 1"));

    // Non-fail-closed logs and increments error counter while returning Ok(()).
    let backend_open = Arc::new(InMemoryTcBackend::new());
    backend_open.set_fail_install(Some("EPERM".into()));
    let shaper_open = NetworkEgressShaper::new(
        NetworkEgressConfig {
            limits: NetworkEgressLimits::default(),
            fail_closed: false,
            enabled: true,
        },
        Arc::clone(&backend_open) as Arc<dyn super::TcQdiscBackend>,
    )
    .unwrap();
    shaper_open.attach_vm("vm-open", resources(4)).unwrap();
    shaper_open.attach_vm_kernel_tap("vm-open", 100).unwrap();
    assert!(!shaper_open.attached_for("vm-open").unwrap().kernel_attached);
    let prom_open = shaper_open.metrics().render_prometheus().unwrap();
    assert!(prom_open.contains(&format!("{NET_EGRESS_KERNEL_QDISCS_METRIC} 0")));
    assert!(prom_open.contains("op=\"attach\",result=\"error\"} 1"));
}

#[test]
fn netlink_tap_ingress_police_targets_guest_to_host_egress_not_root_ingress() {
    let shaping = NetworkEgressLimits::default().tier_scaled(resources(4));
    let psched = (1_000, 64, 1_000_000);

    // 1. clsact qdisc message uses TC_H_CLSACT_HANDLE / TC_H_CLSACT_PARENT (never TC_H_ROOT).
    let clsact = build_clsact_qdisc_msg(7, 11).unwrap();
    assert_eq!(clsact.len() % 4, 0);
    assert_eq!(
        u32::from_ne_bytes(clsact[0..4].try_into().unwrap()) as usize,
        clsact.len()
    );
    assert_eq!(u16::from_ne_bytes(clsact[4..6].try_into().unwrap()), 36); // RTM_NEWQDISC
    assert_eq!(u32::from_ne_bytes(clsact[8..12].try_into().unwrap()), 11);
    assert_eq!(i32::from_ne_bytes(clsact[20..24].try_into().unwrap()), 7);
    assert_eq!(
        u32::from_ne_bytes(clsact[24..28].try_into().unwrap()),
        TC_H_CLSACT_HANDLE
    );
    let clsact_parent = u32::from_ne_bytes(clsact[28..32].try_into().unwrap());
    assert_eq!(clsact_parent, TC_H_CLSACT_PARENT);
    assert_ne!(clsact_parent, TC_H_ROOT);
    assert!(clsact.windows(7).any(|w| w == b"clsact\0"));

    // 2. TAP egress policing attaches on TC_H_CLSACT_INGRESS (guest -> host)
    //    using matchall + act_police, never TC_H_ROOT (host -> guest).
    let filter = build_tap_ingress_police_filter_msg_with_psched(7, shaping, 12, psched).unwrap();
    assert_eq!(filter.len() % 4, 0);
    assert_eq!(
        u32::from_ne_bytes(filter[0..4].try_into().unwrap()) as usize,
        filter.len()
    );
    assert_eq!(u16::from_ne_bytes(filter[4..6].try_into().unwrap()), 44); // RTM_NEWTFILTER
    assert_eq!(i32::from_ne_bytes(filter[20..24].try_into().unwrap()), 7);
    assert_eq!(
        u32::from_ne_bytes(filter[24..28].try_into().unwrap()),
        TAP_EGRESS_FILTER_HANDLE
    );
    let filter_parent = u32::from_ne_bytes(filter[28..32].try_into().unwrap());
    assert_eq!(filter_parent, TC_H_CLSACT_INGRESS);
    assert_ne!(filter_parent, TC_H_ROOT);
    assert_eq!(
        u32::from_ne_bytes(filter[32..36].try_into().unwrap()),
        tc_filter_info(TAP_EGRESS_FILTER_PRIO, ETH_P_ALL)
    );
    assert!(filter.windows(9).any(|w| w == b"matchall\0"));
    assert!(filter.windows(7).any(|w| w == b"police\0"));
    assert!(!filter.windows(4).any(|w| w == b"tbf\0"));

    // 3. Delete removes only the TAP ingress filter (leaves clsact intact).
    let del = build_del_tap_ingress_police_filter_msg(7, 13).unwrap();
    assert_eq!(del.len() % 4, 0);
    assert_eq!(u16::from_ne_bytes(del[4..6].try_into().unwrap()), 45); // RTM_DELTFILTER
    assert_eq!(
        u32::from_ne_bytes(del[24..28].try_into().unwrap()),
        TAP_EGRESS_FILTER_HANDLE
    );
    assert_eq!(
        u32::from_ne_bytes(del[28..32].try_into().unwrap()),
        TC_H_CLSACT_INGRESS
    );

    // 4. Reject ifindex == 0 cleanly.
    assert!(build_clsact_qdisc_msg(0, 1).is_err());
    assert!(build_tap_ingress_police_filter_msg_with_psched(0, shaping, 1, psched).is_err());
    assert!(build_del_tap_ingress_police_filter_msg(0, 1).is_err());
}

#[test]
fn netlink_host_egress_uid_police_targets_clsact_egress_with_per_uid_bpf() {
    let shaping = NetworkEgressLimits::default().tier_scaled(resources(2));
    let psched = (1_000, 64, 1_000_000);
    let owner_uid = 200_042;

    let insns = compile_uid_match_cls_bpf(owner_uid);
    assert_eq!(insns.len(), 6);
    assert_eq!(insns[0].code, 0x85); // BPF_CALL
    assert_eq!(insns[0].imm, BPF_FUNC_GET_SOCKET_UID);
    assert_eq!(insns[1].imm, owner_uid as i32);
    assert_eq!(insns[2].imm, -1); // match -> invoke TCA_BPF_ACT police
    assert_eq!(insns[4].imm, 0); // no match -> skip police

    let filter =
        build_host_egress_uid_police_filter_msg_with_psched(3, owner_uid, 17, shaping, 21, psched)
            .unwrap();
    assert_eq!(filter.len() % 4, 0);
    assert_eq!(u16::from_ne_bytes(filter[4..6].try_into().unwrap()), 44); // RTM_NEWTFILTER
    assert_eq!(i32::from_ne_bytes(filter[20..24].try_into().unwrap()), 3);
    assert_eq!(
        u32::from_ne_bytes(filter[24..28].try_into().unwrap()),
        host_egress_uid_filter_handle(owner_uid)
    );
    assert_eq!(
        u32::from_ne_bytes(filter[28..32].try_into().unwrap()),
        TC_H_CLSACT_EGRESS
    );
    assert_eq!(
        u32::from_ne_bytes(filter[32..36].try_into().unwrap()),
        tc_filter_info(HOST_EGRESS_UID_FILTER_PRIO, ETH_P_ALL)
    );
    assert!(filter.windows(4).any(|w| w == b"bpf\0"));
    assert!(filter.windows(7).any(|w| w == b"police\0"));

    let del = build_del_host_egress_uid_police_filter_msg(3, owner_uid, 22).unwrap();
    assert_eq!(u16::from_ne_bytes(del[4..6].try_into().unwrap()), 45); // RTM_DELTFILTER
    assert_eq!(
        u32::from_ne_bytes(del[24..28].try_into().unwrap()),
        host_egress_uid_filter_handle(owner_uid)
    );
    assert_eq!(
        u32::from_ne_bytes(del[28..32].try_into().unwrap()),
        TC_H_CLSACT_EGRESS
    );

    // Police struct encodes TC_POLICE_SHOT, exact burst ticks, and rate.
    let police = encode_tc_police(shaping, psched);
    assert_eq!(
        i32::from_ne_bytes(police[4..8].try_into().unwrap()),
        TC_POLICE_SHOT
    );
    // 2 MiB at 500 Mbps (62.5 MB/s) with 15,625,000 ticks/sec = 524,288 ticks.
    assert_eq!(
        u32::from_ne_bytes(police[12..16].try_into().unwrap()),
        524_288
    );
    assert_eq!(
        burst_bytes_to_psched_ticks(shaping.burst_bytes, shaping.rate_bytes_per_sec, psched),
        524_288
    );
}

#[test]
fn psched_and_default_route_parsers_handle_standard_linux_procfs() {
    assert_eq!(
        parse_psched_params("000003e8 00000040 000f4240 3b9aca00\n"),
        Some((1_000, 64, 1_000_000))
    );
    assert_eq!(parse_psched_params("invalid"), None);

    let route_table = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
lo\t00000000\t00000000\t0001\t0\t0\t0\t00000000\t0\t0\t0
eth0\t00000000\t0102A8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0
eth0\t0002A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0
";
    assert_eq!(
        parse_default_route_interface(route_table).as_deref(),
        Some("eth0")
    );

    let no_default = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
eth0\t0002A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0
";
    assert_eq!(parse_default_route_interface(no_default), None);
}

#[tokio::test]
async fn live_vm_launch_path_supports_shared_host_egress_uid_isolation() {
    use crate::cgroup::InMemoryCgroupManager;
    use crate::manager::{MetalVmManager, WorkerConfig};
    use crate::netns::InMemoryNetnsManager;
    use crate::types::{CreateVmRequest, LaunchMode, ResizeVmRequest};
    use crate::vmm::{InProcessVmmBackend, VmTapInterface};

    let tmp = tempfile::tempdir().unwrap();
    let cfg = WorkerConfig {
        node_name: "metal-egress-host-uid".into(),
        state_root: tmp.path().join("state"),
        snapshot_root: tmp.path().join("snapshots"),
        kernel_path: tmp.path().join("vmlinux"),
        total_vcpus: 32,
        total_memory_mib: 32_768,
        max_vms: 32,
        uid_base: 200_000,
    };
    let tc_backend = Arc::new(InMemoryTcBackend::new());
    let shaper = Arc::new(
        NetworkEgressShaper::new(
            NetworkEgressConfig::default(),
            Arc::clone(&tc_backend) as Arc<dyn super::TcQdiscBackend>,
        )
        .unwrap(),
    );
    let vmm = Arc::new(InProcessVmmBackend::new());
    // Two VMs sharing host Pod uplink ifindex 2 under distinct owner UIDs.
    vmm.set_tap_interface(
        "vm-host-uid-1",
        VmTapInterface::HostEgressUidIfIndex {
            ifindex: 2,
            owner_uid: 200_001,
        },
    );
    vmm.set_tap_interface(
        "vm-host-uid-2",
        VmTapInterface::HostEgressUidIfIndex {
            ifindex: 2,
            owner_uid: 200_002,
        },
    );

    let manager = MetalVmManager::new(
        cfg,
        Arc::new(InMemoryCgroupManager::default()),
        Arc::new(InMemoryNetnsManager::default()),
        vmm,
    )
    .unwrap()
    .with_net_egress_shaper(shaper);

    let make_req = |vm_id: &str, vcpus: u32| CreateVmRequest {
        vm_id: vm_id.into(),
        environment_id: format!("env-{vm_id}"),
        organization_id: "org-host-uid".into(),
        claim_uid: format!("claim-{vm_id}"),
        operation_generation: 1,
        resources: resources(vcpus),
        dedicated_cpu: false,
        launch_mode: LaunchMode::ColdBoot,
        daemon_token: "d-tok".into(),
        egress_token: "e-tok".into(),
        sandbox_api_token: None,
        image_digest: None,
        image_ref: None,
        tenant_vni: None,
        virtual_ip: None,
        migration_epoch: None,
        inline_binding: None,
        confidential: None,
        nested_kvm: false,
        volumes: Vec::new(),
        vmm_backend: Default::default(),
    };

    manager
        .create_vm(make_req("vm-host-uid-1", 2))
        .await
        .unwrap();
    manager
        .create_vm(make_req("vm-host-uid-2", 4))
        .await
        .unwrap();

    assert_eq!(
        tc_backend
            .installed_for_host_uid(2, 200_001)
            .unwrap()
            .rate_mbps,
        500
    );
    assert_eq!(
        tc_backend
            .installed_for_host_uid(2, 200_002)
            .unwrap()
            .rate_mbps,
        1_000
    );
    assert!(
        manager
            .render_metrics()
            .unwrap()
            .contains(&format!("{NET_EGRESS_KERNEL_QDISCS_METRIC} 2"))
    );

    // Resizing vm-1 updates only UID 200_001's filter; vm-2 stays at 1000 Mbps.
    manager
        .resize_vm(
            "vm-host-uid-1",
            ResizeVmRequest {
                vcpus: 8,
                memory_mib: 2048,
                expected_incarnation_uid: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(
        tc_backend
            .installed_for_host_uid(2, 200_001)
            .unwrap()
            .rate_mbps,
        2_000
    );
    assert_eq!(
        tc_backend
            .installed_for_host_uid(2, 200_002)
            .unwrap()
            .rate_mbps,
        1_000
    );

    // Destroying vm-1 removes only UID 200_001's filter; vm-2 remains shaped.
    manager.destroy_vm("vm-host-uid-1").await.unwrap();
    assert!(tc_backend.installed_for_host_uid(2, 200_001).is_none());
    assert_eq!(
        tc_backend
            .installed_for_host_uid(2, 200_002)
            .unwrap()
            .rate_mbps,
        1_000
    );

    manager.destroy_vm("vm-host-uid-2").await.unwrap();
    assert_eq!(tc_backend.installed_count(), 0);
}

#[cfg(target_os = "linux")]
#[test]
fn linux_kernel_netns_tap_ingress_police_shapes_guest_to_host_not_root() {
    use std::process::Command;

    const CHILD_ENV: &str = "CW_NET_EGRESS_TEST_IN_UNSHARED_NETNS";

    // Re-exec this single test inside an isolated unprivileged user+net
    // namespace via `unshare -rn` so the multi-threaded test runner never
    // mutates the host netns or calls `unshare(CLONE_NEWUSER)` while
    // multi-threaded.
    if std::env::var_os(CHILD_ENV).is_none() {
        let exe = std::env::current_exe().expect("resolve current test binary");
        let output = match Command::new("unshare")
            .args(["-rn", "--"])
            .arg(&exe)
            .args([
                "--exact",
                "net_egress::tests::linux_kernel_netns_tap_ingress_police_shapes_guest_to_host_not_root",
                "--nocapture",
            ])
            .env(CHILD_ENV, "1")
            .output()
        {
            Ok(out) => out,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return,
            Err(err) => panic!("spawn unshare -rn: {err}"),
        };
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            if stderr.contains("Operation not permitted")
                || stderr.contains("Permission denied")
                || stderr.contains("unshare failed")
            {
                // Skip cleanly in sandboxes that deny unprivileged userns.
                return;
            }
            panic!(
                "unshared netns test failed ({}):\nstdout:\n{}\nstderr:\n{}",
                output.status,
                String::from_utf8_lossy(&output.stdout),
                stderr
            );
        }
        return;
    }

    // Create a dummy interface standing in for a VM TAP device.
    let status = Command::new("ip")
        .args(["link", "add", "cwtap0", "type", "dummy"])
        .status()
        .expect("spawn ip link add");
    assert!(status.success(), "ip link add failed: {status}");

    let ifindex = super::linux::resolve_ifindex("cwtap0").expect("resolve_ifindex(cwtap0)");

    let shaping_2 = NetworkEgressLimits::default().tier_scaled(resources(2));
    super::linux::install_tap_egress_police(ifindex, shaping_2)
        .expect("install_tap_egress_police (2 vCPU)");

    // Verify `tc` sees our matchall+police filter on INGRESS (guest -> host)
    // with the exact 500Mbit rate and 2Mb burst.
    let ingress_out = Command::new("tc")
        .args(["filter", "show", "dev", "cwtap0", "ingress"])
        .output()
        .expect("tc filter show ingress");
    let ingress_txt = String::from_utf8_lossy(&ingress_out.stdout);
    assert!(
        ingress_txt.contains("matchall")
            && ingress_txt.contains("police")
            && ingress_txt.contains("500Mbit"),
        "expected matchall+police 500Mbit on TAP ingress, got:\n{ingress_txt}"
    );

    // Verify NO root tbf shaping qdisc was installed (host -> guest unshaped).
    let qdisc_out = Command::new("tc")
        .args(["qdisc", "show", "dev", "cwtap0"])
        .output()
        .expect("tc qdisc show");
    let qdisc_txt = String::from_utf8_lossy(&qdisc_out.stdout);
    assert!(
        qdisc_txt.contains("clsact"),
        "expected clsact qdisc, got:\n{qdisc_txt}"
    );
    assert!(
        !qdisc_txt.contains("tbf"),
        "unexpected root tbf qdisc on TAP (would shape host->guest):\n{qdisc_txt}"
    );

    // Verify no egress filter was installed on TAP (host -> guest unshaped).
    let egress_out = Command::new("tc")
        .args(["filter", "show", "dev", "cwtap0", "egress"])
        .output()
        .expect("tc filter show egress");
    let egress_txt = String::from_utf8_lossy(&egress_out.stdout);
    assert!(
        !egress_txt.contains("police"),
        "unexpected police filter on TAP egress (host->guest):\n{egress_txt}"
    );

    // Verify in-place resize update replaces rate to 2000Mbit cleanly.
    let shaping_8 = NetworkEgressLimits::default().tier_scaled(resources(8));
    super::linux::install_tap_egress_police(ifindex, shaping_8)
        .expect("install_tap_egress_police (8 vCPU resize)");
    let resized_out = Command::new("tc")
        .args(["filter", "show", "dev", "cwtap0", "ingress"])
        .output()
        .expect("tc filter show resized");
    let resized_txt = String::from_utf8_lossy(&resized_out.stdout);
    assert!(
        resized_txt.contains("2Gbit") || resized_txt.contains("2000Mbit"),
        "expected resized 2Gbit police on TAP ingress, got:\n{resized_txt}"
    );

    // Verify removal deletes our ingress filter cleanly while keeping clsact.
    super::linux::remove_tap_egress_police(ifindex).expect("remove_tap_egress_police");
    let after_del = Command::new("tc")
        .args(["filter", "show", "dev", "cwtap0", "ingress"])
        .output()
        .expect("tc filter show after del");
    let after_txt = String::from_utf8_lossy(&after_del.stdout);
    assert!(
        !after_txt.contains("police"),
        "expected police filter removed after detach, got:\n{after_txt}"
    );
}

#[test]
fn update_vm_cleans_up_filter_on_concurrent_detach_vm_and_detach_kernel_tap() {
    use std::sync::Mutex;

    struct RacingTcBackend {
        inner: InMemoryTcBackend,
        on_install: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    }

    impl super::TcQdiscBackend for RacingTcBackend {
        fn install_qdisc(
            &self,
            ifindex: u32,
            shaping: super::EffectiveEgressShaping,
        ) -> Result<(), crate::error::WorkerError> {
            self.inner.install_qdisc(ifindex, shaping)?;
            if let Some(hook) = self.on_install.lock().unwrap().take() {
                hook();
            }
            Ok(())
        }

        fn remove_qdisc(&self, ifindex: u32) -> Result<(), crate::error::WorkerError> {
            self.inner.remove_qdisc(ifindex)
        }

        fn install_host_egress_uid(
            &self,
            ifindex: u32,
            owner_uid: u32,
            shaping: super::EffectiveEgressShaping,
        ) -> Result<(), crate::error::WorkerError> {
            self.inner
                .install_host_egress_uid(ifindex, owner_uid, shaping)?;
            if let Some(hook) = self.on_install.lock().unwrap().take() {
                hook();
            }
            Ok(())
        }

        fn remove_host_egress_uid(
            &self,
            ifindex: u32,
            owner_uid: u32,
        ) -> Result<(), crate::error::WorkerError> {
            self.inner.remove_host_egress_uid(ifindex, owner_uid)
        }
    }

    // 1. Concurrent detach_vm during update_vm must clean up the freshly
    //    installed filter and return NotFound (zero leaked filters).
    let backend = Arc::new(RacingTcBackend {
        inner: InMemoryTcBackend::new(),
        on_install: Mutex::new(None),
    });
    let shaper = Arc::new(
        NetworkEgressShaper::new(
            NetworkEgressConfig::default(),
            Arc::clone(&backend) as Arc<dyn super::TcQdiscBackend>,
        )
        .unwrap(),
    );
    shaper.attach_vm("vm-race-detach", resources(2)).unwrap();
    shaper
        .attach_vm_host_egress_uid("vm-race-detach", 2, 200_101)
        .unwrap();
    assert_eq!(backend.inner.installed_count(), 1);

    let shaper_for_hook = Arc::clone(&shaper);
    *backend.on_install.lock().unwrap() = Some(Box::new(move || {
        shaper_for_hook.detach_vm("vm-race-detach");
    }));

    let err = shaper
        .update_vm("vm-race-detach", resources(8))
        .expect_err("update_vm must return NotFound when detached mid-flight");
    assert!(
        matches!(err, crate::error::WorkerError::NotFound(_)),
        "expected NotFound, got {err:?}"
    );
    assert_eq!(
        backend.inner.installed_count(),
        0,
        "stale filter installed during racing update_vm must be removed"
    );

    // 2. Concurrent detach_vm_kernel_tap (stop_vm) during update_vm must clean
    //    up the freshly installed filter while updating the retained policy.
    shaper.attach_vm("vm-race-stop", resources(2)).unwrap();
    shaper.attach_vm_kernel_tap("vm-race-stop", 77).unwrap();
    let shaper_for_stop = Arc::clone(&shaper);
    *backend.on_install.lock().unwrap() = Some(Box::new(move || {
        shaper_for_stop.detach_vm_kernel_tap("vm-race-stop");
    }));

    let updated = shaper.update_vm("vm-race-stop", resources(8)).unwrap();
    assert_eq!(updated.rate_mbps, 2_000);
    assert_eq!(
        backend.inner.installed_count(),
        0,
        "stale filter installed during racing stop_vm must be removed"
    );
    let state = shaper.attached_for("vm-race-stop").unwrap();
    assert!(!state.kernel_attached);
    assert_eq!(state.shaping.rate_mbps, 2_000);
}

#[cfg(target_os = "linux")]
#[test]
fn holder_tc_backend_delegates_egress_rpcs_across_holder_sock() {
    use codewire_metal_holder::peer_auth::PeerAuthPolicy;
    use codewire_metal_holder::server::linux::{HolderConfig, HolderServer};

    let tmp = tempfile::tempdir().unwrap();
    let sock_path = tmp.path().join("holder.sock");
    // SAFETY: `geteuid` takes no pointers and always returns the process EUID.
    let uid = unsafe { libc::geteuid() };
    let mut server = HolderServer::bind(HolderConfig {
        socket_path: sock_path.clone(),
        cgroup_root: None,
        peer_auth: PeerAuthPolicy::for_uid(uid),
    })
    .expect("bind HolderServer");
    let shutdown = server.shutdown_handle().expect("shutdown handle");
    let handle = std::thread::spawn(move || {
        let _ = server.run();
    });

    let bridge = Arc::new(
        crate::holder_client::HolderBridge::connect(sock_path).expect("connect HolderBridge"),
    );

    // 1. Validation over holder.sock rejects owner_uid == 0 fail-closed.
    let err = bridge
        .set_vm_egress_shaping(0, 62_500_000, 2 * 1024 * 1024, Some("eth0".to_owned()))
        .expect_err("holder must reject owner_uid == 0");
    assert!(err.to_string().contains("owner_uid must be > 0"), "{err}");

    // 2. ClearVmEgressShaping on a missing interface succeeds idempotently.
    let cleared = bridge
        .clear_vm_egress_shaping(200_777, Some("cw_nonexist0".to_owned()))
        .expect("ClearVmEgressShaping on absent iface must be idempotent");
    assert_eq!(cleared.owner_uid, 200_777);
    assert!(!cleared.removed);

    // 3. HolderTcBackend routes attach_vm_host_egress_uid_by_name across
    //    holder.sock and surfaces holder-side interface errors fail-closed.
    let shaper = NetworkEgressShaper::new_linux_with_holder(
        NetworkEgressConfig::default(),
        Arc::clone(&bridge),
    )
    .unwrap();
    shaper.attach_vm("vm-holder-rpc", resources(2)).unwrap();
    let attach_err = shaper
        .attach_vm_host_egress_uid_by_name("vm-holder-rpc", "cw_nonexist0", 200_777)
        .expect_err("missing iface in holder netns must fail closed");
    assert!(
        attach_err.to_string().contains("cw_nonexist0"),
        "expected holder error naming cw_nonexist0, got: {attach_err}"
    );

    shutdown.trigger().expect("trigger shutdown");
    handle.join().expect("join HolderServer thread");
}

#[test]
fn parse_netlink_ack_handles_ok_errno_and_truncated() {
    // Valid ACK (NLMSG_ERROR=2, err_code=0).
    let mut ack = [0u8; 20];
    ack[0..4].copy_from_slice(&20u32.to_ne_bytes());
    ack[4..6].copy_from_slice(&2u16.to_ne_bytes());
    assert!(parse_netlink_ack(&ack).is_ok());

    // Error reply (-EPERM).
    let mut eperm = ack;
    eperm[16..20].copy_from_slice(&(-libc::EPERM).to_ne_bytes());
    let err = parse_netlink_ack(&eperm).unwrap_err();
    assert_eq!(err.raw_os_error(), Some(libc::EPERM));

    // Truncated reply fails cleanly.
    assert!(parse_netlink_ack(&ack[..10]).is_err());
}

#[test]
fn default_latency_matches_constant() {
    assert_eq!(
        NetworkEgressLimits::default().latency_ms,
        DEFAULT_NET_EGRESS_LATENCY_MS
    );
}

#[tokio::test]
async fn manager_lifecycle_attaches_resizes_renders_metrics_and_detaches_egress_shaping() {
    use crate::cgroup::InMemoryCgroupManager;
    use crate::manager::{MetalVmManager, WorkerConfig};
    use crate::netns::InMemoryNetnsManager;
    use crate::types::{CreateVmRequest, LaunchMode, ResizeVmRequest};
    use crate::vmm::InProcessVmmBackend;

    let tmp = tempfile::tempdir().unwrap();
    let cfg = WorkerConfig {
        node_name: "metal-egress-test".into(),
        state_root: tmp.path().join("state"),
        snapshot_root: tmp.path().join("snapshots"),
        kernel_path: tmp.path().join("vmlinux"),
        total_vcpus: 32,
        total_memory_mib: 32_768,
        max_vms: 32,
        uid_base: 100_000,
    };
    let manager = MetalVmManager::new(
        cfg,
        Arc::new(InMemoryCgroupManager::default()),
        Arc::new(InMemoryNetnsManager::default()),
        Arc::new(InProcessVmmBackend::default()),
    )
    .unwrap();

    let create_req = CreateVmRequest {
        vm_id: "vm-egress-1".into(),
        environment_id: "env-1".into(),
        organization_id: "org-1".into(),
        claim_uid: "claim-1".into(),
        operation_generation: 1,
        resources: resources(2),
        dedicated_cpu: false,
        launch_mode: LaunchMode::ColdBoot,
        daemon_token: "daemon-tok-1".into(),
        egress_token: "egress-tok-1".into(),
        sandbox_api_token: None,
        image_digest: None,
        image_ref: None,
        tenant_vni: None,
        virtual_ip: None,
        migration_epoch: None,
        inline_binding: None,
        confidential: None,
        nested_kvm: false,
        volumes: Vec::new(),
        vmm_backend: Default::default(),
    };
    manager.create_vm(create_req).await.unwrap();

    let attached = manager
        .net_egress_shaper()
        .attached_for("vm-egress-1")
        .expect("VM should have egress shaping attached on create");
    assert_eq!(attached.shaping.rate_mbps, 500);

    let metrics_before = manager.render_metrics().unwrap();
    assert!(metrics_before.contains(&format!("{NET_EGRESS_SHAPED_VMS_METRIC} 1")));
    assert!(metrics_before.contains(&format!("{NET_EGRESS_ALLOCATED_MBPS_METRIC} 500")));

    // Resize from 2 vCPU -> 8 vCPU and verify egress shaping scales to 2,000 Mbps.
    manager
        .resize_vm(
            "vm-egress-1",
            ResizeVmRequest {
                vcpus: 8,
                memory_mib: 2048,
                expected_incarnation_uid: None,
            },
        )
        .await
        .unwrap();
    let resized = manager
        .net_egress_shaper()
        .attached_for("vm-egress-1")
        .unwrap();
    assert_eq!(resized.shaping.rate_mbps, 2_000);

    let metrics_resized = manager.render_metrics().unwrap();
    assert!(metrics_resized.contains(&format!("{NET_EGRESS_ALLOCATED_MBPS_METRIC} 2000")));

    // Destroy VM and verify egress shaping is cleanly detached.
    manager.destroy_vm("vm-egress-1").await.unwrap();
    assert!(
        manager
            .net_egress_shaper()
            .attached_for("vm-egress-1")
            .is_none()
    );
    let metrics_after = manager.render_metrics().unwrap();
    assert!(metrics_after.contains(&format!("{NET_EGRESS_SHAPED_VMS_METRIC} 0")));
    assert!(metrics_after.contains(&format!("{NET_EGRESS_ALLOCATED_MBPS_METRIC} 0")));
}

#[test]
fn incremental_counters_stay_exact_across_overwrite_reattach_and_1000_vms() {
    let backend = Arc::new(InMemoryTcBackend::new());
    let shaper = NetworkEgressShaper::new(
        NetworkEgressConfig::default(),
        Arc::clone(&backend) as Arc<dyn super::TcQdiscBackend>,
    )
    .unwrap();

    // Attach + kernel attach + idempotent kernel re-attach must not double-count.
    shaper.attach_vm("vm-dup", resources(2)).unwrap();
    shaper.attach_vm_kernel_tap("vm-dup", 50).unwrap();
    shaper.attach_vm_kernel_tap("vm-dup", 50).unwrap();
    let prom = shaper.metrics().render_prometheus().unwrap();
    assert!(prom.contains(&format!("{NET_EGRESS_SHAPED_VMS_METRIC} 1")));
    assert!(prom.contains(&format!("{NET_EGRESS_KERNEL_QDISCS_METRIC} 1")));
    assert!(prom.contains(&format!("{NET_EGRESS_ALLOCATED_MBPS_METRIC} 500")));

    // Overwriting an existing vm_id resets kernel_attached and replaces rate.
    shaper.attach_vm("vm-dup", resources(4)).unwrap();
    let prom = shaper.metrics().render_prometheus().unwrap();
    assert!(prom.contains(&format!("{NET_EGRESS_SHAPED_VMS_METRIC} 1")));
    assert!(prom.contains(&format!("{NET_EGRESS_KERNEL_QDISCS_METRIC} 0")));
    assert!(prom.contains(&format!("{NET_EGRESS_ALLOCATED_MBPS_METRIC} 1000")));
    shaper.detach_vm("vm-dup");

    // 1,000-VM burst attach + detach returns all incremental gauges cleanly to 0.
    for idx in 0..1_000u32 {
        let id = format!("vm-bulk-{idx}");
        shaper.attach_vm(&id, resources(2)).unwrap();
        if idx % 2 == 0 {
            shaper.attach_vm_kernel_tap(&id, idx + 1).unwrap();
        }
    }
    let prom_full = shaper.metrics().render_prometheus().unwrap();
    assert!(prom_full.contains(&format!("{NET_EGRESS_SHAPED_VMS_METRIC} 1000")));
    assert!(prom_full.contains(&format!("{NET_EGRESS_KERNEL_QDISCS_METRIC} 500")));
    assert!(prom_full.contains(&format!("{NET_EGRESS_ALLOCATED_MBPS_METRIC} 500000")));

    for idx in 0..1_000u32 {
        shaper.detach_vm(&format!("vm-bulk-{idx}"));
    }
    let prom_empty = shaper.metrics().render_prometheus().unwrap();
    assert!(prom_empty.contains(&format!("{NET_EGRESS_SHAPED_VMS_METRIC} 0")));
    assert!(prom_empty.contains(&format!("{NET_EGRESS_KERNEL_QDISCS_METRIC} 0")));
    assert!(prom_empty.contains(&format!("{NET_EGRESS_ALLOCATED_MBPS_METRIC} 0")));
    assert_eq!(backend.installed_count(), 0);
}

#[tokio::test]
async fn live_vm_launch_path_invokes_kernel_tap_attach_resize_stop_restart_and_destroy() {
    use crate::cgroup::InMemoryCgroupManager;
    use crate::manager::{MetalVmManager, WorkerConfig};
    use crate::netns::InMemoryNetnsManager;
    use crate::types::{CreateVmRequest, LaunchMode, ResizeVmRequest};
    use crate::vmm::{InProcessVmmBackend, VmTapInterface};

    let tmp = tempfile::tempdir().unwrap();
    let cfg = WorkerConfig {
        node_name: "metal-egress-live-tap".into(),
        state_root: tmp.path().join("state"),
        snapshot_root: tmp.path().join("snapshots"),
        kernel_path: tmp.path().join("vmlinux"),
        total_vcpus: 32,
        total_memory_mib: 32_768,
        max_vms: 32,
        uid_base: 100_000,
    };
    let tc_backend = Arc::new(InMemoryTcBackend::new());
    let shaper = Arc::new(
        NetworkEgressShaper::new(
            NetworkEgressConfig::default(),
            Arc::clone(&tc_backend) as Arc<dyn super::TcQdiscBackend>,
        )
        .unwrap(),
    );
    let vmm = Arc::new(InProcessVmmBackend::new());
    vmm.set_tap_interface("vm-live-tap", VmTapInterface::IfIndex(77));

    let manager = MetalVmManager::new(
        cfg,
        Arc::new(InMemoryCgroupManager::default()),
        Arc::new(InMemoryNetnsManager::default()),
        vmm,
    )
    .unwrap()
    .with_net_egress_shaper(shaper);

    let create_req = CreateVmRequest {
        vm_id: "vm-live-tap".into(),
        environment_id: "env-live-tap".into(),
        organization_id: "org-live-tap".into(),
        claim_uid: "claim-live-tap".into(),
        operation_generation: 1,
        resources: resources(2),
        dedicated_cpu: false,
        launch_mode: LaunchMode::ColdBoot,
        daemon_token: "daemon-tok-live".into(),
        egress_token: "egress-tok-live".into(),
        sandbox_api_token: None,
        image_digest: None,
        image_ref: None,
        tenant_vni: None,
        virtual_ip: None,
        migration_epoch: None,
        inline_binding: None,
        confidential: None,
        nested_kvm: false,
        volumes: Vec::new(),
        vmm_backend: Default::default(),
    };
    manager.create_vm(create_req).await.unwrap();

    // Live launch path must have invoked attach_vm_kernel_tap on ifindex 77.
    let attached = manager
        .net_egress_shaper()
        .attached_for("vm-live-tap")
        .expect("egress policy attached");
    assert!(attached.kernel_attached);
    assert_eq!(attached.ifindex, Some(77));
    assert_eq!(tc_backend.installed_for(77).unwrap().rate_mbps, 500);
    assert!(
        manager
            .render_metrics()
            .unwrap()
            .contains(&format!("{NET_EGRESS_KERNEL_QDISCS_METRIC} 1"))
    );

    // Live resize updates the installed kernel qdisc in-place.
    manager
        .resize_vm(
            "vm-live-tap",
            ResizeVmRequest {
                vcpus: 8,
                memory_mib: 2048,
                expected_incarnation_uid: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(tc_backend.installed_for(77).unwrap().rate_mbps, 2_000);

    // Stop tears down the kernel qdisc while keeping the VM policy; start re-attaches it.
    manager.stop_vm("vm-live-tap").await.unwrap();
    assert!(tc_backend.installed_for(77).is_none());
    assert!(
        !manager
            .net_egress_shaper()
            .attached_for("vm-live-tap")
            .unwrap()
            .kernel_attached
    );

    manager.start_vm("vm-live-tap").await.unwrap();
    assert_eq!(tc_backend.installed_for(77).unwrap().rate_mbps, 2_000);
    assert!(
        manager
            .net_egress_shaper()
            .attached_for("vm-live-tap")
            .unwrap()
            .kernel_attached
    );

    // Destroy tears down both kernel qdisc and policy entry.
    manager.destroy_vm("vm-live-tap").await.unwrap();
    assert_eq!(tc_backend.installed_count(), 0);
    assert!(
        manager
            .net_egress_shaper()
            .attached_for("vm-live-tap")
            .is_none()
    );
}

#[tokio::test]
async fn live_vm_launch_path_gates_tc_shaping_when_disabled_and_rolls_back_on_fail_closed() {
    use crate::cgroup::InMemoryCgroupManager;
    use crate::manager::{MetalVmManager, WorkerConfig};
    use crate::netns::InMemoryNetnsManager;
    use crate::types::{CreateVmRequest, LaunchMode};
    use crate::vmm::{InProcessVmmBackend, VmTapInterface};

    // 1. Disabled TC shaping skips kernel TAP attachment cleanly.
    let tmp_disabled = tempfile::tempdir().unwrap();
    let tc_disabled = Arc::new(InMemoryTcBackend::new());
    let shaper_disabled = Arc::new(
        NetworkEgressShaper::new(
            NetworkEgressConfig {
                limits: NetworkEgressLimits::default(),
                fail_closed: true,
                enabled: false,
            },
            Arc::clone(&tc_disabled) as Arc<dyn super::TcQdiscBackend>,
        )
        .unwrap(),
    );
    let vmm_disabled = Arc::new(InProcessVmmBackend::new());
    vmm_disabled.set_tap_interface("vm-disabled-tap", VmTapInterface::IfIndex(88));
    let mgr_disabled = MetalVmManager::new(
        WorkerConfig {
            node_name: "metal-egress-disabled".into(),
            state_root: tmp_disabled.path().join("state"),
            snapshot_root: tmp_disabled.path().join("snapshots"),
            kernel_path: tmp_disabled.path().join("vmlinux"),
            total_vcpus: 16,
            total_memory_mib: 16_384,
            max_vms: 16,
            uid_base: 100_000,
        },
        Arc::new(InMemoryCgroupManager::default()),
        Arc::new(InMemoryNetnsManager::default()),
        vmm_disabled,
    )
    .unwrap()
    .with_net_egress_shaper(shaper_disabled);

    let make_req = |vm_id: &str| CreateVmRequest {
        vm_id: vm_id.into(),
        environment_id: format!("env-{vm_id}"),
        organization_id: "org-egress-gate".into(),
        claim_uid: format!("claim-{vm_id}"),
        operation_generation: 1,
        resources: resources(2),
        dedicated_cpu: false,
        launch_mode: LaunchMode::ColdBoot,
        daemon_token: "d-tok".into(),
        egress_token: "e-tok".into(),
        sandbox_api_token: None,
        image_digest: None,
        image_ref: None,
        tenant_vni: None,
        virtual_ip: None,
        migration_epoch: None,
        inline_binding: None,
        confidential: None,
        nested_kvm: false,
        volumes: Vec::new(),
        vmm_backend: Default::default(),
    };

    mgr_disabled
        .create_vm(make_req("vm-disabled-tap"))
        .await
        .unwrap();
    assert_eq!(tc_disabled.installed_count(), 0);
    assert!(
        !mgr_disabled
            .net_egress_shaper()
            .attached_for("vm-disabled-tap")
            .unwrap()
            .kernel_attached
    );

    // 2. Fail-closed kernel TC error aborts launch and tears down reserved resources.
    let tmp_fc = tempfile::tempdir().unwrap();
    let tc_fc = Arc::new(InMemoryTcBackend::new());
    tc_fc.set_fail_install(Some("CAP_NET_ADMIN missing".into()));
    let shaper_fc = Arc::new(
        NetworkEgressShaper::new(
            NetworkEgressConfig {
                limits: NetworkEgressLimits::default(),
                fail_closed: true,
                enabled: true,
            },
            Arc::clone(&tc_fc) as Arc<dyn super::TcQdiscBackend>,
        )
        .unwrap(),
    );
    let vmm_fc = Arc::new(InProcessVmmBackend::new());
    vmm_fc.set_tap_interface("vm-fc-tap", VmTapInterface::IfIndex(99));
    let mgr_fc = MetalVmManager::new(
        WorkerConfig {
            node_name: "metal-egress-fc".into(),
            state_root: tmp_fc.path().join("state"),
            snapshot_root: tmp_fc.path().join("snapshots"),
            kernel_path: tmp_fc.path().join("vmlinux"),
            total_vcpus: 16,
            total_memory_mib: 16_384,
            max_vms: 16,
            uid_base: 100_000,
        },
        Arc::new(InMemoryCgroupManager::default()),
        Arc::new(InMemoryNetnsManager::default()),
        vmm_fc,
    )
    .unwrap()
    .with_net_egress_shaper(shaper_fc);

    let err = mgr_fc.create_vm(make_req("vm-fc-tap")).await.unwrap_err();
    assert!(err.to_string().contains("CAP_NET_ADMIN"));
    assert!(mgr_fc.get_vm("vm-fc-tap").is_err());
    assert!(
        mgr_fc
            .net_egress_shaper()
            .attached_for("vm-fc-tap")
            .is_none()
    );
    assert_eq!(mgr_fc.capacity().active_vms, 0);
}

#[tokio::test]
async fn destroy_vm_and_destroy_vm_async_tear_down_vmm_before_clearing_tc_egress() {
    use std::path::Path;
    use std::sync::Mutex;

    use super::{EffectiveEgressShaping, TcQdiscBackend};
    use crate::cgroup::InMemoryCgroupManager;
    use crate::ch_api::MigrationTransportUrl;
    use crate::manager::{MetalVmManager, WorkerConfig};
    use crate::netns::InMemoryNetnsManager;
    use crate::types::{CreateVmRequest, LaunchMode};
    use crate::vmm::{
        InProcessVmmBackend, MigrationTransferStats, VmTapInterface, VmmBackend, VmmHandle,
        VmmLaunchSpec,
    };

    struct OrderRecordingTcBackend {
        inner: InMemoryTcBackend,
        events: Arc<Mutex<Vec<String>>>,
    }

    impl TcQdiscBackend for OrderRecordingTcBackend {
        fn install_qdisc(
            &self,
            ifindex: u32,
            shaping: EffectiveEgressShaping,
        ) -> Result<(), crate::error::WorkerError> {
            self.inner.install_qdisc(ifindex, shaping)
        }

        fn remove_qdisc(&self, ifindex: u32) -> Result<(), crate::error::WorkerError> {
            self.events
                .lock()
                .unwrap()
                .push(format!("tc.remove_qdisc:{ifindex}"));
            self.inner.remove_qdisc(ifindex)
        }

        fn install_host_egress_uid(
            &self,
            ifindex: u32,
            owner_uid: u32,
            shaping: EffectiveEgressShaping,
        ) -> Result<(), crate::error::WorkerError> {
            self.inner
                .install_host_egress_uid(ifindex, owner_uid, shaping)
        }

        fn remove_host_egress_uid(
            &self,
            ifindex: u32,
            owner_uid: u32,
        ) -> Result<(), crate::error::WorkerError> {
            self.events
                .lock()
                .unwrap()
                .push(format!("tc.remove_host_uid:{ifindex}:{owner_uid}"));
            self.inner.remove_host_egress_uid(ifindex, owner_uid)
        }
    }

    struct OrderRecordingVmm {
        inner: InProcessVmmBackend,
        tc: Arc<OrderRecordingTcBackend>,
        events: Arc<Mutex<Vec<String>>>,
    }

    #[async_trait::async_trait]
    impl VmmBackend for OrderRecordingVmm {
        async fn launch(
            &self,
            spec: &VmmLaunchSpec,
        ) -> Result<VmmHandle, crate::error::WorkerError> {
            self.inner.launch(spec).await
        }

        async fn stop(
            &self,
            vm_id: &str,
            handle: &VmmHandle,
        ) -> Result<(), crate::error::WorkerError> {
            self.inner.stop(vm_id, handle).await
        }

        async fn pause(
            &self,
            vm_id: &str,
            handle: &VmmHandle,
        ) -> Result<(), crate::error::WorkerError> {
            self.inner.pause(vm_id, handle).await
        }

        async fn resume(
            &self,
            vm_id: &str,
            handle: &VmmHandle,
        ) -> Result<(), crate::error::WorkerError> {
            self.inner.resume(vm_id, handle).await
        }

        async fn destroy(
            &self,
            vm_id: &str,
            handle: &VmmHandle,
        ) -> Result<(), crate::error::WorkerError> {
            // While VMM teardown is in flight, TC egress policing must still be installed.
            assert!(
                self.tc.inner.installed_count() >= 1,
                "TC egress filter was detached BEFORE vmm.destroy for {vm_id}"
            );
            self.events
                .lock()
                .unwrap()
                .push(format!("vmm.destroy:{vm_id}"));
            self.inner.destroy(vm_id, handle).await
        }

        async fn snapshot(
            &self,
            vm_id: &str,
            handle: &VmmHandle,
            destination_dir: &Path,
        ) -> Result<(), crate::error::WorkerError> {
            self.inner.snapshot(vm_id, handle, destination_dir).await
        }

        async fn receive_migration(
            &self,
            vm_id: &str,
            handle: &VmmHandle,
            receiver_url: &MigrationTransportUrl,
        ) -> Result<(), crate::error::WorkerError> {
            self.inner
                .receive_migration(vm_id, handle, receiver_url)
                .await
        }

        async fn send_migration(
            &self,
            vm_id: &str,
            handle: &VmmHandle,
            destination_url: &MigrationTransportUrl,
        ) -> Result<MigrationTransferStats, crate::error::WorkerError> {
            self.inner
                .send_migration(vm_id, handle, destination_url)
                .await
        }

        fn verify_pagemap(&self) -> Result<bool, crate::error::WorkerError> {
            self.inner.verify_pagemap()
        }

        fn tap_interface(&self, vm_id: &str) -> Option<VmTapInterface> {
            self.inner.tap_interface(vm_id)
        }

        fn requires_existing_artifact_paths(&self) -> bool {
            self.inner.requires_existing_artifact_paths()
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let events = Arc::new(Mutex::new(Vec::<String>::new()));
    let tc = Arc::new(OrderRecordingTcBackend {
        inner: InMemoryTcBackend::new(),
        events: Arc::clone(&events),
    });
    let shaper = Arc::new(
        NetworkEgressShaper::new(
            NetworkEgressConfig::default(),
            Arc::clone(&tc) as Arc<dyn TcQdiscBackend>,
        )
        .unwrap(),
    );
    let inner_vmm = InProcessVmmBackend::new();
    inner_vmm.set_tap_interface("vm-order-sync", VmTapInterface::IfIndex(41));
    inner_vmm.set_tap_interface("vm-order-async", VmTapInterface::IfIndex(42));
    let vmm = Arc::new(OrderRecordingVmm {
        inner: inner_vmm,
        tc: Arc::clone(&tc),
        events: Arc::clone(&events),
    });

    let manager = Arc::new(
        MetalVmManager::new(
            WorkerConfig {
                node_name: "metal-egress-destroy-order".into(),
                state_root: tmp.path().join("state"),
                snapshot_root: tmp.path().join("snapshots"),
                kernel_path: tmp.path().join("vmlinux"),
                total_vcpus: 16,
                total_memory_mib: 16_384,
                max_vms: 16,
                uid_base: 100_000,
            },
            Arc::new(InMemoryCgroupManager::default()),
            Arc::new(InMemoryNetnsManager::default()),
            vmm,
        )
        .unwrap()
        .with_net_egress_shaper(shaper),
    );

    let make_req = |vm_id: &str| CreateVmRequest {
        vm_id: vm_id.into(),
        environment_id: format!("env-{vm_id}"),
        organization_id: "org-order".into(),
        claim_uid: format!("claim-{vm_id}"),
        operation_generation: 1,
        resources: resources(2),
        dedicated_cpu: false,
        launch_mode: LaunchMode::ColdBoot,
        daemon_token: "d-tok".into(),
        egress_token: "e-tok".into(),
        sandbox_api_token: None,
        image_digest: None,
        image_ref: None,
        tenant_vni: None,
        virtual_ip: None,
        migration_epoch: None,
        inline_binding: None,
        confidential: None,
        nested_kvm: false,
        volumes: Vec::new(),
        vmm_backend: Default::default(),
    };

    // 1. Synchronous destroy_vm must tear down VMM before removing TC egress.
    manager.create_vm(make_req("vm-order-sync")).await.unwrap();
    assert_eq!(tc.inner.installed_count(), 1);
    manager.destroy_vm("vm-order-sync").await.unwrap();
    assert_eq!(tc.inner.installed_count(), 0);
    assert!(
        manager
            .net_egress_shaper()
            .attached_for("vm-order-sync")
            .is_none()
    );
    assert_eq!(
        *events.lock().unwrap(),
        vec!["vmm.destroy:vm-order-sync", "tc.remove_qdisc:41"]
    );

    // 2. Async destroy_vm_async must also tear down VMM before removing TC egress.
    events.lock().unwrap().clear();
    manager.create_vm(make_req("vm-order-async")).await.unwrap();
    assert_eq!(tc.inner.installed_count(), 1);
    assert!(manager.destroy_vm_async("vm-order-async").await.unwrap());
    manager.drain_teardown_queue().await;
    assert_eq!(tc.inner.installed_count(), 0);
    assert!(
        manager
            .net_egress_shaper()
            .attached_for("vm-order-async")
            .is_none()
    );
    assert_eq!(
        *events.lock().unwrap(),
        vec!["vmm.destroy:vm-order-async", "tc.remove_qdisc:42"]
    );
}

#[cfg(target_os = "linux")]
mod mock_holder_egress_tests {
    use std::collections::HashMap;
    use std::net::Ipv4Addr;
    use std::os::fd::AsFd as _;
    use std::os::unix::net::UnixListener as StdUnixListener;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use codewire_metal_holder::protocol::{
        AdoptInventoryResponse, AdoptedVmEntry, ClearVmEgressShapingResponse, ErrorCode,
        HealthResponse, HolderRequest, HolderResponse, MIN_SUPPORTED_PROTOCOL_VERSION,
        MemoryTelemetryResponse, PROTOCOL_VERSION, ReattachFdsResponse, SetVmEgressShapingResponse,
        TeardownVmResponse, VmRole, advertised_capabilities_for_hotswap,
    };
    use codewire_metal_holder::wire::linux::{recv_frame_with_fds, send_frame_with_fds};
    use time::OffsetDateTime;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::UnixListener as TokioUnixListener;

    use super::*;
    use crate::cgroup::{DEFAULT_CPU_PERIOD_US, InMemoryCgroupManager};
    use crate::ch_api::MigrationTransportUrl;
    use crate::control_manifest::{
        CONTROL_MANIFEST_SCHEMA_VERSION, ControlManifestStore, VmControlManifest,
    };
    use crate::credentials::ScopedVmCredentials;
    use crate::holder_client::HolderBridge;
    use crate::manager::{MetalVmManager, WorkerConfig};
    use crate::netns::InMemoryNetnsManager;
    use crate::types::{LaunchMode, VmPhase};
    use crate::vmm::{
        AdoptedVmmRegistration, InProcessVmmBackend, MigrationTransferStats, VmTapInterface,
        VmmBackend, VmmHandle, VmmLaunchSpec,
    };

    #[derive(Clone, Debug, PartialEq, Eq)]
    enum RecordedHolderRpc {
        SetEgress {
            owner_uid: u32,
            rate_bytes_per_sec: u64,
            ifname: Option<String>,
        },
        ClearEgress {
            owner_uid: u32,
            ifname: Option<String>,
        },
        TeardownVm(String),
    }

    struct MockHolderState {
        inventory: Vec<AdoptedVmEntry>,
        advertise_vm_egress_shaping: bool,
        fail_set_egress_unsupported: bool,
        fail_set_egress_for_ifname: Option<String>,
        fail_all_set_egress: bool,
        events: Vec<RecordedHolderRpc>,
    }

    struct MockHolderServer {
        state: Arc<Mutex<MockHolderState>>,
        shutdown: Arc<AtomicBool>,
        sock_path: PathBuf,
        handle: Option<std::thread::JoinHandle<()>>,
    }

    impl MockHolderServer {
        fn start(sock_path: PathBuf, state: Arc<Mutex<MockHolderState>>) -> Self {
            let listener = StdUnixListener::bind(&sock_path).expect("bind mock holder.sock");
            listener
                .set_nonblocking(true)
                .expect("set mock holder nonblocking");
            let shutdown = Arc::new(AtomicBool::new(false));
            let shutdown_bg = Arc::clone(&shutdown);
            let state_bg = Arc::clone(&state);
            let handle = std::thread::spawn(move || {
                while !shutdown_bg.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let state_conn = Arc::clone(&state_bg);
                            let shutdown_conn = Arc::clone(&shutdown_bg);
                            std::thread::spawn(move || {
                                let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
                                while !shutdown_conn.load(Ordering::Acquire) {
                                    match recv_frame_with_fds(stream.as_fd()) {
                                        Ok(Some((payload, _fds))) => {
                                            let req: HolderRequest =
                                                serde_json::from_slice(&payload)
                                                    .expect("decode HolderRequest");
                                            let resp = handle_mock_holder_req(&state_conn, req);
                                            let encoded = serde_json::to_vec(&resp)
                                                .expect("encode HolderResponse");
                                            if send_frame_with_fds(stream.as_fd(), &encoded, &[])
                                                .is_err()
                                            {
                                                break;
                                            }
                                        }
                                        Ok(None) => break,
                                        Err(codewire_metal_holder::error::HolderError::Io(
                                            ref e,
                                        )) if matches!(
                                            e.kind(),
                                            std::io::ErrorKind::WouldBlock
                                                | std::io::ErrorKind::TimedOut
                                        ) =>
                                        {
                                            continue;
                                        }
                                        Err(_) => break,
                                    }
                                }
                            });
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            });
            Self {
                state,
                shutdown,
                sock_path,
                handle: Some(handle),
            }
        }

        fn events(&self) -> Vec<RecordedHolderRpc> {
            self.state.lock().unwrap().events.clone()
        }
    }

    impl Drop for MockHolderServer {
        fn drop(&mut self) {
            self.shutdown.store(true, Ordering::Release);
            let _ = std::os::unix::net::UnixStream::connect(&self.sock_path);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    fn handle_mock_holder_req(
        state: &Arc<Mutex<MockHolderState>>,
        req: HolderRequest,
    ) -> HolderResponse {
        let mut guard = state.lock().unwrap();
        match req {
            HolderRequest::Ping => {
                let mut capabilities = advertised_capabilities_for_hotswap(false);
                if !guard.advertise_vm_egress_shaping {
                    capabilities.retain(|cap| {
                        cap != codewire_metal_holder::protocol::HolderCapability::VmEgressShaping
                            .as_str()
                    });
                }
                HolderResponse::Pong(HealthResponse {
                    protocol_version: PROTOCOL_VERSION,
                    min_protocol_version: Some(MIN_SUPPORTED_PROTOCOL_VERSION),
                    max_protocol_version: Some(PROTOCOL_VERSION),
                    binary_sha256: None,
                    capabilities,
                    holder_pid: std::process::id(),
                    uptime_secs: 1,
                    live_vms: guard.inventory.len(),
                    ready: true,
                })
            }
            HolderRequest::GetMemoryTelemetry => {
                HolderResponse::MemoryTelemetry(MemoryTelemetryResponse {
                    memory_current_bytes: Some(256 * 1024 * 1024),
                    memory_max_bytes: Some(16 * 1024 * 1024 * 1024),
                    memory_psi_some_avg10_bps: Some(0),
                    memory_psi_full_avg10_bps: Some(0),
                    vms: Vec::new(),
                })
            }
            HolderRequest::AdoptInventory => {
                HolderResponse::AdoptInventory(AdoptInventoryResponse {
                    vms: guard.inventory.clone(),
                })
            }
            HolderRequest::ReattachFds(r) => HolderResponse::ReattachFds(ReattachFdsResponse {
                vm_id: r.vm_id.clone(),
                holder_vm_token: format!("tok-{}", r.vm_id),
                fds: Vec::new(),
            }),
            HolderRequest::TeardownVm(r) => {
                guard
                    .events
                    .push(RecordedHolderRpc::TeardownVm(r.vm_id.clone()));
                HolderResponse::TeardownVm(TeardownVmResponse {
                    vm_id: r.vm_id,
                    exited_cleanly: true,
                    cgroup_killed: true,
                })
            }
            HolderRequest::SetVmEgressShaping(r) => {
                guard.events.push(RecordedHolderRpc::SetEgress {
                    owner_uid: r.owner_uid,
                    rate_bytes_per_sec: r.rate_bytes_per_sec,
                    ifname: r.ifname.clone(),
                });
                if guard.fail_set_egress_unsupported {
                    return HolderResponse::Error {
                        code: ErrorCode::UnsupportedOperation,
                        message: "SetVmEgressShaping not supported by older holder".to_owned(),
                    };
                }
                if guard.fail_all_set_egress
                    || guard
                        .fail_set_egress_for_ifname
                        .as_deref()
                        .is_some_and(|bad| r.ifname.as_deref() == Some(bad))
                {
                    return HolderResponse::Error {
                        code: ErrorCode::InvalidRequest,
                        message: format!("injected egress error for {:?}", r.ifname),
                    };
                }
                let (resolved_name, ifindex) = match r.ifname.as_deref() {
                    Some("eth1") => ("eth1".to_owned(), 9),
                    Some(other) => (other.to_owned(), 11),
                    None => ("eth0".to_owned(), 7),
                };
                HolderResponse::SetVmEgressShaping(SetVmEgressShapingResponse {
                    ifname: resolved_name,
                    ifindex,
                    owner_uid: r.owner_uid,
                })
            }
            HolderRequest::ClearVmEgressShaping(r) => {
                guard.events.push(RecordedHolderRpc::ClearEgress {
                    owner_uid: r.owner_uid,
                    ifname: r.ifname,
                });
                HolderResponse::ClearVmEgressShaping(ClearVmEgressShapingResponse {
                    owner_uid: r.owner_uid,
                    removed: true,
                })
            }
            other => HolderResponse::Error {
                code: ErrorCode::InvalidRequest,
                message: format!("unexpected mock holder request: {other:?}"),
            },
        }
    }

    /// Minimal VmmBackend mirroring `HostedGuestVmmBackend::tap_interface`:
    /// returns `None` until `register_adopted_vm` records the VM's `owner_uid`,
    /// then returns `Some(VmTapInterface::HostEgressUid { ifname: "", owner_uid })`.
    struct AdoptOrderVmm {
        inner: InProcessVmmBackend,
        adopted: Mutex<HashMap<String, u32>>,
    }

    impl AdoptOrderVmm {
        fn new() -> Self {
            Self {
                inner: InProcessVmmBackend::new(),
                adopted: Mutex::new(HashMap::new()),
            }
        }
    }

    #[async_trait::async_trait]
    impl VmmBackend for AdoptOrderVmm {
        async fn launch(
            &self,
            spec: &VmmLaunchSpec,
        ) -> Result<VmmHandle, crate::error::WorkerError> {
            self.inner.launch(spec).await
        }

        async fn stop(
            &self,
            vm_id: &str,
            handle: &VmmHandle,
        ) -> Result<(), crate::error::WorkerError> {
            self.inner.stop(vm_id, handle).await
        }

        async fn pause(
            &self,
            vm_id: &str,
            handle: &VmmHandle,
        ) -> Result<(), crate::error::WorkerError> {
            self.inner.pause(vm_id, handle).await
        }

        async fn resume(
            &self,
            vm_id: &str,
            handle: &VmmHandle,
        ) -> Result<(), crate::error::WorkerError> {
            self.inner.resume(vm_id, handle).await
        }

        async fn destroy(
            &self,
            vm_id: &str,
            handle: &VmmHandle,
        ) -> Result<(), crate::error::WorkerError> {
            self.adopted.lock().unwrap().remove(vm_id);
            self.inner.destroy(vm_id, handle).await
        }

        async fn snapshot(
            &self,
            vm_id: &str,
            handle: &VmmHandle,
            destination_dir: &std::path::Path,
        ) -> Result<(), crate::error::WorkerError> {
            self.inner.snapshot(vm_id, handle, destination_dir).await
        }

        async fn receive_migration(
            &self,
            vm_id: &str,
            handle: &VmmHandle,
            receiver_url: &MigrationTransportUrl,
        ) -> Result<(), crate::error::WorkerError> {
            self.inner
                .receive_migration(vm_id, handle, receiver_url)
                .await
        }

        async fn send_migration(
            &self,
            vm_id: &str,
            handle: &VmmHandle,
            destination_url: &MigrationTransportUrl,
        ) -> Result<MigrationTransferStats, crate::error::WorkerError> {
            self.inner
                .send_migration(vm_id, handle, destination_url)
                .await
        }

        fn verify_pagemap(&self) -> Result<bool, crate::error::WorkerError> {
            self.inner.verify_pagemap()
        }

        fn requires_existing_artifact_paths(&self) -> bool {
            self.inner.requires_existing_artifact_paths()
        }

        fn tap_interface(&self, vm_id: &str) -> Option<VmTapInterface> {
            let owner_uid = self.adopted.lock().unwrap().get(vm_id).copied()?;
            Some(VmTapInterface::HostEgressUid {
                ifname: String::new(),
                owner_uid,
            })
        }

        fn register_adopted_vm(&self, vm_id: &str, adopted: AdoptedVmmRegistration) {
            self.adopted
                .lock()
                .unwrap()
                .insert(vm_id.to_owned(), adopted.owner_uid);
        }

        fn unregister_adopted_vm(&self, vm_id: &str) {
            self.adopted.lock().unwrap().remove(vm_id);
        }
    }

    async fn spawn_mock_ch_vm_info_server(ch_sock: PathBuf) -> tokio::task::JoinHandle<()> {
        let listener = TokioUnixListener::bind(&ch_sock).expect("bind mock ch.sock");
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept ch vm.info");
            let mut req_buf = [0u8; 1024];
            let _ = stream.read(&mut req_buf).await;
            let body = r#"{"state":"Running"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream
                .write_all(resp.as_bytes())
                .await
                .expect("write ch vm.info response");
        })
    }

    fn build_manifest(
        state_root: &std::path::Path,
        vm_id: &str,
        uid_slot: u32,
        uid: u32,
        ch_api_socket: PathBuf,
    ) -> VmControlManifest {
        let vm_state_dir = state_root.join("vms").join(vm_id);
        std::fs::create_dir_all(&vm_state_dir).expect("create vm_state_dir");
        let euid = crate::fs_guard::current_euid();
        let res = resources(2);
        VmControlManifest {
            schema_version: CONTROL_MANIFEST_SCHEMA_VERSION,
            vm_id: vm_id.to_owned(),
            environment_id: format!("env-{vm_id}"),
            organization_id: "org-test".to_owned(),
            claim_uid: format!("claim-{vm_id}"),
            pod_uid: format!("pod-{vm_id}"),
            incarnation_uid: None,
            phase: VmPhase::Running,
            launch_mode: LaunchMode::ColdBoot,
            confidential: false,
            dedicated_cpu: false,
            nested_kvm: false,
            vmm_backend: Default::default(),
            migration_epoch: 1,
            created_at: OffsetDateTime::now_utc(),
            holder_vm_id: None,
            holder_vm_token: Some(format!("tok-{vm_id}")),
            supervisor_pid: Some(4000 + uid_slot),
            supervisor_start_ticks: Some(12345),
            launcher_pid: None,
            launcher_start_ticks: None,
            ch_pid: None,
            ch_start_ticks: None,
            uid_slot,
            uid,
            gid: uid,
            vmm_uid: Some(uid),
            vmm_gid: Some(uid),
            cgroup_path: state_root.join("cgroups").join(format!("vm-{vm_id}")),
            netns_path: None,
            ch_api_socket: Some(ch_api_socket),
            vsock_socket: Some(vm_state_dir.join("vsock.sock")),
            disk_path: None,
            dm_thin_lv: None,
            attached_volumes: Vec::new(),
            runtime_artifact_sha256: None,
            runtime_dir_name: Some(format!("w-{vm_id}")),
            resources: res,
            baseline_cpu_quota_us: u64::from(res.vcpus) * DEFAULT_CPU_PERIOD_US,
            throttled_cpu_percent: None,
            quarantined: false,
            balloon_target_mib: 0,
            direct_udp_port: None,
            tenant_vni: 100,
            virtual_ip: Ipv4Addr::new(10, 200, 0, 10),
            credentials: ScopedVmCredentials::materialize(
                &vm_state_dir,
                "d-tok",
                "e-tok",
                euid,
                euid,
            )
            .expect("materialize credentials")
            .persisted_hashes(),
        }
    }

    #[test]
    fn holder_tc_backend_preserves_resolved_ifname_per_vm_across_resize_detach_and_errors() {
        let tmp = tempfile::tempdir().unwrap();
        let sock_path = tmp.path().join("holder.sock");
        let state = Arc::new(Mutex::new(MockHolderState {
            inventory: Vec::new(),
            advertise_vm_egress_shaping: true,
            fail_set_egress_unsupported: false,
            fail_set_egress_for_ifname: Some("bad0".to_owned()),
            fail_all_set_egress: false,
            events: Vec::new(),
        }));
        let mock = MockHolderServer::start(sock_path.clone(), state);
        let bridge = Arc::new(HolderBridge::connect(sock_path).expect("connect mock holder"));
        let shaper =
            NetworkEgressShaper::new_linux_with_holder(NetworkEgressConfig::default(), bridge)
                .unwrap();

        // 1. VM A attaches with empty ifname -> holder auto-resolves "eth0" (ifindex 7).
        shaper.attach_vm("vm-a", resources(2)).unwrap();
        shaper
            .attach_vm_host_egress_uid_by_name("vm-a", "", 221_001)
            .unwrap();

        // 2. VM B attaches with explicit "eth1" -> holder resolves "eth1" (ifindex 9).
        shaper.attach_vm("vm-b", resources(2)).unwrap();
        shaper
            .attach_vm_host_egress_uid_by_name("vm-b", "eth1", 221_002)
            .unwrap();

        // 3. Failing attach for VM C on "bad0" must NOT overwrite VM A/B ifnames.
        shaper.attach_vm("vm-c", resources(2)).unwrap();
        assert!(
            shaper
                .attach_vm_host_egress_uid_by_name("vm-c", "bad0", 221_003)
                .is_err()
        );

        // 4. Resize VM A must forward its preserved resolved ifname "eth0" (not None or "eth1").
        shaper.update_vm("vm-a", resources(8)).unwrap();

        // 5. Detaching VM A and VM B must each target the exact ifname used on attach.
        shaper.detach_vm("vm-a");
        shaper.detach_vm("vm-b");

        let events = mock.events();
        assert_eq!(
            events,
            vec![
                RecordedHolderRpc::SetEgress {
                    owner_uid: 221_001,
                    rate_bytes_per_sec: 62_500_000,
                    ifname: None,
                },
                RecordedHolderRpc::SetEgress {
                    owner_uid: 221_002,
                    rate_bytes_per_sec: 62_500_000,
                    ifname: Some("eth1".to_owned()),
                },
                RecordedHolderRpc::SetEgress {
                    owner_uid: 221_003,
                    rate_bytes_per_sec: 62_500_000,
                    ifname: Some("bad0".to_owned()),
                },
                RecordedHolderRpc::SetEgress {
                    owner_uid: 221_001,
                    rate_bytes_per_sec: 250_000_000,
                    ifname: Some("eth0".to_owned()),
                },
                RecordedHolderRpc::ClearEgress {
                    owner_uid: 221_001,
                    ifname: Some("eth0".to_owned()),
                },
                RecordedHolderRpc::ClearEgress {
                    owner_uid: 221_002,
                    ifname: Some("eth1".to_owned()),
                },
            ]
        );
    }

    #[tokio::test]
    async fn adopt_from_holder_attaches_tc_egress_clears_orphans_and_crashed_and_orders_destroy() {
        let tmp = tempfile::tempdir().unwrap();
        let state_root = tmp.path().join("state");
        let sock_path = tmp.path().join("holder.sock");
        let ch_sock = state_root.join("vms/vm-adopted-tc/ch.sock");
        let manifest_store = ControlManifestStore::new(&state_root).expect("manifest store");

        let adopted_manifest =
            build_manifest(&state_root, "vm-adopted-tc", 5, 220_005, ch_sock.clone());
        manifest_store
            .write_atomic(&adopted_manifest)
            .expect("write adopted manifest");
        // Stale live manifest whose holder VM crashed (absent from AdoptInventory).
        let crashed_manifest = build_manifest(
            &state_root,
            "vm-crashed-tc",
            11,
            220_011,
            state_root.join("vms/vm-crashed-tc/ch.sock"),
        );
        manifest_store
            .write_atomic(&crashed_manifest)
            .expect("write crashed manifest");

        let ch_server = spawn_mock_ch_vm_info_server(ch_sock).await;

        let holder_state = Arc::new(Mutex::new(MockHolderState {
            inventory: vec![
                AdoptedVmEntry {
                    vm_id: "vm-adopted-tc".to_owned(),
                    holder_vm_token: "tok-vm-adopted-tc".to_owned(),
                    role: VmRole::Workload,
                    supervisor_pid: 4005,
                    supervisor_start_ticks: 12345,
                    launcher_pid: None,
                    launcher_start_ticks: None,
                    ch_pid: None,
                    ch_start_ticks: None,
                    uid: Some(220_005),
                    cgroup_path: Some(adopted_manifest.cgroup_path.clone()),
                    direct_udp_port: None,
                    has_vsock_api_fd: false,
                    has_log_fds: false,
                    runtime_artifact_sha256: None,
                    image_disk_build_id: None,
                    tearing_down: false,
                },
                AdoptedVmEntry {
                    vm_id: "vm-orphan-tc".to_owned(),
                    holder_vm_token: "tok-vm-orphan-tc".to_owned(),
                    role: VmRole::Workload,
                    supervisor_pid: 4009,
                    supervisor_start_ticks: 99999,
                    launcher_pid: None,
                    launcher_start_ticks: None,
                    ch_pid: None,
                    ch_start_ticks: None,
                    uid: Some(220_009),
                    cgroup_path: None,
                    direct_udp_port: None,
                    has_vsock_api_fd: false,
                    has_log_fds: false,
                    runtime_artifact_sha256: None,
                    image_disk_build_id: None,
                    tearing_down: false,
                },
            ],
            advertise_vm_egress_shaping: true,
            fail_set_egress_unsupported: false,
            fail_set_egress_for_ifname: None,
            fail_all_set_egress: false,
            events: Vec::new(),
        }));
        let mock = MockHolderServer::start(sock_path.clone(), holder_state);
        let bridge = Arc::new(HolderBridge::connect(sock_path).expect("connect mock holder"));
        let shaper = Arc::new(
            NetworkEgressShaper::new_linux_with_holder(
                NetworkEgressConfig::default(),
                Arc::clone(&bridge),
            )
            .unwrap(),
        );
        let manager = MetalVmManager::new(
            WorkerConfig {
                node_name: "metal-adopt-tc".into(),
                state_root,
                snapshot_root: tmp.path().join("snapshots"),
                kernel_path: tmp.path().join("vmlinux"),
                total_vcpus: 16,
                total_memory_mib: 16_384,
                max_vms: 16,
                uid_base: 220_000,
            },
            Arc::new(InMemoryCgroupManager::default()),
            Arc::new(InMemoryNetnsManager::default()),
            Arc::new(AdoptOrderVmm::new()),
        )
        .unwrap()
        .with_holder(Arc::clone(&bridge))
        .with_net_egress_shaper(shaper);

        let report = manager
            .adopt_from_holder()
            .await
            .expect("adopt_from_holder");
        ch_server.await.expect("mock ch server");
        assert_eq!(
            report.adopted_vms,
            vec!["vm-adopted-tc"],
            "skipped_manifests={:?}",
            report.skipped_manifests
        );
        assert_eq!(report.orphan_holder_vms, vec!["vm-orphan-tc"]);

        // 1. Adopted VM MUST have kernel TC egress attached via holder SetVmEgressShaping RPC.
        let attached = manager
            .net_egress_shaper()
            .attached_for("vm-adopted-tc")
            .expect("adopted VM egress policy");
        assert!(
            attached.kernel_attached,
            "adoption must attach kernel TC egress after vmm.register_adopted_vm"
        );
        assert_eq!(attached.ifindex, Some(7));
        assert_eq!(attached.owner_uid, Some(220_005));

        // 2. Wait for background orphan & crashed holder VM TC cleanup RPCs.
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let ev = mock.events();
            let orphan_cleared = ev.iter().any(|e| {
                matches!(
                    e,
                    RecordedHolderRpc::ClearEgress {
                        owner_uid: 220_009,
                        ..
                    }
                )
            });
            let crashed_cleared = ev.iter().any(|e| {
                matches!(
                    e,
                    RecordedHolderRpc::ClearEgress {
                        owner_uid: 220_011,
                        ..
                    }
                )
            });
            if orphan_cleared && crashed_cleared {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for orphan/crashed TC cleanup RPCs; events={ev:?}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let pre_destroy_events = mock.events();
        assert!(
            pre_destroy_events.contains(&RecordedHolderRpc::SetEgress {
                owner_uid: 220_005,
                rate_bytes_per_sec: 62_500_000,
                ifname: None,
            }),
            "expected SetVmEgressShaping for adopted VM, got {pre_destroy_events:?}"
        );
        let orphan_td_pos = pre_destroy_events
            .iter()
            .position(|e| *e == RecordedHolderRpc::TeardownVm("vm-orphan-tc".to_owned()))
            .expect("orphan TeardownVm");
        let orphan_clear_pos = pre_destroy_events
            .iter()
            .position(|e| {
                matches!(
                    e,
                    RecordedHolderRpc::ClearEgress {
                        owner_uid: 220_009,
                        ..
                    }
                )
            })
            .expect("orphan ClearVmEgressShaping");
        assert!(
            orphan_td_pos < orphan_clear_pos,
            "orphan VM must be torn down before clearing its TC egress filter: {pre_destroy_events:?}"
        );

        // 3. Destroying the adopted VM must call holder TeardownVm BEFORE
        //    ClearVmEgressShaping, and ClearVmEgressShaping must preserve "eth0".
        manager
            .destroy_vm("vm-adopted-tc")
            .await
            .expect("destroy adopted VM");
        let all_events = mock.events();
        let adopted_td_pos = all_events
            .iter()
            .position(|e| *e == RecordedHolderRpc::TeardownVm("vm-adopted-tc".to_owned()))
            .expect("adopted TeardownVm");
        let adopted_clear_pos = all_events
            .iter()
            .position(|e| {
                *e == RecordedHolderRpc::ClearEgress {
                    owner_uid: 220_005,
                    ifname: Some("eth0".to_owned()),
                }
            })
            .expect("adopted ClearVmEgressShaping with preserved ifname eth0");
        assert!(
            adopted_td_pos < adopted_clear_pos,
            "destroy_vm must tear down holder VM before clearing TC egress: {all_events:?}"
        );
    }

    #[tokio::test]
    async fn adopt_from_holder_rolls_back_when_fail_closed_tc_egress_attach_fails() {
        let tmp = tempfile::tempdir().unwrap();
        let state_root = tmp.path().join("state");
        let sock_path = tmp.path().join("holder.sock");
        let ch_sock = state_root.join("vms/vm-adopt-fc/ch.sock");
        let manifest_store = ControlManifestStore::new(&state_root).expect("manifest store");

        let manifest = build_manifest(&state_root, "vm-adopt-fc", 3, 222_003, ch_sock.clone());
        manifest_store
            .write_atomic(&manifest)
            .expect("write manifest");
        let ch_server = spawn_mock_ch_vm_info_server(ch_sock).await;

        let holder_state = Arc::new(Mutex::new(MockHolderState {
            inventory: vec![AdoptedVmEntry {
                vm_id: "vm-adopt-fc".to_owned(),
                holder_vm_token: "tok-vm-adopt-fc".to_owned(),
                role: VmRole::Workload,
                supervisor_pid: 4003,
                supervisor_start_ticks: 12345,
                launcher_pid: None,
                launcher_start_ticks: None,
                ch_pid: None,
                ch_start_ticks: None,
                uid: Some(222_003),
                cgroup_path: Some(manifest.cgroup_path.clone()),
                direct_udp_port: None,
                has_vsock_api_fd: false,
                has_log_fds: false,
                runtime_artifact_sha256: None,
                image_disk_build_id: None,
                tearing_down: false,
            }],
            advertise_vm_egress_shaping: true,
            fail_set_egress_unsupported: false,
            fail_set_egress_for_ifname: None,
            fail_all_set_egress: true,
            events: Vec::new(),
        }));
        let mock = MockHolderServer::start(sock_path.clone(), holder_state);
        let bridge = Arc::new(HolderBridge::connect(sock_path).expect("connect mock holder"));
        let shaper = Arc::new(
            NetworkEgressShaper::new_linux_with_holder(
                NetworkEgressConfig {
                    fail_closed: true,
                    ..NetworkEgressConfig::default()
                },
                Arc::clone(&bridge),
            )
            .unwrap(),
        );
        let manager = MetalVmManager::new(
            WorkerConfig {
                node_name: "metal-adopt-tc-fc".into(),
                state_root,
                snapshot_root: tmp.path().join("snapshots"),
                kernel_path: tmp.path().join("vmlinux"),
                total_vcpus: 16,
                total_memory_mib: 16_384,
                max_vms: 16,
                uid_base: 222_000,
            },
            Arc::new(InMemoryCgroupManager::default()),
            Arc::new(InMemoryNetnsManager::default()),
            Arc::new(AdoptOrderVmm::new()),
        )
        .unwrap()
        .with_holder(Arc::clone(&bridge))
        .with_net_egress_shaper(shaper);

        let report = manager
            .adopt_from_holder()
            .await
            .expect("adopt_from_holder");
        ch_server.await.expect("mock ch server");
        assert!(report.adopted_vms.is_empty());
        assert_eq!(report.skipped_manifests.len(), 1);
        assert!(
            report.skipped_manifests[0]
                .1
                .contains("re-attach net_egress shaping"),
            "expected fail-closed TC egress rejection, got {:?}",
            report.skipped_manifests
        );
        assert!(
            mock.events().iter().any(|e| matches!(
                e,
                RecordedHolderRpc::SetEgress {
                    owner_uid: 222_003,
                    ..
                }
            )),
            "expected SetVmEgressShaping RPC before rollback; events={:?}",
            mock.events()
        );
        assert!(manager.get_vm("vm-adopt-fc").is_err());
        assert!(
            manager
                .net_egress_shaper()
                .attached_for("vm-adopt-fc")
                .is_none()
        );
        assert_eq!(manager.capacity().active_vms, 0);

        // Unadoptable rollback cleanup must tear down the holder VM and clear TC egress.
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let ev = mock.events();
            if ev.iter().any(|e| {
                matches!(
                    e,
                    RecordedHolderRpc::ClearEgress {
                        owner_uid: 222_003,
                        ..
                    }
                )
            }) {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for unadoptable TC cleanup; events={ev:?}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    #[tokio::test]
    async fn mixed_version_holder_without_vm_egress_shaping_degrades_on_vm_create_and_adopt() {
        let tmp = tempfile::tempdir().unwrap();
        let state_root = tmp.path().join("state");
        let sock_path = tmp.path().join("holder.sock");
        let holder_state = Arc::new(Mutex::new(MockHolderState {
            inventory: Vec::new(),
            advertise_vm_egress_shaping: false,
            fail_set_egress_unsupported: false,
            fail_set_egress_for_ifname: None,
            fail_all_set_egress: false,
            events: Vec::new(),
        }));
        let mock = MockHolderServer::start(sock_path.clone(), holder_state);
        let bridge = Arc::new(HolderBridge::connect(sock_path).expect("connect legacy holder"));
        assert!(
            !bridge.supports_capability(
                codewire_metal_holder::protocol::HolderCapability::VmEgressShaping
            ),
            "pre-#9177 holder must not advertise vm_egress_shaping"
        );

        let shaper = Arc::new(
            NetworkEgressShaper::new_linux_with_holder(
                NetworkEgressConfig {
                    fail_closed: true,
                    ..NetworkEgressConfig::default()
                },
                Arc::clone(&bridge),
            )
            .unwrap(),
        );

        let vmm = Arc::new(InProcessVmmBackend::new());
        vmm.set_tap_interface(
            "vm-mixed-create",
            VmTapInterface::HostEgressUid {
                ifname: String::new(),
                owner_uid: 223_001,
            },
        );
        let manager = MetalVmManager::new(
            WorkerConfig {
                node_name: "metal-mixed-holder".into(),
                state_root,
                snapshot_root: tmp.path().join("snapshots"),
                kernel_path: tmp.path().join("vmlinux"),
                total_vcpus: 16,
                total_memory_mib: 16_384,
                max_vms: 16,
                uid_base: 223_000,
            },
            Arc::new(InMemoryCgroupManager::default()),
            Arc::new(InMemoryNetnsManager::default()),
            vmm,
        )
        .unwrap()
        .with_net_egress_shaper(Arc::clone(&shaper));

        // 1. VM create must succeed (degrade with WARN) even with fail_closed=true
        //    when talking to a pre-#9177 OnDelete holder without vm_egress_shaping.
        let req = crate::types::CreateVmRequest {
            vm_id: "vm-mixed-create".into(),
            environment_id: "env-mixed-create".into(),
            organization_id: "org-mixed".into(),
            claim_uid: "claim-mixed-create".into(),
            operation_generation: 1,
            resources: resources(2),
            dedicated_cpu: false,
            launch_mode: LaunchMode::ColdBoot,
            daemon_token: "d-tok".into(),
            egress_token: "e-tok".into(),
            sandbox_api_token: None,
            image_digest: None,
            image_ref: None,
            tenant_vni: None,
            virtual_ip: None,
            migration_epoch: None,
            inline_binding: None,
            confidential: None,
            nested_kvm: false,
            volumes: Vec::new(),
            vmm_backend: Default::default(),
        };
        manager
            .create_vm(req)
            .await
            .expect("VM create must degrade cleanly on pre-#9177 holder without vm_egress_shaping");

        let attached = shaper
            .attached_for("vm-mixed-create")
            .expect("policy registered");
        assert!(
            !attached.kernel_attached,
            "kernel_attached must remain false when holder lacks vm_egress_shaping"
        );
        assert!(
            mock.events().is_empty(),
            "no SetVmEgressShaping RPC should be sent when capability is absent; events={:?}",
            mock.events()
        );
        let prom = shaper.metrics().render_prometheus().unwrap();
        assert!(
            prom.contains(
                "metal_worker_net_egress_operations_total{op=\"attach\",result=\"unsupported\"} 1"
            ),
            "expected unsupported attach metric, got:\n{prom}"
        );
        assert!(
            !prom.contains("result=\"error\""),
            "unsupported capability must not increment error metric, got:\n{prom}"
        );

        // 2. Direct attach_vm_host_egress_uid (ifindex variant) also degrades cleanly.
        shaper.attach_vm("vm-mixed-ifindex", resources(2)).unwrap();
        shaper
            .attach_vm_host_egress_uid("vm-mixed-ifindex", 7, 223_002)
            .expect("ifindex host egress attach must degrade cleanly on unsupported holder");
        assert!(
            !shaper
                .attached_for("vm-mixed-ifindex")
                .unwrap()
                .kernel_attached
        );
    }

    #[test]
    fn runtime_unsupported_operation_on_set_egress_degrades_and_disables_capability() {
        let tmp = tempfile::tempdir().unwrap();
        let sock_path = tmp.path().join("holder.sock");
        let holder_state = Arc::new(Mutex::new(MockHolderState {
            inventory: Vec::new(),
            advertise_vm_egress_shaping: true,
            fail_set_egress_unsupported: true,
            fail_set_egress_for_ifname: None,
            fail_all_set_egress: false,
            events: Vec::new(),
        }));
        let mock = MockHolderServer::start(sock_path.clone(), holder_state);
        let bridge = Arc::new(HolderBridge::connect(sock_path).expect("connect mock holder"));
        let shaper = NetworkEgressShaper::new_linux_with_holder(
            NetworkEgressConfig {
                fail_closed: true,
                ..NetworkEgressConfig::default()
            },
            Arc::clone(&bridge),
        )
        .unwrap();

        // First VM hits runtime UnsupportedOperation -> degrades cleanly and disables capability.
        shaper.attach_vm("vm-rt-unsup-1", resources(2)).unwrap();
        shaper
            .attach_vm_host_egress_uid_by_name("vm-rt-unsup-1", "", 224_001)
            .expect("runtime UnsupportedOperation must degrade cleanly");
        assert!(
            !shaper
                .attached_for("vm-rt-unsup-1")
                .unwrap()
                .kernel_attached
        );
        assert!(
            !bridge.supports_capability(
                codewire_metal_holder::protocol::HolderCapability::VmEgressShaping
            ),
            "HolderBridge must mark vm_egress_shaping unsupported after UnsupportedOperation"
        );
        assert_eq!(mock.events().len(), 1);

        // Second VM sees capability already disabled and skips the RPC entirely.
        shaper.attach_vm("vm-rt-unsup-2", resources(2)).unwrap();
        shaper
            .attach_vm_host_egress_uid_by_name("vm-rt-unsup-2", "", 224_002)
            .expect("subsequent attach must degrade cleanly without RPC");
        assert_eq!(mock.events().len(), 1);
    }

    #[tokio::test]
    async fn capable_holder_tc_egress_error_still_fails_closed_on_vm_create() {
        let tmp = tempfile::tempdir().unwrap();
        let state_root = tmp.path().join("state");
        let sock_path = tmp.path().join("holder.sock");
        let holder_state = Arc::new(Mutex::new(MockHolderState {
            inventory: Vec::new(),
            advertise_vm_egress_shaping: true,
            fail_set_egress_unsupported: false,
            fail_set_egress_for_ifname: None,
            fail_all_set_egress: true,
            events: Vec::new(),
        }));
        let mock = MockHolderServer::start(sock_path.clone(), holder_state);
        let bridge = Arc::new(HolderBridge::connect(sock_path).expect("connect capable holder"));
        assert!(bridge.supports_capability(
            codewire_metal_holder::protocol::HolderCapability::VmEgressShaping
        ));

        let shaper = Arc::new(
            NetworkEgressShaper::new_linux_with_holder(
                NetworkEgressConfig {
                    fail_closed: true,
                    ..NetworkEgressConfig::default()
                },
                Arc::clone(&bridge),
            )
            .unwrap(),
        );

        let vmm = Arc::new(InProcessVmmBackend::new());
        vmm.set_tap_interface(
            "vm-capable-fail",
            VmTapInterface::HostEgressUid {
                ifname: String::new(),
                owner_uid: 225_001,
            },
        );
        let manager = MetalVmManager::new(
            WorkerConfig {
                node_name: "metal-capable-fc".into(),
                state_root,
                snapshot_root: tmp.path().join("snapshots"),
                kernel_path: tmp.path().join("vmlinux"),
                total_vcpus: 16,
                total_memory_mib: 16_384,
                max_vms: 16,
                uid_base: 225_000,
            },
            Arc::new(InMemoryCgroupManager::default()),
            Arc::new(InMemoryNetnsManager::default()),
            vmm,
        )
        .unwrap()
        .with_net_egress_shaper(Arc::clone(&shaper));

        let req = crate::types::CreateVmRequest {
            vm_id: "vm-capable-fail".into(),
            environment_id: "env-capable-fail".into(),
            organization_id: "org-capable".into(),
            claim_uid: "claim-capable-fail".into(),
            operation_generation: 1,
            resources: resources(2),
            dedicated_cpu: false,
            launch_mode: LaunchMode::ColdBoot,
            daemon_token: "d-tok".into(),
            egress_token: "e-tok".into(),
            sandbox_api_token: None,
            image_digest: None,
            image_ref: None,
            tenant_vni: None,
            virtual_ip: None,
            migration_epoch: None,
            inline_binding: None,
            confidential: None,
            nested_kvm: false,
            volumes: Vec::new(),
            vmm_backend: Default::default(),
        };
        let err = manager.create_vm(req).await.expect_err(
            "real holder TC error when holder supports vm_egress_shaping MUST fail closed",
        );
        assert!(
            err.to_string().contains("injected egress error"),
            "unexpected error: {err}"
        );
        assert!(
            bridge.supports_capability(
                codewire_metal_holder::protocol::HolderCapability::VmEgressShaping
            ),
            "real TC error must NOT mark vm_egress_shaping unsupported"
        );
        assert_eq!(mock.events().len(), 1);
        assert!(manager.get_vm("vm-capable-fail").is_err());
        let prom = shaper.metrics().render_prometheus().unwrap();
        assert!(
            prom.contains(
                "metal_worker_net_egress_operations_total{op=\"attach\",result=\"error\"} 1"
            ),
            "expected error attach metric, got:\n{prom}"
        );
    }
}
