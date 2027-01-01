use std::sync::Arc;

use super::linux::{
    FQ_CODEL_LEAF_HANDLE, TBF_CHILD_PARENT, TBF_ROOT_HANDLE, TC_H_ROOT, build_del_root_qdisc_msg,
    build_fq_codel_leaf_qdisc_msg, build_tbf_root_qdisc_msg, parse_netlink_ack,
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
fn netlink_tbf_and_fq_codel_messages_encode_expected_headers_and_handles() {
    let shaping = NetworkEgressLimits::default().tier_scaled(resources(4));

    let tbf = build_tbf_root_qdisc_msg(7, shaping, 11).unwrap();
    assert_eq!(tbf.len() % 4, 0);
    // nlmsghdr.nlmsg_len matches buffer length; type = RTM_NEWQDISC (36); seq = 11.
    assert_eq!(
        u32::from_ne_bytes(tbf[0..4].try_into().unwrap()) as usize,
        tbf.len()
    );
    assert_eq!(u16::from_ne_bytes(tbf[4..6].try_into().unwrap()), 36);
    assert_eq!(u32::from_ne_bytes(tbf[8..12].try_into().unwrap()), 11);
    // tcmsg: ifindex = 7, handle = 1:0, parent = TC_H_ROOT.
    assert_eq!(i32::from_ne_bytes(tbf[20..24].try_into().unwrap()), 7);
    assert_eq!(
        u32::from_ne_bytes(tbf[24..28].try_into().unwrap()),
        TBF_ROOT_HANDLE
    );
    assert_eq!(
        u32::from_ne_bytes(tbf[28..32].try_into().unwrap()),
        TC_H_ROOT
    );
    assert!(tbf.windows(4).any(|w| w == b"tbf\0"));

    let fq = build_fq_codel_leaf_qdisc_msg(7, shaping, 12).unwrap();
    assert_eq!(fq.len() % 4, 0);
    assert_eq!(
        u32::from_ne_bytes(fq[0..4].try_into().unwrap()) as usize,
        fq.len()
    );
    assert_eq!(u16::from_ne_bytes(fq[4..6].try_into().unwrap()), 36);
    assert_eq!(
        u32::from_ne_bytes(fq[24..28].try_into().unwrap()),
        FQ_CODEL_LEAF_HANDLE
    );
    assert_eq!(
        u32::from_ne_bytes(fq[28..32].try_into().unwrap()),
        TBF_CHILD_PARENT
    );
    assert!(fq.windows(9).any(|w| w == b"fq_codel\0"));

    let del = build_del_root_qdisc_msg(7, 13).unwrap();
    assert_eq!(del.len(), 36);
    assert_eq!(u16::from_ne_bytes(del[4..6].try_into().unwrap()), 37);
    assert_eq!(
        u32::from_ne_bytes(del[24..28].try_into().unwrap()),
        TBF_ROOT_HANDLE
    );
    assert_eq!(
        u32::from_ne_bytes(del[28..32].try_into().unwrap()),
        TC_H_ROOT
    );

    // Reject ifindex == 0 cleanly.
    assert!(build_tbf_root_qdisc_msg(0, shaping, 1).is_err());
    assert!(build_del_root_qdisc_msg(0, 1).is_err());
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
