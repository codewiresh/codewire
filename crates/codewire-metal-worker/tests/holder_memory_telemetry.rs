#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used)]

use std::fs;
use std::sync::Arc;
use std::sync::atomic::AtomicU32;
use std::thread;

use codewire_metal_holder::peer_auth::PeerAuthPolicy;
use codewire_metal_holder::server::linux::{HolderConfig, HolderServer};
use codewire_metal_worker::balloon_reclaimer::{
    BalloonPressureZone, BalloonReclaimerConfig, classify_pressure_zone,
};
use codewire_metal_worker::cgroup::{CgroupHandle, CgroupManager, LinuxCgroupV2Manager};
use codewire_metal_worker::holder_client::HolderBridge;
use codewire_metal_worker::memory_budget::{
    DEFAULT_WORKER_MEMORY_HEADROOM_MIB, MemoryOvercommitRatio, OvercommitGateReason,
    PER_VM_MEMORY_OVERHEAD_MIB, WarmPoolPressureAction, WorkerMemoryBudget,
};

#[test]
fn worker_reads_holder_cgroup_stats_not_own_and_fails_closed_when_holder_unavailable() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let sock_path = tmp.path().join("holder.sock");

    // Simulate cw-metal-worker's own lightweight container cgroup (~100 MiB, 0% PSI).
    let worker_cg_dir = tmp.path().join("worker-cgroup");
    fs::create_dir_all(&worker_cg_dir).expect("mkdir worker-cgroup");
    fs::write(
        worker_cg_dir.join("memory.current"),
        format!("{}\n", 100 * 1024 * 1024_u64),
    )
    .expect("write worker memory.current");
    fs::write(
        worker_cg_dir.join("memory.max"),
        format!("{}\n", 2_048 * 1024 * 1024_u64),
    )
    .expect("write worker memory.max");
    fs::write(
        worker_cg_dir.join("memory.pressure"),
        "some avg10=0.00 avg60=0.00 avg300=0.00 total=0\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
    )
    .expect("write worker memory.pressure");

    // Simulate cw-metal-vmm-holder's cgroup under 84% RSS pressure + 12.50% PSI.
    let holder_cg_dir = tmp.path().join("holder-cgroup");
    fs::create_dir_all(&holder_cg_dir).expect("mkdir holder-cgroup");
    let holder_max_mib: u32 = 10_000;
    let holder_current_mib: u32 = 8_400;
    fs::write(
        holder_cg_dir.join("memory.current"),
        format!("{}\n", u64::from(holder_current_mib) * 1024 * 1024),
    )
    .expect("write holder memory.current");
    fs::write(
        holder_cg_dir.join("memory.max"),
        format!("{}\n", u64::from(holder_max_mib) * 1024 * 1024),
    )
    .expect("write holder memory.max");
    fs::write(
        holder_cg_dir.join("memory.pressure"),
        "some avg10=12.50 avg60=8.00 avg300=3.00 total=5000\nfull avg10=2.00 avg60=1.00 avg300=0.00 total=100\n",
    )
    .expect("write holder memory.pressure");

    // Per-VM cgroup inside holder's private mount namespace (not reachable directly at worker path).
    let vm_cg_dir = holder_cg_dir.join("vm-guest-1");
    fs::create_dir_all(&vm_cg_dir).expect("mkdir vm-guest-1");
    let vm_rss_bytes = 3_072 * 1024 * 1024_u64;
    fs::write(
        vm_cg_dir.join("memory.current"),
        format!("{vm_rss_bytes}\n"),
    )
    .expect("write vm memory.current");
    fs::write(
        vm_cg_dir.join("memory.pressure"),
        "some avg10=4.50 avg60=1.00 avg300=0.00 total=10\nfull avg10=0.50 avg60=0.00 avg300=0.00 total=2\n",
    )
    .expect("write vm memory.pressure");

    let mut server = HolderServer::bind(HolderConfig {
        socket_path: sock_path.clone(),
        cgroup_root: Some(holder_cg_dir.clone()),
        peer_auth: PeerAuthPolicy {
            required_uid: None,
            required_selinux_context: None,
        },
    })
    .expect("bind holder server");
    let shutdown = server.shutdown_handle().expect("shutdown handle");
    let server_thread = thread::spawn(move || server.run());

    let bridge = Arc::new(HolderBridge::connect(sock_path).expect("connect HolderBridge"));
    let cgroups =
        Arc::new(LinuxCgroupV2Manager::new(worker_cg_dir).with_holder(Arc::clone(&bridge)));
    assert!(cgroups.require_live_telemetry());

    // 1. Worker must read holder's cgroup stats (8400 MiB, 1250 bps), NOT its own (100 MiB, 0 bps).
    let pressure = cgroups.worker_memory_pressure();
    assert_eq!(pressure.memory_current_mib, Some(holder_current_mib));
    assert_eq!(pressure.memory_psi_some_avg10_bps, Some(1_250));

    // Holder limit (10_000 MiB) must be used rather than worker's 2_048 MiB.
    let limit_mib = cgroups.memory_limit_mib().expect("holder memory_limit_mib");
    assert!(
        limit_mib > 2_048 && limit_mib <= holder_max_mib,
        "expected holder limit (>2048, <={holder_max_mib}), got {limit_mib}"
    );

    // Per-VM cgroup stats must resolve through holder even when the path does
    // not exist in the worker's own filesystem namespace.
    let non_local_handle = CgroupHandle {
        path: tmp.path().join("unreachable-ns/vm-guest-1"),
        cpu_quota_us: 200_000,
        cpu_period_us: 100_000,
        memory_max_bytes: 4 * 1024 * 1024 * 1024,
        pids_max: 256,
    };
    let vm_stats = cgroups
        .read_stats(&non_local_handle)
        .expect("read_stats via holder");
    assert_eq!(vm_stats.memory_current_bytes, vm_rss_bytes);
    assert!((vm_stats.memory_pressure.some.avg10 - 4.50).abs() < 1e-6);
    assert!((vm_stats.memory_pressure.full.avg10 - 0.50).abs() < 1e-6);

    // Verify all 4 memory guardrails fire on holder's 84% RSS / 12.5% PSI:
    // - 82% RSS spillover
    // - 80% overcommit clamp
    // - 70% balloon reclaim
    // - warm-pool pressure pause/evict
    let cgroups_for_pressure = Arc::clone(&cgroups);
    let budget = WorkerMemoryBudget::new(
        holder_max_mib,
        DEFAULT_WORKER_MEMORY_HEADROOM_MIB,
        PER_VM_MEMORY_OVERHEAD_MIB,
        Arc::new(AtomicU32::new(0)),
    )
    .with_overcommit_ratio(MemoryOvercommitRatio::from_f64(2.0).expect("2.0x"))
    .with_require_live_telemetry(cgroups.require_live_telemetry())
    .with_pressure_reader(Arc::new(move || {
        cgroups_for_pressure.worker_memory_pressure()
    }));

    assert!(budget.is_spillover_active(pressure));
    assert!(!budget.real_rss_within_admission_bound(pressure));
    assert!(!budget.can_admit(512, 0));
    assert_eq!(
        budget.effective_overcommit_ratio(false, pressure),
        (
            MemoryOvercommitRatio::ONE,
            OvercommitGateReason::RealRssPressure
        )
    );
    assert_eq!(
        classify_pressure_zone(holder_max_mib, pressure, &BalloonReclaimerConfig::default()),
        BalloonPressureZone::Reclaim
    );
    assert_eq!(
        budget.evaluate_warm_pool_pressure(pressure),
        WarmPoolPressureAction::PauseRefill
    );

    // 2. Stop holder to simulate unreachable holder telemetry: worker must FAIL CLOSED
    //    and must NOT fall back to its own 100 MiB / 0% PSI cgroup!
    shutdown.trigger().expect("trigger holder shutdown");
    server_thread
        .join()
        .expect("join holder")
        .expect("holder clean exit");

    let missing_pressure = cgroups.worker_memory_pressure();
    assert_eq!(missing_pressure.memory_current_mib, None);
    assert_eq!(missing_pressure.memory_psi_some_avg10_bps, None);
    assert!(!budget.real_rss_within_admission_bound(missing_pressure));
    assert!(!budget.can_admit(512, 0));
    assert_eq!(
        budget.effective_overcommit_ratio(false, missing_pressure),
        (
            MemoryOvercommitRatio::ONE,
            OvercommitGateReason::TelemetryUnavailable
        )
    );
    assert_eq!(
        budget.evaluate_warm_pool_pressure(missing_pressure),
        WarmPoolPressureAction::PauseRefill
    );
    assert_eq!(
        classify_pressure_zone(
            holder_max_mib,
            missing_pressure,
            &BalloonReclaimerConfig::default()
        ),
        BalloonPressureZone::TelemetryUnavailable
    );
    assert!(cgroups.read_stats(&non_local_handle).is_err());
}

#[test]
fn cached_holder_memory_telemetry_scans_once_per_sweep() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let sock_path = tmp.path().join("holder.sock");
    let worker_cg_dir = tmp.path().join("worker-cgroup");
    let holder_cg_dir = tmp.path().join("holder-cgroup");
    fs::create_dir_all(&worker_cg_dir).expect("mkdir worker-cgroup");
    fs::create_dir_all(&holder_cg_dir).expect("mkdir holder-cgroup");
    fs::write(
        holder_cg_dir.join("memory.current"),
        format!("{}\n", 4_096 * 1024 * 1024_u64),
    )
    .expect("write holder memory.current");
    fs::write(
        holder_cg_dir.join("memory.max"),
        format!("{}\n", 16_384 * 1024 * 1024_u64),
    )
    .expect("write holder memory.max");

    let vm_count: usize = 50;
    for i in 0..vm_count {
        let vm_dir = holder_cg_dir.join(format!("vm-sweep-{i:03}"));
        fs::create_dir_all(&vm_dir).expect("mkdir vm cgroup");
        let rss_bytes = ((i as u64) + 1) * 64 * 1024 * 1024;
        fs::write(vm_dir.join("memory.current"), format!("{rss_bytes}\n"))
            .expect("write vm memory.current");
    }

    let mut server = HolderServer::bind(HolderConfig {
        socket_path: sock_path.clone(),
        cgroup_root: Some(holder_cg_dir),
        peer_auth: PeerAuthPolicy {
            required_uid: None,
            required_selinux_context: None,
        },
    })
    .expect("bind holder server");
    let shutdown = server.shutdown_handle().expect("shutdown handle");
    let server_thread = thread::spawn(move || server.run());

    let bridge = Arc::new(HolderBridge::connect(sock_path).expect("connect HolderBridge"));
    let cgroups = LinuxCgroupV2Manager::new(worker_cg_dir).with_holder(Arc::clone(&bridge));

    assert_eq!(bridge.memory_telemetry_rpc_count(), 0);
    for i in 0..vm_count {
        let handle = CgroupHandle {
            path: tmp.path().join(format!("unreachable-ns/vm-sweep-{i:03}")),
            cpu_quota_us: 200_000,
            cpu_period_us: 100_000,
            memory_max_bytes: 4 * 1024 * 1024 * 1024,
            pids_max: 256,
        };
        let stats = cgroups.read_stats(&handle).expect("read_stats via cache");
        let expected_rss = ((i as u64) + 1) * 64 * 1024 * 1024;
        assert_eq!(stats.memory_current_bytes, expected_rss);
    }

    // 50 VMs in one sweep must issue exactly 1 GetMemoryTelemetry RPC (not 50).
    assert_eq!(
        bridge.memory_telemetry_rpc_count(),
        1,
        "sweep across {vm_count} VMs must reuse the cached holder telemetry snapshot"
    );

    shutdown.trigger().expect("trigger holder shutdown");
    server_thread
        .join()
        .expect("join holder")
        .expect("holder clean exit");
}
