//! Regression tests verifying `HostedGuestVmmBackend::counters()` polls Cloud
//! Hypervisor `GET /api/v1/vm.counters` rather than falling back to the
//! `VmmBackend` default no-op (#8552).

use std::collections::HashMap;
use std::net::SocketAddrV4;
use std::process::Stdio;
use std::sync::{Arc, Mutex};

use codewire_local_vmm::pod_runtime::metal_guest::MetalHostedGuestConfig;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::UnixListener;

use super::{
    HashMapEntry, HostedGuestVmmBackend, OciImageCacheState, RuntimeLogStore, StandbySupervisor,
    WarmPoolShape,
};
use crate::hosted_guest_launcher::SupervisorChild;
use crate::hosted_guest_sleep::SupervisorLiveBridge;
use crate::vmm::{VmmBackend as _, VmmHandle};

pub(crate) fn test_hosted_backend(state_root: &std::path::Path) -> HostedGuestVmmBackend {
    let config = MetalHostedGuestConfig {
        runtime_root: state_root.join("runtime"),
        cw_binary: state_root.join("cw"),
        image_disk_dir: state_root.join("image"),
        workspace_image: "ghcr.io/example/workspace:test".to_owned(),
        image_disk_id: "img-test".to_owned(),
        image_disk_build_id: "build-test".to_owned(),
        platform_peers: vec!["127.0.0.1:443".parse::<SocketAddrV4>().unwrap()],
        binding_tls_roots_dir: state_root.join("roots"),
        hosted_env: std::collections::BTreeMap::new(),
        oci_mirror_addr: None,
        pre_admitted_runtime: None,
        inline_binding_pubkey: None,
        disk_rate_limiter: None,
        hotplug_volumes_dir: None,
        host_tailnet_enabled: false,
        use_wirevm: false,
    };
    HostedGuestVmmBackend {
        state_root: state_root.to_path_buf(),
        config,
        pre_admitted_runtime: Arc::new(tokio::sync::OnceCell::new()),
        guest_capabilities: Arc::new(tokio::sync::OnceCell::new()),
        vms: Mutex::new(HashMapEntry::new()),
        bare_uffd_vms: crate::hosted_guest_uffd::BareUffdVmmRegistry::new(),
        engine_roots: Mutex::new(HashMap::new()),
        standby_uid_slots: Mutex::new(HashMap::new()),
        cgroups: Mutex::new(None),
        runtime_logs: Arc::new(RuntimeLogStore::default()),
        vm_logs: Arc::new(crate::vm_logs::VmLogStore::default()),
        warm_pool: None,
        warm_pool_metrics: Mutex::new(None),
        memory_budget: Mutex::new(None),
        golden_snapshots: None,
        dm_thin: None,
        oci_image_cache: Arc::new(OciImageCacheState::new(
            state_root.join("oci-images"),
            state_root.join("oci-images-staging"),
            230_000,
            crate::hosted_guest_golden::DEFAULT_OCI_IMAGE_CACHE_MAX_ENTRIES,
        )),
        golden_pull_vm: crate::hosted_guest_oci_pull::GoldenPullVmState::new(
            state_root.join("golden-pull-vm"),
            state_root.join("golden-pull-vm-staging"),
            crate::hosted_guest_oci_pull::GoldenPullVmConfig::disabled(),
        ),
        oci_preseed: crate::hosted_guest_oci_preseed::OciPreseedState::new(
            crate::hosted_guest_oci_preseed::OciPreseedConfig::from_lookup(|_| None),
        ),
        nvme_evictor: Mutex::new(None),
        holder: None,
        runtime_cache_state: None,
        workspace_image_cache: None,
        adopted_vms: Mutex::new(HashMap::new()),
        aborted_launch_teardowns: Arc::default(),
        egress_interface: None,
    }
}

#[tokio::test]
async fn hosted_guest_vmm_backend_counters_polls_real_ch_api_socket() {
    let tmp = TempDir::new().expect("tempdir");
    let sock_path = tmp.path().join("ch-api.sock");
    let listener = UnixListener::bind(&sock_path).expect("bind unix socket");

    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut req_buf = [0u8; 1024];
        let n = stream.read(&mut req_buf).await.expect("read request");
        let req = String::from_utf8_lossy(&req_buf[..n]);
        assert!(
            req.starts_with("GET /api/v1/vm.counters HTTP/1.1"),
            "unexpected CH API request: {req:?}"
        );
        let body = r#"{
            "net0": {"device_type": "net", "rx_bytes": 12345, "tx_bytes": 67890, "rx_frames": 100, "tx_frames": 200},
            "_disk0": {"device_type": "block", "read_bytes": 40960, "write_bytes": 81920, "read_ops": 10, "write_ops": 20, "read_latency_avg": 363}
        }"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        stream
            .write_all(resp.as_bytes())
            .await
            .expect("write response");
    });

    let backend = test_hosted_backend(tmp.path());
    let handle = VmmHandle {
        pid: 4242,
        api_socket: sock_path,
    };

    let counters = backend
        .counters("vm-hosted-counters", &handle)
        .await
        .expect("counters should succeed");
    server.await.expect("mock CH server task");

    assert_eq!(counters.net_rx_bytes, 12_345);
    assert_eq!(counters.net_tx_bytes, 67_890);
    assert_eq!(counters.net_rx_frames, 100);
    assert_eq!(counters.net_tx_frames, 200);
    assert_eq!(counters.block_read_bytes, 40_960);
    assert_eq!(counters.block_write_bytes, 81_920);
    assert_eq!(counters.block_read_ops, 10);
    assert_eq!(counters.block_write_ops, 20);
}

#[tokio::test]
async fn hosted_guest_vmm_backend_wires_external_uffd_restore_to_ch_api() {
    let tmp = TempDir::new().expect("tempdir");
    let sock_path = tmp.path().join("ch-uffd-api.sock");
    let snap_dir = tmp.path().join("snap-1");
    let uffd_sock = tmp.path().join("uffd.sock");
    let listener = UnixListener::bind(&sock_path).expect("bind unix socket");

    let expected_source_url = format!("file://{}", snap_dir.display());
    let expected_uffd_sock = uffd_sock.display().to_string();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut req_buf = [0u8; 2048];
        let n = stream.read(&mut req_buf).await.expect("read request");
        let req = String::from_utf8_lossy(&req_buf[..n]);
        assert!(
            req.starts_with("PUT /api/v1/vm.restore HTTP/1.1"),
            "unexpected CH API request: {req:?}"
        );
        let body_start = req.find("\r\n\r\n").expect("http header separator") + 4;
        let payload: serde_json::Value =
            serde_json::from_str(&req[body_start..]).expect("parse vm.restore JSON");
        assert_eq!(payload["source_url"], expected_source_url);
        assert_eq!(payload["prefault"], false);
        assert_eq!(payload["memory_restore_mode"], "ExternalUffd");
        assert_eq!(payload["uffd_socket"], expected_uffd_sock);
        assert_eq!(payload["resume"], true);

        let resp = "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        stream
            .write_all(resp.as_bytes())
            .await
            .expect("write response");
    });

    let backend = test_hosted_backend(tmp.path());
    assert!(
        backend.supports_external_uffd_restore(),
        "HostedGuestVmmBackend must advertise external UFFD restore support"
    );

    let handle = VmmHandle {
        pid: 4243,
        api_socket: sock_path,
    };
    backend
        .restore_uffd("vm-hosted-uffd", &handle, &snap_dir, &uffd_sock)
        .await
        .expect("restore_uffd should succeed");
    server.await.expect("mock CH server task");
}

#[tokio::test]
async fn hosted_guest_vmm_backend_counters_fails_when_api_socket_missing() {
    let tmp = TempDir::new().expect("tempdir");
    let backend = test_hosted_backend(tmp.path());
    let handle = VmmHandle {
        pid: 4242,
        api_socket: tmp.path().join("missing-ch-api.sock"),
    };

    let err = backend
        .counters("vm-hosted-missing", &handle)
        .await
        .expect_err("missing CH API socket must return an error, not silent zeros");
    assert!(
        err.to_string().contains("vm.counters") || err.to_string().contains("connect"),
        "unexpected error: {err}"
    );
}

fn sample_uffd_launch_spec(root: &std::path::Path, vm_id: &str) -> crate::vmm::VmmLaunchSpec {
    crate::vmm::VmmLaunchSpec {
        vm_id: vm_id.to_owned(),
        vm_state_dir: root.join("vms").join(vm_id),
        uid_slot: crate::uid_pool::UidSlot {
            slot_index: 0,
            uid: 200_000,
            gid: 200_000,
        },
        resources: crate::types::VmResources {
            vcpus: 2,
            memory_mib: 2048,
            disk_gib: 20,
        },
        launch_mode: crate::types::LaunchMode::UffdLazyWake {
            snapshot_id: "snap-1".to_owned(),
            peer_worker_url: None,
            r2_source: None,
        },
        kernel_path: root.join("vmlinux"),
        disk_path: root.join("vms").join(vm_id).join("disk.raw"),
        snapshot_dir: Some(root.join("snapshots").join("snap-1")),
        netns_path: None,
        cgroup_path: None,
        image_ref: None,
        restore_generation: None,
        inline_binding: None,
        confidential: None,
        nested_kvm: false,
        extra_volumes: Vec::new(),
        vmm_backend: Default::default(),
    }
}

#[tokio::test]
async fn hosted_guest_vmm_backend_refuses_confidential_sev_snp_uffd_lazy_wake_fail_closed() {
    let tmp = TempDir::new().expect("tempdir");
    let backend = test_hosted_backend(tmp.path());
    let mut spec = sample_uffd_launch_spec(tmp.path(), "vm-conf-uffd");
    spec.confidential = Some(crate::confidential::ConfidentialVmmSpec {
        igvm_path: tmp.path().join("stage0.igvm"),
        host_data_hex: "a".repeat(64),
        init_data_disk_path: tmp.path().join("init_data.raw"),
    });

    let launch_err = backend
        .launch(&spec)
        .await
        .expect_err("confidential SEV-SNP UffdLazyWake must fail closed on launch()");
    assert!(
        launch_err.to_string().contains("SEV-SNP") && launch_err.to_string().contains("ColdBoot"),
        "unexpected error: {launch_err}"
    );

    let claim_err = backend.launch_with_claim_uid(&spec, None).await.expect_err(
        "confidential SEV-SNP UffdLazyWake must fail closed on launch_with_claim_uid()",
    );
    assert!(
        claim_err.to_string().contains("SEV-SNP") && claim_err.to_string().contains("ColdBoot"),
        "unexpected error: {claim_err}"
    );
    assert_eq!(backend.bare_uffd_vms.active_count(), 0);
}

#[tokio::test]
async fn hosted_guest_vmm_backend_bare_uffd_launch_refuses_missing_snapshot_dir() {
    let tmp = TempDir::new().expect("tempdir");
    let backend = test_hosted_backend(tmp.path());

    let mut no_snap = sample_uffd_launch_spec(tmp.path(), "vm-uffd-no-snap");
    no_snap.snapshot_dir = None;
    let err = backend
        .launch(&no_snap)
        .await
        .expect_err("UffdLazyWake without snapshot_dir must fail closed");
    assert!(
        err.to_string().contains("snapshot_dir"),
        "unexpected error: {err}"
    );

    let missing_snap = sample_uffd_launch_spec(tmp.path(), "vm-uffd-missing-snap");
    let err = backend
        .launch(&missing_snap)
        .await
        .expect_err("UffdLazyWake with nonexistent snapshot_dir must fail closed");
    assert!(
        err.to_string().contains("snapshot") || err.to_string().contains("not found"),
        "unexpected error: {err}"
    );
    assert_eq!(backend.bare_uffd_vms.active_count(), 0);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn hosted_guest_vmm_backend_fatal_fault_callback_terminates_bare_uffd_vmm_child() {
    use std::process::{Command, Stdio};
    use std::time::Duration;

    let tmp = TempDir::new().expect("tempdir");
    let backend = Arc::new(test_hosted_backend(tmp.path()));
    let sock_path = tmp.path().join("ch-fatal.sock");
    let listener = UnixListener::bind(&sock_path).expect("bind mock ch.sock");

    let shutdown_seen = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let shutdown_flag = Arc::clone(&shutdown_seen);
    let server = tokio::spawn(async move {
        for _ in 0..2 {
            let Ok(Ok((mut stream, _))) =
                tokio::time::timeout(Duration::from_secs(3), listener.accept()).await
            else {
                break;
            };
            let mut req_buf = [0u8; 1024];
            let Ok(n) = stream.read(&mut req_buf).await else {
                break;
            };
            let req = String::from_utf8_lossy(&req_buf[..n]);
            if req.starts_with("PUT /api/v1/vm.shutdown")
                || req.starts_with("PUT /api/v1/vmm.shutdown")
            {
                shutdown_flag.store(true, std::sync::atomic::Ordering::Release);
            }
            let _ = stream
                .write_all(
                    b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
        }
    });

    // Spawn a real long-lived child process standing in for the bare CH VMM.
    let child = Command::new("sh")
        .arg("-c")
        .arg("trap 'exit 0' TERM; while :; do sleep 0.05; done")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn stand-in bare VMM child");
    let pid = child.id();
    backend
        .bare_uffd_vms
        .insert_test_child("vm-uffd-fatal", child);
    assert_eq!(backend.bare_uffd_vms.active_count(), 1);
    assert_eq!(backend.supervisor_pid("vm-uffd-fatal"), Some(pid));

    let handle = VmmHandle {
        pid,
        api_socket: sock_path,
    };

    // Wire the same FatalFaultCallback pattern used by MetalVmManager: on an
    // unrecoverable UFFD/AEAD/R2 error, destroy the guest immediately.
    let done = Arc::new(tokio::sync::Notify::new());
    let done_tx = Arc::clone(&done);
    let backend_cb = Arc::clone(&backend);
    let handle_cb = handle.clone();
    let rt_handle = tokio::runtime::Handle::current();
    let on_fatal_fault: crate::uffd_bridge::FatalFaultCallback = Arc::new(move |_reason| {
        let backend_cb = Arc::clone(&backend_cb);
        let handle_cb = handle_cb.clone();
        let done_tx = Arc::clone(&done_tx);
        rt_handle.spawn(async move {
            backend_cb
                .destroy("vm-uffd-fatal", &handle_cb)
                .await
                .expect("destroy bare UFFD VMM on fatal fault");
            done_tx.notify_one();
        });
    });

    on_fatal_fault("injected AEAD authentication tag mismatch");
    tokio::time::timeout(Duration::from_secs(5), done.notified())
        .await
        .expect("FatalFaultCallback must terminate bare UFFD VMM promptly");
    let _ = server.await;

    assert_eq!(backend.bare_uffd_vms.active_count(), 0);
    assert_eq!(backend.supervisor_pid("vm-uffd-fatal"), None);
    assert!(
        shutdown_seen.load(std::sync::atomic::Ordering::Acquire),
        "teardown should issue clean vm.shutdown / vmm.shutdown before SIGTERM"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn hosted_guest_vmm_backend_is_vmm_exited_distinguishes_exited_from_live_and_drifted_pid() {
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    let tmp = TempDir::new().expect("tempdir");
    let backend = test_hosted_backend(tmp.path());

    // 1. Live child process -> is_vmm_exited must be false.
    let mut live_child = Command::new("sh")
        .arg("-c")
        .arg("IFS= read -r _ || true")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn live child");
    let live_pid = live_child.id();
    let live_stdin = live_child.stdin.take();
    backend
        .bare_uffd_vms
        .insert_test_child("vm-live-child", live_child);
    let live_handle = VmmHandle {
        pid: live_pid,
        api_socket: tmp.path().join("live.sock"),
    };
    assert!(
        !backend.is_vmm_exited("vm-live-child", &live_handle),
        "still-running child must not be reported as exited"
    );

    // 2. Exited child process with matching PID -> is_vmm_exited must be true
    //    across repeated polls, while a mismatched PID (handle drift) stays false.
    let exited_child = Command::new("sh")
        .arg("-c")
        .arg("exit 0")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn exited child");
    let exited_pid = exited_child.id();
    backend
        .bare_uffd_vms
        .insert_test_child("vm-exited-child", exited_child);
    let exited_handle = VmmHandle {
        pid: exited_pid,
        api_socket: tmp.path().join("exited.sock"),
    };
    let deadline = Instant::now() + Duration::from_secs(2);
    while !backend.is_vmm_exited("vm-exited-child", &exited_handle) && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        backend.is_vmm_exited("vm-exited-child", &exited_handle),
        "exited child with matching PID must be reported as exited"
    );
    assert!(
        backend.is_vmm_exited("vm-exited-child", &exited_handle),
        "repeated checks on exited child must remain true across polls"
    );

    let drifted_handle = VmmHandle {
        pid: exited_pid.saturating_add(1),
        api_socket: tmp.path().join("exited.sock"),
    };
    assert!(
        !backend.is_vmm_exited("vm-exited-child", &drifted_handle),
        "mismatched PID (handle drift) must fail closed to false"
    );
    assert!(
        !backend.is_vmm_exited("vm-unknown", &exited_handle),
        "untracked VM must fail closed to false"
    );

    // Clean up live child.
    drop(live_stdin);
    let _ = backend.destroy("vm-live-child", &live_handle).await;
    let _ = backend.destroy("vm-exited-child", &exited_handle).await;
}

#[tokio::test]
async fn standby_effective_footprint_uses_live_cgroup_rss_and_proportional_overhead() {
    let tmp = tempfile::tempdir().unwrap();
    let backend = test_hosted_backend(tmp.path());
    let cg_dir = tmp.path().join("cg-standby-1");
    std::fs::create_dir_all(&cg_dir).unwrap();

    // Spawn inert child processes to populate StandbySupervisor.
    let mut sup_child = tokio::process::Command::new("/bin/cat")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let vmm_child = tokio::process::Command::new("/bin/cat")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let stdin = sup_child.stdin.take().unwrap();
    let stdout = tokio::io::BufReader::new(sup_child.stdout.take().unwrap());
    let uid_pool = crate::uid_pool::UidPool::new(220_000, 4).unwrap();
    let uid_slot = uid_pool.allocate().unwrap();

    let standby = StandbySupervisor {
        child: SupervisorChild::from_test_children(sup_child, vmm_child),
        stdin,
        stdout,
        engine_root: tmp.path().join("engine-standby-1"),
        uid_slot,
        standby_cgroup: Some(crate::cgroup::CgroupHandle {
            path: cg_dir.clone(),
            cpu_quota_us: 100_000,
            cpu_period_us: 100_000,
            memory_max_bytes: 1_152 * 1024 * 1024,
            pids_max: 256,
        }),
        claim_uid: None,
        claim_uid_shared: false,
        custom_image: None,
        api_socket: None,
        base_shape: WarmPoolShape {
            vcpus: 1,
            memory_mib: 1_024,
            disk_gib: 120,
        },
    };

    // 1. Live RSS (70 MiB) below proportional CoW floor (96 + 40 = 136 MiB) -> floors at 136 MiB.
    std::fs::write(
        cg_dir.join("memory.current"),
        format!("{}\n", 70 * 1024 * 1024),
    )
    .unwrap();
    assert_eq!(
        backend.standby_effective_footprint_mib(&standby, 1_024, 96),
        136
    );

    // 2. Drifted standby RSS (400 MiB) above floor -> accounts live 400 MiB.
    std::fs::write(
        cg_dir.join("memory.current"),
        format!("{}\n", 400 * 1024 * 1024),
    )
    .unwrap();
    assert_eq!(
        backend.standby_effective_footprint_mib(&standby, 1_024, 96),
        400
    );

    // 3. Capped at full proportional nominal footprint (1024 + 40 = 1064 MiB).
    std::fs::write(
        cg_dir.join("memory.current"),
        format!("{}\n", 2_000 * 1024 * 1024),
    )
    .unwrap();
    assert_eq!(
        backend.standby_effective_footprint_mib(&standby, 1_024, 96),
        1_064
    );

    drop(standby);
}

#[tokio::test]
async fn warm_pool_refill_pauses_under_nvme_admission_pressure_and_resumes_when_recovered() {
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::time::Duration;

    use crate::nvme_evictor::{
        FsSpaceProbe, FsSpaceStats, NvmeEvictorConfig, NvmeEvictorMetrics, NvmePressureEvictor,
    };

    struct MutableProbe {
        total_bytes: u64,
        available_bytes: AtomicU64,
    }

    impl FsSpaceProbe for MutableProbe {
        fn probe(
            &self,
            _path: &std::path::Path,
        ) -> Result<FsSpaceStats, crate::error::WorkerError> {
            Ok(FsSpaceStats {
                total_bytes: self.total_bytes,
                available_bytes: self.available_bytes.load(Ordering::Acquire),
            })
        }
        fn dev_id(&self, _path: &std::path::Path) -> Option<u64> {
            Some(1)
        }
    }

    const GIB: u64 = 1024 * 1024 * 1024;
    let tmp = TempDir::new().expect("tempdir");
    let mut backend = test_hosted_backend(tmp.path());
    let refill_semaphore = Arc::new(tokio::sync::Semaphore::new(1));
    backend.warm_pool = Some(Arc::new(super::WarmPoolState {
        targets: vec![super::WarmPoolTarget {
            shape: WarmPoolShape {
                vcpus: 2,
                memory_mib: 2_048,
                disk_gib: 32,
            },
            count: 1,
        }],
        universal_enabled: true,
        memory_cap: crate::memory_budget::WarmPoolMemoryCap {
            max_memory_mib: None,
            max_memory_percent: Some(100),
        },
        cow_working_set_mib: 128,
        ready: Mutex::new(HashMap::new()),
        in_flight_memory_mib: std::sync::atomic::AtomicU32::new(0),
        in_flight_standbys: Mutex::new(HashMap::new()),
        refill_semaphore: Arc::clone(&refill_semaphore),
        in_flight_done: tokio::sync::Notify::new(),
        oci_lru_max: 0,
        oci_lru_ttl: Duration::from_secs(600),
        oci_targets: Mutex::new(VecDeque::new()),
        paused: AtomicBool::new(false),
        refill_notify: tokio::sync::Notify::new(),
        uid_pool: Arc::new(crate::uid_pool::UidPool::new(210_000, 4).unwrap()),
        next_seq: AtomicU64::new(1),
    }));

    // 88% used (12 GiB free) -> >85% NVMe admission gate active.
    let probe = Arc::new(MutableProbe {
        total_bytes: 100 * GIB,
        available_bytes: AtomicU64::new(12 * GIB),
    });
    let evictor = Arc::new(NvmePressureEvictor::with_probe(
        NvmeEvictorConfig {
            high_watermark_pct: 85,
            low_watermark_pct: 75,
            admission_reject_pct: 85,
            min_free_bytes: 0,
            poll_interval: Duration::from_secs(30),
        },
        vec![tmp.path().to_path_buf()],
        Arc::clone(&probe) as Arc<dyn FsSpaceProbe>,
        Arc::new(NvmeEvictorMetrics::new().unwrap()),
    ));
    backend.set_nvme_evictor(evictor);
    let backend = Arc::new(backend);

    assert!(
        backend
            .is_nvme_admission_pressured("warm_pool_refill")
            .await,
        "88% NVMe usage must pause warm-pool refills"
    );

    let loop_task = tokio::spawn(Arc::clone(&backend).warm_pool_refill_loop());
    // Wake the refill loop while NVMe is pressured and verify it stays paused
    // without acquiring a refill permit or starting any standby boot.
    if let Some(pool) = &backend.warm_pool {
        pool.refill_notify.notify_one();
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(refill_semaphore.available_permits(), 1);
    assert!(
        backend
            .warm_pool
            .as_ref()
            .unwrap()
            .in_flight_standbys
            .lock()
            .unwrap()
            .is_empty(),
        "warm-pool refill loop must not boot standbys while NVMe is >85% pressured"
    );
    loop_task.abort();
    let _ = loop_task.await;

    // Recover NVMe to 80% used (20 GiB free) -> admission gate clears.
    probe.available_bytes.store(20 * GIB, Ordering::Release);
    assert!(
        !backend
            .is_nvme_admission_pressured("warm_pool_refill")
            .await,
        "80% NVMe usage must allow warm-pool refills again"
    );
}

#[test]
fn holder_mode_disables_local_warm_pool_readiness_gate_while_preserving_direct_mode() {
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64};
    use std::time::Duration;

    use crate::warm_pool_metrics::{WarmPoolMetrics, WarmPoolReadinessReason};

    let tmp = TempDir::new().expect("tempdir");
    let make_pool = || {
        Arc::new(super::WarmPoolState {
            targets: vec![super::WarmPoolTarget {
                shape: WarmPoolShape {
                    vcpus: 2,
                    memory_mib: 1024,
                    disk_gib: 10,
                },
                count: 4,
            }],
            universal_enabled: true,
            memory_cap: crate::memory_budget::WarmPoolMemoryCap {
                max_memory_mib: None,
                max_memory_percent: Some(100),
            },
            cow_working_set_mib: 128,
            ready: Mutex::new(HashMap::new()),
            in_flight_memory_mib: AtomicU32::new(0),
            in_flight_standbys: Mutex::new(HashMap::new()),
            refill_semaphore: Arc::new(tokio::sync::Semaphore::new(1)),
            in_flight_done: tokio::sync::Notify::new(),
            oci_lru_max: 0,
            oci_lru_ttl: Duration::from_secs(600),
            oci_targets: Mutex::new(VecDeque::new()),
            paused: AtomicBool::new(false),
            refill_notify: tokio::sync::Notify::new(),
            uid_pool: Arc::new(crate::uid_pool::UidPool::new(210_000, 4).unwrap()),
            next_seq: AtomicU64::new(1),
        })
    };

    // Direct mode (holder: None): warm-pool target_total is advertised and
    // /v1/readyz fails closed until the first standby boots.
    let mut direct_backend = test_hosted_backend(tmp.path());
    direct_backend.warm_pool = Some(make_pool());
    let direct_metrics = Arc::new(WarmPoolMetrics::new().expect("direct metrics"));
    direct_backend.set_warm_pool_metrics(Arc::clone(&direct_metrics));
    let direct_readiness = direct_metrics.readiness();
    assert_eq!(direct_readiness.target_total, 4);
    assert!(!direct_readiness.ready);
    assert_eq!(
        direct_readiness.reason,
        WarmPoolReadinessReason::WarmPoolAwaitingFirstBoot
    );

    // Holder mode (holder: Some): holder-supervised warm-pool standbys are
    // enabled so set_warm_pool_metrics advertises target_total = 4 and
    // /v1/readyz waits for the first standby boot just like direct mode.
    let holder = Arc::new(crate::holder_client::HolderBridge::for_test(
        tmp.path().join("holder.sock"),
    ));
    let mut holder_backend = test_hosted_backend(tmp.path()).with_holder(holder);
    holder_backend.warm_pool = Some(make_pool());
    let holder_metrics = Arc::new(WarmPoolMetrics::new().expect("holder metrics"));
    holder_backend.set_warm_pool_metrics(Arc::clone(&holder_metrics));
    let holder_readiness = holder_metrics.readiness();
    assert_eq!(holder_readiness.target_total, 4);
    assert!(!holder_readiness.ready);
    assert_eq!(
        holder_readiness.reason,
        WarmPoolReadinessReason::WarmPoolAwaitingFirstBoot
    );
}

#[tokio::test]
async fn take_warm_standby_skips_golden_shared_prebooted_uid_without_inline_binding() {
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64};
    use std::time::Duration;

    use crate::hosted_guest::{WarmPoolKey, WarmPoolState, WarmPoolTarget};

    let tmp = tempfile::tempdir().unwrap();
    let shape = WarmPoolShape {
        vcpus: 1,
        memory_mib: 1_024,
        disk_gib: 32,
    };
    let mut backend = test_hosted_backend(tmp.path());
    backend.warm_pool = Some(Arc::new(WarmPoolState {
        targets: vec![WarmPoolTarget { shape, count: 4 }],
        universal_enabled: true,
        memory_cap: crate::memory_budget::WarmPoolMemoryCap {
            max_memory_mib: None,
            max_memory_percent: Some(100),
        },
        cow_working_set_mib: 128,
        ready: Mutex::new(HashMap::new()),
        in_flight_memory_mib: AtomicU32::new(0),
        in_flight_standbys: Mutex::new(HashMap::new()),
        refill_semaphore: Arc::new(tokio::sync::Semaphore::new(1)),
        in_flight_done: tokio::sync::Notify::new(),
        oci_lru_max: 0,
        oci_lru_ttl: Duration::from_secs(600),
        oci_targets: Mutex::new(VecDeque::new()),
        paused: AtomicBool::new(false),
        refill_notify: tokio::sync::Notify::new(),
        uid_pool: Arc::new(crate::uid_pool::UidPool::new(210_000, 4).unwrap()),
        next_seq: AtomicU64::new(1),
    }));
    let key = WarmPoolKey::for_launch(shape, None, false);

    let make_standby = |name: &str, claim_uid: &str, claim_uid_shared: bool| {
        let mut sup_child = tokio::process::Command::new("/bin/cat")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let vmm_child = tokio::process::Command::new("/bin/cat")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let stdin = sup_child.stdin.take().unwrap();
        let stdout = tokio::io::BufReader::new(sup_child.stdout.take().unwrap());
        let uid_pool = crate::uid_pool::UidPool::new(220_000, 4).unwrap();
        let uid_slot = uid_pool.allocate().unwrap();
        StandbySupervisor {
            child: SupervisorChild::from_test_children(sup_child, vmm_child),
            stdin,
            stdout,
            engine_root: tmp.path().join(name),
            uid_slot,
            standby_cgroup: None,
            claim_uid: Some(claim_uid.to_owned()),
            claim_uid_shared,
            custom_image: None,
            api_socket: None,
            base_shape: shape,
        }
    };

    {
        let pool = backend.warm_pool.as_ref().unwrap();
        let mut ready = pool.ready.lock().unwrap();
        let queue = ready.entry(key.clone()).or_default();
        queue.push_back(make_standby(
            "golden-shared",
            "06f1fb58-d731-4a2d-9b11-a92e5024ef02",
            true,
        ));
        queue.push_back(make_standby(
            "cold-unique",
            "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
            false,
        ));
    }

    // Without inline_binding (`allow_shared_prebooted_uid = false`), the
    // golden-backed standby with a shared prebooted_claim_uid is skipped and
    // only the unique cold-booted standby is returned.
    let first = backend
        .take_warm_standby(&key, false)
        .expect("unique cold-booted standby should be claimed");
    assert!(!first.claim_uid_shared);
    assert_eq!(
        first.claim_uid.as_deref(),
        Some("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
    );

    // A second non-inline claim must get None rather than the remaining
    // golden-backed standby.
    assert!(backend.take_warm_standby(&key, false).is_none());

    // An inline-bound create (`allow_shared_prebooted_uid = true`) can still
    // claim the golden-backed standby that remained in the pool.
    let second = backend
        .take_warm_standby(&key, true)
        .expect("inline-bound create should claim golden-backed standby");
    assert!(second.claim_uid_shared);
    assert_eq!(
        second.claim_uid.as_deref(),
        Some("06f1fb58-d731-4a2d-9b11-a92e5024ef02")
    );
}

#[tokio::test]
async fn with_holder_preserves_universal_warm_pool_for_multi_shape_claims() {
    use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64};
    use std::time::Duration;

    use crate::hosted_guest::{WarmPoolKey, WarmPoolState, WarmPoolTarget};
    use crate::hosted_guest_warm_pool::{
        UNIVERSAL_WARM_POOL_BASE_SHAPE, canonical_warm_pool_shape,
    };

    let tmp = tempfile::tempdir().unwrap();
    let mut backend = test_hosted_backend(tmp.path());
    backend.warm_pool = Some(Arc::new(WarmPoolState {
        targets: vec![WarmPoolTarget {
            shape: UNIVERSAL_WARM_POOL_BASE_SHAPE,
            count: 13,
        }],
        universal_enabled: true,
        memory_cap: crate::memory_budget::WarmPoolMemoryCap {
            max_memory_mib: None,
            max_memory_percent: None,
        },
        cow_working_set_mib: 192,
        ready: Mutex::new(HashMap::new()),
        in_flight_memory_mib: AtomicU32::new(0),
        in_flight_standbys: Mutex::new(HashMap::new()),
        refill_semaphore: Arc::new(tokio::sync::Semaphore::new(2)),
        in_flight_done: tokio::sync::Notify::new(),
        oci_lru_max: 0,
        oci_lru_ttl: Duration::from_secs(60),
        oci_targets: Mutex::new(std::collections::VecDeque::new()),
        paused: AtomicBool::new(false),
        refill_notify: tokio::sync::Notify::new(),
        uid_pool: Arc::new(crate::uid_pool::UidPool::new(220_000, 16).unwrap()),
        next_seq: AtomicU64::new(0),
    }));

    let holder = Arc::new(crate::holder_client::HolderBridge::for_test(
        tmp.path().join("holder.sock"),
    ));
    let backend = backend.with_holder(holder);
    let pool = backend.warm_pool.as_ref().expect("warm pool present");
    assert!(
        pool.universal_enabled,
        "holder mode must preserve universal warm-pool collapsing so all eligible shapes hit the warm pool"
    );
    assert_eq!(
        pool.targets,
        vec![WarmPoolTarget {
            shape: UNIVERSAL_WARM_POOL_BASE_SHAPE,
            count: 13,
        }]
    );

    // Every standard Prod shape (2c/4G/120G, 4c/8G/120G, 8c/16G/120G) must
    // map onto UNIVERSAL_WARM_POOL_BASE_SHAPE and hit the ready queue.
    for (vcpus, memory_mib, disk_gib) in [(2, 4096, 120), (4, 8192, 120), (8, 16384, 120)] {
        let req = WarmPoolShape {
            vcpus,
            memory_mib,
            disk_gib,
        };
        let canonical = canonical_warm_pool_shape(req, pool.universal_enabled);
        assert_eq!(canonical, UNIVERSAL_WARM_POOL_BASE_SHAPE);

        let key = WarmPoolKey::for_launch(canonical, None, false);
        let mut sup_child = tokio::process::Command::new("/bin/cat")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let vmm_child = tokio::process::Command::new("/bin/cat")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let stdin = sup_child.stdin.take().unwrap();
        let stdout = tokio::io::BufReader::new(sup_child.stdout.take().unwrap());
        let uid_slot = pool.uid_pool.allocate().unwrap();
        pool.ready
            .lock()
            .unwrap()
            .entry(key.clone())
            .or_default()
            .push_back(StandbySupervisor {
                child: SupervisorChild::from_test_children(sup_child, vmm_child),
                stdin,
                stdout,
                engine_root: tmp.path().join(format!("standby-{vcpus}-{memory_mib}")),
                uid_slot,
                standby_cgroup: None,
                claim_uid: Some("claim-1".to_owned()),
                claim_uid_shared: false,
                custom_image: None,
                api_socket: None,
                base_shape: UNIVERSAL_WARM_POOL_BASE_SHAPE,
            });

        assert!(
            backend.take_warm_standby(&key, true).is_some(),
            "shape {vcpus}c/{memory_mib}MiB/{disk_gib}GiB should claim universal standby"
        );
    }
}

#[tokio::test]
async fn reap_dead_warm_standbys_evicts_exited_and_preserves_live_standbys() {
    use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64};
    use std::time::Duration;

    use crate::hosted_guest::{WarmPoolKey, WarmPoolState, WarmPoolTarget};
    use crate::hosted_guest_warm_pool::UNIVERSAL_WARM_POOL_BASE_SHAPE;

    let tmp = tempfile::tempdir().unwrap();
    let mut backend = test_hosted_backend(tmp.path());
    backend.warm_pool = Some(Arc::new(WarmPoolState {
        targets: vec![WarmPoolTarget {
            shape: UNIVERSAL_WARM_POOL_BASE_SHAPE,
            count: 2,
        }],
        universal_enabled: true,
        memory_cap: crate::memory_budget::WarmPoolMemoryCap {
            max_memory_mib: None,
            max_memory_percent: None,
        },
        cow_working_set_mib: 192,
        ready: Mutex::new(HashMap::new()),
        in_flight_memory_mib: AtomicU32::new(0),
        in_flight_standbys: Mutex::new(HashMap::new()),
        refill_semaphore: Arc::new(tokio::sync::Semaphore::new(2)),
        in_flight_done: tokio::sync::Notify::new(),
        oci_lru_max: 0,
        oci_lru_ttl: Duration::from_secs(60),
        oci_targets: Mutex::new(std::collections::VecDeque::new()),
        paused: AtomicBool::new(false),
        refill_notify: tokio::sync::Notify::new(),
        uid_pool: Arc::new(crate::uid_pool::UidPool::new(220_000, 8).unwrap()),
        next_seq: AtomicU64::new(0),
    }));

    let key = WarmPoolKey::for_launch(UNIVERSAL_WARM_POOL_BASE_SHAPE, None, false);
    let spawn_standby = |cmd: &str, name: &str| {
        let mut sup_child = tokio::process::Command::new(cmd)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let vmm_child = tokio::process::Command::new("/bin/cat")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let stdin = sup_child.stdin.take().unwrap();
        let stdout = tokio::io::BufReader::new(sup_child.stdout.take().unwrap());
        let uid_slot = backend
            .warm_pool
            .as_ref()
            .unwrap()
            .uid_pool
            .allocate()
            .unwrap();
        StandbySupervisor {
            child: SupervisorChild::from_test_children(sup_child, vmm_child),
            stdin,
            stdout,
            engine_root: tmp.path().join(name),
            uid_slot,
            standby_cgroup: None,
            claim_uid: Some(name.to_owned()),
            claim_uid_shared: false,
            custom_image: None,
            api_socket: None,
            base_shape: UNIVERSAL_WARM_POOL_BASE_SHAPE,
        }
    };

    {
        let pool = backend.warm_pool.as_ref().unwrap();
        let mut ready = pool.ready.lock().unwrap();
        let queue = ready.entry(key.clone()).or_default();
        queue.push_back(spawn_standby("/bin/true", "exited-standby"));
        queue.push_back(spawn_standby("/bin/cat", "live-standby"));
    }

    // Give `/bin/true` a moment to exit before sweeping.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let evicted = backend.reap_dead_warm_standbys().await;
    assert_eq!(evicted, 1, "exited standby must be evicted proactively");

    let claimed = backend
        .take_warm_standby(&key, true)
        .expect("live standby must remain claimable");
    assert_eq!(claimed.claim_uid.as_deref(), Some("live-standby"));
}

#[test]
fn stage_cached_oci_image_into_engine_root_restages_on_restart_and_refuses_symlinks() {
    use std::os::unix::fs::PermissionsExt as _;

    use crate::hosted_guest::{CachedOciImage, stage_cached_oci_image_into_engine_root};

    let tmp = tempfile::tempdir().unwrap();
    let cache_dir = tmp.path().join("oci-cache");
    std::fs::create_dir_all(&cache_dir).unwrap();
    std::fs::write(cache_dir.join("image.raw"), b"fake-oci-image-disk").unwrap();
    std::fs::write(cache_dir.join("record.json"), b"{}").unwrap();
    std::fs::set_permissions(
        cache_dir.join("image.raw"),
        std::fs::Permissions::from_mode(0o444),
    )
    .unwrap();
    std::fs::set_permissions(
        cache_dir.join("record.json"),
        std::fs::Permissions::from_mode(0o444),
    )
    .unwrap();

    let engine_root = tmp.path().join("engine-root");
    std::fs::create_dir_all(&engine_root).unwrap();
    let cached = CachedOciImage {
        image_ref: "docker.io/library/ubuntu:24.04".to_owned(),
        build_id: "build-123".to_owned(),
        cache_dir,
        erofs_layer_disks: Vec::new(),
    };
    let uid = crate::fs_guard::current_euid();

    // First boot stages `<engine_root>/image-disks/custom/{image.raw,record.json}`.
    let (custom_dir_1, layers_1) =
        stage_cached_oci_image_into_engine_root(&cached, &engine_root, uid, uid)
            .expect("first OCI stage should succeed");
    assert!(layers_1.is_empty());
    assert!(custom_dir_1.join("image.raw").exists());
    // Plant a stale marker to prove restart resets `image-disks` cleanly.
    std::fs::write(custom_dir_1.join("stale.tmp"), b"stale").unwrap();

    // Second boot into the same `engine_root` (restart / stop -> start) must
    // reset and restage cleanly instead of failing on existing `image-disks`.
    let (custom_dir_2, layers_2) =
        stage_cached_oci_image_into_engine_root(&cached, &engine_root, uid, uid)
            .expect("second OCI stage into existing engine_root should succeed");
    assert!(layers_2.is_empty());
    assert!(custom_dir_2.join("image.raw").exists());
    assert!(
        !custom_dir_2.join("stale.tmp").exists(),
        "stale files inside image-disks must be cleared on restage"
    );

    // Symlink at `<engine_root>/image-disks` must be refused fail-closed.
    std::fs::remove_dir_all(engine_root.join("image-disks")).unwrap();
    let outside = tmp.path().join("outside-target");
    std::fs::create_dir_all(&outside).unwrap();
    std::os::unix::fs::symlink(&outside, engine_root.join("image-disks")).unwrap();
    let err = stage_cached_oci_image_into_engine_root(&cached, &engine_root, uid, uid)
        .expect_err("symlink at image-disks must be rejected");
    assert!(
        err.to_string().contains("refusing to reset non-directory"),
        "unexpected error: {err}"
    );
    assert!(
        outside.exists(),
        "symlink target must never be removed when refusing symlink"
    );
}

#[tokio::test]
async fn memory_convergence_cleanup_detaches_guest_volumes_before_stop_and_avoids_double_rollback()
{
    use std::os::unix::fs::MetadataExt as _;
    use std::process::Stdio;
    use tokio::io::BufReader;
    use tokio::process::Command;

    let tmp = tempfile::tempdir().expect("tempdir");
    let state_root = tmp.path().join("state");
    let volumes_dir = state_root.join("volumes");
    let standby_engine_root = state_root.join("r/w0-conv");
    std::fs::create_dir_all(&volumes_dir).expect("create volumes_dir");
    std::fs::create_dir_all(&standby_engine_root).expect("create standby_engine_root");

    let canonical_vol = volumes_dir.join("vol-conv.raw");
    std::fs::write(&canonical_vol, b"persistent-ext4-data").expect("write canonical vol");
    let uid = crate::fs_guard::current_euid();

    crate::hosted_guest_volumes::prepare_vm_hotplug_volumes_dir(&standby_engine_root, uid, uid)
        .expect("prepare hotplug dir");
    let extra_volumes = vec![crate::vmm::VmmExtraVolume {
        volume_id: "vol-conv".to_owned(),
        host_path: canonical_vol.clone(),
        serial: "CWVOL0".to_owned(),
        mount_path: "/mnt/data".to_owned(),
        read_only: false,
        direct_io: true,
    }];
    let _staged = crate::hosted_guest_volumes::stage_warm_attach_volumes(
        &extra_volumes,
        &volumes_dir,
        &standby_engine_root,
        uid,
        uid,
    )
    .expect("stage volume hard link");
    assert_eq!(
        std::fs::symlink_metadata(&canonical_vol)
            .expect("stat after stage")
            .nlink(),
        2
    );

    let mut staged_volumes_guard = Some(
        crate::hosted_guest_volumes::StagedWarmAttachVolumesGuard::with_owner_rollback(
            standby_engine_root.clone(),
            extra_volumes.clone(),
            volumes_dir.clone(),
            uid,
            uid,
        ),
    );

    // Fake activated standby supervisor: logs every live stdin command, replies
    // `volumes_detached`, and logs `sigterm` when stopped.
    let event_log = tmp.path().join("events.log");
    let script = r#"
LOG="$1"
trap 'echo sigterm >> "$LOG"; exit 0' TERM
while IFS= read -r line; do
    echo "cmd:$line" >> "$LOG"
    echo '{"status":"volumes_detached"}'
done
sleep 30
"#;
    let sup = Command::new("sh")
        .arg("-c")
        .arg(script)
        .arg("sh")
        .arg(&event_log)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn fake standby supervisor");
    let launcher = Command::new("sh")
        .arg("-c")
        .arg("exit 0")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn fake launcher");

    let mut child = SupervisorChild::from_test_children(sup, launcher);
    let stdin = child.stdin.take().expect("supervisor stdin");
    let stdout = BufReader::new(child.stdout.take().expect("supervisor stdout"));

    let warm_uid_pool = Arc::new(crate::uid_pool::UidPool::new(uid, 1).expect("warm uid pool"));
    let standby_uid_slot = warm_uid_pool.allocate().expect("allocate standby uid slot");
    assert!(
        warm_uid_pool.allocate().is_err(),
        "standby uid slot must be held until cleanup finishes"
    );

    super::cleanup_memory_convergence_standby(
        super::MemoryConvergenceStandbyCleanup {
            vm_id: "vm-conv-1".to_owned(),
            child,
            stdin,
            stdout,
            runtime_logs: Arc::new(crate::hosted_guest_sleep::RuntimeLogStore::default()),
            warm_attach_volumes: true,
            engine_root: standby_engine_root.clone(),
            updated_cgroup: None,
            standby_cgroup: None,
            uid_slot: standby_uid_slot,
            warm_uid_pool: Some(Arc::clone(&warm_uid_pool)),
            cgroups: None,
        },
        &mut staged_volumes_guard,
    )
    .await;

    // 1. `DetachVolumes` MUST have been sent to the guest strictly BEFORE
    //    SIGTERM/stop killed the standby.
    let log_text = std::fs::read_to_string(&event_log).expect("read event log");
    let lines: Vec<&str> = log_text.lines().collect();
    let detach_idx = lines
        .iter()
        .position(|line| line.contains("\"cmd\":\"detach_volumes\""))
        .unwrap_or_else(|| panic!("expected detach_volumes before stop, got: {lines:?}"));
    let term_idx = lines
        .iter()
        .position(|line| *line == "sigterm")
        .unwrap_or_else(|| panic!("expected sigterm stop event, got: {lines:?}"));
    assert!(
        detach_idx < term_idx,
        "detach_volumes must run strictly before stopping standby; events={lines:?}"
    );

    // 2. `staged_volumes_guard` MUST be consumed/disarmed (None) and canonical
    //    nlink restored to 1, preventing any double-rollback when the outer
    //    scope drops `staged_volumes_guard`.
    assert!(
        staged_volumes_guard.is_none(),
        "cleanup_memory_convergence_standby must consume staged_volumes_guard via take()"
    );
    assert_eq!(
        std::fs::symlink_metadata(&canonical_vol)
            .expect("stat after cleanup")
            .nlink(),
        1
    );
    // 3. `standby.uid_slot` must be released back to `warm_uid_pool` after
    //    volume rollback completes.
    let reallocated_slot = warm_uid_pool
        .allocate()
        .expect("standby uid_slot must be released back to warm_uid_pool");
    assert_eq!(reallocated_slot.uid, standby_uid_slot.uid);
    warm_uid_pool.release(reallocated_slot);

    // Re-create a hard link at the same path to prove dropping the consumed
    // `Option<StagedWarmAttachVolumesGuard>` does NOT perform a second rollback.
    std::fs::create_dir_all(&standby_engine_root).expect("recreate engine_root");
    crate::hosted_guest_volumes::prepare_vm_hotplug_volumes_dir(&standby_engine_root, uid, uid)
        .expect("re-prepare hotplug dir");
    let _restaged = crate::hosted_guest_volumes::stage_warm_attach_volumes(
        &extra_volumes,
        &volumes_dir,
        &standby_engine_root,
        uid,
        uid,
    )
    .expect("restage volume");
    drop(staged_volumes_guard);
    assert_eq!(
        std::fs::symlink_metadata(&canonical_vol)
            .expect("stat after dropping consumed guard")
            .nlink(),
        2,
        "dropping consumed staged_volumes_guard must be a no-op (no double-rollback)"
    );
    crate::hosted_guest_volumes::cleanup_staged_warm_attach_volumes(&standby_engine_root);
}

#[test]
fn hosted_guest_vmm_backend_tap_interface_exposes_host_egress_uid_for_adopted_and_active_vms() {
    use crate::holder_client::HolderVmMetadata;
    use crate::vmm::{AdoptedVmmRegistration, VmTapInterface};

    let tmp = TempDir::new().expect("tempdir");

    // 1. Without an egress interface configured, tap_interface returns None.
    let unconfigured = test_hosted_backend(tmp.path());
    unconfigured.register_adopted_vm(
        "vm-adopted-no-iface",
        AdoptedVmmRegistration {
            metadata: HolderVmMetadata {
                holder_vm_token: "tok-1".into(),
                holder_vm_id: None,
                supervisor_pid: 41001,
                supervisor_start_ticks: 100,
                launcher_pid: None,
                launcher_start_ticks: None,
                cgroup_path: None,
            },
            vmm_pid: 41002,
            engine_root: Some(tmp.path().to_path_buf()),
            vsock_socket: tmp.path().join("vsock.sock"),
            owner_uid: 200_010,
            #[cfg(target_os = "linux")]
            supervisor_stdin: None,
            #[cfg(target_os = "linux")]
            supervisor_stdout: None,
        },
    );
    assert_eq!(unconfigured.tap_interface("vm-adopted-no-iface"), None);

    // 2. With egress_interface configured (e.g. Pod eth0), tap_interface
    //    exposes HostEgressUid for adopted VMs and None for unknown VMs.
    let backend = test_hosted_backend(tmp.path()).with_egress_interface(Some("eth0".to_owned()));
    assert_eq!(backend.egress_interface(), Some("eth0"));
    assert_eq!(backend.tap_interface("vm-unknown"), None);

    backend.register_adopted_vm(
        "vm-adopted-prod",
        AdoptedVmmRegistration {
            metadata: HolderVmMetadata {
                holder_vm_token: "tok-2".into(),
                holder_vm_id: None,
                supervisor_pid: 42001,
                supervisor_start_ticks: 200,
                launcher_pid: None,
                launcher_start_ticks: None,
                cgroup_path: None,
            },
            vmm_pid: 42002,
            engine_root: Some(tmp.path().to_path_buf()),
            vsock_socket: tmp.path().join("vsock-2.sock"),
            owner_uid: 200_042,
            #[cfg(target_os = "linux")]
            supervisor_stdin: None,
            #[cfg(target_os = "linux")]
            supervisor_stdout: None,
        },
    );
    assert_eq!(
        backend.tap_interface("vm-adopted-prod"),
        Some(VmTapInterface::HostEgressUid {
            ifname: "eth0".to_owned(),
            owner_uid: 200_042,
        })
    );

    // 3. In split-Pod holder mode, tap_interface exposes HostEgressUid with an
    //    empty ifname so cw-metal-holder discovers the outbound netdev inside
    //    its own Pod netns rather than assuming the worker Pod's netdev name.
    let holder = Arc::new(crate::holder_client::HolderBridge::for_test(
        tmp.path().join("holder.sock"),
    ));
    let holder_backend = test_hosted_backend(tmp.path()).with_holder(holder);
    holder_backend.register_adopted_vm(
        "vm-holder-prod",
        AdoptedVmmRegistration {
            metadata: HolderVmMetadata {
                holder_vm_token: "tok-3".into(),
                holder_vm_id: None,
                supervisor_pid: 43001,
                supervisor_start_ticks: 300,
                launcher_pid: None,
                launcher_start_ticks: None,
                cgroup_path: None,
            },
            vmm_pid: 43002,
            engine_root: Some(tmp.path().to_path_buf()),
            vsock_socket: tmp.path().join("vsock-3.sock"),
            owner_uid: 200_099,
            #[cfg(target_os = "linux")]
            supervisor_stdin: None,
            #[cfg(target_os = "linux")]
            supervisor_stdout: None,
        },
    );
    assert_eq!(
        holder_backend.tap_interface("vm-holder-prod"),
        Some(VmTapInterface::HostEgressUid {
            ifname: String::new(),
            owner_uid: 200_099,
        })
    );
}

#[tokio::test]
async fn destroy_with_attached_volumes_falls_back_to_graceful_stop_when_detach_volumes_fails() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, BufReader};
    use tokio::net::UnixListener;
    use tokio::process::Command;

    let tmp = tempfile::tempdir().expect("tempdir");
    let state_root = tmp.path().join("state");
    let engine_root = state_root.join("r/0-vol-destroy-fallback");
    std::fs::create_dir_all(&engine_root).expect("create engine_root");

    let api_sock = tmp.path().join("ch-api.sock");
    let listener = UnixListener::bind(&api_sock).expect("bind fake ch api");
    let api_requests: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let api_requests_srv = Arc::clone(&api_requests);
    let api_task = tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            let mut buf = [0_u8; 1024];
            let n = conn.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let first_line = req.lines().next().unwrap_or_default().to_owned();
            api_requests_srv.lock().unwrap().push(first_line);
            let _ = conn
                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                .await;
        }
    });

    // Fake supervisor: returns an Error for `detach_volumes` and records whether
    // `destroy` was sent before graceful `SIGTERM` arrived.
    let event_log = tmp.path().join("events.log");
    let script = r#"
LOG="$1"
trap 'echo sigterm >> "$LOG"; exit 0' TERM
while IFS= read -r line; do
    echo "cmd:$line" >> "$LOG"
    echo '{"status":"error","message":"guest detach failed"}'
done
sleep 30
"#;
    let sup = Command::new("sh")
        .arg("-c")
        .arg(script)
        .arg("sh")
        .arg(&event_log)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn fake supervisor");
    let launcher = Command::new("sh")
        .arg("-c")
        .arg("exit 0")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn fake launcher");

    let mut child = SupervisorChild::from_test_children(sup, launcher);
    let stdin = child.stdin.take().expect("stdin");
    let stdout = BufReader::new(child.stdout.take().expect("stdout"));
    let pid = child.id().expect("pid");

    let backend = test_hosted_backend(&state_root);
    let live = SupervisorLiveBridge::spawn(
        "vm-vol-destroy-fallback".to_owned(),
        stdin,
        stdout,
        Arc::clone(&backend.runtime_logs),
    );
    backend
        .engine_roots
        .lock()
        .unwrap()
        .insert("vm-vol-destroy-fallback".to_owned(), (engine_root, 200_000));
    backend.vms.lock().unwrap().insert(
        "vm-vol-destroy-fallback".to_owned(),
        super::ActiveHostedVm {
            child,
            vmm_pid: pid,
            vsock_root: tmp.path().to_path_buf(),
            vsock_socket: tmp.path().join("vsock.sock"),
            owner_uid: 200_000,
            live,
            has_attached_volumes: true,
        },
    );

    backend
        .destroy(
            "vm-vol-destroy-fallback",
            &VmmHandle {
                pid,
                api_socket: api_sock,
            },
        )
        .await
        .expect("destroy must succeed via graceful supervisor stop fallback");
    api_task.abort();

    let log_text = std::fs::read_to_string(&event_log).expect("read event log");
    let lines: Vec<&str> = log_text.lines().collect();
    assert!(
        lines
            .iter()
            .any(|l| l.contains("\"cmd\":\"detach_volumes\"")),
        "destroy must attempt detach_volumes first; events={lines:?}"
    );
    assert!(
        !lines.iter().any(|l| l.contains("\"cmd\":\"destroy\"")),
        "destroy must NOT send fast discard-guest-state command when detach_volumes failed; events={lines:?}"
    );
    assert!(
        lines.contains(&"sigterm"),
        "destroy must fall back to graceful SIGTERM supervisor stop; events={lines:?}"
    );
    assert!(
        api_requests.lock().unwrap().is_empty(),
        "destroy must NOT issue immediate vm.shutdown over CH API when detach_volumes failed; api={:?}",
        *api_requests.lock().unwrap()
    );
}

#[tokio::test]
async fn destroy_with_attached_volumes_uses_fast_shutdown_after_confirmed_detach() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, BufReader};
    use tokio::net::UnixListener;
    use tokio::process::Command;

    let tmp = tempfile::tempdir().expect("tempdir");
    let state_root = tmp.path().join("state");
    let engine_root = state_root.join("r/0-vol-destroy-fast");
    std::fs::create_dir_all(&engine_root).expect("create engine_root");

    let event_log = tmp.path().join("events-fast.log");
    let event_log_srv = event_log.clone();
    let api_sock = tmp.path().join("ch-api-fast.sock");
    let listener = UnixListener::bind(&api_sock).expect("bind fake ch api");
    let api_requests: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let api_requests_srv = Arc::clone(&api_requests);
    let api_task = tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            let mut buf = [0_u8; 1024];
            let n = conn.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let first_line = req.lines().next().unwrap_or_default().to_owned();
            api_requests_srv.lock().unwrap().push(first_line);
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
            while tokio::time::Instant::now() < deadline {
                if std::fs::read_to_string(&event_log_srv)
                    .map(|s| s.contains("\"cmd\":\"destroy\""))
                    .unwrap_or(false)
                {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            let _ = conn
                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                .await;
        }
    });

    let script = r#"
LOG="$1"
trap 'echo sigterm >> "$LOG"; exit 0' TERM
while IFS= read -r line; do
    echo "cmd:$line" >> "$LOG"
    case "$line" in
        *detach_volumes*) echo '{"status":"volumes_detached"}' ;;
        *destroy*) exit 0 ;;
    esac
done
"#;
    let sup = Command::new("sh")
        .arg("-c")
        .arg(script)
        .arg("sh")
        .arg(&event_log)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn fake supervisor");
    let launcher = Command::new("sh")
        .arg("-c")
        .arg("exit 0")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn fake launcher");

    let mut child = SupervisorChild::from_test_children(sup, launcher);
    let stdin = child.stdin.take().expect("stdin");
    let stdout = BufReader::new(child.stdout.take().expect("stdout"));
    let pid = child.id().expect("pid");

    let backend = test_hosted_backend(&state_root);
    let live = SupervisorLiveBridge::spawn(
        "vm-vol-destroy-fast".to_owned(),
        stdin,
        stdout,
        Arc::clone(&backend.runtime_logs),
    );
    backend
        .engine_roots
        .lock()
        .unwrap()
        .insert("vm-vol-destroy-fast".to_owned(), (engine_root, 200_000));
    backend.vms.lock().unwrap().insert(
        "vm-vol-destroy-fast".to_owned(),
        super::ActiveHostedVm {
            child,
            vmm_pid: pid,
            vsock_root: tmp.path().to_path_buf(),
            vsock_socket: tmp.path().join("vsock.sock"),
            owner_uid: 200_000,
            live,
            has_attached_volumes: true,
        },
    );

    backend
        .destroy(
            "vm-vol-destroy-fast",
            &VmmHandle {
                pid,
                api_socket: api_sock,
            },
        )
        .await
        .expect("destroy must succeed via fast shutdown after confirmed detach");
    api_task.abort();

    let log_text = std::fs::read_to_string(&event_log).expect("read event log");
    let lines: Vec<&str> = log_text.lines().collect();
    let detach_idx = lines
        .iter()
        .position(|l| l.contains("\"cmd\":\"detach_volumes\""))
        .expect("detach_volumes command");
    let destroy_idx = lines
        .iter()
        .position(|l| l.contains("\"cmd\":\"destroy\""))
        .expect("fast destroy command after confirmed detach");
    assert!(detach_idx < destroy_idx);
    let api = api_requests.lock().unwrap().clone();
    assert!(
        api.iter()
            .any(|r| r.starts_with("PUT /api/v1/vm.shutdown ")),
        "confirmed detach should proceed to fast vm.shutdown; api={api:?}"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn cleanup_memory_convergence_standby_returns_false_and_quarantines_when_holder_teardown_fails()
 {
    use tokio::io::BufReader;
    use tokio::process::Command;

    let tmp = tempfile::tempdir().expect("tempdir");
    let state_root = tmp.path().join("state");
    let volumes_dir = state_root.join("volumes");
    let standby_engine_root = state_root.join("r/w0-conv-fail");
    std::fs::create_dir_all(&volumes_dir).expect("create volumes_dir");
    std::fs::create_dir_all(&standby_engine_root).expect("create standby_engine_root");

    let canonical_vol = volumes_dir.join("vol-conv-fail.raw");
    std::fs::write(&canonical_vol, b"live-vmm-data").expect("write canonical vol");
    let uid = crate::fs_guard::current_euid();

    crate::hosted_guest_volumes::prepare_vm_hotplug_volumes_dir(&standby_engine_root, uid, uid)
        .expect("prepare hotplug dir");
    let extra_volumes = vec![crate::vmm::VmmExtraVolume {
        volume_id: "vol-conv-fail".to_owned(),
        host_path: canonical_vol.clone(),
        serial: "CWVOL0".to_owned(),
        mount_path: "/mnt/data".to_owned(),
        read_only: false,
        direct_io: true,
    }];
    let _staged = crate::hosted_guest_volumes::stage_warm_attach_volumes(
        &extra_volumes,
        &volumes_dir,
        &standby_engine_root,
        uid,
        uid,
    )
    .expect("stage volume hard link");

    let mut staged_volumes_guard = Some(
        crate::hosted_guest_volumes::StagedWarmAttachVolumesGuard::with_owner_rollback(
            standby_engine_root.clone(),
            extra_volumes,
            volumes_dir,
            uid,
            uid,
        ),
    );

    // Pipe endpoints from a short-lived helper so `SupervisorLiveBridge` can
    // complete `detach_volumes` while holder `TeardownVm` fails on missing sock.
    let mut pipe_child = Command::new("sh")
        .arg("-c")
        .arg("IFS= read -r _; echo '{\"status\":\"volumes_detached\"}'")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn pipe helper");
    let stdin = pipe_child.stdin.take().expect("stdin");
    let stdout = BufReader::new(pipe_child.stdout.take().expect("stdout"));

    let unreachable_bridge = Arc::new(crate::holder_client::HolderBridge::for_test(
        tmp.path().join("missing-holder.sock"),
    ));
    let child = SupervisorChild::from_holder_for_test(
        unreachable_bridge,
        "standby-conv-fail".to_owned(),
        crate::holder_client::HolderVmMetadata {
            holder_vm_id: Some("standby-conv-fail".to_owned()),
            holder_vm_token: "tok-conv-fail".to_owned(),
            supervisor_pid: 42_010,
            supervisor_start_ticks: 1,
            launcher_pid: None,
            launcher_start_ticks: None,
            cgroup_path: None,
        },
        None,
        None,
    );

    let warm_uid_pool = Arc::new(crate::uid_pool::UidPool::new(uid, 1).expect("warm uid pool"));
    let standby_uid_slot = warm_uid_pool.allocate().expect("allocate standby uid slot");

    let child_stopped = super::cleanup_memory_convergence_standby(
        super::MemoryConvergenceStandbyCleanup {
            vm_id: "vm-conv-fail".to_owned(),
            child,
            stdin,
            stdout,
            runtime_logs: Arc::new(crate::hosted_guest_sleep::RuntimeLogStore::default()),
            warm_attach_volumes: true,
            engine_root: standby_engine_root.clone(),
            updated_cgroup: None,
            standby_cgroup: None,
            uid_slot: standby_uid_slot,
            warm_uid_pool: Some(Arc::clone(&warm_uid_pool)),
            cgroups: None,
        },
        &mut staged_volumes_guard,
    )
    .await;
    let _ = pipe_child.wait().await;

    assert!(
        !child_stopped,
        "failed holder teardown must return child_stopped=false so caller refuses cold-boot fallback"
    );
    assert!(
        staged_volumes_guard.is_none(),
        "cleanup must consume staged_volumes_guard via take()"
    );
    assert!(
        warm_uid_pool.allocate().is_err(),
        "failed holder teardown must quarantine standby uid_slot"
    );
    assert!(
        standby_engine_root.exists(),
        "engine_root must not be removed while standby VMM exit is unconfirmed"
    );
    crate::hosted_guest_volumes::cleanup_staged_warm_attach_volumes(&standby_engine_root);
}

#[test]
fn is_stale_workspace_disk_or_golden_error_matches_restore_image_disk_errors() {
    use codewire_local_vmm::image_disk::ImageDiskError;
    use codewire_local_vmm::runner::{CheckpointImageDisk, RestoreImageDiskError};

    let recorded = CheckpointImageDisk {
        image_disk_id: "1".repeat(64),
        build_id: "1039be2ce9089fa62c5b29edd8bd13a2".to_owned(),
    };
    let named = CheckpointImageDisk {
        image_disk_id: "1".repeat(64),
        build_id: "d0de14a6f7a963272d0896c23cefcd51".to_owned(),
    };

    let rebuilt = RestoreImageDiskError::Rebuilt {
        recorded: recorded.clone(),
        found: named.build_id.clone(),
    };
    let other = RestoreImageDiskError::Other {
        recorded: recorded.clone(),
        named: named.clone(),
    };
    let not_named = RestoreImageDiskError::NotNamed(recorded.clone());
    let not_recorded = RestoreImageDiskError::NotRecorded(named.clone());
    let build_mismatch = ImageDiskError::BuildMismatch {
        image_disk_id: recorded.image_disk_id.clone(),
        expected: recorded.build_id.clone(),
        found: named.build_id.clone(),
    };

    for err_msg in [
        rebuilt.to_string(),
        format!("restore golden snapshot for vm-1: {rebuilt}"),
        other.to_string(),
        format!("StandbyFromGolden failed: {other}"),
        not_named.to_string(),
        not_recorded.to_string(),
        build_mismatch.to_string(),
    ] {
        assert!(
            super::is_stale_workspace_disk_or_golden_error(&err_msg),
            "expected stale-error classifier to match: {err_msg}"
        );
    }

    let lock_timeout = ImageDiskError::LockTimeout(recorded.image_disk_id).to_string();
    for transient in [
        lock_timeout.as_str(),
        "timed out waiting for guest vsock ready",
        "cloud-hypervisor API returned 500 Internal Server Error",
    ] {
        assert!(
            !super::is_stale_workspace_disk_or_golden_error(transient),
            "expected transient error not to trigger golden eviction: {transient}"
        );
    }
}
