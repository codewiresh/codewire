//! Regression tests verifying `HostedGuestVmmBackend::counters()` polls Cloud
//! Hypervisor `GET /api/v1/vm.counters` rather than falling back to the
//! `VmmBackend` default no-op (#8552).

use std::collections::HashMap;
use std::net::SocketAddrV4;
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
use crate::vmm::{VmmBackend as _, VmmHandle};

fn test_hosted_backend(state_root: &std::path::Path) -> HostedGuestVmmBackend {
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
        oci_image_cache: OciImageCacheState::new(
            state_root.join("oci-images"),
            state_root.join("oci-images-staging"),
            230_000,
            crate::hosted_guest_golden::DEFAULT_OCI_IMAGE_CACHE_MAX_ENTRIES,
        ),
        golden_pull_vm: crate::hosted_guest_oci_pull::GoldenPullVmState::new(
            state_root.join("golden-pull-vm"),
            state_root.join("golden-pull-vm-staging"),
            crate::hosted_guest_oci_pull::GoldenPullVmConfig::disabled(),
        ),
        oci_preseed: crate::hosted_guest_oci_preseed::OciPreseedState::new(
            crate::hosted_guest_oci_preseed::OciPreseedConfig::from_lookup(|_| None),
        ),
        nvme_evictor: Mutex::new(None),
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
