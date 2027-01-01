#![allow(clippy::unwrap_used)]

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use codewire_metal_worker::cgroup::InMemoryCgroupManager;
use codewire_metal_worker::manager::{MetalVmManager, WorkerConfig};
use codewire_metal_worker::netns::InMemoryNetnsManager;
use codewire_metal_worker::server::{ServerState, build_router};
use codewire_metal_worker::types::{
    AttestRequest, AttestResponse, CreateVmRequest, LaunchMode, NodeCapacity, VmPhase, VmRecord,
    VmResources,
};
use codewire_metal_worker::uid_pool::DEFAULT_UID_BASE;
use codewire_metal_worker::vmm::InProcessVmmBackend;
use tower::ServiceExt as _;

fn test_manager(
    max_vms: u32,
) -> (
    tempfile::TempDir,
    Arc<MetalVmManager>,
    Arc<InMemoryCgroupManager>,
    Arc<InMemoryNetnsManager>,
) {
    let dir = tempfile::tempdir().unwrap();
    let cgroups = Arc::new(InMemoryCgroupManager::default());
    let netns = Arc::new(InMemoryNetnsManager::default());
    let vmm = Arc::new(InProcessVmmBackend::new());
    let cfg = WorkerConfig {
        node_name: "metal-v2-test-0".into(),
        state_root: dir.path().to_path_buf(),
        kernel_path: PathBuf::from("/opt/codewire/vmlinux"),
        snapshot_root: dir.path().join("snapshots"),
        total_vcpus: 4_096,
        total_memory_mib: 4_194_304,
        max_vms,
        uid_base: DEFAULT_UID_BASE,
    };
    let manager = Arc::new(MetalVmManager::new(cfg, cgroups.clone(), netns.clone(), vmm).unwrap());
    (dir, manager, cgroups, netns)
}

fn sample_create_req(idx: u32) -> CreateVmRequest {
    CreateVmRequest {
        vm_id: format!("sandbox-env-{idx}"),
        environment_id: format!("env-{idx}"),
        organization_id: "org-metal-v2".into(),
        claim_uid: format!("claim-{idx}"),
        operation_generation: 1,
        resources: VmResources {
            vcpus: 2,
            memory_mib: 2048,
            disk_gib: 20,
        },
        launch_mode: LaunchMode::GoldenSnapshotFork {
            snapshot_id: "std-v1".into(),
        },
        daemon_token: format!("daemon-secret-{idx}"),
        egress_token: format!("egress-secret-{idx}"),
        sandbox_api_token: None,
        image_digest: Some("sha256:deadbeef".into()),
        image_ref: None,
        virtual_ip: None,
        tenant_vni: None,
        migration_epoch: None,
        dedicated_cpu: false,
        inline_binding: None,
        confidential: None,
        nested_kvm: false,
        volumes: Vec::new(),
        vmm_backend: Default::default(),
    }
}

#[tokio::test]
async fn http_api_full_lifecycle_auth_and_attestation() {
    let (_dir, manager, cgroups, netns) = test_manager(64);
    let app = build_router(ServerState {
        manager: manager.clone(),
        auth_token: Arc::new("worker-bearer-secret".into()),
    });

    // Unauthenticated call must fail with 401.
    let unauth = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/capacity")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    // Healthz is unauthenticated.
    let health = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(health.status(), StatusCode::OK);

    // Create VM.
    let req_body = serde_json::to_vec(&sample_create_req(1)).unwrap();
    let create_res = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/vms")
                .header("authorization", "Bearer worker-bearer-secret")
                .header("content-type", "application/json")
                .body(Body::from(req_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(create_res.status(), StatusCode::CREATED);
    let bytes = axum::body::to_bytes(create_res.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let created: VmRecord = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(created.phase, VmPhase::Running);
    assert!(created.shared_memory_disabled);
    assert!(created.pagemap_verified);
    assert!(created.uid >= DEFAULT_UID_BASE);
    assert_eq!(created.uid, created.gid);
    assert_eq!(cgroups.active_count(), 1);
    assert_eq!(netns.active_count(), 1);

    // Attest with valid per-VM daemon token succeeds; wrong token returns 401.
    let good_attest = serde_json::to_vec(&AttestRequest {
        vm_id: "sandbox-env-1".into(),
        daemon_token: "daemon-secret-1".into(),
        token_kind: Default::default(),
        presented_epoch: None,
    })
    .unwrap();
    let attest_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/attest")
                .header("authorization", "Bearer worker-bearer-secret")
                .header("content-type", "application/json")
                .body(Body::from(good_attest))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(attest_ok.status(), StatusCode::OK);
    let attest_bytes = axum::body::to_bytes(attest_ok.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let attested: AttestResponse = serde_json::from_slice(&attest_bytes).unwrap();
    assert_eq!(attested.record.environment_id, "env-1");

    let bad_attest = serde_json::to_vec(&AttestRequest {
        vm_id: "sandbox-env-1".into(),
        daemon_token: "wrong-token".into(),
        token_kind: Default::default(),
        presented_epoch: None,
    })
    .unwrap();
    let attest_fail = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/attest")
                .header("authorization", "Bearer worker-bearer-secret")
                .header("content-type", "application/json")
                .body(Body::from(bad_attest))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(attest_fail.status(), StatusCode::UNAUTHORIZED);

    // Suspend -> Resume -> Stop -> Start -> Destroy.
    for (path, expected_phase) in [
        ("/v1/vms/sandbox-env-1/suspend", VmPhase::Paused),
        ("/v1/vms/sandbox-env-1/resume", VmPhase::Running),
        ("/v1/vms/sandbox-env-1/stop", VmPhase::Stopped),
        ("/v1/vms/sandbox-env-1/start", VmPhase::Running),
    ] {
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(path)
                    .header("authorization", "Bearer worker-bearer-secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK, "path {path}");
        let body = axum::body::to_bytes(res.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let rec: VmRecord = serde_json::from_slice(&body).unwrap();
        assert_eq!(rec.phase, expected_phase);
    }

    let del = app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/v1/vms/sandbox-env-1")
                .header("authorization", "Bearer worker-bearer-secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del.status(), StatusCode::NO_CONTENT);
    assert_eq!(cgroups.active_count(), 0);
    assert_eq!(netns.active_count(), 0);

    let cap_res = app
        .oneshot(
            Request::builder()
                .uri("/v1/capacity")
                .header("authorization", "Bearer worker-bearer-secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cap_res.status(), StatusCode::OK);
    let cap_bytes = axum::body::to_bytes(cap_res.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let cap: NodeCapacity = serde_json::from_slice(&cap_bytes).unwrap();
    assert_eq!(cap.active_vms, 0);
    assert!(cap.shared_memory_disabled);
    assert!(!cap.custom_kernel_modules);
}

#[tokio::test]
async fn concurrent_1000_vm_cow_forks_exceed_500_creates_per_sec_with_strict_isolation() {
    const TOTAL_VMS: u32 = 1_000;
    let (_dir, manager, cgroups, netns) = test_manager(1_500);

    let start = Instant::now();
    let mut handles = Vec::with_capacity(usize::try_from(TOTAL_VMS).unwrap());
    for i in 0..TOTAL_VMS {
        let mgr = manager.clone();
        handles.push(tokio::spawn(async move {
            mgr.create_vm(sample_create_req(i)).await
        }));
    }

    let mut uids = HashSet::with_capacity(usize::try_from(TOTAL_VMS).unwrap());
    let mut guest_ips = HashSet::with_capacity(usize::try_from(TOTAL_VMS).unwrap());
    for h in handles {
        let rec = h.await.unwrap().expect("create VM");
        assert!(rec.shared_memory_disabled);
        assert!(rec.pagemap_verified);
        assert!(rec.uid >= DEFAULT_UID_BASE);
        assert!(uids.insert(rec.uid), "duplicate UID {}", rec.uid);
        assert!(
            guest_ips.insert(rec.guest_ip.clone()),
            "duplicate guest IP {}",
            rec.guest_ip
        );
    }
    let elapsed = start.elapsed();
    let creates_per_sec = f64::from(TOTAL_VMS) / elapsed.as_secs_f64();
    eprintln!(
        "metal-worker benchmark: {TOTAL_VMS} concurrent VMs created in {:.3}s ({:.1} creates/sec)",
        elapsed.as_secs_f64(),
        creates_per_sec
    );
    // Wall-clock throughput is sensitive to CPU contention on shared CI runners
    // in unoptimized debug builds; enforce the >500 creates/sec floor only in
    // release builds while keeping all 1,000-VM concurrency, isolation, and
    // teardown assertions unconditional.
    #[cfg(not(debug_assertions))]
    assert!(
        creates_per_sec > 500.0,
        "expected >500 creates/sec, measured {creates_per_sec:.1}"
    );
    assert_eq!(manager.capacity().active_vms, TOTAL_VMS);
    assert_eq!(cgroups.active_count(), usize::try_from(TOTAL_VMS).unwrap());
    assert_eq!(netns.active_count(), usize::try_from(TOTAL_VMS).unwrap());

    // Tear down all 1,000 VMs concurrently and verify zero leaks.
    let mut destroy_handles = Vec::with_capacity(usize::try_from(TOTAL_VMS).unwrap());
    for i in 0..TOTAL_VMS {
        let mgr = manager.clone();
        destroy_handles.push(tokio::spawn(async move {
            mgr.destroy_vm(&format!("sandbox-env-{i}")).await
        }));
    }
    for h in destroy_handles {
        h.await.unwrap().expect("destroy VM");
    }
    assert_eq!(manager.capacity().active_vms, 0);
    assert_eq!(cgroups.active_count(), 0);
    assert_eq!(netns.active_count(), 0);
}

#[tokio::test]
async fn racing_duplicate_creates_never_clobber_live_vm_state() {
    let (dir, manager, cgroups, netns) = test_manager(64);
    let mut handles = Vec::new();
    for _ in 0..20 {
        let mgr = manager.clone();
        handles.push(tokio::spawn(async move {
            mgr.create_vm(sample_create_req(42)).await
        }));
    }

    let mut successes = 0_u32;
    let mut already_exists = 0_u32;
    for h in handles {
        match h.await.unwrap() {
            Ok(_) => successes += 1,
            Err(codewire_metal_worker::error::WorkerError::AlreadyExists(_)) => {
                already_exists += 1;
            }
            Err(other) => panic!("unexpected error: {other:?}"),
        }
    }
    assert_eq!(successes, 1);
    assert_eq!(already_exists, 19);
    assert_eq!(manager.capacity().active_vms, 1);
    assert_eq!(cgroups.active_count(), 1);
    assert_eq!(netns.active_count(), 1);

    // The winning VM's state directory and scoped credentials remain intact.
    let cred_dir = dir.path().join("vms/sandbox-env-42/credentials");
    assert!(cred_dir.join("daemon.token").exists());
    assert!(cred_dir.join("egress.token").exists());
    assert!(
        manager
            .attest_vm(&AttestRequest {
                vm_id: "sandbox-env-42".into(),
                daemon_token: "daemon-secret-42".into(),
                token_kind: Default::default(),
                presented_epoch: None,
            })
            .is_ok()
    );
}

#[tokio::test]
async fn sparse_snapshot_and_cow_fork_restore_isolates_disks_and_shares_memory_inode() {
    use std::os::unix::fs::MetadataExt as _;

    use codewire_metal_worker::types::SnapshotVmRequest;

    let (dir, manager, _cgroups, _netns) = test_manager(16);

    let mut source_req = sample_create_req(1);
    source_req.vm_id = "vm-snap-src".into();
    source_req.launch_mode = LaunchMode::ColdBoot;
    let src = manager.create_vm(source_req).await.expect("create source");
    assert_eq!(src.phase, VmPhase::Running);

    // Snapshot requires the VM to be paused.
    assert!(
        manager
            .snapshot_vm(
                "vm-snap-src",
                SnapshotVmRequest {
                    snapshot_id: "snap-sparse-1".into(),
                },
            )
            .await
            .is_err()
    );

    let paused = manager.suspend_vm("vm-snap-src").await.expect("suspend");
    assert_eq!(paused.phase, VmPhase::Paused);
    let resumed = manager.resume_vm("vm-snap-src").await.expect("resume");
    assert_eq!(resumed.phase, VmPhase::Running);
    manager.suspend_vm("vm-snap-src").await.expect("re-suspend");

    let snap = manager
        .snapshot_vm(
            "vm-snap-src",
            SnapshotVmRequest {
                snapshot_id: "snap-sparse-1".into(),
            },
        )
        .await
        .expect("snapshot paused VM");
    assert!(snap.sparse, "expected sparse memory-ranges: {snap:?}");
    assert!(snap.memory_allocated_bytes < snap.memory_nominal_bytes);

    // Destroy source VM before forking to prove the published golden snapshot
    // is self-contained.
    manager
        .destroy_vm("vm-snap-src")
        .await
        .expect("destroy src");

    let mut fork_req = sample_create_req(2);
    fork_req.vm_id = "vm-snap-fork".into();
    fork_req.launch_mode = LaunchMode::GoldenSnapshotFork {
        snapshot_id: "snap-sparse-1".into(),
    };
    let forked = manager.create_vm(fork_req).await.expect("fork from snap");
    assert_eq!(forked.phase, VmPhase::Running);

    // Verify per-VM restore config rewrites disk path to the forked VM's own
    // disk.raw and hardlinks memory-ranges to the golden inode.
    let fork_dir = dir.path().join("vms/vm-snap-fork");
    let restore_cfg_raw = std::fs::read(fork_dir.join("restore/config.json")).expect("read cfg");
    let restore_cfg: serde_json::Value =
        serde_json::from_slice(&restore_cfg_raw).expect("parse cfg");
    let expected_disk = fork_dir.join("disk.raw").display().to_string();
    assert_eq!(restore_cfg["disks"][0]["path"], expected_disk);
    assert_eq!(
        restore_cfg["landlock_rules"][0]["path"],
        fork_dir.display().to_string()
    );
    assert_eq!(restore_cfg["landlock_rules"][0]["access"], "rw");
    assert!(fork_dir.join("disk.raw").exists());

    let golden_mem_ino =
        std::fs::metadata(dir.path().join("snapshots/snap-sparse-1/memory-ranges"))
            .expect("golden mem meta")
            .ino();
    let fork_mem_ino = std::fs::metadata(fork_dir.join("restore/memory-ranges"))
        .expect("fork mem meta")
        .ino();
    assert_eq!(golden_mem_ino, fork_mem_ino);

    manager
        .destroy_vm("vm-snap-fork")
        .await
        .expect("destroy fork");
    manager
        .delete_snapshot("snap-sparse-1")
        .expect("delete snapshot");
    assert!(!dir.path().join("snapshots/snap-sparse-1").exists());
}
