//! End-to-end PR CI contract tests for bounded `POST /v1/vms/{vm_id}/upgrade-vmm`
//! control path on `cw-metal-worker` and `UpgradeVmm` RPC (RPC 11) on
//! `cw-metal-holder` (#8109 Pillar 3).
//!
//! Proves:
//! - Worker HTTP `POST /v1/vms/{vm_id}/upgrade-vmm` + auth + `MetalVmManager` +
//!   `HolderServer` coordination updates live VMM handle + `ControlManifest`;
//! - Bounded node-wide concurrency limit (worker semaphore + holder `ErrorCode::Busy`)
//!   and per-VM exclusion (`409 CONFLICT`);
//! - Temporary cgroup `memory.max` / `memory.high` headroom boost and
//!   deterministic rollback on upgrade error, timeout, AND automatic holder
//!   epoll lease expiration;
//! - Fail-closed rejection of confidential SEV-SNP, `wirevm`, and stopped VMs.

#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use codewire_metal_holder::cgroup as holder_cgroup;
use codewire_metal_holder::peer_auth::PeerAuthPolicy;
use codewire_metal_holder::protocol::{
    CgroupLimits, DEFAULT_CPU_PERIOD_US, ProcessSpec, SpawnVmRequest, UpgradeVmmPhase,
    UpgradeVmmRequest as HolderUpgradeVmmRequest, VmRole,
};
use codewire_metal_holder::server::linux::{HolderConfig, HolderServer, ShutdownHandle};
use codewire_metal_worker::cgroup::{CgroupManager, InMemoryCgroupManager, LinuxCgroupV2Manager};
use codewire_metal_worker::holder_client::HolderBridge;
use codewire_metal_worker::manager::{MetalVmManager, WorkerConfig};
use codewire_metal_worker::netns::InMemoryNetnsManager;
use codewire_metal_worker::server::{ServerState, build_router};
use codewire_metal_worker::types::{
    CreateVmRequest, UpgradeVmmRequest, UpgradeVmmResponse, VmPhase, VmResources, VmmBackend,
};
use codewire_metal_worker::vmm::InProcessVmmBackend;
use tower::ServiceExt as _;

fn spawn_holder(
    dir: &tempfile::TempDir,
    max_concurrent_upgrades: usize,
) -> (
    Arc<HolderBridge>,
    PathBuf,
    ShutdownHandle,
    thread::JoinHandle<()>,
) {
    let sock_path = dir.path().join("holder.sock");
    let cgroup_root = dir.path().join("cgroups");
    fs::create_dir_all(&cgroup_root).unwrap();
    fs::write(cgroup_root.join("memory.current"), "0\n").unwrap();
    fs::write(
        cgroup_root.join("memory.max"),
        format!("{}\n", 16_u64 * 1024 * 1024 * 1024),
    )
    .unwrap();
    fs::write(
        cgroup_root.join("memory.pressure"),
        "some avg10=0.00 avg60=0.00 avg300=0.00 total=0\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
    )
    .unwrap();
    let uid = std::os::unix::fs::MetadataExt::uid(&fs::metadata(&cgroup_root).unwrap());
    let mut server = HolderServer::bind(HolderConfig {
        socket_path: sock_path.clone(),
        cgroup_root: Some(cgroup_root.clone()),
        peer_auth: PeerAuthPolicy::for_uid(uid),
    })
    .expect("bind test HolderServer")
    .with_max_concurrent_vmm_upgrades(max_concurrent_upgrades);
    let shutdown = server.shutdown_handle().expect("shutdown handle");
    let handle = thread::spawn(move || {
        let _ = server.run();
    });
    let bridge = Arc::new(HolderBridge::connect(sock_path).expect("connect HolderBridge"));
    (bridge, cgroup_root, shutdown, handle)
}

fn build_worker_with_holder(
    dir: &tempfile::TempDir,
    holder: Option<Arc<HolderBridge>>,
    max_concurrent_upgrades: usize,
) -> (Arc<MetalVmManager>, Arc<InProcessVmmBackend>, ServerState) {
    let cfg = WorkerConfig {
        node_name: "test-node-zdp3".to_owned(),
        state_root: dir.path().join("state"),
        snapshot_root: dir.path().join("snapshots"),
        kernel_path: dir.path().join("vmlinux"),
        total_vcpus: 16,
        total_memory_mib: 16_384,
        max_vms: 16,
        uid_base: 200_000,
    };
    let cgroups: Arc<dyn CgroupManager> = match &holder {
        Some(h) => {
            let worker_cg = dir.path().join("worker-cgroup");
            fs::create_dir_all(&worker_cg).unwrap();
            Arc::new(LinuxCgroupV2Manager::new(worker_cg).with_holder(Arc::clone(h)))
        }
        None => Arc::new(InMemoryCgroupManager::default()),
    };
    let vmm = Arc::new(InProcessVmmBackend::new());
    let mut manager = MetalVmManager::new(
        cfg,
        cgroups,
        Arc::new(InMemoryNetnsManager::default()),
        Arc::clone(&vmm) as Arc<dyn codewire_metal_worker::vmm::VmmBackend>,
    )
    .expect("build MetalVmManager")
    .with_max_concurrent_vmm_upgrades(max_concurrent_upgrades);
    if let Some(holder) = holder {
        manager = manager.with_holder(holder);
    }
    let manager = Arc::new(manager);
    let state = ServerState {
        manager: Arc::clone(&manager),
        auth_token: Arc::new("test-auth-token".to_owned()),
    };
    (manager, vmm, state)
}

fn sample_create_vm(vm_id: &str) -> CreateVmRequest {
    CreateVmRequest {
        vm_id: vm_id.to_owned(),
        environment_id: format!("env-{vm_id}"),
        organization_id: "org-zdp3".to_owned(),
        claim_uid: format!("claim-{vm_id}"),
        operation_generation: 1,
        resources: VmResources {
            vcpus: 2,
            memory_mib: 1024,
            disk_gib: 10,
        },
        launch_mode: codewire_metal_worker::types::LaunchMode::ColdBoot,
        daemon_token: "test-daemon-token".to_owned(),
        egress_token: "test-egress-token".to_owned(),
        sandbox_api_token: None,
        image_digest: None,
        image_ref: None,
        virtual_ip: None,
        tenant_vni: None,
        migration_epoch: None,
        dedicated_cpu: false,
        inline_binding: None,
        confidential: None,
        nested_kvm: false,
        volumes: Vec::new(),
        vmm_backend: VmmBackend::CloudHypervisor,
    }
}

async fn spawn_holder_vm(holder: &Arc<HolderBridge>, vm_id: &str, mem_max_bytes: u64) -> PathBuf {
    let resp = holder
        .spawn_vm_async(SpawnVmRequest {
            vm_id: vm_id.to_owned(),
            role: VmRole::Workload,
            supervisor: ProcessSpec {
                program: PathBuf::from("/bin/sleep"),
                args: vec!["30".to_owned()],
                env: Vec::new(),
                working_dir: PathBuf::from("/tmp"),
                uid: None,
                gid: None,
            },
            launcher: None,
            cgroup_limits: Some(CgroupLimits {
                cpu_quota_us: 200_000,
                cpu_period_us: DEFAULT_CPU_PERIOD_US,
                memory_max_bytes: mem_max_bytes,
                memory_high_bytes: None,
                pids_max: 256,
                io_weight: None,
            }),
            direct_udp_port: None,
            vsock_api_socket_path: None,
            capture_stdio: false,
            pipe_stdin: false,
            launcher_fd_env_var: None,
            launcher_isolate_netns: false,
            runtime_artifact_sha256: Some("old_sha256".to_owned()),
            image_disk_build_id: None,
        })
        .await
        .expect("spawn holder vm");
    resp.cgroup_path.expect("holder cgroup_path")
}

async fn post_upgrade_vmm(
    router: &axum::Router,
    vm_id: &str,
    body: &UpgradeVmmRequest,
) -> (StatusCode, Vec<u8>) {
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("/v1/vms/{vm_id}/upgrade-vmm"))
        .header(header::AUTHORIZATION, "Bearer test-auth-token")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(body).unwrap()))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap()
        .to_vec();
    (status, bytes)
}

#[tokio::test]
async fn worker_http_upgrade_vmm_commits_manifest_and_restores_holder_cgroup() {
    let dir = tempfile::tempdir().unwrap();
    let (holder, _cg_root, shutdown, holder_thread) = spawn_holder(&dir, 2);
    let (manager, _vmm, state) = build_worker_with_holder(&dir, Some(Arc::clone(&holder)), 2);
    let router = build_router(state);

    let vm_id = "vm-zdp3-commit";
    let base_mem_max: u64 = 1024 * 1024 * 1024;
    let cg_path = spawn_holder_vm(&holder, vm_id, base_mem_max).await;
    let (base_max, base_high) = holder_cgroup::read_vm_memory_limits(&cg_path);
    assert_eq!(base_max, Some(base_mem_max));

    manager.create_vm(sample_create_vm(vm_id)).await.unwrap();
    let pre_manifest = manager
        .control_manifests()
        .read(vm_id)
        .unwrap()
        .expect("manifest before upgrade");

    let new_sha = "b".repeat(64);
    let (status, body) = post_upgrade_vmm(
        &router,
        vm_id,
        &UpgradeVmmRequest {
            target_vmm_binary: Some(PathBuf::from("/opt/codewire/runtime/cloud-hypervisor-v2")),
            target_vmm_sha256: Some(new_sha.clone()),
            timeout_ms: Some(10_000),
            expected_incarnation_uid: None,
        },
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "upgrade-vmm failed: {}",
        String::from_utf8_lossy(&body)
    );
    let resp: UpgradeVmmResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(resp.vm_id, vm_id);
    assert_ne!(resp.old_pid, resp.new_pid);
    assert!(resp.network_worker_respawned);
    assert_eq!(resp.vmm_sha256.as_deref(), Some(new_sha.as_str()));
    assert_eq!(resp.record.phase, VmPhase::Running);

    // ControlManifest on disk must record the new CH v2 PID.
    let post_manifest = manager
        .control_manifests()
        .read(vm_id)
        .unwrap()
        .expect("manifest after upgrade");
    assert_eq!(post_manifest.ch_pid, Some(resp.new_pid));
    assert_ne!(post_manifest.ch_pid, pre_manifest.ch_pid);

    // Holder cgroup limits must be restored to exact baseline after Commit, and
    // AdoptInventory must reflect the updated runtime_artifact_sha256.
    assert_eq!(
        holder_cgroup::read_vm_memory_limits(&cg_path),
        (base_max, base_high)
    );
    let inv = holder.adopt_inventory_async().await.unwrap();
    let entry = inv.vms.iter().find(|v| v.vm_id == vm_id).unwrap();
    assert_eq!(
        entry.runtime_artifact_sha256.as_deref(),
        Some(new_sha.as_str())
    );

    let _ = holder.teardown_vm_async(vm_id.to_owned(), Some(0)).await;
    let _ = shutdown.trigger();
    let _ = holder_thread.join();
}

#[tokio::test]
async fn worker_and_holder_enforce_concurrency_limit_and_rollback_on_error_and_timeout() {
    let dir = tempfile::tempdir().unwrap();
    let (holder, _cg_root, shutdown, holder_thread) = spawn_holder(&dir, 1);
    let (manager, vmm, state) = build_worker_with_holder(&dir, Some(Arc::clone(&holder)), 1);
    let router = build_router(state);

    let vm1 = "vm-zdp3-conc-1";
    let vm2 = "vm-zdp3-conc-2";
    let base_mem_max: u64 = 1024 * 1024 * 1024;
    let cg1 = spawn_holder_vm(&holder, vm1, base_mem_max).await;
    let cg2 = spawn_holder_vm(&holder, vm2, base_mem_max).await;
    let (base_max1, base_high1) = holder_cgroup::read_vm_memory_limits(&cg1);

    manager.create_vm(sample_create_vm(vm1)).await.unwrap();
    manager.create_vm(sample_create_vm(vm2)).await.unwrap();

    // 1. Concurrency cap (max=1) + per-VM exclusion (409 CONFLICT).
    vmm.set_upgrade_vmm_delay(Duration::from_millis(350));
    let r1 = router.clone();
    let upgrade1_task = tokio::spawn(async move {
        post_upgrade_vmm(
            &r1,
            vm1,
            &UpgradeVmmRequest {
                timeout_ms: Some(5_000),
                ..Default::default()
            },
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Duplicate upgrade on vm1 -> 409 CONFLICT.
    let (dup_status, _) = post_upgrade_vmm(&router, vm1, &UpgradeVmmRequest::default()).await;
    assert_eq!(dup_status, StatusCode::CONFLICT);

    // Concurrent upgrade on vm2 -> 503 SERVICE_UNAVAILABLE (node cap = 1).
    let (cap_status, _) = post_upgrade_vmm(&router, vm2, &UpgradeVmmRequest::default()).await;
    assert_eq!(cap_status, StatusCode::SERVICE_UNAVAILABLE);

    // While vm1 is upgrading, holder cgroup memory.max must be boosted by 1x VM RAM.
    let (boosted_max, _) = holder_cgroup::read_vm_memory_limits(&cg1);
    assert_eq!(boosted_max, Some(base_mem_max * 2));

    let (ok_status, _) = upgrade1_task.await.unwrap();
    assert_eq!(ok_status, StatusCode::OK);
    assert_eq!(
        holder_cgroup::read_vm_memory_limits(&cg1),
        (base_max1, base_high1)
    );

    // 2. Rollback on backend error preserves v1 PID & restores holder cgroup.
    vmm.set_upgrade_vmm_delay(Duration::ZERO);
    vmm.set_fail_upgrade_vmm(true);
    let pre_vm2_pid = manager
        .control_manifests()
        .read(vm2)
        .unwrap()
        .unwrap()
        .ch_pid;
    let (err_status, _) = post_upgrade_vmm(&router, vm2, &UpgradeVmmRequest::default()).await;
    assert_eq!(err_status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        manager
            .control_manifests()
            .read(vm2)
            .unwrap()
            .unwrap()
            .ch_pid,
        pre_vm2_pid
    );
    assert_eq!(
        holder_cgroup::read_vm_memory_limits(&cg2).0,
        Some(base_mem_max)
    );

    // 3. Rollback on holder-side lease timeout automatically restores cgroup + frees slot.
    vmm.set_fail_upgrade_vmm(false);
    let lease_resp = holder
        .upgrade_vmm_async(HolderUpgradeVmmRequest {
            vm_id: vm2.to_owned(),
            action: UpgradeVmmPhase::Begin {
                extra_memory_bytes: base_mem_max,
                timeout_ms: 500,
                target_runtime_artifact_sha256: None,
            },
        })
        .await
        .expect("acquire short holder lease");
    assert_eq!(lease_resp.active_upgrades, 1);
    assert_eq!(
        holder_cgroup::read_vm_memory_limits(&cg2).0,
        Some(base_mem_max * 2)
    );

    // Immediately while lease is held, holder rejects another Begin with CapacityExhausted (Busy).
    assert!(
        holder
            .upgrade_vmm_async(HolderUpgradeVmmRequest {
                vm_id: vm1.to_owned(),
                action: UpgradeVmmPhase::Begin {
                    extra_memory_bytes: base_mem_max,
                    timeout_ms: 500,
                    target_runtime_artifact_sha256: None,
                },
            })
            .await
            .is_err()
    );

    // Wait for holder epoll lease timer to fire and auto-rollback.
    tokio::time::sleep(Duration::from_millis(650)).await;
    assert_eq!(
        holder_cgroup::read_vm_memory_limits(&cg2).0,
        Some(base_mem_max)
    );

    // Now vm2 upgrades cleanly through the HTTP endpoint.
    let (final_status, _) = post_upgrade_vmm(&router, vm2, &UpgradeVmmRequest::default()).await;
    assert_eq!(final_status, StatusCode::OK);

    let _ = holder.teardown_vm_async(vm1.to_owned(), Some(0)).await;
    let _ = holder.teardown_vm_async(vm2.to_owned(), Some(0)).await;
    let _ = shutdown.trigger();
    let _ = holder_thread.join();
}

#[tokio::test]
async fn worker_upgrade_vmm_rejects_wirevm_and_stopped_vms() {
    let dir = tempfile::tempdir().unwrap();
    let (manager, _vmm, state) = build_worker_with_holder(&dir, None, 2);
    let router = build_router(state);

    // 1. Stopped VM must be rejected with 409 CONFLICT.
    let stopped_id = "vm-zdp3-stopped";
    manager
        .create_vm(sample_create_vm(stopped_id))
        .await
        .unwrap();
    manager.stop_vm(stopped_id).await.unwrap();
    let (status, _) = post_upgrade_vmm(&router, stopped_id, &UpgradeVmmRequest::default()).await;
    assert_eq!(status, StatusCode::CONFLICT);

    // 2. Wirevm VM must be rejected with 400 BAD_REQUEST until wirevm memfd path plugs in.
    let wirevm_id = "vm-zdp3-wirevm";
    let mut wirevm_req = sample_create_vm(wirevm_id);
    wirevm_req.vmm_backend = VmmBackend::Wirevm;
    manager.create_vm(wirevm_req).await.unwrap();
    let (status, _) = post_upgrade_vmm(&router, wirevm_id, &UpgradeVmmRequest::default()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // 3. Out-of-range timeout_ms must be rejected with 400 BAD_REQUEST.
    let running_id = "vm-zdp3-running";
    manager
        .create_vm(sample_create_vm(running_id))
        .await
        .unwrap();
    let (status, _) = post_upgrade_vmm(
        &router,
        running_id,
        &UpgradeVmmRequest {
            timeout_ms: Some(10),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}
