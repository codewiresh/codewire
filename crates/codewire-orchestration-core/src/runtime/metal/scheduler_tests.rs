use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use codewire_metal_worker::cgroup::InMemoryCgroupManager;
use codewire_metal_worker::manager::{MetalVmManager, WorkerConfig};
use codewire_metal_worker::netns::InMemoryNetnsManager;
use codewire_metal_worker::server::{ServerState, build_router};
use codewire_metal_worker::types::{CreateVmRequest, LaunchMode, VmResources, WarmPoolSlotHint};
use codewire_metal_worker::uid_pool::DEFAULT_UID_BASE;
use codewire_metal_worker::vmm::InProcessVmmBackend;
use tokio::sync::oneshot;

use super::*;

struct TestWorkerHandle {
    _dir: tempfile::TempDir,
    node_name: String,
    base_url: String,
    manager: Arc<MetalVmManager>,
    vmm: Arc<InProcessVmmBackend>,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl TestWorkerHandle {
    fn shutdown(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

async fn spawn_configurable_worker(
    node_name: &str,
    auth_token: &str,
    total_vcpus: u32,
    total_memory_mib: u32,
    max_vms: u32,
) -> TestWorkerHandle {
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg = WorkerConfig {
        node_name: node_name.to_owned(),
        state_root: dir.path().to_path_buf(),
        kernel_path: PathBuf::from("/opt/codewire/vmlinux"),
        snapshot_root: dir.path().join("snapshots"),
        total_vcpus,
        total_memory_mib,
        max_vms,
        uid_base: DEFAULT_UID_BASE,
    };
    let vmm = Arc::new(InProcessVmmBackend::new());
    let manager = Arc::new(
        MetalVmManager::new_with_epoch_verifier(
            cfg,
            Arc::new(InMemoryCgroupManager::default()),
            Arc::new(InMemoryNetnsManager::default()),
            vmm.clone(),
            None,
        )
        .expect("init MetalVmManager")
        .with_peer_auth_token(auth_token),
    );
    let app = build_router(ServerState {
        manager: manager.clone(),
        auth_token: Arc::new(auth_token.to_owned()),
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = shutdown_rx.await;
            })
            .await;
    });
    TestWorkerHandle {
        _dir: dir,
        node_name: node_name.to_owned(),
        base_url: format!("http://{addr}"),
        manager,
        vmm,
        shutdown_tx: Some(shutdown_tx),
    }
}

fn build_two_node_driver(
    auth_token: &str,
    node_a_name: &str,
    node_a_url: String,
    node_b_name: &str,
    node_b_url: String,
) -> MetalDriver {
    MetalDriver::new(MetalDriverConfig {
        endpoints: vec![
            MetalWorkerEndpoint {
                node_name: node_a_name.to_owned(),
                base_url: node_a_url,
            },
            MetalWorkerEndpoint {
                node_name: node_b_name.to_owned(),
                base_url: node_b_url,
            },
        ],
        auth_token: auth_token.to_owned(),
        default_golden_snapshot_id: None,
        org_gate: MetalV2OrgGate::parse("org-sched").expect("parse gate"),
        request_timeout: Duration::from_secs(5),
        tls: None,
        epoch_authority: None,
        default_igvm_path: None,
        r2_gateway_url: None,
        confidential_render: None,
    })
    .expect("construct two-node MetalDriver")
}

fn claim_opts(env_id: &str, vcpus: i64, memory_mib: i64, image_ref: Option<&str>) -> ClaimOpts {
    ClaimOpts {
        environment_id: env_id.to_owned(),
        org_id: "org-sched".to_owned(),
        operation_generation: 1,
        template_ref: String::new(),
        warm_pool_ref: String::new(),
        env_overrides: BTreeMap::new(),
        additional_pod_labels: BTreeMap::new(),
        cpu_millicores: vcpus * 1_000,
        memory_mib,
        disk_gib: 20,
        dedicated_cpu: false,
        image_ref: image_ref.map(str::to_owned),
        claim_name_override: None,
        inline_binding: None,
    }
}

async fn seed_vm_directly(manager: &MetalVmManager, vm_id: &str, vcpus: u32, memory_mib: u32) {
    manager
        .create_vm(CreateVmRequest {
            vm_id: vm_id.to_owned(),
            environment_id: vm_id.to_owned(),
            organization_id: "org-sched".to_owned(),
            claim_uid: format!("claim-{vm_id}"),
            operation_generation: 1,
            resources: VmResources {
                vcpus,
                memory_mib,
                disk_gib: 20,
            },
            launch_mode: LaunchMode::ColdBoot,
            daemon_token: format!("cwmv2.daemon.{vm_id}.seed"),
            egress_token: format!("cwmv2.egress.{vm_id}.seed"),
            sandbox_api_token: None,
            image_digest: None,
            image_ref: None,
            virtual_ip: None,
            tenant_vni: None,
            migration_epoch: None,
            dedicated_cpu: false,
            inline_binding: None,
            confidential: None,
        })
        .await
        .expect("seed VM directly on worker");
}

#[tokio::test]
async fn two_node_scheduler_spreads_least_loaded_across_both_nodes() {
    let token = "sched-spread-token";
    let node_a = spawn_configurable_worker("metal-node-a", token, 32, 32_768, 64).await;
    let node_b = spawn_configurable_worker("metal-node-b", token, 32, 32_768, 64).await;

    // Pre-load node-a with 2 heavy VMs so node-b clearly has more free RAM/vCPU.
    seed_vm_directly(&node_a.manager, "preloaded-a-1", 4, 4_096).await;
    seed_vm_directly(&node_a.manager, "preloaded-a-2", 4, 4_096).await;

    let driver = build_two_node_driver(
        token,
        &node_a.node_name,
        node_a.base_url.clone(),
        &node_b.node_name,
        node_b.base_url.clone(),
    );
    let placement = Placement::new("metal-v2");

    // Next 2 creates must both land on the less-loaded node-b until balanced.
    for i in 0..2 {
        let env_id = format!("env-rebalance-{i}");
        driver
            .claim_with_details(&placement, &claim_opts(&env_id, 4, 4_096, None))
            .await
            .expect("claim rebalanced VM");
        let probe = driver.probe(&placement, &env_id).await.expect("probe");
        assert_eq!(
            probe.node_name, "metal-node-b",
            "expected VM {env_id} to land on less-loaded metal-node-b"
        );
    }

    // Now both nodes have 8 vCPU / 8192 MiB used. Four more rapid creates
    // within the capacity cache TTL must still spread 2-and-2 across both nodes
    // via optimistic reservation (never pinning everything to node 0).
    let mut node_a_hits = 0usize;
    let mut node_b_hits = 0usize;
    for i in 0..4 {
        let env_id = format!("env-burst-{i}");
        driver
            .claim_with_details(&placement, &claim_opts(&env_id, 2, 2_048, None))
            .await
            .expect("claim burst VM");
        let probe = driver.probe(&placement, &env_id).await.expect("probe");
        match probe.node_name.as_str() {
            "metal-node-a" => node_a_hits += 1,
            "metal-node-b" => node_b_hits += 1,
            other => panic!("unexpected node {other}"),
        }
    }
    assert_eq!(node_a_hits, 2, "expected 2 burst VMs on metal-node-a");
    assert_eq!(node_b_hits, 2, "expected 2 burst VMs on metal-node-b");
}

#[tokio::test]
async fn two_node_scheduler_prefers_warm_standby_and_cached_oci_hits() {
    let token = "sched-warm-token";
    let node_a = spawn_configurable_worker("metal-node-a", token, 32, 32_768, 64).await;
    let node_b = spawn_configurable_worker("metal-node-b", token, 32, 32_768, 64).await;

    // Make node-b slightly more loaded than node-a, but give node-b a single
    // ready warm standby for (2 vCPU, 2048 MiB, 20 GiB) and a cached OCI image.
    seed_vm_directly(&node_b.manager, "preloaded-b-1", 2, 2_048).await;
    node_b.vmm.set_scheduler_hints(
        vec![WarmPoolSlotHint {
            vcpus: 2,
            memory_mib: 2_048,
            disk_gib: 20,
            image_ref: None,
            ready_count: 1,
        }],
        vec!["docker.io/library/ubuntu:24.04".to_owned()],
    );

    let driver = build_two_node_driver(
        token,
        &node_a.node_name,
        node_a.base_url.clone(),
        &node_b.node_name,
        node_b.base_url.clone(),
    );
    let placement = Placement::new("metal-v2");

    // 1. Default-image claim matching node-b's warm standby prefers node-b
    // despite node-a having slightly more free RAM/vCPU.
    driver
        .claim_with_details(&placement, &claim_opts("env-warm-hit", 2, 2_048, None))
        .await
        .expect("claim warm-hit VM");
    let warm_probe = driver
        .probe(&placement, "env-warm-hit")
        .await
        .expect("probe warm-hit");
    assert_eq!(warm_probe.node_name, "metal-node-b");

    // 2. Now node-b's single warm standby is consumed, so the next default
    // claim falls back to least-loaded node-a.
    driver
        .claim_with_details(&placement, &claim_opts("env-post-warm", 2, 2_048, None))
        .await
        .expect("claim post-warm VM");
    let post_probe = driver
        .probe(&placement, "env-post-warm")
        .await
        .expect("probe post-warm");
    assert_eq!(post_probe.node_name, "metal-node-a");

    // 3. Custom OCI claim matching node-b's cached OCI image prefers node-b
    // (including Docker Hub short-name normalization `ubuntu:24.04`).
    driver
        .claim_with_details(
            &placement,
            &claim_opts("env-oci-hit", 2, 2_048, Some("ubuntu:24.04")),
        )
        .await
        .expect("claim cached-OCI VM");
    let oci_probe = driver
        .probe(&placement, "env-oci-hit")
        .await
        .expect("probe oci-hit");
    assert_eq!(oci_probe.node_name, "metal-node-b");
}

#[tokio::test]
async fn two_node_scheduler_fails_over_on_503_to_healthy_second_node() {
    let token = "sched-503-token";
    // node-a has capacity for only 1 VM (with headroom for its 2 warm standbys
    // plus 1 seeded VM); node-b has ample headroom.
    let node_a = spawn_configurable_worker("metal-node-a", token, 4, 8_192, 1).await;
    let node_b = spawn_configurable_worker("metal-node-b", token, 32, 32_768, 64).await;

    // Give node-a a warm-pool hint so the scheduler ranks node-a first.
    node_a.vmm.set_scheduler_hints(
        vec![WarmPoolSlotHint {
            vcpus: 2,
            memory_mib: 2_048,
            disk_gib: 20,
            image_ref: None,
            ready_count: 2,
        }],
        Vec::new(),
    );

    let driver = build_two_node_driver(
        token,
        &node_a.node_name,
        node_a.base_url.clone(),
        &node_b.node_name,
        node_b.base_url.clone(),
    );
    let placement = Placement::new("metal-v2");

    // Prime the scheduler's capacity cache by querying through a small probe
    // claim on node-b first? Better: trigger an initial capacity poll while
    // node-a is empty, then fill node-a out-of-band so the cached snapshot
    // still thinks node-a is free and sends POST /v1/vms to node-a -> 503!
    driver
        .claim_with_details(&placement, &claim_opts("env-prime", 4, 8_192, None))
        .await
        .expect("prime cache on node-b");

    // Fill node-a out-of-band so its real capacity is exhausted (max_vms=1)
    // while MetalDriver's 1.5s capacity cache still believes node-a has a warm
    // slot and free headroom.
    seed_vm_directly(&node_a.manager, "oob-fill-a", 2, 2_048).await;

    // This claim will try node-a first (warm hint in cache), receive HTTP 503
    // Service Unavailable (CapacityExhausted), and automatically fail over to
    // node-b.
    let created = driver
        .claim_with_details(&placement, &claim_opts("env-failover-503", 2, 2_048, None))
        .await
        .expect("claim must succeed via 503 failover to node-b");
    assert!(created.freshly_created);

    let probe = driver
        .probe(&placement, "env-failover-503")
        .await
        .expect("probe failover VM");
    assert_eq!(probe.node_name, "metal-node-b");
}

#[tokio::test]
async fn two_node_scheduler_fails_over_when_first_node_is_unreachable() {
    let token = "sched-unreachable-token";

    // Sub-case 1: node-a is already unreachable (closed loopback port) when
    // scheduling starts.
    let dead_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral port");
    let dead_addr = dead_listener.local_addr().expect("dead addr");
    drop(dead_listener);

    let node_b = spawn_configurable_worker("metal-node-b", token, 32, 32_768, 64).await;
    let driver = build_two_node_driver(
        token,
        "metal-node-dead",
        format!("http://{dead_addr}"),
        &node_b.node_name,
        node_b.base_url.clone(),
    );
    let placement = Placement::new("metal-v2");

    let created = driver
        .claim_with_details(&placement, &claim_opts("env-dead-node-0", 2, 2_048, None))
        .await
        .expect("claim must succeed on healthy node-b while node-0 is unreachable");
    assert!(created.freshly_created);
    let probe = driver
        .probe(&placement, "env-dead-node-0")
        .await
        .expect("probe on healthy node-b");
    assert_eq!(probe.node_name, "metal-node-b");

    // Sub-case 2: node-a is alive during capacity polling (and ranked #1 via
    // warm hint), then goes down before POST /v1/vms arrives.
    let mut node_a = spawn_configurable_worker("metal-node-a", token, 32, 32_768, 64).await;
    node_a.vmm.set_scheduler_hints(
        vec![WarmPoolSlotHint {
            vcpus: 2,
            memory_mib: 2_048,
            disk_gib: 20,
            image_ref: None,
            ready_count: 1,
        }],
        Vec::new(),
    );
    let driver_mid_crash = build_two_node_driver(
        token,
        &node_a.node_name,
        node_a.base_url.clone(),
        &node_b.node_name,
        node_b.base_url.clone(),
    );

    // Prime capacity cache with an unrelated size that doesn't consume node-a's
    // (2 vCPU, 2048 MiB) warm slot.
    driver_mid_crash
        .claim_with_details(&placement, &claim_opts("env-prime-crash", 4, 4_096, None))
        .await
        .expect("prime cache");

    // Shut down node-a cleanly so POST /v1/vms hits connection refused.
    node_a.shutdown();
    tokio::time::sleep(Duration::from_millis(50)).await;

    let created_after_crash = driver_mid_crash
        .claim_with_details(&placement, &claim_opts("env-mid-crash", 2, 2_048, None))
        .await
        .expect("claim must fail over from crashed node-a to healthy node-b");
    assert!(created_after_crash.freshly_created);
    let probe_after_crash = driver_mid_crash
        .probe(&placement, "env-mid-crash")
        .await
        .expect("probe after mid-crash failover");
    assert_eq!(probe_after_crash.node_name, "metal-node-b");
}

#[tokio::test]
async fn two_node_scheduler_skips_warm_pool_saturated_16gib_node_for_12gib_vm() {
    let token = "sched-warm-headroom-token";
    let node_a = spawn_configurable_worker("metal-node-a-16gi", token, 16, 16_384, 32).await;
    let node_b = spawn_configurable_worker("metal-node-b-32gi", token, 32, 32_768, 64).await;

    // 8 resident 1 GiB warm-pool VMs consume 8 * (1024 + 128) = 9,216 MiB plus
    // 512 MiB worker headroom = 9,728 MiB used on node-a (leaving 6,656 MiB).
    node_a.vmm.set_scheduler_hints(
        vec![WarmPoolSlotHint {
            vcpus: 1,
            memory_mib: 1_024,
            disk_gib: 120,
            image_ref: None,
            ready_count: 8,
        }],
        Vec::new(),
    );

    let driver = build_two_node_driver(
        token,
        &node_a.node_name,
        node_a.base_url.clone(),
        &node_b.node_name,
        node_b.base_url.clone(),
    );
    let placement = Placement::new("metal-v2");

    driver
        .claim_with_details(&placement, &claim_opts("env-12gib-vm", 4, 12_288, None))
        .await
        .expect("12 GiB VM must schedule onto node-b with ample headroom");

    let probe = driver
        .probe(&placement, "env-12gib-vm")
        .await
        .expect("probe 12 GiB VM");
    assert_eq!(probe.node_name, "metal-node-b-32gi");
    assert_eq!(
        node_a.manager.capacity().active_vms,
        0,
        "warm-pool-loaded 16 GiB node-a must not admit the 12 GiB VM"
    );
}

async fn spawn_sev_snp_worker(
    node_name: &str,
    auth_token: &str,
    total_vcpus: u32,
    total_memory_mib: u32,
    max_vms: u32,
) -> TestWorkerHandle {
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg = WorkerConfig {
        node_name: node_name.to_owned(),
        state_root: dir.path().to_path_buf(),
        kernel_path: PathBuf::from("/opt/codewire/vmlinux"),
        snapshot_root: dir.path().join("snapshots"),
        total_vcpus,
        total_memory_mib,
        max_vms,
        uid_base: DEFAULT_UID_BASE,
    };
    let vmm = Arc::new(InProcessVmmBackend::new());
    vmm.set_sev_snp_capable(true);
    let manager = Arc::new(
        MetalVmManager::new_with_epoch_verifier(
            cfg,
            Arc::new(InMemoryCgroupManager::default()),
            Arc::new(InMemoryNetnsManager::default()),
            vmm.clone(),
            None,
        )
        .expect("init SEV-SNP MetalVmManager")
        .with_peer_auth_token(auth_token)
        .with_igvm_path(PathBuf::from("/opt/codewire/runtime/artifacts/stage0.igvm")),
    );
    let app = build_router(ServerState {
        manager: manager.clone(),
        auth_token: Arc::new(auth_token.to_owned()),
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = shutdown_rx.await;
            })
            .await;
    });
    TestWorkerHandle {
        _dir: dir,
        node_name: node_name.to_owned(),
        base_url: format!("http://{addr}"),
        manager,
        vmm,
        shutdown_tx: Some(shutdown_tx),
    }
}

fn confidential_vm_request(vm_id: &str) -> CreateVmRequest {
    let conf = codewire_metal_worker::confidential::ConfidentialLaunchSpec::from_init_data(
        "version = \"0.1.0\"\nalgorithm = \"sha256\"\n".to_owned(),
        None,
    )
    .expect("valid ConfidentialLaunchSpec");
    CreateVmRequest {
        vm_id: vm_id.to_owned(),
        environment_id: "env-conf-sched".to_owned(),
        organization_id: "org-sched".to_owned(),
        claim_uid: "claim-conf-sched".to_owned(),
        operation_generation: 1,
        resources: VmResources {
            vcpus: 2,
            memory_mib: 2048,
            disk_gib: 20,
        },
        launch_mode: LaunchMode::ColdBoot,
        daemon_token: "cwmv2.daemon.conf.tok".to_owned(),
        egress_token: "cwmv2.egress.conf.tok".to_owned(),
        sandbox_api_token: None,
        image_digest: None,
        image_ref: None,
        virtual_ip: None,
        tenant_vni: None,
        migration_epoch: None,
        dedicated_cpu: false,
        inline_binding: None,
        confidential: Some(conf),
    }
}

#[tokio::test]
async fn confidential_hosts_counts_live_sev_snp_capable_metal_workers() {
    let token = "sched-snp-count-token";
    let node_std = spawn_configurable_worker("metal-std-01", token, 16, 32_768, 32).await;
    let node_snp = spawn_sev_snp_worker("metal-snp-01", token, 16, 32_768, 32).await;
    let placement = Placement::new("metal-v2");

    let driver_mixed = build_two_node_driver(
        token,
        &node_std.node_name,
        node_std.base_url.clone(),
        &node_snp.node_name,
        node_snp.base_url.clone(),
    );
    assert_eq!(driver_mixed.confidential_hosts(&placement).await, Some(1));

    let node_std_b = spawn_configurable_worker("metal-std-02", token, 16, 32_768, 32).await;
    let driver_none = build_two_node_driver(
        token,
        &node_std.node_name,
        node_std.base_url.clone(),
        &node_std_b.node_name,
        node_std_b.base_url.clone(),
    );
    assert_eq!(driver_none.confidential_hosts(&placement).await, Some(0));
}

#[tokio::test]
async fn confidential_create_schedules_strictly_on_sev_snp_node_with_zero_fallback() {
    let token = "sched-snp-place-token";
    // Node A is standard with massive headroom + warm standby; Node B is SEV-SNP.
    let node_std = spawn_configurable_worker("metal-std-big", token, 64, 131_072, 64).await;
    node_std.vmm.set_scheduler_hints(
        vec![WarmPoolSlotHint {
            vcpus: 2,
            memory_mib: 2048,
            disk_gib: 20,
            image_ref: None,
            ready_count: 4,
        }],
        Vec::new(),
    );
    let node_snp = spawn_sev_snp_worker("metal-snp-only", token, 16, 32_768, 32).await;

    let driver = build_two_node_driver(
        token,
        &node_std.node_name,
        node_std.base_url.clone(),
        &node_snp.node_name,
        node_snp.base_url.clone(),
    );

    let req = confidential_vm_request("sandbox-conf-placed");
    let outcome = driver
        .create_vm_with_failover(&req)
        .await
        .expect("confidential create must place on SEV-SNP node");
    match outcome {
        scheduler::CreateVmAttemptOutcome::Created { idx, record } => {
            assert_eq!(idx, 1, "must place on SEV-SNP node index 1");
            assert_eq!(record.node_name, "metal-snp-only");
            assert!(record.confidential);
        }
        scheduler::CreateVmAttemptOutcome::Conflict => panic!("unexpected conflict"),
    }
    assert_eq!(node_std.manager.capacity().active_vms, 0);
    assert_eq!(node_snp.manager.capacity().active_vms, 1);

    // Fleet with zero SEV-SNP nodes must fail closed and never fall back.
    let node_std_b = spawn_configurable_worker("metal-std-b", token, 64, 131_072, 64).await;
    let driver_no_snp = build_two_node_driver(
        token,
        &node_std.node_name,
        node_std.base_url.clone(),
        &node_std_b.node_name,
        node_std_b.base_url.clone(),
    );
    let err = driver_no_snp
        .create_vm_with_failover(&confidential_vm_request("sandbox-conf-no-snp"))
        .await
        .err()
        .expect("must fail closed when zero SEV-SNP nodes exist");
    assert!(
        err.to_string()
            .contains("no SEV-SNP-capable metal worker node available"),
        "unexpected error: {err:#}"
    );
    assert_eq!(node_std.manager.capacity().active_vms, 0);
    assert_eq!(node_std_b.manager.capacity().active_vms, 0);
}

#[tokio::test]
async fn two_node_scheduler_spreads_same_org_across_hosts_even_when_peer_has_other_org_load() {
    let token = "sched-org-spread-token";
    let node_a = spawn_configurable_worker("metal-node-a", token, 32, 32_768, 64).await;
    let node_b = spawn_configurable_worker("metal-node-b", token, 32, 32_768, 64).await;

    // Load node-a with 3 heavy VMs belonging to a DIFFERENT org so node-a has
    // lower global headroom than node-b, while node-b holds 1 small VM for
    // `org-sched` (higher global headroom, higher org-sched concentration).
    for i in 0..3 {
        let vm_id = format!("other-org-a-{i}");
        node_a
            .manager
            .create_vm(CreateVmRequest {
                vm_id: vm_id.clone(),
                environment_id: vm_id.clone(),
                organization_id: "org-other".to_owned(),
                claim_uid: format!("claim-{vm_id}"),
                operation_generation: 1,
                resources: VmResources {
                    vcpus: 4,
                    memory_mib: 4_096,
                    disk_gib: 20,
                },
                launch_mode: LaunchMode::ColdBoot,
                daemon_token: format!("cwmv2.daemon.{vm_id}.seed"),
                egress_token: format!("cwmv2.egress.{vm_id}.seed"),
                sandbox_api_token: None,
                image_digest: None,
                image_ref: None,
                virtual_ip: None,
                tenant_vni: None,
                migration_epoch: None,
                dedicated_cpu: false,
                inline_binding: None,
                confidential: None,
            })
            .await
            .expect("seed other-org VM on node-a");
    }
    seed_vm_directly(&node_b.manager, "org-sched-b-0", 1, 1_024).await;

    let driver = build_two_node_driver(
        token,
        &node_a.node_name,
        node_a.base_url.clone(),
        &node_b.node_name,
        node_b.base_url.clone(),
    );
    let placement = Placement::new("metal-v2");

    // 1. First claim for org-sched MUST land on node-a (0 org-sched VMs vs 1 on node-b)
    // despite node-b having much more global headroom.
    driver
        .claim_with_details(&placement, &claim_opts("env-org-spread-1", 2, 2_048, None))
        .await
        .expect("claim spread VM #1");
    let probe1 = driver
        .probe(&placement, "env-org-spread-1")
        .await
        .expect("probe #1");
    assert_eq!(probe1.node_name, "metal-node-a");

    // 2. Rapid burst of 2 more claims within the capacity cache TTL must split
    // 1-and-1 across node-a and node-b via per-org optimistic reservation.
    let mut burst_a = 0usize;
    let mut burst_b = 0usize;
    for i in 2..=3 {
        let env_id = format!("env-org-spread-{i}");
        driver
            .claim_with_details(&placement, &claim_opts(&env_id, 2, 2_048, None))
            .await
            .expect("claim spread burst VM");
        let probe = driver.probe(&placement, &env_id).await.expect("probe");
        match probe.node_name.as_str() {
            "metal-node-a" => burst_a += 1,
            "metal-node-b" => burst_b += 1,
            other => panic!("unexpected node {other}"),
        }
    }
    assert_eq!(burst_a, 1);
    assert_eq!(burst_b, 1);
}

#[tokio::test]
async fn two_node_scheduler_packs_same_org_onto_single_node_when_peer_is_full() {
    let token = "sched-org-pack-token";
    let node_a = spawn_configurable_worker("metal-node-a", token, 16, 16_384, 8).await;
    let node_b = spawn_configurable_worker("metal-node-b", token, 4, 4_096, 1).await;

    // Fill node-b completely (max_vms=1) and place 1 org-sched VM on node-a.
    seed_vm_directly(&node_b.manager, "fill-b-0", 2, 2_048).await;
    seed_vm_directly(&node_a.manager, "existing-a-0", 2, 2_048).await;

    let driver = build_two_node_driver(
        token,
        &node_a.node_name,
        node_a.base_url.clone(),
        &node_b.node_name,
        node_b.base_url.clone(),
    );
    let placement = Placement::new("metal-v2");

    // Both additional org-sched claims must still pack onto node-a.
    for i in 1..=2 {
        let env_id = format!("env-org-pack-{i}");
        driver
            .claim_with_details(&placement, &claim_opts(&env_id, 2, 2_048, None))
            .await
            .expect("claim packed VM");
        let probe = driver.probe(&placement, &env_id).await.expect("probe");
        assert_eq!(probe.node_name, "metal-node-a");
    }
}

#[tokio::test]
async fn multishape_scheduler_routes_large_8c_16g_and_4c_8g_to_warm_standby_without_double_counting()
 {
    let token = "sched-multishape-token";
    // Both nodes have 32 GiB RAM. node-a holds a ready 8c/16G warm standby
    // (16,512 MiB resident, leaving 15,744 MiB < 16,512 MiB raw free RAM).
    // node-b holds a ready 4c/8G warm standby (8,320 MiB resident).
    let node_a = spawn_configurable_worker("metal-node-a", token, 32, 32_768, 32).await;
    let node_b = spawn_configurable_worker("metal-node-b", token, 32, 32_768, 32).await;

    node_a.vmm.set_scheduler_hints(
        vec![WarmPoolSlotHint {
            vcpus: 8,
            memory_mib: 16_384,
            disk_gib: 20,
            image_ref: None,
            ready_count: 1,
        }],
        Vec::new(),
    );
    node_b.vmm.set_scheduler_hints(
        vec![WarmPoolSlotHint {
            vcpus: 4,
            memory_mib: 8_192,
            disk_gib: 20,
            image_ref: None,
            ready_count: 1,
        }],
        Vec::new(),
    );

    let driver = build_two_node_driver(
        token,
        &node_a.node_name,
        node_a.base_url.clone(),
        &node_b.node_name,
        node_b.base_url.clone(),
    );
    let placement = Placement::new("metal-v2");

    // 8c/16G claim must route to node-a (matching warm standby) despite
    // node-a's raw free RAM (15,744 MiB) being below 16,512 MiB.
    driver
        .claim_with_details(&placement, &claim_opts("env-8c-16g-1", 8, 16_384, None))
        .await
        .expect("claim 8c/16G warm standby on node-a");
    let probe_8c = driver
        .probe(&placement, "env-8c-16g-1")
        .await
        .expect("probe 8c/16G");
    assert_eq!(probe_8c.node_name, "metal-node-a");

    // 4c/8G claim must route to node-b (matching 4c/8G warm standby).
    driver
        .claim_with_details(&placement, &claim_opts("env-4c-8g-1", 4, 8_192, None))
        .await
        .expect("claim 4c/8G warm standby on node-b");
    let probe_4c = driver
        .probe(&placement, "env-4c-8g-1")
        .await
        .expect("probe 4c/8G");
    assert_eq!(probe_4c.node_name, "metal-node-b");
}
