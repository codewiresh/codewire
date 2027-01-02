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
        self.manager.signal_shutdown();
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
        discovery: None,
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
        nested_kvm: false,
        image_ref: image_ref.map(str::to_owned),
        claim_name_override: None,
        inline_binding: None,
        volumes: Vec::new(),
        required_node: None,
        ..Default::default()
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
            nested_kvm: false,
            volumes: Vec::new(),
            vmm_backend: Default::default(),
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
            max_vcpus: None,
            max_memory_mib: None,
            max_disk_gib: None,
            image_ref: None,
            nested_kvm: false,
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
            max_vcpus: None,
            max_memory_mib: None,
            max_disk_gib: None,
            image_ref: None,
            nested_kvm: false,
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
            max_vcpus: None,
            max_memory_mib: None,
            max_disk_gib: None,
            image_ref: None,
            nested_kvm: false,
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
            max_vcpus: None,
            max_memory_mib: None,
            max_disk_gib: None,
            image_ref: None,
            nested_kvm: false,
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
        nested_kvm: false,
        volumes: Vec::new(),
        vmm_backend: Default::default(),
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
            max_vcpus: None,
            max_memory_mib: None,
            max_disk_gib: None,
            image_ref: None,
            nested_kvm: false,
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
        scheduler::CreateVmAttemptOutcome::Created {
            node_name, record, ..
        } => {
            assert_eq!(node_name, "metal-snp-only", "must place on SEV-SNP node");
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
                nested_kvm: false,
                volumes: Vec::new(),
                vmm_backend: Default::default(),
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
            max_vcpus: None,
            max_memory_mib: None,
            max_disk_gib: None,
            image_ref: None,
            nested_kvm: false,
            ready_count: 1,
        }],
        Vec::new(),
    );
    node_b.vmm.set_scheduler_hints(
        vec![WarmPoolSlotHint {
            vcpus: 4,
            memory_mib: 8_192,
            disk_gib: 20,
            max_vcpus: None,
            max_memory_mib: None,
            max_disk_gib: None,
            image_ref: None,
            nested_kvm: false,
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

#[tokio::test]
async fn cow_scheduler_avoids_overpacking_warm_node_whose_active_ram_cannot_absorb_full_claim() {
    let token = "sched-cow-burst-token";
    // Both nodes have 32 GiB RAM. node-a holds 2 ready 8c/16G CoW warm standbys
    // (only 2 * 224 = 448 MiB idle RAM) plus 1 active 20 GiB VM (20,608 MiB),
    // leaving 11,648 MiB < 16,512 MiB needed to promote an 8c/16G VM to active.
    // node-b is empty and can absorb the full 16 GiB active reservation.
    let node_a = spawn_configurable_worker("metal-cow-a", token, 32, 32_768, 32).await;
    let node_b = spawn_configurable_worker("metal-cow-b", token, 32, 32_768, 32).await;

    seed_vm_directly(&node_a.manager, "active-20g-a", 4, 20_480).await;
    node_a.vmm.set_scheduler_hints(
        vec![WarmPoolSlotHint {
            vcpus: 8,
            memory_mib: 16_384,
            disk_gib: 20,
            max_vcpus: None,
            max_memory_mib: None,
            max_disk_gib: None,
            image_ref: None,
            nested_kvm: false,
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

    // Must route directly to node-b because node-a cannot reserve 100% nominal
    // 16,512 MiB on top of its 20,608 MiB active VM.
    driver
        .claim_with_details(&placement, &claim_opts("env-cow-16g-1", 8, 16_384, None))
        .await
        .expect("claim 8c/16G on node-b");
    let probe = driver
        .probe(&placement, "env-cow-16g-1")
        .await
        .expect("probe 16g");
    assert_eq!(probe.node_name, "metal-cow-b");
}

#[test]
fn warm_slot_matches_universal_envelope_and_preserves_legacy_exact_match() {
    use super::scheduler::warm_slot_matches;

    let universal = WarmPoolSlotHint {
        vcpus: 1,
        memory_mib: 1_024,
        disk_gib: 120,
        max_vcpus: Some(32),
        max_memory_mib: Some(32_768),
        max_disk_gib: None,
        image_ref: None,
        nested_kvm: false,
        ready_count: 5,
    };

    // Matches any standard shape from 1c/1G up to 32c/32G on 120 GiB disk.
    for (vcpus, mem) in [
        (1, 1_024),
        (2, 8_192),
        (4, 8_192),
        (8, 16_384),
        (32, 32_768),
    ] {
        assert!(
            warm_slot_matches(
                &universal,
                VmResources {
                    vcpus,
                    memory_mib: mem,
                    disk_gib: 120,
                },
                None,
                false,
            ),
            "expected universal slot to match {vcpus}c/{mem}MiB/120GiB"
        );
    }

    // Rejects out-of-envelope shapes, disk mismatch, nested_kvm mismatch, or image mismatch.
    assert!(!warm_slot_matches(
        &universal,
        VmResources {
            vcpus: 33,
            memory_mib: 8_192,
            disk_gib: 120,
        },
        None,
        false,
    ));
    assert!(!warm_slot_matches(
        &universal,
        VmResources {
            vcpus: 8,
            memory_mib: 65_536,
            disk_gib: 120,
        },
        None,
        false,
    ));
    assert!(!warm_slot_matches(
        &universal,
        VmResources {
            vcpus: 1,
            memory_mib: 512,
            disk_gib: 120,
        },
        None,
        false,
    ));
    assert!(!warm_slot_matches(
        &universal,
        VmResources {
            vcpus: 4,
            memory_mib: 8_192,
            disk_gib: 20,
        },
        None,
        false,
    ));
    assert!(!warm_slot_matches(
        &universal,
        VmResources {
            vcpus: 4,
            memory_mib: 8_192,
            disk_gib: 120,
        },
        None,
        true,
    ));
    assert!(!warm_slot_matches(
        &universal,
        VmResources {
            vcpus: 4,
            memory_mib: 8_192,
            disk_gib: 120,
        },
        Some("ubuntu:24.04"),
        false,
    ));

    // Legacy slot without max_vcpus / max_memory_mib requires exact match.
    let legacy = WarmPoolSlotHint {
        vcpus: 1,
        memory_mib: 1_024,
        disk_gib: 120,
        max_vcpus: None,
        max_memory_mib: None,
        max_disk_gib: None,
        image_ref: None,
        nested_kvm: false,
        ready_count: 2,
    };
    assert!(warm_slot_matches(
        &legacy,
        VmResources {
            vcpus: 1,
            memory_mib: 1_024,
            disk_gib: 120,
        },
        None,
        false,
    ));
    assert!(!warm_slot_matches(
        &legacy,
        VmResources {
            vcpus: 4,
            memory_mib: 8_192,
            disk_gib: 120,
        },
        None,
        false,
    ));
}

fn sample_inline_binding_spec(env_id: &str) -> crate::sandbox::InlineBindingSpec {
    crate::sandbox::InlineBindingSpec {
        pod_uid: format!("uid-{env_id}"),
        daemon_credential: "test-daemon-cred".to_owned(),
        projection_selection_sha256: "0".repeat(64),
        managed_credential_clients: String::new(),
        working_directory: "/workspace".to_owned(),
        server_url: "https://api.example.invalid".to_owned(),
        interception: false,
        has_defaults: false,
        defaults_environment: BTreeMap::new(),
        git_email: None,
        git_name: None,
    }
}

async fn spawn_inline_cap_mock_worker(
    node_name: &str,
    capacity_json: serde_json::Value,
    return_503: bool,
) -> (
    String,
    Arc<std::sync::Mutex<Vec<bool>>>,
    oneshot::Sender<()>,
) {
    use axum::{
        Json, Router,
        body::to_bytes,
        extract::Request,
        http::{Method, StatusCode},
        response::IntoResponse,
    };
    use codewire_metal_worker::types::VmPhase;

    let seen_inline = Arc::new(std::sync::Mutex::new(Vec::<bool>::new()));
    let seen_clone = Arc::clone(&seen_inline);
    let node_name_owned = node_name.to_owned();
    let cap_clone = capacity_json;

    let app = Router::new().fallback(move |req: Request| {
        let cap = cap_clone.clone();
        let seen = Arc::clone(&seen_clone);
        let node = node_name_owned.clone();
        async move {
            match (req.method(), req.uri().path()) {
                (&Method::GET, "/v1/capacity") => (StatusCode::OK, Json(cap)).into_response(),
                (&Method::POST, "/v1/vms") => {
                    let body = to_bytes(req.into_body(), usize::MAX)
                        .await
                        .expect("read mock create body");
                    let req: CreateVmRequest =
                        serde_json::from_slice(&body).expect("decode mock CreateVmRequest");
                    let had_inline = req.inline_binding.is_some();
                    seen.lock().unwrap().push(had_inline);
                    if return_503 {
                        return (StatusCode::SERVICE_UNAVAILABLE, "overloaded").into_response();
                    }
                    let record = VmRecord {
                        vm_id: req.vm_id,
                        environment_id: req.environment_id,
                        organization_id: req.organization_id,
                        claim_uid: req.claim_uid,
                        incarnation_uid: None,
                        operation_generation: req.operation_generation,
                        node_name: node,
                        phase: VmPhase::Running,
                        resources: req.resources,
                        burst_vcpus: None,
                        uid: 200_000,
                        gid: 200_000,
                        cgroup_path: "/sys/fs/cgroup/test".to_owned(),
                        netns_name: "cw-test".to_owned(),
                        guest_ip: "10.200.0.2".to_owned(),
                        virtual_ip: req
                            .virtual_ip
                            .unwrap_or(std::net::Ipv4Addr::new(10, 200, 0, 2)),
                        worker_ip: None,
                        tenant_vni: req.tenant_vni.unwrap_or(1),
                        migration_epoch: req.migration_epoch.unwrap_or(1),
                        daemon_addr: "10.200.0.2:7781".to_owned(),
                        ssh_addr: "10.200.0.2:22".to_owned(),
                        shared_memory_disabled: true,
                        pagemap_verified: true,
                        image_digest: req.image_digest,
                        image_ref: req.image_ref,
                        created_at: time::OffsetDateTime::UNIX_EPOCH,
                        stopped_at: None,
                        inline_bound: had_inline,
                        inline_interception: None,
                        host_public_key_openssh: None,
                        defaults_generation: None,
                        daemon_ready: had_inline,
                        restore_generation: None,
                        confidential: false,
                        dedicated_cpu: false,
                        nested_kvm: false,
                        vmm_backend: Default::default(),
                        desired_resources: None,
                        transport_zone: None,
                        direct_udp_endpoint: None,
                    };
                    (StatusCode::CREATED, Json(record)).into_response()
                }
                _ => StatusCode::NOT_FOUND.into_response(),
            }
        }
    });

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock worker");
    let addr = listener.local_addr().expect("mock worker addr");
    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = rx.await;
            })
            .await;
    });
    (format!("http://{addr}"), seen_inline, tx)
}

fn mock_capacity_json(node_name: &str, inline_async_access: Option<bool>) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    map.insert("node_name".into(), serde_json::json!(node_name));
    map.insert("total_vcpus".into(), serde_json::json!(16));
    map.insert("used_vcpus".into(), serde_json::json!(0));
    map.insert("total_memory_mib".into(), serde_json::json!(16_384));
    map.insert("used_memory_mib".into(), serde_json::json!(512));
    map.insert("max_vms".into(), serde_json::json!(16));
    map.insert("active_vms".into(), serde_json::json!(0));
    map.insert("pagemap_verified".into(), serde_json::json!(true));
    map.insert("shared_memory_disabled".into(), serde_json::json!(true));
    map.insert("custom_kernel_modules".into(), serde_json::json!(false));
    if let Some(flag) = inline_async_access {
        map.insert("inline_async_access".into(), serde_json::json!(flag));
    }
    serde_json::Value::Object(map)
}

fn build_single_node_driver(node_name: &str, base_url: String) -> MetalDriver {
    MetalDriver::new(MetalDriverConfig {
        endpoints: vec![MetalWorkerEndpoint {
            node_name: node_name.to_owned(),
            base_url,
        }],
        discovery: None,
        auth_token: "tok".to_owned(),
        default_golden_snapshot_id: None,
        org_gate: MetalV2OrgGate::parse("org-sched").expect("parse gate"),
        request_timeout: Duration::from_secs(5),
        tls: None,
        epoch_authority: None,
        default_igvm_path: None,
        r2_gateway_url: None,
        confidential_render: None,
    })
    .expect("construct single-node MetalDriver")
}

#[tokio::test]
async fn inline_binding_skipped_for_legacy_omitted_and_false_worker_capabilities() {
    let placement = Placement::new("metal-v2");

    // 1. Legacy worker omits `inline_async_access` entirely -> must strip SignedInlineBinding.
    let (legacy_url, legacy_seen, _legacy_tx) = spawn_inline_cap_mock_worker(
        "metal-legacy",
        mock_capacity_json("metal-legacy", None),
        false,
    )
    .await;
    let legacy_driver = build_single_node_driver("metal-legacy", legacy_url);
    let mut opts = claim_opts("env-legacy-cap", 2, 2_048, None);
    opts.inline_binding = Some(sample_inline_binding_spec("env-legacy-cap"));
    let created = legacy_driver
        .claim_with_details(&placement, &opts)
        .await
        .expect("claim on legacy worker");
    assert!(!created.inline_bound);
    assert_eq!(*legacy_seen.lock().unwrap(), vec![false]);

    // 2. Worker explicitly advertises `inline_async_access: false` -> must strip SignedInlineBinding.
    let (false_url, false_seen, _false_tx) = spawn_inline_cap_mock_worker(
        "metal-no-async",
        mock_capacity_json("metal-no-async", Some(false)),
        false,
    )
    .await;
    let false_driver = build_single_node_driver("metal-no-async", false_url);
    let mut opts = claim_opts("env-false-cap", 2, 2_048, None);
    opts.inline_binding = Some(sample_inline_binding_spec("env-false-cap"));
    let created = false_driver
        .claim_with_details(&placement, &opts)
        .await
        .expect("claim on false-cap worker");
    assert!(!created.inline_bound);
    assert_eq!(*false_seen.lock().unwrap(), vec![false]);

    // 3. Worker explicitly advertises `inline_async_access: true` -> sends SignedInlineBinding.
    let (true_url, true_seen, _true_tx) = spawn_inline_cap_mock_worker(
        "metal-capable",
        mock_capacity_json("metal-capable", Some(true)),
        false,
    )
    .await;
    let true_driver = build_single_node_driver("metal-capable", true_url);
    let mut opts = claim_opts("env-true-cap", 2, 2_048, None);
    opts.inline_binding = Some(sample_inline_binding_spec("env-true-cap"));
    let created = true_driver
        .claim_with_details(&placement, &opts)
        .await
        .expect("claim on capable worker");
    assert!(created.inline_bound);
    assert_eq!(*true_seen.lock().unwrap(), vec![true]);
}

#[tokio::test]
async fn inline_binding_failover_re_evaluates_capability_per_candidate_node() {
    let placement = Placement::new("metal-v2");
    // Give node-a higher free RAM so the scheduler tries node-a first; node-a
    // advertises `inline_async_access: false` and returns 503, failing over to
    // node-b which advertises `inline_async_access: true`.
    let mut cap_a = mock_capacity_json("metal-node-a", Some(false));
    cap_a["total_memory_mib"] = serde_json::json!(65_536);
    let (url_a, seen_a, _tx_a) = spawn_inline_cap_mock_worker("metal-node-a", cap_a, true).await;
    let (url_b, seen_b, _tx_b) = spawn_inline_cap_mock_worker(
        "metal-node-b",
        mock_capacity_json("metal-node-b", Some(true)),
        false,
    )
    .await;

    let driver = build_two_node_driver("tok", "metal-node-a", url_a, "metal-node-b", url_b);
    let mut opts = claim_opts("env-cap-failover", 4, 8_192, None);
    opts.inline_binding = Some(sample_inline_binding_spec("env-cap-failover"));
    let created = driver
        .claim_with_details(&placement, &opts)
        .await
        .expect("claim should fail over to capable node-b");
    assert!(created.inline_bound);
    assert_eq!(*seen_a.lock().unwrap(), vec![false]);
    assert_eq!(*seen_b.lock().unwrap(), vec![true]);
}

#[tokio::test]
async fn scheduler_valkey_capacity_cache_serves_second_replica_invalidates_and_fails_open() {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    // Minimal RESP2 mock Valkey server supporting SET / MGET / DEL.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let store = Arc::new(tokio::sync::Mutex::new(HashMap::<String, String>::new()));
    let store_bg = Arc::clone(&store);
    let valkey_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let store = Arc::clone(&store_bg);
            tokio::spawn(async move {
                let (read_half, mut writer) = stream.into_split();
                let mut reader = BufReader::new(read_half);
                loop {
                    let mut header = String::new();
                    let Ok(n) = reader.read_line(&mut header).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    let Some(argc) = header
                        .trim()
                        .strip_prefix('*')
                        .and_then(|s| s.parse::<usize>().ok())
                    else {
                        return;
                    };
                    let mut args = Vec::with_capacity(argc);
                    for _ in 0..argc {
                        let mut len_line = String::new();
                        if reader.read_line(&mut len_line).await.is_err() {
                            return;
                        }
                        let Some(len) = len_line
                            .trim()
                            .strip_prefix('$')
                            .and_then(|s| s.parse::<usize>().ok())
                        else {
                            return;
                        };
                        let mut buf = vec![0u8; len + 2];
                        if reader.read_exact(&mut buf).await.is_err() {
                            return;
                        }
                        buf.truncate(len);
                        args.push(String::from_utf8_lossy(&buf).into_owned());
                    }
                    let cmd = args.first().map(|s| s.to_ascii_uppercase());
                    match cmd.as_deref() {
                        Some("SET") => {
                            if let (Some(k), Some(v)) = (args.get(1), args.get(2)) {
                                store.lock().await.insert(k.clone(), v.clone());
                            }
                            if writer.write_all(b"+OK\r\n").await.is_err() {
                                return;
                            }
                        }
                        Some("MGET") => {
                            let guard = store.lock().await;
                            let mut out =
                                format!("*{}\r\n", args.len().saturating_sub(1)).into_bytes();
                            for k in args.iter().skip(1) {
                                match guard.get(k) {
                                    Some(v) => out.extend_from_slice(
                                        format!("${}\r\n{v}\r\n", v.len()).as_bytes(),
                                    ),
                                    None => out.extend_from_slice(b"$-1\r\n"),
                                }
                            }
                            drop(guard);
                            if writer.write_all(&out).await.is_err() {
                                return;
                            }
                        }
                        Some("DEL") => {
                            let mut guard = store.lock().await;
                            let mut removed = 0usize;
                            for k in args.iter().skip(1) {
                                if guard.remove(k).is_some() {
                                    removed += 1;
                                }
                            }
                            drop(guard);
                            if writer
                                .write_all(format!(":{removed}\r\n").as_bytes())
                                .await
                                .is_err()
                            {
                                return;
                            }
                        }
                        _ => {
                            let _ = writer.write_all(b"-ERR unsupported\r\n").await;
                        }
                    }
                }
            });
        }
    });

    let ep = codewire_server_core::rate_limit::ValkeyEndpoint::parse(
        &format!("valkey://127.0.0.1:{port}"),
        None,
    )
    .unwrap();
    let valkey = Arc::new(
        codewire_server_core::hot_cache::ValkeyHotCache::with_options(
            ep,
            2,
            Duration::from_secs(1),
            Duration::from_secs(5),
        ),
    );

    // Minimal HTTP /v1/capacity mock worker that counts exact HTTP probes.
    async fn spawn_counting_capacity_worker(
        cap: codewire_metal_worker::types::NodeCapacity,
    ) -> (
        String,
        Arc<std::sync::atomic::AtomicUsize>,
        tokio::task::JoinHandle<()>,
    ) {
        use axum::{Json, Router, extract::Request, http::StatusCode, response::IntoResponse};
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hits_bg = Arc::clone(&hits);
        let app = Router::new().fallback(move |req: Request| {
            let hits = Arc::clone(&hits_bg);
            let cap = cap.clone();
            async move {
                if req.uri().path() == "/v1/capacity" {
                    hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    return (StatusCode::OK, Json(cap)).into_response();
                }
                StatusCode::NOT_FOUND.into_response()
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://{addr}"), hits, task)
    }

    let (url_a, hits_a, task_a) =
        spawn_counting_capacity_worker(codewire_metal_worker::types::NodeCapacity {
            node_name: "metal-vk-a".into(),
            total_vcpus: 32,
            used_vcpus: 16,
            schedulable_vcpus: None,
            reserved_vcpus: 0,
            cpu_overcommit_ratio_bps: None,
            total_memory_mib: 65_536,
            used_memory_mib: 32_768,
            schedulable_memory_mib: None,
            max_vms: 64,
            active_vms: 8,
            pagemap_verified: true,
            uffd_available: false,
            sev_snp_capable: false,
            inline_async_access: true,
            cordoned: false,
            disk_pressured: false,
            nvme_used_percent: None,
            nvme_available_bytes: None,
            transport_zone: None,
            active_vms_by_org: BTreeMap::new(),
            warm_pool: Vec::new(),
            cached_oci_images: Vec::new(),
            warm_pool_memory_mib: None,
            warm_pool_slot_memory_mib: None,
            custom_kernel_modules: false,
            shared_memory_disabled: false,
        })
        .await;
    let (url_b, hits_b, task_b) =
        spawn_counting_capacity_worker(codewire_metal_worker::types::NodeCapacity {
            node_name: "metal-vk-b".into(),
            total_vcpus: 32,
            used_vcpus: 2,
            schedulable_vcpus: None,
            reserved_vcpus: 0,
            cpu_overcommit_ratio_bps: None,
            total_memory_mib: 65_536,
            used_memory_mib: 4_096,
            schedulable_memory_mib: None,
            max_vms: 64,
            active_vms: 1,
            pagemap_verified: true,
            uffd_available: false,
            sev_snp_capable: false,
            inline_async_access: true,
            cordoned: false,
            disk_pressured: false,
            nvme_used_percent: None,
            nvme_available_bytes: None,
            transport_zone: None,
            active_vms_by_org: BTreeMap::new(),
            warm_pool: Vec::new(),
            cached_oci_images: Vec::new(),
            warm_pool_memory_mib: None,
            warm_pool_slot_memory_mib: None,
            custom_kernel_modules: false,
            shared_memory_disabled: false,
        })
        .await;

    let config = MetalDriverConfig {
        endpoints: vec![
            MetalWorkerEndpoint {
                node_name: "metal-vk-a".into(),
                base_url: url_a,
            },
            MetalWorkerEndpoint {
                node_name: "metal-vk-b".into(),
                base_url: url_b,
            },
        ],
        discovery: None,
        auth_token: "tok".into(),
        default_golden_snapshot_id: None,
        org_gate: MetalV2OrgGate::parse("org-1").unwrap(),
        request_timeout: Duration::from_secs(5),
        tls: None,
        epoch_authority: None,
        default_igvm_path: None,
        r2_gateway_url: None,
        confidential_render: None,
    };
    let registry = Arc::new(EndpointRegistry::new(config.endpoints.clone(), false).unwrap());
    let client = reqwest::Client::new();
    let resources = VmResources {
        vcpus: 4,
        memory_mib: 8_192,
        disk_gib: 10,
    };

    // 1. Replica 1 polls workers and populates Valkey asynchronously.
    let replica1 = scheduler::MetalScheduler::with_valkey(
        Arc::clone(&registry),
        Duration::from_secs(10),
        Some(Arc::clone(&valkey)),
    );
    let ranked1 = replica1
        .rank_candidates(
            &client, &config, "org-1", resources, None, false, false, false, 0,
        )
        .await;
    assert_eq!(
        ranked1,
        vec!["metal-vk-b", "metal-vk-a"],
        "node-b has more headroom"
    );
    assert_eq!(hits_a.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(hits_b.load(std::sync::atomic::Ordering::SeqCst), 1);

    // Wait briefly for replica1's background Valkey SETs to land.
    for _ in 0..40 {
        if store.lock().await.len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(store.lock().await.len(), 2);

    // 2. Cold Replica 2 serves directly from Valkey MGET with ZERO HTTP /v1/capacity hits.
    let replica2 = scheduler::MetalScheduler::with_valkey(
        Arc::clone(&registry),
        Duration::from_secs(10),
        Some(Arc::clone(&valkey)),
    );
    let ranked2 = replica2
        .rank_candidates(
            &client, &config, "org-1", resources, None, false, false, false, 0,
        )
        .await;
    assert_eq!(ranked2, vec!["metal-vk-b", "metal-vk-a"]);
    assert_eq!(
        hits_a.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "replica2 must not HTTP-probe node-a on Valkey hit"
    );
    assert_eq!(
        hits_b.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "replica2 must not HTTP-probe node-b on Valkey hit"
    );

    // 3. Marking node-b degraded invalidates its Valkey capacity snapshot.
    replica1.mark_node_degraded("metal-vk-b");
    for _ in 0..40 {
        if !store
            .lock()
            .await
            .contains_key(&codewire_server_core::hot_cache::metal_capacity_key(
                "metal-vk-b",
            ))
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(!store.lock().await.contains_key(
        &codewire_server_core::hot_cache::metal_capacity_key("metal-vk-b")
    ));

    // 4. Unreachable Valkey fails open cleanly to direct HTTP /v1/capacity probing.
    let down_ep =
        codewire_server_core::rate_limit::ValkeyEndpoint::parse("valkey://127.0.0.1:1", None)
            .unwrap();
    let down_valkey = Arc::new(
        codewire_server_core::hot_cache::ValkeyHotCache::with_options(
            down_ep,
            1,
            Duration::from_millis(50),
            Duration::from_secs(5),
        ),
    );
    let replica3 = scheduler::MetalScheduler::with_valkey(
        Arc::clone(&registry),
        Duration::from_secs(10),
        Some(down_valkey),
    );
    let ranked3 = replica3
        .rank_candidates(
            &client, &config, "org-1", resources, None, false, false, false, 0,
        )
        .await;
    assert_eq!(ranked3, vec!["metal-vk-b", "metal-vk-a"]);
    assert_eq!(hits_a.load(std::sync::atomic::Ordering::SeqCst), 2);
    assert_eq!(hits_b.load(std::sync::atomic::Ordering::SeqCst), 2);

    task_a.abort();
    task_b.abort();
    valkey_task.abort();
}

fn mock_node_capacity(
    node_name: &str,
    total_vcpus: u32,
    used_vcpus: u32,
    total_memory_mib: u32,
    used_memory_mib: u32,
    active_vms: u32,
    active_vms_by_org: BTreeMap<String, u32>,
) -> codewire_metal_worker::types::NodeCapacity {
    codewire_metal_worker::types::NodeCapacity {
        node_name: node_name.to_owned(),
        total_vcpus,
        used_vcpus,
        schedulable_vcpus: None,
        reserved_vcpus: 0,
        cpu_overcommit_ratio_bps: None,
        total_memory_mib,
        used_memory_mib,
        schedulable_memory_mib: None,
        max_vms: 64,
        active_vms,
        pagemap_verified: true,
        uffd_available: false,
        sev_snp_capable: false,
        inline_async_access: true,
        cordoned: false,
        disk_pressured: false,
        nvme_used_percent: None,
        nvme_available_bytes: None,
        transport_zone: None,
        active_vms_by_org,
        warm_pool: Vec::new(),
        cached_oci_images: Vec::new(),
        warm_pool_memory_mib: None,
        warm_pool_slot_memory_mib: None,
        custom_kernel_modules: false,
        shared_memory_disabled: true,
    }
}

#[tokio::test]
async fn per_node_freshness_does_not_repoll_fresh_node_when_peer_is_stale() {
    use axum::{Json, Router, extract::Request, http::StatusCode, response::IntoResponse};
    use std::sync::atomic::{AtomicUsize, Ordering};

    async fn spawn_counter_worker(
        cap: codewire_metal_worker::types::NodeCapacity,
    ) -> (String, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&hits);
        let app = Router::new().fallback(move |req: Request| {
            let hits = Arc::clone(&hits_clone);
            let cap = cap.clone();
            async move {
                if req.uri().path() == "/v1/capacity" {
                    hits.fetch_add(1, Ordering::SeqCst);
                    return (StatusCode::OK, Json(cap)).into_response();
                }
                StatusCode::NOT_FOUND.into_response()
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://{addr}"), hits, task)
    }

    let cap_a = mock_node_capacity("node-fresh", 32, 4, 65_536, 8_192, 2, BTreeMap::new());
    let cap_b = mock_node_capacity("node-stale", 32, 4, 65_536, 8_192, 2, BTreeMap::new());
    let (url_a, hits_a, task_a) = spawn_counter_worker(cap_a.clone()).await;
    let (url_b, hits_b, task_b) = spawn_counter_worker(cap_b).await;

    let config = MetalDriverConfig {
        endpoints: vec![
            MetalWorkerEndpoint {
                node_name: "node-fresh".into(),
                base_url: url_a,
            },
            MetalWorkerEndpoint {
                node_name: "node-stale".into(),
                base_url: url_b,
            },
        ],
        discovery: None,
        auth_token: "tok".into(),
        default_golden_snapshot_id: None,
        org_gate: MetalV2OrgGate::parse("org-1").unwrap(),
        request_timeout: Duration::from_secs(5),
        tls: None,
        epoch_authority: None,
        default_igvm_path: None,
        r2_gateway_url: None,
        confidential_render: None,
    };

    let registry = Arc::new(EndpointRegistry::new(config.endpoints.clone(), false).unwrap());
    let sched = scheduler::MetalScheduler::with_valkey(registry, Duration::from_secs(10), None);
    // Push fresh capacity ONLY for node-fresh; node-stale remains stale.
    sched.apply_pushed_capacity("node-fresh", cap_a);

    let client = reqwest::Client::new();
    let ranked = sched
        .rank_candidates(
            &client,
            &config,
            "org-1",
            VmResources {
                vcpus: 2,
                memory_mib: 2_048,
                disk_gib: 10,
            },
            None,
            false,
            false,
            false,
            0,
        )
        .await;
    assert_eq!(ranked.len(), 2);
    assert_eq!(
        hits_a.load(Ordering::SeqCst),
        0,
        "fresh node 0 must NOT be HTTP-polled when only node 1 is stale"
    );
    assert_eq!(
        hits_b.load(Ordering::SeqCst),
        1,
        "stale node 1 must be polled individually"
    );

    task_a.abort();
    task_b.abort();
}

#[tokio::test]
async fn refresh_preserves_in_flight_reservations_without_zeroing_deltas() {
    use axum::{Json, Router, extract::Request, http::StatusCode, response::IntoResponse};

    // Node A has only 10 GiB free (total 16 GiB, used 6 GiB); Node B has 16 GiB free.
    let cap_a = mock_node_capacity("node-a", 16, 4, 16_384, 6_144, 1, BTreeMap::new());
    let cap_b = mock_node_capacity("node-b", 16, 0, 16_384, 0, 0, BTreeMap::new());

    async fn spawn_static_worker(
        cap: codewire_metal_worker::types::NodeCapacity,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let app = Router::new().fallback(move |req: Request| {
            let cap = cap.clone();
            async move {
                if req.uri().path() == "/v1/capacity" {
                    return (StatusCode::OK, Json(cap)).into_response();
                }
                StatusCode::NOT_FOUND.into_response()
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://{addr}"), task)
    }

    let (url_a, task_a) = spawn_static_worker(cap_a.clone()).await;
    let (url_b, task_b) = spawn_static_worker(cap_b).await;

    let config = MetalDriverConfig {
        endpoints: vec![
            MetalWorkerEndpoint {
                node_name: "node-a".into(),
                base_url: url_a,
            },
            MetalWorkerEndpoint {
                node_name: "node-b".into(),
                base_url: url_b,
            },
        ],
        discovery: None,
        auth_token: "tok".into(),
        default_golden_snapshot_id: None,
        org_gate: MetalV2OrgGate::parse("org-1").unwrap(),
        request_timeout: Duration::from_secs(5),
        tls: None,
        epoch_authority: None,
        default_igvm_path: None,
        r2_gateway_url: None,
        confidential_render: None,
    };

    // Short TTL so node-a is already primed, we reserve an 8 GiB VM on node-a
    // (leaving <2 GiB free), and then node-b refreshes AND node-a refreshes.
    let registry = Arc::new(EndpointRegistry::new(config.endpoints.clone(), false).unwrap());
    let sched = scheduler::MetalScheduler::with_valkey(registry, Duration::from_millis(50), None);
    sched.apply_pushed_capacity("node-a", cap_a);

    let big_res = VmResources {
        vcpus: 4,
        memory_mib: 8_192,
        disk_gib: 10,
    };
    let receipt = sched.reserve("node-a", "org-1", big_res, None, false, false);

    // Wait past TTL so BOTH node-a and node-b are refreshed via HTTP.
    tokio::time::sleep(Duration::from_millis(80)).await;
    let client = reqwest::Client::new();
    let ranked = sched
        .rank_candidates(
            &client, &config, "org-2", big_res, None, false, false, false, 0,
        )
        .await;
    // Because node-a's 8 GiB in-flight reservation MUST be preserved across the
    // refresh (6 GiB used + 8 GiB reserved = 14 GiB used -> only 2 GiB free),
    // node-a is ineligible for another 8 GiB VM; only node-b is ranked.
    assert_eq!(
        ranked,
        vec!["node-b"],
        "node-a's in-flight reservation must not be zeroed by capacity refresh"
    );

    sched.release_reservation(receipt);
    let ranked_after_release = sched
        .rank_candidates(
            &client, &config, "org-2", big_res, None, false, false, false, 0,
        )
        .await;
    assert_eq!(
        ranked_after_release,
        vec!["node-b", "node-a"],
        "node-a becomes eligible again once the reservation is released"
    );

    task_a.abort();
    task_b.abort();
}

#[tokio::test]
async fn hybrid_bin_packing_packs_small_shapes_and_preserves_large_shape_headroom() {
    let config = MetalDriverConfig {
        endpoints: vec![
            MetalWorkerEndpoint {
                node_name: "node-packed".into(),
                base_url: "http://127.0.0.1:1".into(),
            },
            MetalWorkerEndpoint {
                node_name: "node-empty".into(),
                base_url: "http://127.0.0.1:1".into(),
            },
        ],
        discovery: None,
        auth_token: "tok".into(),
        default_golden_snapshot_id: None,
        org_gate: MetalV2OrgGate::parse("org-1").unwrap(),
        request_timeout: Duration::from_secs(5),
        tls: None,
        epoch_authority: None,
        default_igvm_path: None,
        r2_gateway_url: None,
        confidential_render: None,
    };

    let registry = Arc::new(EndpointRegistry::new(config.endpoints.clone(), false).unwrap());
    let sched = scheduler::MetalScheduler::with_valkey(registry, Duration::from_secs(30), None);
    // node-packed already carries 24 GiB of other-org load (40 GiB free).
    // node-empty is completely empty (64 GiB free) and should be preserved for large shapes.
    sched.apply_pushed_capacity(
        "node-packed",
        mock_node_capacity(
            "node-packed",
            32,
            12,
            65_536,
            24_576,
            6,
            BTreeMap::from([("org-other".to_owned(), 6)]),
        ),
    );
    sched.apply_pushed_capacity(
        "node-empty",
        mock_node_capacity("node-empty", 32, 0, 65_536, 0, 0, BTreeMap::new()),
    );

    let client = reqwest::Client::new();

    // Small shapes (<= 4 GiB: 2 GiB and 4 GiB) use best-fit bin-packing onto node-packed.
    for mem_mib in [2_048_u32, 4_096_u32] {
        let ranked = sched
            .rank_candidates(
                &client,
                &config,
                "org-small",
                VmResources {
                    vcpus: 2,
                    memory_mib: mem_mib,
                    disk_gib: 10,
                },
                None,
                false,
                false,
                false,
                0,
            )
            .await;
        assert_eq!(
            ranked,
            vec!["node-packed", "node-empty"],
            "shape {mem_mib} MiB (<=4 GiB) must best-fit pack onto node-packed"
        );
    }

    // Large shapes (> 4 GiB: 8 GiB and 16 GiB) preserve headroom and pick node-empty.
    for mem_mib in [8_192_u32, 16_384_u32] {
        let ranked = sched
            .rank_candidates(
                &client,
                &config,
                "org-large",
                VmResources {
                    vcpus: 4,
                    memory_mib: mem_mib,
                    disk_gib: 20,
                },
                None,
                false,
                false,
                false,
                0,
            )
            .await;
        assert_eq!(
            ranked,
            vec!["node-empty", "node-packed"],
            "shape {mem_mib} MiB (>4 GiB) must land on node-empty with most headroom"
        );
    }
}

#[tokio::test]
async fn bounded_org_spread_rank_saturates_after_four_vms_per_node_into_bin_packing() {
    let config = MetalDriverConfig {
        endpoints: vec![
            MetalWorkerEndpoint {
                node_name: "node-a".into(),
                base_url: "http://127.0.0.1:1".into(),
            },
            MetalWorkerEndpoint {
                node_name: "node-b".into(),
                base_url: "http://127.0.0.1:1".into(),
            },
        ],
        discovery: None,
        auth_token: "tok".into(),
        default_golden_snapshot_id: None,
        org_gate: MetalV2OrgGate::parse("org-heavy").unwrap(),
        request_timeout: Duration::from_secs(5),
        tls: None,
        epoch_authority: None,
        default_igvm_path: None,
        r2_gateway_url: None,
        confidential_render: None,
    };

    let registry = Arc::new(EndpointRegistry::new(config.endpoints.clone(), false).unwrap());
    let sched = scheduler::MetalScheduler::with_valkey(registry, Duration::from_secs(30), None);
    // node-a already has 6 VMs for org-heavy (32 GiB used -> tighter fit).
    // node-b already has 4 VMs for org-heavy (16 GiB used -> more headroom).
    // Both nodes have reached ORG_SPREAD_BOUND_PER_NODE (4), so org_spread_rank
    // saturates at 0 on both nodes and a small 2 GiB shape packs onto node-a
    // instead of endlessly spreading across node-b.
    sched.apply_pushed_capacity(
        "node-a",
        mock_node_capacity(
            "node-a",
            32,
            12,
            65_536,
            32_768,
            6,
            BTreeMap::from([("org-heavy".to_owned(), 6)]),
        ),
    );
    sched.apply_pushed_capacity(
        "node-b",
        mock_node_capacity(
            "node-b",
            32,
            8,
            65_536,
            16_384,
            4,
            BTreeMap::from([("org-heavy".to_owned(), 4)]),
        ),
    );

    let client = reqwest::Client::new();
    let ranked_small = sched
        .rank_candidates(
            &client,
            &config,
            "org-heavy",
            VmResources {
                vcpus: 2,
                memory_mib: 2_048,
                disk_gib: 10,
            },
            None,
            false,
            false,
            false,
            0,
        )
        .await;
    assert_eq!(
        ranked_small,
        vec!["node-a", "node-b"],
        "once org-heavy reaches the per-node spread bound on both nodes, <=4 GiB packs onto fuller node-a"
    );

    // Below the spread bound (e.g., node-b has only 3 VMs for org-heavy), HA
    // spread still prefers node-b over node-a.
    sched.apply_pushed_capacity(
        "node-b",
        mock_node_capacity(
            "node-b",
            32,
            6,
            65_536,
            12_288,
            3,
            BTreeMap::from([("org-heavy".to_owned(), 3)]),
        ),
    );
    let ranked_below_bound = sched
        .rank_candidates(
            &client,
            &config,
            "org-heavy",
            VmResources {
                vcpus: 2,
                memory_mib: 2_048,
                disk_gib: 10,
            },
            None,
            false,
            false,
            false,
            0,
        )
        .await;
    assert_eq!(
        ranked_below_bound,
        vec!["node-b", "node-a"],
        "below the per-node spread bound, HA spread still prefers node-b"
    );
}

#[tokio::test]
async fn scheduler_respects_overcommit_spillover_sev_snp_clamp_and_proportional_overhead() {
    let config = MetalDriverConfig {
        endpoints: vec![
            MetalWorkerEndpoint {
                node_name: "node-overcommit".into(),
                base_url: "http://127.0.0.1:1".into(),
            },
            MetalWorkerEndpoint {
                node_name: "node-spillover".into(),
                base_url: "http://127.0.0.1:2".into(),
            },
        ],
        discovery: None,
        auth_token: "tok".into(),
        default_golden_snapshot_id: None,
        org_gate: MetalV2OrgGate::parse("org-1").unwrap(),
        request_timeout: Duration::from_secs(5),
        tls: None,
        epoch_authority: None,
        default_igvm_path: None,
        r2_gateway_url: None,
        confidential_render: None,
    };
    let client = reqwest::Client::new();
    let registry = Arc::new(EndpointRegistry::new(config.endpoints.clone(), false).unwrap());
    let sched = scheduler::MetalScheduler::with_valkey(registry, Duration::from_secs(60), None);

    // node-overcommit has 64 GiB physical RAM and already used 80_000 MiB (> 1.0x physical),
    // but advertises 3.0x effective schedulable memory (192_000 MiB).
    // node-spillover is full at 1.0x physical RAM (no overcommit).
    let mut cap0 = mock_node_capacity(
        "node-overcommit",
        64,
        16,
        65_536,
        80_000,
        10,
        BTreeMap::new(),
    );
    cap0.schedulable_memory_mib = Some(192_000);
    cap0.sev_snp_capable = true;
    let mut cap1 = mock_node_capacity(
        "node-spillover",
        64,
        16,
        65_536,
        65_536,
        10,
        BTreeMap::new(),
    );
    cap1.sev_snp_capable = true;
    sched.apply_pushed_capacity("node-overcommit", cap0.clone());
    sched.apply_pushed_capacity("node-spillover", cap1.clone());

    let standard_8g = VmResources {
        vcpus: 4,
        memory_mib: 8_192,
        disk_gib: 20,
    };
    assert!(
        sched
            .is_node_eligible(
                &client,
                &config,
                "node-overcommit",
                "org-1",
                standard_8g,
                None,
                false,
                false,
                false
            )
            .await,
        "standard VM must be admitted on overcommitted node even when used_memory_mib > physical RAM"
    );
    assert!(
        !sched
            .is_node_eligible(
                &client,
                &config,
                "node-spillover",
                "org-1",
                standard_8g,
                None,
                false,
                false,
                false
            )
            .await,
        "non-overcommitted full node must remain ineligible"
    );

    // AMD SEV-SNP confidential VMs must stay strictly at 1.0x physical RAM and
    // reject node-overcommit even though schedulable_memory_mib is 192_000 MiB.
    assert!(
        !sched
            .is_node_eligible(
                &client,
                &config,
                "node-overcommit",
                "org-1",
                standard_8g,
                None,
                false,
                false,
                true
            )
            .await,
        "SEV-SNP confidential VM must ignore overcommit and clamp to 1.0x physical RAM"
    );

    // Spillover: when node-overcommit's real RSS breaches headroom (schedulable_memory_mib = Some(0))
    // and node-spillover has free memory, placement spills cleanly to node-spillover.
    cap0.schedulable_memory_mib = Some(0);
    cap0.warm_pool_memory_mib = Some(2_048);
    cap1.used_memory_mib = 16_384;
    sched.apply_pushed_capacity("node-overcommit", cap0);
    sched.apply_pushed_capacity("node-spillover", cap1);
    let ranked_spill = sched
        .rank_candidates(
            &client,
            &config,
            "org-1",
            standard_8g,
            None,
            false,
            false,
            false,
            0,
        )
        .await;
    assert_eq!(
        ranked_spill,
        vec!["node-spillover"],
        "node clamped to 0 schedulable RAM under RSS pressure must spill to peer"
    );

    // Proportional VMM overhead check: a 32 GiB VM requires 32_768 + 288 = 33_056 MiB
    // (not the legacy 32_768 + 128 = 32_896 MiB). A node with 33_000 MiB free must reject it,
    // while a node with 33_056 MiB free admits it.
    let cap_tight = mock_node_capacity(
        "node-overcommit",
        64,
        0,
        65_536,
        65_536 - 33_000,
        0,
        BTreeMap::new(),
    );
    let cap_exact = mock_node_capacity(
        "node-spillover",
        64,
        0,
        65_536,
        65_536 - 33_056,
        0,
        BTreeMap::new(),
    );
    sched.apply_pushed_capacity("node-overcommit", cap_tight);
    sched.apply_pushed_capacity("node-spillover", cap_exact);
    let vm_32g = VmResources {
        vcpus: 8,
        memory_mib: 32_768,
        disk_gib: 40,
    };
    assert!(
        !sched
            .is_node_eligible(
                &client,
                &config,
                "node-overcommit",
                "org-1",
                vm_32g,
                None,
                false,
                false,
                false
            )
            .await,
        "32 GiB VM needs 288 MiB proportional overhead (33_056 MiB total), not 128 MiB"
    );
    assert!(
        sched
            .is_node_eligible(
                &client,
                &config,
                "node-spillover",
                "org-1",
                vm_32g,
                None,
                false,
                false,
                false
            )
            .await,
        "node with exact 33_056 MiB free must admit 32 GiB VM"
    );
}

#[tokio::test]
async fn scheduler_routes_around_disk_pressured_nodes_and_matches_grow_on_demand_warm_standbys() {
    let client = reqwest::Client::new();
    let config = MetalDriverConfig {
        endpoints: vec![
            MetalWorkerEndpoint {
                node_name: "node-pressured".into(),
                base_url: "http://127.0.0.1:1".into(),
            },
            MetalWorkerEndpoint {
                node_name: "node-healthy".into(),
                base_url: "http://127.0.0.1:2".into(),
            },
        ],
        discovery: None,
        auth_token: "test-token".into(),
        default_golden_snapshot_id: None,
        org_gate: MetalV2OrgGate::parse("org-1").unwrap(),
        request_timeout: Duration::from_secs(5),
        tls: None,
        epoch_authority: None,
        default_igvm_path: None,
        r2_gateway_url: None,
        confidential_render: None,
    };
    let registry = Arc::new(EndpointRegistry::new(config.endpoints.clone(), false).unwrap());
    let sched = scheduler::MetalScheduler::with_valkey(registry, Duration::from_secs(60), None);

    let mut cap0 = mock_node_capacity("node-pressured", 64, 4, 65_536, 4_096, 2, BTreeMap::new());
    cap0.disk_pressured = true;
    cap0.nvme_used_percent = Some(88);
    cap0.nvme_available_bytes = Some(800 * 1024 * 1024 * 1024);

    let mut cap1 = mock_node_capacity("node-healthy", 64, 16, 65_536, 16_384, 8, BTreeMap::new());
    cap1.nvme_used_percent = Some(52);
    cap1.warm_pool = vec![WarmPoolSlotHint {
        vcpus: 1,
        memory_mib: 1_024,
        disk_gib: 32,
        max_vcpus: Some(32),
        max_memory_mib: Some(32_768),
        max_disk_gib: Some(120),
        image_ref: None,
        nested_kvm: false,
        ready_count: 2,
    }];

    sched.apply_pushed_capacity("node-pressured", cap0.clone());
    sched.apply_pushed_capacity("node-healthy", cap1.clone());

    let req_120g = VmResources {
        vcpus: 4,
        memory_mib: 8_192,
        disk_gib: 120,
    };

    // Universal 32 GiB warm standby with max_disk_gib = Some(120) matches 120 GiB requests.
    assert!(cap1.warm_pool[0].matches_shape(4, 8_192, 120, false));
    assert!(!cap1.warm_pool[0].matches_shape(4, 8_192, 200, false));

    // Disk-pressured node is excluded; scheduler routes exclusively to healthy node.
    let ranked = sched
        .rank_candidates(
            &client, &config, "org-1", req_120g, None, false, false, false, 0,
        )
        .await;
    assert_eq!(ranked, vec!["node-healthy"]);
    assert!(
        !sched
            .is_node_eligible(
                &client,
                &config,
                "node-pressured",
                "org-1",
                req_120g,
                None,
                false,
                false,
                false
            )
            .await
    );

    // Once NVMe pressure clears on node-pressured, it becomes eligible again.
    cap0.disk_pressured = false;
    cap0.nvme_used_percent = Some(72);
    sched.apply_pushed_capacity("node-pressured", cap0);
    assert!(
        sched
            .is_node_eligible(
                &client,
                &config,
                "node-pressured",
                "org-1",
                req_120g,
                None,
                false,
                false,
                false
            )
            .await
    );
}

#[tokio::test]
async fn scheduler_routes_shared_vms_past_physical_vcpus_and_clamps_reserved_and_confidential() {
    let config = MetalDriverConfig {
        endpoints: vec![
            MetalWorkerEndpoint {
                node_name: "fra-3".into(),
                base_url: "http://127.0.0.1:1".into(),
            },
            MetalWorkerEndpoint {
                node_name: "fra-4".into(),
                base_url: "http://127.0.0.1:2".into(),
            },
        ],
        discovery: None,
        auth_token: "tok".into(),
        default_golden_snapshot_id: None,
        org_gate: MetalV2OrgGate::parse("org-1").unwrap(),
        request_timeout: Duration::from_secs(5),
        tls: None,
        epoch_authority: None,
        default_igvm_path: None,
        r2_gateway_url: None,
        confidential_render: None,
    };
    let client = reqwest::Client::new();
    let registry = Arc::new(EndpointRegistry::new(config.endpoints.clone(), false).unwrap());
    let sched = scheduler::MetalScheduler::with_valkey(registry, Duration::from_secs(60), None);

    // fra-3 has 116 physical vCPUs with 4.0x shared CPU overcommit (464 schedulable)
    // and already has 200 vCPUs allocated (> 116 physical).
    // fra-4 has 116 physical vCPUs at default 1.0x (schedulable_vcpus = None) and is full at 116.
    let mut cap_fra3 = mock_node_capacity("fra-3", 116, 200, 524_288, 65_536, 100, BTreeMap::new());
    cap_fra3.schedulable_vcpus = Some(464);
    cap_fra3.max_vms = 512;
    cap_fra3.sev_snp_capable = true;

    let mut cap_fra4 = mock_node_capacity("fra-4", 116, 116, 524_288, 65_536, 58, BTreeMap::new());
    cap_fra4.max_vms = 512;
    cap_fra4.sev_snp_capable = true;

    sched.apply_pushed_capacity("fra-3", cap_fra3.clone());
    sched.apply_pushed_capacity("fra-4", cap_fra4.clone());

    let vm_4v = VmResources {
        vcpus: 4,
        memory_mib: 4_096,
        disk_gib: 20,
    };

    // Shared-CPU VM routes to fra-3 even though used_vcpus (200) > total_vcpus (116).
    let ranked_shared = sched
        .rank_candidates(
            &client, &config, "org-1", vm_4v, None, false, false, false, 0,
        )
        .await;
    assert_eq!(ranked_shared, vec!["fra-3"]);
    assert!(
        sched
            .is_node_eligible(
                &client, &config, "fra-3", "org-1", vm_4v, None, false, false, false
            )
            .await
    );
    assert!(
        !sched
            .is_node_eligible(
                &client, &config, "fra-4", "org-1", vm_4v, None, false, false, false
            )
            .await
    );

    // Reserved-CPU (dedicated_cpu = true) and confidential SEV-SNP VMs clamp strictly
    // to physical total_vcpus (116) and must NOT be eligible on fra-3 (used = 200).
    assert!(
        !sched
            .is_node_eligible(
                &client, &config, "fra-3", "org-1", vm_4v, None, false, true, false
            )
            .await,
        "reserved-CPU VM must clamp to 1.0x physical vCPUs"
    );
    assert!(
        !sched
            .is_node_eligible(
                &client, &config, "fra-3", "org-1", vm_4v, None, false, false, true
            )
            .await,
        "confidential SEV-SNP VM must clamp to 1.0x physical vCPUs"
    );

    // A single shared VM requesting > physical total_vcpus (120 > 116) is rejected.
    let too_wide = VmResources {
        vcpus: 120,
        memory_mib: 4_096,
        disk_gib: 20,
    };
    assert!(
        !sched
            .is_node_eligible(
                &client, &config, "fra-3", "org-1", too_wide, None, false, false, false
            )
            .await,
        "single VM must never exceed physical total_vcpus"
    );
}

#[tokio::test]
async fn claim_with_details_populates_structured_claim_phase_timing() {
    let mut node = spawn_configurable_worker("metal-timed-a", "tok", 32, 65_536, 32).await;
    let driver = build_single_node_driver("metal-timed-a", node.base_url.clone());

    let placement = Placement::new(RUNTIME_PROFILE_METAL_V2);
    let opts = claim_opts("env-timed-1", 4, 8_192, None);
    let created = driver
        .claim_with_details(&placement, &opts)
        .await
        .expect("claim_with_details succeeds");
    assert!(created.freshly_created);
    let timing = created
        .claim_timing
        .expect("metal claim_with_details must populate claim_timing");
    assert!(
        timing.scheduling_ms < 5_000,
        "unexpected scheduling_ms: {}",
        timing.scheduling_ms
    );
    assert!(
        timing.vm_create_ms < 5_000,
        "unexpected vm_create_ms: {}",
        timing.vm_create_ms
    );
    assert!(
        timing.overlay_ms < 5_000,
        "unexpected overlay_ms: {}",
        timing.overlay_ms
    );
    node.shutdown();
}

#[tokio::test]
async fn scheduler_isolates_shared_pool_from_reserved_and_inflight_dedicated_vcpus() {
    let config = MetalDriverConfig {
        endpoints: vec![
            MetalWorkerEndpoint {
                node_name: "fra-mixed".into(),
                base_url: "http://127.0.0.1:1".into(),
            },
            MetalWorkerEndpoint {
                node_name: "fra-free".into(),
                base_url: "http://127.0.0.1:2".into(),
            },
        ],
        discovery: None,
        auth_token: "tok".into(),
        default_golden_snapshot_id: None,
        org_gate: MetalV2OrgGate::parse("org-1").unwrap(),
        request_timeout: Duration::from_secs(5),
        tls: None,
        epoch_authority: None,
        default_igvm_path: None,
        r2_gateway_url: None,
        confidential_render: None,
    };
    let client = reqwest::Client::new();
    let registry = Arc::new(EndpointRegistry::new(config.endpoints.clone(), false).unwrap());
    let sched = scheduler::MetalScheduler::with_valkey(registry, Duration::from_secs(60), None);

    // fra-mixed: 4 physical vCPUs at 4.0x overcommit, with 2 vCPUs reserved 1:1
    // (dedicated/SEV-SNP) and 8 vCPUs already used by shared VMs (used = 10).
    // Shared pool ceiling is floor((4 - 2) * 4.0) = 8 -> 0 shared vCPUs free!
    let mut cap_mixed = mock_node_capacity("fra-mixed", 4, 10, 65_536, 4_096, 3, BTreeMap::new());
    cap_mixed.reserved_vcpus = 2;
    cap_mixed.schedulable_vcpus = Some(10);
    cap_mixed.cpu_overcommit_ratio_bps = Some(40_000);
    cap_mixed.max_vms = 64;

    // fra-free: 4 physical vCPUs at 4.0x overcommit, 0 used.
    let mut cap_free = mock_node_capacity("fra-free", 4, 0, 65_536, 1_024, 0, BTreeMap::new());
    cap_free.schedulable_vcpus = Some(16);
    cap_free.cpu_overcommit_ratio_bps = Some(40_000);
    cap_free.max_vms = 64;

    sched.apply_pushed_capacity("fra-mixed", cap_mixed);
    sched.apply_pushed_capacity("fra-free", cap_free);

    let vm_1v = VmResources {
        vcpus: 1,
        memory_mib: 1_024,
        disk_gib: 20,
    };

    // Shared VM must NOT land on fra-mixed (shared pool 8/8 full even though 10 < 16).
    assert!(
        !sched
            .is_node_eligible(
                &client,
                &config,
                "fra-mixed",
                "org-1",
                vm_1v,
                None,
                false,
                false,
                false
            )
            .await,
        "shared VM must not oversubscribe cores already reserved 1:1"
    );
    let ranked = sched
        .rank_candidates(
            &client, &config, "org-1", vm_1v, None, false, false, false, 0,
        )
        .await;
    assert_eq!(ranked, vec!["fra-free"]);

    // Now reserve all 4 physical cores on fra-free via an in-flight dedicated VM.
    let vm_4v = VmResources {
        vcpus: 4,
        memory_mib: 1_024,
        disk_gib: 20,
    };
    let receipt = sched.reserve("fra-free", "org-1", vm_4v, None, false, true);
    assert!(
        !sched
            .is_node_eligible(
                &client, &config, "fra-free", "org-1", vm_1v, None, false, false, false
            )
            .await,
        "in-flight 4-vCPU dedicated reservation must shrink shared pool to 0 immediately"
    );

    // Committing the dedicated reservation keeps fra-free ineligible for shared VMs.
    sched.commit_reservation(receipt);
    assert!(
        !sched
            .is_node_eligible(
                &client, &config, "fra-free", "org-1", vm_1v, None, false, false, false
            )
            .await,
        "committed 4-vCPU dedicated reservation must keep shared pool at 0"
    );
}
