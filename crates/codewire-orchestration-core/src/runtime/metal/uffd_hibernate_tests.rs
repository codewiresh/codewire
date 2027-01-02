//! Unit and integration tests for live Metal V2 R2 UFFD hibernate & cross-host
//! wake orchestration (`MetalDriver::hibernate_vm_to_r2` and
//! `MetalDriver::wake_vm_from_r2_uffd`, #8538, #8539).

use std::collections::{BTreeMap, HashMap};
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::IntoResponse as _;
use axum::{Json, Router};
use codewire_metal_worker::cgroup::InMemoryCgroupManager;
use codewire_metal_worker::manager::{MetalVmManager, WorkerConfig};
use codewire_metal_worker::netns::InMemoryNetnsManager;
use codewire_metal_worker::nvme_cache::NvmeChunkCache;
use codewire_metal_worker::server::{ServerState, build_router};
use codewire_metal_worker::types::{VmPhase, VmRecord, VmResources};
use codewire_metal_worker::uffd_peer::FaultResolutionKind;
use codewire_metal_worker::uid_pool::DEFAULT_UID_BASE;
use codewire_metal_worker::vmm::InProcessVmmBackend;

use super::{
    MetalUffdHibernateOutcome, MetalUffdHibernateRequest, MetalUffdWakeOutcome,
    MetalUffdWakeRequest,
};
use crate::runtime::metal::{MetalDriver, MetalDriverConfig, MetalWorkerEndpoint};
use crate::runtime::{Placement, RuntimeClaims as _, RuntimeLifecycle as _, RuntimeTeardown};
use crate::sandbox::ClaimOpts;
use crate::sandbox::template::{MetalV2OrgGate, RUNTIME_PROFILE_METAL_V2};

#[derive(Clone)]
struct MockR2State {
    expected_token: Arc<String>,
    objects: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    fail_puts: Arc<std::sync::atomic::AtomicBool>,
}

async fn mock_r2_handler(
    State(state): State<MockR2State>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> axum::response::Response {
    let expected = format!("Bearer {}", state.expected_token);
    if headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        != Some(expected.as_str())
    {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let key = uri.path().trim_start_matches('/').to_owned();
    match method {
        Method::PUT => {
            if state.fail_puts.load(std::sync::atomic::Ordering::Acquire) {
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }
            state
                .objects
                .lock()
                .expect("lock mock R2")
                .insert(key, body.to_vec());
            StatusCode::OK.into_response()
        }
        Method::GET => {
            let guard = state.objects.lock().expect("lock mock R2");
            match guard.get(&key).cloned() {
                Some(data) => (StatusCode::OK, Bytes::from(data)).into_response(),
                None => StatusCode::NOT_FOUND.into_response(),
            }
        }
        _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
    }
}

async fn spawn_mock_r2_gateway(
    r2_token: &str,
) -> (
    String,
    Arc<Mutex<HashMap<String, Vec<u8>>>>,
    Arc<std::sync::atomic::AtomicBool>,
) {
    let fail_puts = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let state = MockR2State {
        expected_token: Arc::new(r2_token.to_owned()),
        objects: Arc::new(Mutex::new(HashMap::new())),
        fail_puts: Arc::clone(&fail_puts),
    };
    let objects = Arc::clone(&state.objects);
    let app = Router::new().fallback(mock_r2_handler).with_state(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock R2 gateway");
    let addr = listener.local_addr().expect("mock R2 addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), objects, fail_puts)
}

async fn spawn_worker(
    node_name: &str,
    auth_token: &str,
    r2_token: Option<&str>,
    with_nvme: bool,
) -> (tempfile::TempDir, Arc<MetalVmManager>, String) {
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg = WorkerConfig {
        node_name: node_name.to_owned(),
        state_root: dir.path().join("state"),
        kernel_path: PathBuf::from("/opt/codewire/vmlinux"),
        snapshot_root: dir.path().join("snapshots"),
        total_vcpus: 32,
        total_memory_mib: 65_536,
        max_vms: 64,
        uid_base: DEFAULT_UID_BASE,
    };
    let mut manager = MetalVmManager::new(
        cfg,
        Arc::new(InMemoryCgroupManager::default()),
        Arc::new(InMemoryNetnsManager::default()),
        Arc::new(InProcessVmmBackend::new()),
    )
    .expect("init MetalVmManager");
    if let Some(tok) = r2_token {
        manager = manager.with_r2_auth_token(tok);
    }
    if with_nvme {
        let cache =
            NvmeChunkCache::new(dir.path().join("nvme-cache"), 64 * 1024 * 1024).expect("nvme");
        manager = manager.with_nvme_cache(Arc::new(cache));
    }
    let manager = Arc::new(manager);
    let app = build_router(ServerState {
        manager: Arc::clone(&manager),
        auth_token: Arc::new(auth_token.to_owned()),
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind worker");
    let addr = listener.local_addr().expect("worker addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (dir, manager, format!("http://{addr}"))
}

fn sample_claim_opts(env_id: &str, org_id: &str) -> ClaimOpts {
    ClaimOpts {
        environment_id: env_id.to_owned(),
        org_id: org_id.to_owned(),
        operation_generation: 1,
        template_ref: String::new(),
        warm_pool_ref: String::new(),
        env_overrides: BTreeMap::new(),
        additional_pod_labels: BTreeMap::new(),
        cpu_millicores: 2_000,
        memory_mib: 512,
        disk_gib: 10,
        dedicated_cpu: false,
        nested_kvm: false,
        image_ref: None,
        claim_name_override: None,
        inline_binding: None,
        volumes: Vec::new(),
        required_node: None,
        ..Default::default()
    }
}

#[tokio::test]
async fn metal_driver_live_uffd_hibernate_and_cross_host_r2_wake_end_to_end() {
    let r2_token = "r2-secret-e2e-orch";
    let (r2_url, r2_objects, _) = spawn_mock_r2_gateway(r2_token).await;
    let (_dir_a, mgr_a, url_a) = spawn_worker("metal-a", "worker-tok", Some(r2_token), false).await;
    let (_dir_b, mgr_b, url_b) = spawn_worker("metal-b", "worker-tok", Some(r2_token), true).await;

    let driver = MetalDriver::new(MetalDriverConfig {
        endpoints: vec![
            MetalWorkerEndpoint {
                node_name: "metal-a".into(),
                base_url: url_a,
            },
            MetalWorkerEndpoint {
                node_name: "metal-b".into(),
                base_url: url_b,
            },
        ],
        discovery: None,
        auth_token: "worker-tok".into(),
        default_golden_snapshot_id: None,
        org_gate: MetalV2OrgGate::parse("org-metal").expect("gate"),
        request_timeout: Duration::from_secs(5),
        tls: None,
        epoch_authority: None,
        default_igvm_path: None,
        r2_gateway_url: Some(r2_url),
        confidential_render: None,
    })
    .expect("construct MetalDriver");

    let placement = Placement::new(RUNTIME_PROFILE_METAL_V2);
    let claim = driver
        .claim(&placement, &sample_claim_opts("env-uffd-e2e", "org-metal"))
        .await
        .expect("claim metal-v2 VM");

    // 1. Hibernate via live R2 UFFD orchestration path: pauses, snapshots sparse
    //    memory-ranges, and uploads AEAD chunks to R2.
    let hib_outcome = driver
        .hibernate_metal_vm_to_r2(MetalUffdHibernateRequest {
            environment_id: "env-uffd-e2e".into(),
            organization_id: "org-metal".into(),
            operation_generation: 1,
            key_prefix: None,
        })
        .await
        .expect("hibernate_metal_vm_to_r2");
    let receipt = match hib_outcome {
        MetalUffdHibernateOutcome::Uploaded(receipt) => receipt,
        other => panic!("expected Uploaded outcome, got {other:?}"),
    };
    assert_eq!(receipt.vm_id, claim.name);
    assert_eq!(receipt.organization_id, "org-metal");
    assert!(receipt.uploaded_chunks >= 1);
    assert!(receipt.total_ciphertext_bytes > 0);
    assert!(
        !r2_objects.lock().expect("r2 objects").is_empty(),
        "R2 gateway must have received encrypted chunks"
    );
    let source_node = receipt.source_node.clone();

    // Staged DEK must never leak in Debug output.
    {
        let guard = driver.hibernated_uffd.lock().expect("hibernated_uffd");
        let staged = guard.get("env-uffd-e2e").expect("staged entry");
        let dbg = format!("{staged:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains(staged.dek_hex.as_str()));
    }

    // 2. Stop VM on source node (matching live handle_environment_stop).
    driver.scale_down(&claim).await.expect("scale_down");
    let _ = driver
        .wait_scaled_down(&claim, &claim.name, &[], Duration::from_secs(5))
        .await
        .expect("wait_scaled_down");

    // 3. Cross-host wake via live R2 UFFD orchestration path: automatically
    //    selects the other metal worker node and boots LaunchMode::UffdLazyWake.
    let wake_outcome = driver
        .wake_metal_vm_from_r2_uffd(MetalUffdWakeRequest {
            environment_id: "env-uffd-e2e".into(),
            organization_id: "org-metal".into(),
            operation_generation: 2,
            target_node_name: None,
            image_digest: None,
            claim_name_override: None,
        })
        .await
        .expect("wake_metal_vm_from_r2_uffd");
    let wake_receipt = match wake_outcome {
        MetalUffdWakeOutcome::Woken(receipt) => receipt,
        other => panic!("expected Woken outcome, got {other:?}"),
    };
    assert_ne!(
        wake_receipt.target_node, source_node,
        "multi-node wake must pick a different host from source_node"
    );
    assert_eq!(wake_receipt.snapshot_id, receipt.snapshot_id);
    assert_eq!(
        wake_receipt.uffd_stats.present_chunks,
        receipt.uploaded_chunks
    );

    // 4. Demand-fault the populated page at offset 0 on the woken VM.
    let fault = driver
        .trigger_vm_uffd_fault(&wake_receipt.vm_id, 0)
        .await
        .expect("demand fault offset 0");
    assert!(
        matches!(
            fault.resolution,
            FaultResolutionKind::CopiedChunk { chunk_index: 0, .. }
                | FaultResolutionKind::AlreadyResolved { chunk_index: 0 }
        ),
        "unexpected offset-0 fault resolution: {:?}",
        fault.resolution
    );

    // 5. Prior stopped VM on the source node was cleaned up, and the target
    //    node's NVMe cache recorded writes when waking onto metal-b.
    let source_mgr = if source_node == "metal-a" {
        &mgr_a
    } else {
        &mgr_b
    };
    assert!(
        source_mgr
            .list_vms()
            .iter()
            .all(|vm| vm.vm_id != receipt.vm_id),
        "old stopped VM must be removed from source node after cross-host wake"
    );
    if wake_receipt.target_node == "metal-b" {
        mgr_b.flush_nvme_cache_writes();
        let nvme_stats = mgr_b.nvme_cache_stats().expect("nvme stats on metal-b");
        assert!(nvme_stats.writes >= 1, "expected NVMe read-through writes");
    }

    // 6. Staged entry is consumed; a second wake returns UnconfiguredOrNoSnapshot.
    let second_wake = driver
        .wake_metal_vm_from_r2_uffd(MetalUffdWakeRequest {
            environment_id: "env-uffd-e2e".into(),
            organization_id: "org-metal".into(),
            operation_generation: 3,
            target_node_name: None,
            image_digest: None,
            claim_name_override: None,
        })
        .await
        .expect("second wake");
    assert_eq!(second_wake, MetalUffdWakeOutcome::UnconfiguredOrNoSnapshot);

    // 7. Teardown cleans up the woken VM cleanly.
    driver
        .tear_down(
            &placement,
            &RuntimeTeardown {
                environment_id: "env-uffd-e2e",
                known_member: &wake_receipt.vm_id,
                per_environment_template: None,
                prove_confidential_storage_absent: false,
                recorded_volume_uid: None,
                timeout: Duration::from_secs(5),
            },
        )
        .await
        .expect("tear_down");
}

#[tokio::test]
async fn metal_driver_uffd_hibernate_and_wake_fall_back_cleanly_when_unconfigured_or_r2_errors() {
    let (_dir_a, mgr_a, url_a) = spawn_worker("metal-a", "worker-tok", None, false).await;

    // 1. Unconfigured R2 gateway: returns Unconfigured / UnconfiguredOrNoSnapshot
    //    without pausing the VM, and local scale_down -> scale_up still works.
    let unconfigured_driver = MetalDriver::new(MetalDriverConfig {
        endpoints: vec![MetalWorkerEndpoint {
            node_name: "metal-a".into(),
            base_url: url_a,
        }],
        discovery: None,
        auth_token: "worker-tok".into(),
        default_golden_snapshot_id: None,
        org_gate: MetalV2OrgGate::parse("org-metal").expect("gate"),
        request_timeout: Duration::from_secs(5),
        tls: None,
        epoch_authority: None,
        default_igvm_path: None,
        r2_gateway_url: None,
        confidential_render: None,
    })
    .expect("construct unconfigured driver");

    let placement = Placement::new(RUNTIME_PROFILE_METAL_V2);
    let claim = unconfigured_driver
        .claim(&placement, &sample_claim_opts("env-unconf", "org-metal"))
        .await
        .expect("claim VM");

    let hib = unconfigured_driver
        .hibernate_metal_vm_to_r2(MetalUffdHibernateRequest {
            environment_id: "env-unconf".into(),
            organization_id: "org-metal".into(),
            operation_generation: 1,
            key_prefix: None,
        })
        .await
        .expect("unconfigured hibernate");
    assert_eq!(hib, MetalUffdHibernateOutcome::Unconfigured);
    assert_eq!(
        mgr_a.get_vm(&claim.name).expect("vm exists").phase,
        VmPhase::Running,
        "unconfigured R2 hibernate must not pause the running VM"
    );

    unconfigured_driver
        .scale_down(&claim)
        .await
        .expect("local scale_down");
    let scaled = unconfigured_driver
        .wait_scaled_down(&claim, &claim.name, &[], Duration::from_secs(5))
        .await
        .expect("wait_scaled_down");

    let wake = unconfigured_driver
        .wake_metal_vm_from_r2_uffd(MetalUffdWakeRequest {
            environment_id: "env-unconf".into(),
            organization_id: "org-metal".into(),
            operation_generation: 2,
            target_node_name: None,
            image_digest: None,
            claim_name_override: None,
        })
        .await
        .expect("unconfigured wake");
    assert_eq!(wake, MetalUffdWakeOutcome::UnconfiguredOrNoSnapshot);

    unconfigured_driver
        .scale_up(&claim, &scaled, "")
        .await
        .expect("local scale_up fallback");

    // 2. Configured R2 gateway that fails PUTs: returns Fallback and resumes
    //    the VM cleanly so local hibernate/stop can proceed.
    let r2_token = "r2-tok-fail";
    let (r2_url, _, fail_puts) = spawn_mock_r2_gateway(r2_token).await;
    fail_puts.store(true, std::sync::atomic::Ordering::Release);
    let (_dir_b, mgr_b, url_b) = spawn_worker("metal-b", "worker-tok", Some(r2_token), false).await;
    let failing_driver = MetalDriver::new(MetalDriverConfig {
        endpoints: vec![MetalWorkerEndpoint {
            node_name: "metal-b".into(),
            base_url: url_b,
        }],
        discovery: None,
        auth_token: "worker-tok".into(),
        default_golden_snapshot_id: None,
        org_gate: MetalV2OrgGate::parse("org-metal").expect("gate"),
        request_timeout: Duration::from_secs(5),
        tls: None,
        epoch_authority: None,
        default_igvm_path: None,
        r2_gateway_url: Some(r2_url),
        confidential_render: None,
    })
    .expect("construct failing-R2 driver");

    let claim_b = failing_driver
        .claim(&placement, &sample_claim_opts("env-r2-err", "org-metal"))
        .await
        .expect("claim VM b");
    let fallback = failing_driver
        .hibernate_metal_vm_to_r2(MetalUffdHibernateRequest {
            environment_id: "env-r2-err".into(),
            organization_id: "org-metal".into(),
            operation_generation: 1,
            key_prefix: None,
        })
        .await
        .expect("fallback on R2 PUT failure");
    assert!(
        matches!(fallback, MetalUffdHibernateOutcome::Fallback { ref reason } if reason.contains("upload-snapshot-to-r2-failed")),
        "expected Fallback on R2 error, got {fallback:?}"
    );
    assert_eq!(
        mgr_b.get_vm(&claim_b.name).expect("vm b exists").phase,
        VmPhase::Running,
        "VM must be resumed cleanly when R2 upload falls back"
    );
}

#[tokio::test]
async fn metal_driver_uffd_hibernate_and_wake_fail_closed_for_confidential_sev_snp_and_disallowed_org()
 {
    let suspend_hits = Arc::new(Mutex::new(0usize));
    let snapshot_hits = Arc::new(Mutex::new(0usize));
    let upload_hits = Arc::new(Mutex::new(0usize));
    let create_hits = Arc::new(Mutex::new(0usize));

    let confidential_record = VmRecord {
        vm_id: "sandbox-env-conf-uffd".into(),
        environment_id: "env-conf-uffd".into(),
        organization_id: "org-metal".into(),
        claim_uid: "claim-conf-uffd".into(),
        incarnation_uid: None,
        operation_generation: 1,
        node_name: "metal-conf-node".into(),
        phase: VmPhase::Running,
        resources: VmResources {
            vcpus: 2,
            memory_mib: 2048,
            disk_gib: 20,
        },
        burst_vcpus: None,
        uid: 200_001,
        gid: 200_001,
        cgroup_path: "/sys/fs/cgroup/sandbox-env-conf-uffd".into(),
        netns_name: "ns-conf-uffd".into(),
        guest_ip: "10.99.0.9".into(),
        virtual_ip: Ipv4Addr::new(10, 99, 0, 9),
        worker_ip: None,
        tenant_vni: 100,
        migration_epoch: 1,
        daemon_addr: "10.99.0.9:7777".into(),
        ssh_addr: "10.99.0.9:2222".into(),
        shared_memory_disabled: true,
        pagemap_verified: true,
        image_digest: None,
        image_ref: None,
        created_at: time::OffsetDateTime::now_utc(),
        stopped_at: None,
        inline_bound: false,
        inline_interception: None,
        host_public_key_openssh: None,
        defaults_generation: None,
        daemon_ready: false,
        restore_generation: None,
        confidential: true,
        dedicated_cpu: false,
        nested_kvm: false,
        vmm_backend: Default::default(),
        desired_resources: None,
        transport_zone: None,
        direct_udp_endpoint: None,
    };

    let rec_get = confidential_record.clone();
    let s_hits = Arc::clone(&suspend_hits);
    let snap_hits = Arc::clone(&snapshot_hits);
    let up_hits = Arc::clone(&upload_hits);
    let c_hits = Arc::clone(&create_hits);
    let app = Router::new().fallback(move |method: Method, uri: Uri| {
        let rec = rec_get.clone();
        let s_hits = Arc::clone(&s_hits);
        let snap_hits = Arc::clone(&snap_hits);
        let up_hits = Arc::clone(&up_hits);
        let c_hits = Arc::clone(&c_hits);
        async move {
            let path = uri.path();
            match (method, path) {
                (Method::GET, p) if p.starts_with("/v1/vms/") => Json(rec).into_response(),
                (Method::POST, p) if p.ends_with("/suspend") => {
                    *s_hits.lock().unwrap() += 1;
                    StatusCode::BAD_REQUEST.into_response()
                }
                (Method::POST, p) if p.ends_with("/snapshot") => {
                    *snap_hits.lock().unwrap() += 1;
                    StatusCode::BAD_REQUEST.into_response()
                }
                (Method::POST, p) if p.ends_with("/upload-r2") => {
                    *up_hits.lock().unwrap() += 1;
                    StatusCode::BAD_REQUEST.into_response()
                }
                (Method::POST, "/v1/vms") => {
                    *c_hits.lock().unwrap() += 1;
                    StatusCode::BAD_REQUEST.into_response()
                }
                _ => StatusCode::NOT_FOUND.into_response(),
            }
        }
    });

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock confidential worker");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let driver = MetalDriver::new(MetalDriverConfig {
        endpoints: vec![MetalWorkerEndpoint {
            node_name: "metal-conf-node".into(),
            base_url: format!("http://{addr}"),
        }],
        discovery: None,
        auth_token: "worker-tok".into(),
        default_golden_snapshot_id: None,
        org_gate: MetalV2OrgGate::parse("org-metal").expect("gate"),
        request_timeout: Duration::from_secs(5),
        tls: None,
        epoch_authority: None,
        default_igvm_path: None,
        r2_gateway_url: Some("http://127.0.0.1:9900".into()),
        confidential_render: None,
    })
    .expect("construct driver");

    // 1. Confidential SEV-SNP VM is refused fail-closed on hibernate.
    let hib = driver
        .hibernate_metal_vm_to_r2(MetalUffdHibernateRequest {
            environment_id: "env-conf-uffd".into(),
            organization_id: "org-metal".into(),
            operation_generation: 1,
            key_prefix: None,
        })
        .await
        .expect("confidential hibernate returns Forbidden");
    assert!(matches!(
        hib,
        MetalUffdHibernateOutcome::Forbidden { ref reason } if reason.contains("confidential")
    ));

    // 2. Confidential SEV-SNP VM is refused fail-closed on wake.
    let wake = driver
        .wake_metal_vm_from_r2_uffd(MetalUffdWakeRequest {
            environment_id: "env-conf-uffd".into(),
            organization_id: "org-metal".into(),
            operation_generation: 2,
            target_node_name: None,
            image_digest: None,
            claim_name_override: None,
        })
        .await
        .expect("confidential wake returns Forbidden");
    assert!(matches!(
        wake,
        MetalUffdWakeOutcome::Forbidden { ref reason } if reason.contains("confidential")
    ));

    // 3. Disallowed org is refused fail-closed on both hibernate and wake.
    assert!(matches!(
        driver
            .hibernate_metal_vm_to_r2(MetalUffdHibernateRequest {
                environment_id: "env-conf-uffd".into(),
                organization_id: "org-unlisted".into(),
                operation_generation: 1,
                key_prefix: None,
            })
            .await
            .expect("disallowed org hibernate"),
        MetalUffdHibernateOutcome::Forbidden { .. }
    ));
    assert!(matches!(
        driver
            .wake_metal_vm_from_r2_uffd(MetalUffdWakeRequest {
                environment_id: "env-conf-uffd".into(),
                organization_id: "org-unlisted".into(),
                operation_generation: 2,
                target_node_name: None,
                image_digest: None,
                claim_name_override: None,
            })
            .await
            .expect("disallowed org wake"),
        MetalUffdWakeOutcome::Forbidden { .. }
    ));

    // Zero mutating worker RPCs were dispatched.
    assert_eq!(*suspend_hits.lock().unwrap(), 0);
    assert_eq!(*snapshot_hits.lock().unwrap(), 0);
    assert_eq!(*upload_hits.lock().unwrap(), 0);
    assert_eq!(*create_hits.lock().unwrap(), 0);
}
