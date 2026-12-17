use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use codewire_metal_worker::cgroup::InMemoryCgroupManager;
use codewire_metal_worker::manager::{MetalVmManager, WorkerConfig};
use codewire_metal_worker::netns::InMemoryNetnsManager;
use codewire_metal_worker::server::{ServerState, build_router};
use codewire_metal_worker::uid_pool::DEFAULT_UID_BASE;
use codewire_metal_worker::vmm::InProcessVmmBackend;

use super::*;

async fn spawn_test_worker(auth_token: &str) -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg = WorkerConfig {
        node_name: "metal-v2-test-node-0".into(),
        state_root: dir.path().to_path_buf(),
        kernel_path: PathBuf::from("/opt/codewire/vmlinux"),
        snapshot_root: dir.path().join("snapshots"),
        total_vcpus: 128,
        total_memory_mib: 262_144,
        max_vms: 1_500,
        uid_base: DEFAULT_UID_BASE,
    };
    let manager = Arc::new(
        MetalVmManager::new(
            cfg,
            Arc::new(InMemoryCgroupManager::default()),
            Arc::new(InMemoryNetnsManager::default()),
            Arc::new(InProcessVmmBackend::new()),
        )
        .expect("init MetalVmManager"),
    );
    let app = build_router(ServerState {
        manager,
        auth_token: Arc::new(auth_token.to_owned()),
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (dir, format!("http://{addr}"))
}

fn sample_claim(org_id: &str, env_id: &str) -> ClaimOpts {
    ClaimOpts {
        environment_id: env_id.to_owned(),
        org_id: org_id.to_owned(),
        operation_generation: 1,
        template_ref: String::new(),
        warm_pool_ref: String::new(),
        env_overrides: BTreeMap::new(),
        additional_pod_labels: BTreeMap::new(),
        cpu_millicores: 2_000,
        memory_mib: 2_048,
        disk_gib: 20,
        claim_name_override: None,
    }
}

#[test]
fn org_gate_is_fail_closed_and_refuses_wildcards() {
    let closed = MetalV2OrgGate::default();
    assert!(closed.is_empty());
    assert!(!closed.is_allowed("org-1"));

    assert!(MetalV2OrgGate::parse("*").is_err());
    assert!(MetalV2OrgGate::parse("org-1, *").is_err());

    let gate = MetalV2OrgGate::parse(" org-alpha , org-beta ").expect("valid allowlist");
    assert!(gate.is_allowed("org-alpha"));
    assert!(gate.is_allowed("org-beta"));
    assert!(!gate.is_allowed("org-gamma"));
    assert!(!gate.is_allowed(""));
}

#[tokio::test]
async fn metal_driver_enforces_org_gate_and_drives_full_runtime_driver_lifecycle() {
    let (_dir, base_url) = spawn_test_worker("test-metal-token").await;
    let driver = MetalDriver::new(MetalDriverConfig {
        endpoints: vec![MetalWorkerEndpoint {
            node_name: "metal-v2-test-node-0".into(),
            base_url,
        }],
        auth_token: "test-metal-token".into(),
        default_golden_snapshot_id: Some("std-v1".into()),
        org_gate: MetalV2OrgGate::parse("org-opted-in").expect("parse gate"),
        request_timeout: Duration::from_secs(5),
    })
    .expect("construct MetalDriver");

    let caps = driver.node_capacities().await.expect("query capacities");
    assert_eq!(caps.len(), 1);
    assert!(caps[0].shared_memory_disabled);
    assert!(caps[0].pagemap_verified);
    assert!(!caps[0].custom_kernel_modules);

    let runtime: Arc<dyn RuntimeDriver> = Arc::new(driver);
    let placement = Placement::new("metal-v2");

    // Non-opted-in org is refused fail-closed.
    let denied = runtime
        .claim_with_details(&placement, &sample_claim("org-uninvited", "env-denied"))
        .await;
    assert!(denied.is_err());
    assert!(
        runtime
            .list_members(&placement)
            .await
            .expect("list")
            .is_empty()
    );

    // Opted-in org creates, observes, stops, starts, and tears down cleanly.
    let created = runtime
        .claim_with_details(&placement, &sample_claim("org-opted-in", "env-1"))
        .await
        .expect("claim metal VM");
    assert!(created.freshly_created);

    let probe = runtime
        .probe(&placement, "env-1")
        .await
        .expect("probe metal VM");
    assert!(probe.claim_exists);
    assert!(probe.claim_ready);
    assert_eq!(probe.launch_type, "metal-v2");
    assert!(!probe.pod_ip.is_empty());

    let obs = runtime
        .observe(&created.claim)
        .await
        .expect("observe metal VM");
    assert!(obs.converged);
    assert!(obs.bind_ready);
    assert_eq!(obs.member.ip, probe.pod_ip);

    let evidence = runtime
        .member_evidence(&placement, &created.claim.name)
        .await
        .expect("member evidence");
    assert_eq!(evidence.runtime.as_deref(), Some("metal-v2"));
    assert_eq!(evidence.host.as_deref(), Some("metal-v2-test-node-0"));
    assert_eq!(evidence.address.as_deref(), Some(probe.pod_ip.as_str()));

    let members = runtime
        .list_members(&placement)
        .await
        .expect("list members");
    assert_eq!(members.len(), 1);
    assert_eq!(members[0].phase, MemberPhase::Running);

    runtime
        .scale_down(&created.claim)
        .await
        .expect("stop metal VM");
    let stopped_probe = runtime
        .probe(&placement, "env-1")
        .await
        .expect("probe stopped");
    assert!(stopped_probe.sandbox_suspended);
    assert!(!stopped_probe.claim_ready);

    let scaled = runtime
        .wait_scaled_down(
            &created.claim,
            &created.claim.name,
            &[],
            Duration::from_secs(5),
        )
        .await
        .expect("wait scaled down");
    runtime
        .scale_up(&created.claim, &scaled, "")
        .await
        .expect("start metal VM");
    assert_eq!(
        runtime
            .claim_readiness(&placement, "env-1")
            .await
            .expect("readiness"),
        ClaimReadiness::Ready
    );

    runtime
        .tear_down(
            &placement,
            &RuntimeTeardown {
                environment_id: "env-1",
                known_member: &created.claim.name,
                per_environment_template: None,
                prove_confidential_storage_absent: false,
                recorded_volume_uid: None,
                timeout: Duration::from_secs(5),
            },
        )
        .await
        .expect("tear down metal VM");
    assert!(
        runtime
            .list_members(&placement)
            .await
            .expect("list after teardown")
            .is_empty()
    );
}
