//! Unit tests for `MetalDriver` verified local claim state fast-paths and
//! fail-closed refusal on token, `claim_uid`, and incarnation mismatch (#8109).

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::Request;
use axum::middleware::{self, Next};
use codewire_metal_worker::cgroup::InMemoryCgroupManager;
use codewire_metal_worker::manager::{MetalVmManager, WorkerConfig};
use codewire_metal_worker::netns::InMemoryNetnsManager;
use codewire_metal_worker::server::{ServerState, build_router};
use codewire_metal_worker::types::{AttestTokenKind, VmPhase};
use codewire_metal_worker::vmm::InProcessVmmBackend;
use codewire_server_core::pod_identity::{
    PodIdentityError, PodIdentityPurpose, VerifiedPodIdentity,
};
use tokio::net::TcpListener;

use super::attestation_cache::VerifiedClaimCache;
use super::{MetalDriver, MetalDriverConfig, MetalWorkerEndpoint};
use crate::runtime::{Placement, RuntimeAttestation as _, RuntimeClaims as _};
use crate::sandbox::ClaimOpts;
use crate::sandbox::template::{MetalV2OrgGate, RUNTIME_PROFILE_METAL_V2};

const TEST_AUTH_TOKEN: &str = "test-metal-worker-auth-token";

fn build_test_manager(dir: &tempfile::TempDir, node_name: &str) -> Arc<MetalVmManager> {
    let cfg = WorkerConfig {
        node_name: node_name.to_owned(),
        state_root: dir.path().to_path_buf(),
        kernel_path: dir.path().join("vmlinux"),
        snapshot_root: dir.path().join("snapshots"),
        total_vcpus: 16,
        total_memory_mib: 32_768,
        max_vms: 32,
        uid_base: 230_000,
    };
    Arc::new(
        MetalVmManager::new(
            cfg,
            Arc::new(InMemoryCgroupManager::default()),
            Arc::new(InMemoryNetnsManager::default()),
            Arc::new(InProcessVmmBackend::new()),
        )
        .expect("MetalVmManager"),
    )
}

struct RequestCounters {
    vm_gets: Arc<AtomicUsize>,
    attests: Arc<AtomicUsize>,
}

async fn start_counting_worker(
    dir: &tempfile::TempDir,
    node_name: &str,
) -> (
    String,
    Arc<MetalVmManager>,
    RequestCounters,
    tokio::task::JoinHandle<()>,
) {
    let mgr = build_test_manager(dir, node_name);
    let vm_gets = Arc::new(AtomicUsize::new(0));
    let attests = Arc::new(AtomicUsize::new(0));
    let vm_gets_mw = Arc::clone(&vm_gets);
    let attests_mw = Arc::clone(&attests);

    let router: Router = build_router(ServerState {
        manager: Arc::clone(&mgr),
        auth_token: Arc::new(TEST_AUTH_TOKEN.to_owned()),
    })
    .layer(middleware::from_fn(move |req: Request, next: Next| {
        let vm_gets = Arc::clone(&vm_gets_mw);
        let attests = Arc::clone(&attests_mw);
        async move {
            if req.method() == axum::http::Method::GET && req.uri().path().starts_with("/v1/vms/") {
                vm_gets.fetch_add(1, Ordering::SeqCst);
            } else if req.method() == axum::http::Method::POST && req.uri().path() == "/v1/attest" {
                attests.fetch_add(1, Ordering::SeqCst);
            }
            next.run(req).await
        }
    }));

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (
        format!("http://{addr}"),
        mgr,
        RequestCounters { vm_gets, attests },
        handle,
    )
}

fn driver_for(base_url: String, node_name: &str, org_id: &str) -> MetalDriver {
    MetalDriver::new(MetalDriverConfig {
        endpoints: vec![MetalWorkerEndpoint {
            node_name: node_name.to_owned(),
            base_url,
        }],
        discovery: None,
        auth_token: TEST_AUTH_TOKEN.to_owned(),
        org_gate: MetalV2OrgGate::parse(org_id).expect("org gate"),
        default_golden_snapshot_id: None,
        request_timeout: Duration::from_secs(5),
        tls: None,
        epoch_authority: None,
        r2_gateway_url: None,
        default_igvm_path: None,
        confidential_render: None,
    })
    .expect("construct MetalDriver")
}

fn sample_claim(org_id: &str, env_id: &str) -> ClaimOpts {
    ClaimOpts {
        environment_id: env_id.to_owned(),
        org_id: org_id.to_owned(),
        cpu_millicores: 2_000,
        memory_mib: 2_048,
        disk_gib: 20,
        dedicated_cpu: false,
        nested_kvm: false,
        operation_generation: 1,
        template_ref: "default".to_owned(),
        warm_pool_ref: String::new(),
        additional_pod_labels: std::collections::BTreeMap::new(),
        env_overrides: std::collections::BTreeMap::new(),
        image_ref: None,
        claim_name_override: None,
        inline_binding: None,
        volumes: Vec::new(),
        required_node: None,
        ..Default::default()
    }
}

#[tokio::test]
async fn attested_pod_and_attest_serve_from_verified_local_claim_state_without_get_vm() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (base_url, _mgr, counters, handle) = start_counting_worker(&dir, "metal-node-1").await;
    let driver = driver_for(base_url, "metal-node-1", "org-fast");

    let claim = sample_claim("org-fast", "env-fast");
    let created = driver
        .claim_with_details(&Placement::new(RUNTIME_PROFILE_METAL_V2), &claim)
        .await
        .expect("claim VM");
    let vm_id = created.claim.name.clone();
    let claim_uid = created.claim.uid.clone();

    // Fresh claim performs zero GET /v1/vms calls.
    assert_eq!(counters.vm_gets.load(Ordering::SeqCst), 0);

    // Full token attestation via POST /v1/attest hits the owning worker directly
    // without a redundant pre-attest GET /v1/vms call.
    let egress_token = std::fs::read_to_string(
        dir.path()
            .join("vms")
            .join(&vm_id)
            .join("credentials")
            .join("egress.token"),
    )
    .expect("read egress.token");
    let identity = driver
        .review_egress_guest(&egress_token, RUNTIME_PROFILE_METAL_V2)
        .await
        .expect("review_egress_guest must succeed with valid per-VM token");
    assert_eq!(identity.pod_name(), vm_id);
    assert_eq!(identity.pod_uid(), claim_uid);
    assert_eq!(counters.attests.load(Ordering::SeqCst), 1);
    assert_eq!(
        counters.vm_gets.load(Ordering::SeqCst),
        0,
        "review_egress_guest must not issue redundant GET /v1/vms when placement is known"
    );

    // attested_pod serves directly from MetalDriver's verified local claim state
    // with zero GET /v1/vms network hops.
    let facts = driver
        .attested_pod(RUNTIME_PROFILE_METAL_V2, &vm_id)
        .await
        .expect("attested_pod")
        .expect("some facts");
    assert_eq!(facts.name.as_deref(), Some(vm_id.as_str()));
    assert_eq!(facts.uid.as_deref(), Some(claim_uid.as_str()));
    assert_eq!(facts.node_name.as_deref(), Some("metal-node-1"));
    assert_eq!(
        counters.vm_gets.load(Ordering::SeqCst),
        0,
        "attested_pod must serve from verified local claim state without GET /v1/vms"
    );

    // attested_pod_live always bypasses the cache for open-watch liveness rechecks.
    let live_facts = driver
        .attested_pod_live(RUNTIME_PROFILE_METAL_V2, &vm_id)
        .await
        .expect("attested_pod_live")
        .expect("live facts");
    assert_eq!(live_facts.uid.as_deref(), Some(claim_uid.as_str()));
    assert_eq!(
        counters.vm_gets.load(Ordering::SeqCst),
        1,
        "attested_pod_live must always perform a live GET /v1/vms read"
    );

    handle.abort();
}

#[tokio::test]
async fn review_egress_guest_refuses_wrong_token_fail_closed_and_evicts_cached_claim() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (base_url, _mgr, counters, handle) = start_counting_worker(&dir, "metal-node-1").await;
    let driver = driver_for(base_url, "metal-node-1", "org-sec");

    let claim = sample_claim("org-sec", "env-sec");
    let created = driver
        .claim_with_details(&Placement::new(RUNTIME_PROFILE_METAL_V2), &claim)
        .await
        .expect("claim VM");
    let vm_id = created.claim.name.clone();

    // Present a forged egress token for the exact cached vm_id.
    let forged = format!("cwmv2.egress.{vm_id}.forgedsecret0000000000000000000000");
    let err = driver
        .review_egress_guest(&forged, RUNTIME_PROFILE_METAL_V2)
        .await
        .expect_err("forged egress token must fail closed");
    assert_eq!(err, PodIdentityError::Unauthenticated);
    assert_eq!(counters.attests.load(Ordering::SeqCst), 1);

    // The rejected attestation also evicted the local claim cache, forcing the
    // next attested_pod to verify live state.
    let _ = driver
        .attested_pod(RUNTIME_PROFILE_METAL_V2, &vm_id)
        .await
        .expect("attested_pod after eviction");
    assert_eq!(counters.vm_gets.load(Ordering::SeqCst), 1);

    handle.abort();
}

#[tokio::test]
async fn invalidation_and_attested_member_uid_mismatch_fail_closed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (base_url, _mgr, counters, handle) = start_counting_worker(&dir, "metal-node-1").await;
    let driver = driver_for(base_url, "metal-node-1", "org-inv");

    let claim = sample_claim("org-inv", "env-inv");
    let created = driver
        .claim_with_details(&Placement::new(RUNTIME_PROFILE_METAL_V2), &claim)
        .await
        .expect("claim VM");
    let vm_id = created.claim.name.clone();
    let claim_uid = created.claim.uid.clone();

    // Cached hit for matching pod_uid.
    let matching_id = VerifiedPodIdentity::from_attested_metal_vm(
        RUNTIME_PROFILE_METAL_V2.to_owned(),
        vm_id.clone(),
        claim_uid.clone(),
        PodIdentityPurpose::WorkspaceBinding,
    );
    assert!(
        driver
            .attested_member(&matching_id)
            .await
            .expect("attested_member")
            .is_some()
    );
    assert_eq!(counters.vm_gets.load(Ordering::SeqCst), 0);

    // Mismatched pod_uid evicts cache and forces live GET /v1/vms.
    let mismatched_id = VerifiedPodIdentity::from_attested_metal_vm(
        RUNTIME_PROFILE_METAL_V2.to_owned(),
        vm_id.clone(),
        "99999999-9999-4999-8999-999999999999".to_owned(),
        PodIdentityPurpose::WorkspaceBinding,
    );
    let _ = driver
        .attested_member(&mismatched_id)
        .await
        .expect("attested_member mismatch");
    assert_eq!(counters.vm_gets.load(Ordering::SeqCst), 1);

    // Explicit invalidation by pod_name, pod_uid, and environment_id each force
    // a live GET /v1/vms on the subsequent attested_pod call.
    driver.invalidate_pod_name_attestation(RUNTIME_PROFILE_METAL_V2, &vm_id);
    let _ = driver
        .attested_pod(RUNTIME_PROFILE_METAL_V2, &vm_id)
        .await
        .expect("after pod_name invalidation");
    assert_eq!(counters.vm_gets.load(Ordering::SeqCst), 2);

    driver.invalidate_pod_attestation(&claim_uid);
    let _ = driver
        .attested_pod(RUNTIME_PROFILE_METAL_V2, &vm_id)
        .await
        .expect("after pod_uid invalidation");
    assert_eq!(counters.vm_gets.load(Ordering::SeqCst), 3);

    driver.invalidate_environment_attestation(Some(RUNTIME_PROFILE_METAL_V2), "env-inv");
    let _ = driver
        .attested_pod(RUNTIME_PROFILE_METAL_V2, &vm_id)
        .await
        .expect("after env invalidation");
    assert_eq!(counters.vm_gets.load(Ordering::SeqCst), 4);

    handle.abort();
}

#[tokio::test]
async fn record_verified_claim_refuses_mismatched_claim_uid_and_non_running_phases() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (base_url, mgr, counters, handle) = start_counting_worker(&dir, "metal-node-1").await;
    let driver = driver_for(base_url, "metal-node-1", "org-mm");

    let claim = sample_claim("org-mm", "env-mm");
    let created = driver
        .claim_with_details(&Placement::new(RUNTIME_PROFILE_METAL_V2), &claim)
        .await
        .expect("claim VM");
    let vm_id = created.claim.name.clone();
    let live_rec = mgr.get_vm(&vm_id).expect("live record");

    // 1. Mismatched claim_uid must evict and refuse to cache.
    driver.record_verified_claim(
        &live_rec,
        &vm_id,
        "00000000-0000-4000-8000-000000000000",
        "env-mm",
        "org-mm",
        Some(false),
    );
    let _ = driver
        .attested_pod(RUNTIME_PROFILE_METAL_V2, &vm_id)
        .await
        .expect("must miss cache and read live");
    assert_eq!(counters.vm_gets.load(Ordering::SeqCst), 1);

    // 2. Non-Running phases (e.g. Creating, Stopped, Terminated) are never cached.
    let mut cache = VerifiedClaimCache::new();
    let now = Instant::now();
    for phase in [
        VmPhase::Creating,
        VmPhase::Paused,
        VmPhase::Migrating,
        VmPhase::Stopped,
        VmPhase::Fenced,
        VmPhase::Terminated,
    ] {
        let mut non_running = live_rec.clone();
        non_running.phase = phase;
        assert_eq!(cache.insert(non_running, Some(false), now), None);
        assert!(cache.get(&vm_id, now).is_none());
    }

    // 3. Running VM preserves inline_interception across live refreshes for the
    //    same incarnation, and drops it when incarnation_uid rotates.
    assert_eq!(
        cache.insert(live_rec.clone(), Some(false), now),
        Some(false)
    );
    assert_eq!(
        cache.insert(live_rec.clone(), None, now),
        Some(false),
        "live refresh for same incarnation must preserve inline_interception"
    );
    let mut rotated = live_rec.clone();
    rotated.incarnation_uid = Some("77777777-7777-4777-8777-777777777777".to_owned());
    assert_eq!(
        cache.insert(rotated, None, now),
        None,
        "rotated incarnation_uid must not inherit prior inline_interception"
    );

    // 4. Token kind mismatch (Daemon token presented as Egress) fails closed.
    let daemon_token = std::fs::read_to_string(
        dir.path()
            .join("vms")
            .join(&vm_id)
            .join("credentials")
            .join("daemon.token"),
    )
    .expect("read daemon.token");
    assert!(
        driver
            .attest_vm_token_with_kind(&vm_id, &daemon_token, AttestTokenKind::Egress)
            .await
            .is_err()
    );

    handle.abort();
}

#[test]
fn live_vm_record_propagates_inline_interception_to_member_facts_across_replicas() {
    let placement = Placement::new(RUNTIME_PROFILE_METAL_V2);
    let mut rec = codewire_metal_worker::types::VmRecord {
        vm_id: "sandbox-golden-inline".to_owned(),
        environment_id: "env-golden".to_owned(),
        organization_id: "org-golden".to_owned(),
        claim_uid: "11111111-2222-4333-8444-555555555555".to_owned(),
        incarnation_uid: None,
        operation_generation: 1,
        node_name: "metal-node-1".to_owned(),
        phase: VmPhase::Running,
        resources: codewire_metal_worker::types::VmResources {
            vcpus: 1,
            memory_mib: 1024,
            disk_gib: 20,
        },
        burst_vcpus: None,
        uid: 10001,
        gid: 10001,
        cgroup_path: "/sys/fs/cgroup/codewire-vm".to_owned(),
        netns_name: "cw-netns-1".to_owned(),
        guest_ip: "10.200.0.2".to_owned(),
        virtual_ip: std::net::Ipv4Addr::new(10, 200, 0, 2),
        worker_ip: None,
        tenant_vni: 100,
        migration_epoch: 1,
        daemon_addr: "10.200.0.2:7777".to_owned(),
        ssh_addr: "10.200.0.2:2222".to_owned(),
        shared_memory_disabled: true,
        pagemap_verified: true,
        image_digest: None,
        image_ref: None,
        created_at: time::OffsetDateTime::now_utc(),
        stopped_at: None,
        inline_bound: true,
        inline_interception: Some(false),
        host_public_key_openssh: None,
        defaults_generation: Some(1),
        daemon_ready: true,
        restore_generation: None,
        confidential: false,
        dedicated_cpu: false,
        nested_kvm: false,
        vmm_backend: Default::default(),
        desired_resources: None,
        transport_zone: None,
        direct_udp_endpoint: None,
    };

    // Another orchestration replica reading live `GET /v1/vms/{vm_id}` (no
    // local `record_verified_claim` cache entry) must see `inlineInterception = false`
    // so `EgressService::Admit` skips CA minting and does not trigger `TrustChanged`.
    let facts = MetalDriver::record_to_member_facts_with_inline(&placement, &rec, None);
    assert!(
        crate::egress::admission::is_inline_non_intercepting(Some(&facts)),
        "inline_bound=true + inline_interception=Some(false) must mark MemberFacts non-intercepting"
    );

    // Fail-closed: if `inline_bound` is false, any `inline_interception` value is ignored.
    rec.inline_bound = false;
    let non_inline_facts = MetalDriver::record_to_member_facts_with_inline(&placement, &rec, None);
    assert!(
        !crate::egress::admission::is_inline_non_intercepting(Some(&non_inline_facts)),
        "inline_bound=false must fail closed and ignore inline_interception"
    );
}
