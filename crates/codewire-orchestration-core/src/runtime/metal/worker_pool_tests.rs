//! Unit tests for D1 (#8837):
//! - Async/lazy `register_initial_overlay_route` never blocks `claim_with_details`.
//! - Persisted `hint_environment_node` + O(1) route cache eliminates `O(N)`
//!   `find_vm()` worker scans across a multi-node fleet.
//! - Push-based `/v1/capacity/watch` heartbeats keep `MetalScheduler` warm
//!   with zero synchronous `GET /v1/capacity` calls on create.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use axum::http::{Method, StatusCode};
use axum::response::IntoResponse;
use axum::routing::any;
use axum::{Json, Router};
use codewire_metal_worker::types::{NodeCapacity, VmPhase, VmRecord, VmResources};
use futures_util::StreamExt as _;
use tokio::net::TcpListener;

use crate::runtime::metal::{MetalDriver, MetalDriverConfig, MetalWorkerEndpoint};
use crate::runtime::{Placement, RuntimeClaims, RuntimeObservations};
use crate::sandbox::ClaimOpts;
use crate::sandbox::template::{MetalV2OrgGate, RUNTIME_PROFILE_METAL_V2};

fn sample_capacity(node_name: &str) -> NodeCapacity {
    NodeCapacity {
        node_name: node_name.to_owned(),
        total_vcpus: 64,
        used_vcpus: 0,
        total_memory_mib: 65_536,
        used_memory_mib: 512,
        schedulable_memory_mib: None,
        max_vms: 128,
        active_vms: 0,
        pagemap_verified: true,
        uffd_available: false,
        sev_snp_capable: false,
        inline_async_access: true,
        shared_memory_disabled: true,
        custom_kernel_modules: false,
        warm_pool: Vec::new(),
        warm_pool_memory_mib: Some(0),
        warm_pool_slot_memory_mib: Some(224),
        cached_oci_images: Vec::new(),
        active_vms_by_org: BTreeMap::new(),
        cordoned: false,
        transport_zone: None,
    }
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
        cpu_millicores: 1_000,
        memory_mib: 1_024,
        disk_gib: 20,
        dedicated_cpu: false,
        nested_kvm: false,
        image_ref: None,
        claim_name_override: None,
        claim_uid_override: None,
        sync_live_restore: false,
        inline_binding: None,
        volumes: Vec::new(),
        required_node: None,
        metal_snapshot_r2_download: None,
    }
}

fn sample_vm_record(node_name: &str, vm_id: &str, env_id: &str, org_id: &str) -> VmRecord {
    VmRecord {
        vm_id: vm_id.to_owned(),
        environment_id: env_id.to_owned(),
        organization_id: org_id.to_owned(),
        claim_uid: "claim-uid-d1".to_owned(),
        incarnation_uid: None,
        operation_generation: 1,
        node_name: node_name.to_owned(),
        uid: 200_000,
        gid: 200_000,
        cgroup_path: "/sys/fs/cgroup/cw/vm".to_owned(),
        netns_name: "cw-vm".to_owned(),
        resources: VmResources {
            vcpus: 1,
            memory_mib: 1024,
            disk_gib: 20,
        },
        burst_vcpus: None,
        guest_ip: "100.96.0.10".to_owned(),
        worker_ip: Some(Ipv4Addr::new(10, 92, 0, 10)),
        daemon_addr: "100.96.0.10:17777".to_owned(),
        ssh_addr: "100.96.0.10:2222".to_owned(),
        phase: VmPhase::Running,
        shared_memory_disabled: true,
        pagemap_verified: true,
        image_digest: None,
        image_ref: None,
        virtual_ip: Ipv4Addr::new(100, 96, 0, 10),
        tenant_vni: codewire_metal_worker::overlay::derive_tenant_vni(org_id),
        migration_epoch: 1,
        created_at: time::OffsetDateTime::now_utc(),
        stopped_at: None,
        inline_bound: true,
        inline_interception: Some(false),
        host_public_key_openssh: None,
        defaults_generation: Some(1),
        daemon_ready: true,
        restore_generation: None,
        confidential: false,
        nested_kvm: false,
        desired_resources: None,
        transport_zone: None,
        direct_udp_endpoint: None,
    }
}

async fn spawn_h2c_router(app: Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        use hyper::service::Service as _;
        use hyper_util::rt::{TokioExecutor, TokioIo};
        use hyper_util::server::conn::auto::Builder;
        use hyper_util::service::TowerToHyperService;
        let builder = Builder::new(TokioExecutor::new());
        while let Ok((stream, _)) = listener.accept().await {
            let app = app.clone();
            let svc = hyper::service::service_fn(move |req| {
                let svc = TowerToHyperService::new(app.clone());
                svc.call(req)
            });
            let builder = builder.clone();
            tokio::spawn(async move {
                let _ = builder
                    .serve_connection_with_upgrades(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    format!("http://{addr}")
}

#[tokio::test]
async fn create_claim_does_not_block_on_slow_initial_overlay_route_sync() {
    let overlay_hits = Arc::new(AtomicUsize::new(0));
    let overlay_hits_srv = Arc::clone(&overlay_hits);

    let app = Router::new().fallback(any(move |method: Method, uri: axum::http::Uri| {
        let overlay_hits = Arc::clone(&overlay_hits_srv);
        async move {
            match (method, uri.path()) {
                (Method::GET, "/v1/healthz") => (StatusCode::OK, "ok").into_response(),
                (Method::GET, "/v1/capacity") => {
                    (StatusCode::OK, Json(sample_capacity("metal-a"))).into_response()
                }
                (Method::GET, "/v1/capacity/watch") => {
                    let mut line =
                        serde_json::to_vec(&sample_capacity("metal-a")).expect("encode cap");
                    line.push(b'\n');
                    let body =
                        axum::body::Body::from_stream(futures_util::stream::once(async move {
                            Ok::<_, std::io::Error>(axum::body::Bytes::from(line))
                        }));
                    (StatusCode::OK, body).into_response()
                }
                (Method::POST, "/v1/vms") => (
                    StatusCode::CREATED,
                    Json(sample_vm_record(
                        "metal-a",
                        "sandbox-env-async-overlay",
                        "env-async-overlay",
                        "org-metal",
                    )),
                )
                    .into_response(),
                (Method::POST, "/v1/overlay/routes") => {
                    // Simulate a slow cross-WAN peer broadcast; claim_with_details
                    // must NOT block on this call.
                    tokio::time::sleep(Duration::from_millis(250)).await;
                    overlay_hits.fetch_add(1, Ordering::SeqCst);
                    (StatusCode::OK, "{}").into_response()
                }
                _ => StatusCode::NOT_FOUND.into_response(),
            }
        }
    }));

    let base_url = spawn_h2c_router(app).await;
    let driver = MetalDriver::new(MetalDriverConfig {
        endpoints: vec![MetalWorkerEndpoint {
            node_name: "metal-a".into(),
            base_url,
        }],
        auth_token: "test-token".into(),
        default_golden_snapshot_id: None,
        org_gate: MetalV2OrgGate::parse("org-metal").expect("parse gate"),
        request_timeout: Duration::from_secs(5),
        tls: None,
        epoch_authority: None,
        default_igvm_path: None,
        r2_gateway_url: None,
        confidential_render: None,
    })
    .expect("construct MetalDriver");

    // Allow the initial /v1/capacity/watch frame to warm the scheduler.
    tokio::time::sleep(Duration::from_millis(50)).await;

    let started = Instant::now();
    let created = driver
        .claim_with_details(
            &Placement::new(RUNTIME_PROFILE_METAL_V2),
            &sample_claim("org-metal", "env-async-overlay"),
        )
        .await
        .expect("claim_with_details succeeds");
    let elapsed = started.elapsed();

    assert_eq!(created.node_name.as_deref(), Some("metal-a"));
    // Local overlay state is installed synchronously (<1ms), while the 250ms
    // worker broadcast runs asynchronously in the background.
    assert!(
        driver
            .session_identity_for_vm("sandbox-env-async-overlay")
            .is_some()
    );
    assert!(
        elapsed < Duration::from_millis(200),
        "claim_with_details blocked for {elapsed:?} on slow /v1/overlay/routes"
    );

    // Background task still completes the epoch-1 route sync to the worker.
    for _ in 0..40 {
        if overlay_hits.load(Ordering::SeqCst) == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(overlay_hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn hint_environment_node_eliminates_on_scans_across_three_nodes() {
    let node0_vm_gets = Arc::new(AtomicUsize::new(0));
    let node1_vm_gets = Arc::new(AtomicUsize::new(0));
    let node2_vm_gets = Arc::new(AtomicUsize::new(0));

    let mk_node = |name: &'static str, owns_vm: bool, counter: Arc<AtomicUsize>| {
        Router::new().fallback(any(move |method: Method, uri: axum::http::Uri| {
            let counter = Arc::clone(&counter);
            async move {
                match (method, uri.path()) {
                    (Method::GET, "/v1/healthz") => (StatusCode::OK, "ok").into_response(),
                    (Method::GET, "/v1/capacity/watch") => StatusCode::NOT_FOUND.into_response(),
                    (Method::GET, "/v1/vms/sandbox-env-o1") => {
                        counter.fetch_add(1, Ordering::SeqCst);
                        if owns_vm {
                            (
                                StatusCode::OK,
                                Json(sample_vm_record(
                                    name,
                                    "sandbox-env-o1",
                                    "env-o1",
                                    "org-metal",
                                )),
                            )
                                .into_response()
                        } else {
                            StatusCode::NOT_FOUND.into_response()
                        }
                    }
                    _ => StatusCode::NOT_FOUND.into_response(),
                }
            }
        }))
    };

    let url0 = spawn_h2c_router(mk_node("metal-0", false, Arc::clone(&node0_vm_gets))).await;
    let url1 = spawn_h2c_router(mk_node("metal-1", false, Arc::clone(&node1_vm_gets))).await;
    let url2 = spawn_h2c_router(mk_node("metal-2", true, Arc::clone(&node2_vm_gets))).await;

    // Cold replica (never ran claim_with_details) receives only the DB-persisted node hint.
    let driver = MetalDriver::new(MetalDriverConfig {
        endpoints: vec![
            MetalWorkerEndpoint {
                node_name: "metal-0".into(),
                base_url: url0,
            },
            MetalWorkerEndpoint {
                node_name: "metal-1".into(),
                base_url: url1,
            },
            MetalWorkerEndpoint {
                node_name: "metal-2".into(),
                base_url: url2,
            },
        ],
        auth_token: "test-token".into(),
        default_golden_snapshot_id: None,
        org_gate: MetalV2OrgGate::parse("org-metal").expect("parse gate"),
        request_timeout: Duration::from_secs(5),
        tls: None,
        epoch_authority: None,
        default_igvm_path: None,
        r2_gateway_url: None,
        confidential_render: None,
    })
    .expect("construct MetalDriver");

    let placement = Placement::new(RUNTIME_PROFILE_METAL_V2);
    driver.hint_environment_node(&placement, "env-o1", "sandbox-env-o1", "metal-2");

    let member = driver
        .observe_member(&placement, "sandbox-env-o1")
        .await
        .expect("observe_member")
        .expect("member exists");
    assert_eq!(member.name.as_deref(), Some("sandbox-env-o1"));

    // Strictly O(1): owning worker hit once; non-owning workers received ZERO scans.
    assert_eq!(node0_vm_gets.load(Ordering::SeqCst), 0);
    assert_eq!(node1_vm_gets.load(Ordering::SeqCst), 0);
    assert_eq!(node2_vm_gets.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn capacity_watch_push_keeps_scheduler_fresh_with_zero_sync_capacity_polls() {
    let sync_capacity_gets = Arc::new(AtomicUsize::new(0));
    let sync_gets_srv = Arc::clone(&sync_capacity_gets);

    let app = Router::new().fallback(any(move |method: Method, uri: axum::http::Uri| {
        let sync_gets = Arc::clone(&sync_gets_srv);
        async move {
            match (method, uri.path()) {
                (Method::GET, "/v1/healthz") => (StatusCode::OK, "ok").into_response(),
                (Method::GET, "/v1/capacity") => {
                    sync_gets.fetch_add(1, Ordering::SeqCst);
                    (StatusCode::OK, Json(sample_capacity("metal-watch"))).into_response()
                }
                (Method::GET, "/v1/capacity/watch") => {
                    let mut line =
                        serde_json::to_vec(&sample_capacity("metal-watch")).expect("encode cap");
                    line.push(b'\n');
                    // Hold stream open after emitting the initial snapshot.
                    let stream = futures_util::stream::once(async move {
                        Ok::<_, std::io::Error>(axum::body::Bytes::from(line))
                    })
                    .chain(futures_util::stream::pending());
                    (StatusCode::OK, axum::body::Body::from_stream(stream)).into_response()
                }
                (Method::POST, "/v1/vms") => (
                    StatusCode::CREATED,
                    Json(sample_vm_record(
                        "metal-watch",
                        "sandbox-env-watch",
                        "env-watch",
                        "org-metal",
                    )),
                )
                    .into_response(),
                (Method::POST, "/v1/overlay/routes") => (StatusCode::OK, "{}").into_response(),
                _ => StatusCode::NOT_FOUND.into_response(),
            }
        }
    }));

    let base_url = spawn_h2c_router(app).await;
    let driver = MetalDriver::new(MetalDriverConfig {
        endpoints: vec![MetalWorkerEndpoint {
            node_name: "metal-watch".into(),
            base_url,
        }],
        auth_token: "test-token".into(),
        default_golden_snapshot_id: None,
        org_gate: MetalV2OrgGate::parse("org-metal").expect("parse gate"),
        request_timeout: Duration::from_secs(5),
        tls: None,
        epoch_authority: None,
        default_igvm_path: None,
        r2_gateway_url: None,
        confidential_render: None,
    })
    .expect("construct MetalDriver");

    // Wait briefly for the pushed `/v1/capacity/watch` frame to land.
    tokio::time::sleep(Duration::from_millis(60)).await;

    let created = driver
        .claim_with_details(
            &Placement::new(RUNTIME_PROFILE_METAL_V2),
            &sample_claim("org-metal", "env-watch"),
        )
        .await
        .expect("claim_with_details succeeds");
    assert_eq!(created.node_name.as_deref(), Some("metal-watch"));
    assert_eq!(
        sync_capacity_gets.load(Ordering::SeqCst),
        0,
        "push-based /v1/capacity/watch must eliminate synchronous GET /v1/capacity polls"
    );
}
