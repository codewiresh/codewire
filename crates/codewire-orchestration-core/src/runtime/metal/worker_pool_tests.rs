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
        schedulable_vcpus: None,
        reserved_vcpus: 0,
        cpu_overcommit_ratio_bps: None,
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
        disk_pressured: false,
        nvme_used_percent: None,
        nvme_available_bytes: None,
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
        vmm_backend: Default::default(),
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
        dedicated_cpu: false,
        nested_kvm: false,
        vmm_backend: Default::default(),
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
    let (overlay_release_tx, overlay_release_rx) = tokio::sync::watch::channel(false);

    let app = Router::new().fallback(any(move |method: Method, uri: axum::http::Uri| {
        let overlay_hits = Arc::clone(&overlay_hits_srv);
        let mut overlay_release = overlay_release_rx.clone();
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
                    // Hold the peer broadcast open until the test releases it;
                    // claim_with_details must return before this handler completes.
                    let _ = overlay_release.wait_for(|&released| released).await;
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
        discovery: None,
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

    let created = tokio::time::timeout(
        Duration::from_secs(5),
        driver.claim_with_details(
            &Placement::new(RUNTIME_PROFILE_METAL_V2),
            &sample_claim("org-metal", "env-async-overlay"),
        ),
    )
    .await
    .expect("claim_with_details must not block on held /v1/overlay/routes")
    .expect("claim_with_details succeeds");

    assert_eq!(created.node_name.as_deref(), Some("metal-a"));
    // Local overlay state is installed synchronously while the worker broadcast
    // is still blocked on `overlay_release_tx`.
    assert!(
        driver
            .session_identity_for_vm("sandbox-env-async-overlay")
            .is_some()
    );
    assert_eq!(
        overlay_hits.load(Ordering::SeqCst),
        0,
        "claim_with_details must return before /v1/overlay/routes completes"
    );

    // Release the background broadcast and verify it still completes epoch-1 sync.
    let _ = overlay_release_tx.send(true);
    let wait_start = Instant::now();
    while overlay_hits.load(Ordering::SeqCst) < 1 && wait_start.elapsed() < Duration::from_secs(5) {
        tokio::time::sleep(Duration::from_millis(10)).await;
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
        discovery: None,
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
    let watch_sent = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let watch_sent_srv = Arc::clone(&watch_sent);

    let app = Router::new().fallback(any(move |method: Method, uri: axum::http::Uri| {
        let sync_gets = Arc::clone(&sync_gets_srv);
        let watch_sent = Arc::clone(&watch_sent_srv);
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
                        watch_sent.store(true, Ordering::SeqCst);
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
        discovery: None,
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

    // Wait until the server has pushed the initial `/v1/capacity/watch` frame,
    // then allow the client watch task to ingest it into the scheduler.
    let wait_start = Instant::now();
    while !watch_sent.load(Ordering::SeqCst) && wait_start.elapsed() < Duration::from_secs(5) {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        watch_sent.load(Ordering::SeqCst),
        "capacity watch stream did not emit initial frame within 5s"
    );
    tokio::time::sleep(Duration::from_millis(100)).await;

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

fn tls_reload_metric_count(result: &str) -> u64 {
    super::METAL_WORKER_TLS_RELOADS
        .get()
        .map(|counter| counter.with_label_values(&[result]).get())
        .unwrap_or(0)
}

async fn spawn_mtls_identity_server(
    pki: &codewire_tls::test_support::SyntheticPki,
    known_identities: &'static [&'static str],
) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server_files = pki
        .files
        .clone()
        .with_client_roots(pki.roots.clone())
        .expect("configure mTLS client roots");
    let tls_listener =
        codewire_tls::PeerTlsListener::new(listener, server_files).expect("peer TLS listener");

    let app = Router::new().fallback(any(
        move |axum::extract::ConnectInfo(peer): axum::extract::ConnectInfo<
            codewire_tls::TlsPeer,
        >,
              method: Method,
              uri: axum::http::Uri| async move {
            match (method, uri.path()) {
                (Method::GET, "/v1/healthz") => (StatusCode::OK, "ok").into_response(),
                (Method::GET, "/v1/capacity/watch") => StatusCode::NOT_FOUND.into_response(),
                (Method::GET, "/whoami") => {
                    let Some(client) = peer.client else {
                        return (StatusCode::UNAUTHORIZED, "missing-client-cert").into_response();
                    };
                    for &candidate in known_identities {
                        if client.is_named(candidate) {
                            return (StatusCode::OK, candidate).into_response();
                        }
                    }
                    (StatusCode::FORBIDDEN, "unknown-client-cert").into_response()
                }
                _ => StatusCode::NOT_FOUND.into_response(),
            }
        },
    ));

    tokio::spawn(async move {
        let _ = axum::serve(
            tls_listener,
            app.into_make_service_with_connect_info::<codewire_tls::TlsPeer>(),
        )
        .await;
    });

    format!("https://localhost:{}", addr.port())
}

fn mtls_pool_config(
    base_url: String,
    ca_path: std::path::PathBuf,
    cert_path: std::path::PathBuf,
    key_path: std::path::PathBuf,
) -> MetalDriverConfig {
    MetalDriverConfig {
        endpoints: vec![MetalWorkerEndpoint {
            node_name: "metal-mtls".into(),
            base_url,
        }],
        discovery: None,
        auth_token: "test-token".into(),
        default_golden_snapshot_id: None,
        org_gate: MetalV2OrgGate::parse("org-metal").expect("parse gate"),
        request_timeout: Duration::from_secs(5),
        tls: Some(crate::runtime::metal::MetalTlsConfig {
            ca_cert_path: Some(ca_path),
            client_cert_path: Some(cert_path),
            client_key_path: Some(key_path),
            server_dns_name: None,
        }),
        epoch_authority: None,
        default_igvm_path: None,
        r2_gateway_url: None,
        confidential_render: None,
    }
}

async fn get_whoami(client: &reqwest::Client, base_url: &str) -> anyhow::Result<String> {
    let resp = client.get(format!("{base_url}/whoami")).send().await?;
    anyhow::ensure!(resp.status() == StatusCode::OK, "status {}", resp.status());
    Ok(resp.text().await?)
}

#[tokio::test]
async fn metal_worker_pool_reloads_rotated_client_cert_without_restart() {
    const V1: &str = "orchestration-v1.codewire.internal";
    const V2: &str = "orchestration-v2.codewire.internal";

    let pki = codewire_tls::test_support::SyntheticPki::new("localhost");
    let (v1_cert, v1_key) = pki.client_identity(V1);
    let (v2_cert, v2_key) = pki.client_identity(V2);

    let mount = tempfile::tempdir().expect("mount tempdir");
    let ca_path = mount.path().join("ca.crt");
    let cert_path = mount.path().join("tls.crt");
    let key_path = mount.path().join("tls.key");
    std::fs::copy(&pki.roots, &ca_path).expect("copy ca");
    std::fs::copy(&v1_cert, &cert_path).expect("copy v1 cert");
    std::fs::copy(&v1_key, &key_path).expect("copy v1 key");

    let base_url = spawn_mtls_identity_server(&pki, &[V1, V2]).await;
    let config = mtls_pool_config(
        base_url.clone(),
        ca_path,
        cert_path.clone(),
        key_path.clone(),
    );
    let registry =
        Arc::new(super::EndpointRegistry::new(config.endpoints.clone(), true).expect("registry"));
    let scheduler = Arc::new(super::MetalScheduler::new(
        Arc::clone(&registry),
        Duration::from_secs(30),
    ));
    let pool = super::MetalWorkerPool::new_with_tls_reload_interval(
        &config,
        registry,
        scheduler,
        super::DiscoveryWatchMode::Manual,
        Duration::from_millis(25),
    )
    .expect("construct mTLS MetalWorkerPool");

    assert_eq!(
        get_whoami(&pool.control_client(), &base_url)
            .await
            .expect("initial control_client whoami"),
        V1
    );
    assert_eq!(
        get_whoami(
            &pool.h2_tunnel_client(super::TunnelTrafficClass::Interactive),
            &base_url
        )
        .await
        .expect("initial interactive_h2_client whoami"),
        V1
    );
    assert_eq!(
        get_whoami(
            &pool.h2_tunnel_client(super::TunnelTrafficClass::Bulk),
            &base_url
        )
        .await
        .expect("initial bulk_h2_client whoami"),
        V1
    );
    assert_eq!(
        get_whoami(&pool.legacy_upgrade_client(), &base_url)
            .await
            .expect("initial legacy_upgrade_client whoami"),
        V1
    );

    let ok_before = tls_reload_metric_count("ok");

    // Rotate client cert and key on disk without restarting the pool.
    std::fs::copy(&v2_cert, &cert_path).expect("rotate to v2 cert");
    std::fs::copy(&v2_key, &key_path).expect("rotate to v2 key");

    let mut observed_v2 = false;
    for _ in 0..80 {
        if let Ok(id) = get_whoami(&pool.control_client(), &base_url).await
            && id == V2
        {
            observed_v2 = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        observed_v2,
        "MetalWorkerPool must pick up rotated client cert/key on disk without restart"
    );

    // Every client lane must now present the rotated V2 client certificate.
    assert_eq!(
        get_whoami(
            &pool.h2_tunnel_client(super::TunnelTrafficClass::Interactive),
            &base_url
        )
        .await
        .expect("rotated interactive_h2_client whoami"),
        V2
    );
    for lane in 0..super::BULK_H2_LANE_COUNT {
        assert_eq!(
            get_whoami(
                &pool.h2_tunnel_client(super::TunnelTrafficClass::Bulk),
                &base_url
            )
            .await
            .unwrap_or_else(|e| panic!("rotated bulk lane {lane} whoami: {e}")),
            V2
        );
    }
    assert_eq!(
        get_whoami(&pool.legacy_upgrade_client(), &base_url)
            .await
            .expect("rotated legacy_upgrade_client whoami"),
        V2
    );
    assert!(
        tls_reload_metric_count("ok") > ok_before,
        "successful mTLS reload must increment {metric}",
        metric = super::METAL_WORKER_TLS_RELOADS_METRIC
    );
}

#[tokio::test]
async fn metal_worker_pool_keeps_last_valid_identity_on_transient_error_and_recovers() {
    const V1: &str = "orchestration-v1.codewire.internal";
    const V2: &str = "orchestration-v2.codewire.internal";

    let pki = codewire_tls::test_support::SyntheticPki::new("localhost");
    let (v1_cert, v1_key) = pki.client_identity(V1);
    let (v2_cert, v2_key) = pki.client_identity(V2);

    let mount = tempfile::tempdir().expect("mount tempdir");
    let ca_path = mount.path().join("ca.crt");
    let cert_path = mount.path().join("tls.crt");
    let key_path = mount.path().join("tls.key");
    std::fs::copy(&pki.roots, &ca_path).expect("copy ca");
    std::fs::copy(&v1_cert, &cert_path).expect("copy v1 cert");
    std::fs::copy(&v1_key, &key_path).expect("copy v1 key");

    let base_url = spawn_mtls_identity_server(&pki, &[V1, V2]).await;
    let config = mtls_pool_config(
        base_url.clone(),
        ca_path,
        cert_path.clone(),
        key_path.clone(),
    );
    let registry =
        Arc::new(super::EndpointRegistry::new(config.endpoints.clone(), true).expect("registry"));
    let scheduler = Arc::new(super::MetalScheduler::new(
        Arc::clone(&registry),
        Duration::from_secs(30),
    ));
    let pool = super::MetalWorkerPool::new_with_tls_reload_interval(
        &config,
        registry,
        scheduler,
        super::DiscoveryWatchMode::Manual,
        Duration::from_millis(25),
    )
    .expect("construct mTLS MetalWorkerPool");

    assert_eq!(
        get_whoami(&pool.control_client(), &base_url)
            .await
            .expect("initial v1 whoami"),
        V1
    );

    let err_before = tls_reload_metric_count("error");

    // Simulate a torn / invalid key write mid-rotation.
    std::fs::write(&key_path, b"not-a-valid-pem-key").expect("corrupt key");

    let mut saw_error_metric = false;
    for _ in 0..80 {
        if tls_reload_metric_count("error") > err_before {
            saw_error_metric = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        saw_error_metric,
        "transient TLS parse error must increment error reload metric"
    );

    // Pool must keep serving with the last valid V1 identity.
    assert_eq!(
        get_whoami(&pool.control_client(), &base_url)
            .await
            .expect("fallback v1 whoami must stay healthy"),
        V1
    );

    // Complete rotation with matching V2 cert + key and verify recovery.
    std::fs::copy(&v2_cert, &cert_path).expect("write v2 cert");
    std::fs::copy(&v2_key, &key_path).expect("write v2 key");

    let mut observed_v2 = false;
    for _ in 0..80 {
        if let Ok(id) = get_whoami(&pool.control_client(), &base_url).await
            && id == V2
        {
            observed_v2 = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        observed_v2,
        "MetalWorkerPool must recover and load V2 once valid rotated files appear"
    );
}

#[tokio::test]
async fn metal_worker_pool_reloads_rotated_ca_cert_without_restart() {
    const CLIENT_A: &str = "orchestration-ca-a.codewire.internal";
    const CLIENT_B: &str = "orchestration-ca-b.codewire.internal";

    let pki_a = codewire_tls::test_support::SyntheticPki::new("localhost");
    let pki_b = codewire_tls::test_support::SyntheticPki::new("localhost");
    let (cert_a, key_a) = pki_a.client_identity(CLIENT_A);
    let (cert_b, key_b) = pki_b.client_identity(CLIENT_B);

    let mount = tempfile::tempdir().expect("mount tempdir");
    let ca_path = mount.path().join("ca.crt");
    let cert_path = mount.path().join("tls.crt");
    let key_path = mount.path().join("tls.key");
    std::fs::write(&ca_path, std::fs::read(&pki_a.roots).expect("read ca A")).expect("write ca A");
    std::fs::copy(&cert_a, &cert_path).expect("copy cert A");
    std::fs::copy(&key_a, &key_path).expect("copy key A");

    let url_a = spawn_mtls_identity_server(&pki_a, &[CLIENT_A]).await;
    let url_b = spawn_mtls_identity_server(&pki_b, &[CLIENT_B]).await;

    let config = mtls_pool_config(
        url_a.clone(),
        ca_path.clone(),
        cert_path.clone(),
        key_path.clone(),
    );
    let registry =
        Arc::new(super::EndpointRegistry::new(config.endpoints.clone(), true).expect("registry"));
    let scheduler = Arc::new(super::MetalScheduler::new(
        Arc::clone(&registry),
        Duration::from_secs(30),
    ));
    let pool = super::MetalWorkerPool::new_with_tls_reload_interval(
        &config,
        registry,
        scheduler,
        super::DiscoveryWatchMode::Manual,
        Duration::from_millis(25),
    )
    .expect("construct mTLS MetalWorkerPool");

    assert_eq!(
        get_whoami(&pool.control_client(), &url_a)
            .await
            .expect("server A trusted initially"),
        CLIENT_A
    );
    assert!(
        get_whoami(&pool.control_client(), &url_b).await.is_err(),
        "server B signed by CA B must be rejected before CA rotation"
    );

    // Rotate CA + client identity to PKI B.
    std::fs::write(&ca_path, std::fs::read(&pki_b.roots).expect("read ca B")).expect("rotate ca B");
    std::fs::copy(&cert_b, &cert_path).expect("rotate to cert B");
    std::fs::copy(&key_b, &key_path).expect("rotate to key B");

    let mut trusted_b = false;
    for _ in 0..80 {
        if let Ok(id) = get_whoami(&pool.control_client(), &url_b).await
            && id == CLIENT_B
        {
            trusted_b = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        trusted_b,
        "MetalWorkerPool must trust rotated CA B and authenticate with client B without restart"
    );
}

#[test]
fn try_reload_tls_material_is_noop_when_files_are_unchanged() {
    let pki = codewire_tls::test_support::SyntheticPki::new("localhost");
    let (cert_path, key_path) = pki.client_identity("orchestration-noop.codewire.internal");
    let tls_cfg = crate::runtime::metal::MetalTlsConfig {
        ca_cert_path: Some(pki.roots.clone()),
        client_cert_path: Some(cert_path),
        client_key_path: Some(key_path),
        server_dns_name: None,
    };
    let material = super::LoadedMetalTlsMaterial::load(&tls_cfg).expect("load initial");
    let initial_digest = material.digest();
    let clients = std::sync::RwLock::new(
        super::WorkerClientSet::build(Duration::from_secs(5), false, Some(&material))
            .expect("build initial"),
    );

    assert_eq!(
        super::try_reload_tls_material(
            &tls_cfg,
            Duration::from_secs(5),
            false,
            initial_digest,
            &clients
        ),
        None,
        "unchanged TLS files must not rebuild or swap client pools"
    );
}
