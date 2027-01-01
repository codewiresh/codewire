//! Unit and contract tests proving dynamic Kubernetes `EndpointSlice` fleet
//! discovery, lock-free snapshot swaps, fail-closed namespace/readiness guards,
//! and role-scoped mTLS server verification without orchestration restarts
//! (#9048).

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use codewire_metal_worker::cgroup::InMemoryCgroupManager;
use codewire_metal_worker::manager::{MetalVmManager, WorkerConfig};
use codewire_metal_worker::mtls::{MtlsAuthorizer, spiffe_peer_role_san};
use codewire_metal_worker::netns::InMemoryNetnsManager;
use codewire_metal_worker::server::{ServerState, build_mtls_router, build_router};
use codewire_metal_worker::uid_pool::DEFAULT_UID_BASE;
use codewire_metal_worker::vmm::InProcessVmmBackend;
use codewire_tls::test_support::SyntheticPki;
use codewire_tls::{PeerTlsListener, ServerTlsFiles, TlsPeer};
use k8s_openapi::api::discovery::v1::{Endpoint, EndpointConditions, EndpointPort, EndpointSlice};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;

use super::*;

async fn spawn_plain_worker(node_name: &str, auth_token: &str) -> (tempfile::TempDir, u16) {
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
    let manager = Arc::new(
        MetalVmManager::new(
            cfg,
            Arc::new(InMemoryCgroupManager::default()),
            Arc::new(InMemoryNetnsManager::default()),
            Arc::new(InProcessVmmBackend::new()),
        )
        .expect("init worker"),
    );
    let app = build_router(ServerState {
        manager,
        auth_token: Arc::new(auth_token.to_owned()),
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = listener.local_addr().expect("addr").port();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (dir, port)
}

fn make_claim(org_id: &str, env_id: &str) -> ClaimOpts {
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

fn make_slice(
    name: &str,
    namespace: &str,
    service_name: &str,
    port: u16,
    endpoints: Vec<Endpoint>,
) -> EndpointSlice {
    EndpointSlice {
        address_type: "IPv4".to_owned(),
        endpoints: Some(endpoints),
        metadata: ObjectMeta {
            name: Some(name.to_owned()),
            namespace: Some(namespace.to_owned()),
            labels: Some(BTreeMap::from([(
                "kubernetes.io/service-name".to_owned(),
                service_name.to_owned(),
            )])),
            ..Default::default()
        },
        ports: Some(vec![EndpointPort {
            name: Some("control".to_owned()),
            port: Some(i32::from(port)),
            protocol: Some("TCP".to_owned()),
            app_protocol: None,
        }]),
    }
}

fn make_ep(node_name: &str, ip: &str, ready: bool, terminating: bool) -> Endpoint {
    Endpoint {
        addresses: vec![ip.to_owned()],
        conditions: Some(EndpointConditions {
            ready: Some(ready),
            serving: Some(ready),
            terminating: Some(terminating),
        }),
        node_name: Some(node_name.to_owned()),
        ..Default::default()
    }
}

#[test]
fn config_backward_compatibility_static_and_discovery_env_parsing() {
    // Neither static endpoints nor discovery set -> strictly dormant.
    assert!(
        MetalDriverConfig::from_env_lookup(|_| None)
            .expect("dormant")
            .is_none()
    );

    // Static CW_METAL_WORKER_ENDPOINTS without discovery remains 100% compatible.
    let static_env: HashMap<&str, String> = [
        (
            CW_METAL_WORKER_ENDPOINTS_ENV,
            "node-1=https://cw-metal-worker-1.prod.svc.cluster.local:9443".into(),
        ),
        (CW_METAL_AUTH_TOKEN_ENV, "tok".into()),
        (CW_METAL_V2_ALLOWED_ORGS_ENV, "org-1".into()),
    ]
    .into();
    let static_cfg = MetalDriverConfig::from_env_lookup(|k| static_env.get(k).cloned())
        .expect("parse static")
        .expect("some static");
    assert_eq!(static_cfg.endpoints.len(), 1);
    assert!(static_cfg.discovery.is_none());

    // Discovery without namespace fails closed.
    let missing_ns_env: HashMap<&str, String> = [
        (
            CW_METAL_DISCOVERY_ENDPOINTSLICE_SERVICE_ENV,
            "cw-metal-worker".into(),
        ),
        (CW_METAL_AUTH_TOKEN_ENV, "tok".into()),
    ]
    .into();
    assert!(MetalDriverConfig::from_env_lookup(|k| missing_ns_env.get(k).cloned()).is_err());

    // Discovery without auth token fails closed.
    let missing_tok_env: HashMap<&str, String> = [
        (
            CW_METAL_DISCOVERY_ENDPOINTSLICE_SERVICE_ENV,
            "cw-metal-worker".into(),
        ),
        (
            CW_METAL_DISCOVERY_ENDPOINTSLICE_NAMESPACE_ENV,
            "prod".into(),
        ),
    ]
    .into();
    assert!(MetalDriverConfig::from_env_lookup(|k| missing_tok_env.get(k).cloned()).is_err());

    // Wildcard CW_METAL_TLS_SERVER_NAME fails closed.
    let wildcard_server_env: HashMap<&str, String> = [
        (
            CW_METAL_DISCOVERY_ENDPOINTSLICE_SERVICE_ENV,
            "cw-metal-worker".into(),
        ),
        (
            CW_METAL_DISCOVERY_ENDPOINTSLICE_NAMESPACE_ENV,
            "prod".into(),
        ),
        (CW_METAL_AUTH_TOKEN_ENV, "tok".into()),
        (CW_METAL_TLS_CA_CERT_PATH_ENV, "/etc/tls/ca.crt".into()),
        (
            CW_METAL_TLS_SERVER_NAME_ENV,
            "*.prod.svc.cluster.local".into(),
        ),
    ]
    .into();
    assert!(MetalDriverConfig::from_env_lookup(|k| wildcard_server_env.get(k).cloned()).is_err());

    // CW_METAL_TLS_SERVER_NAME without CA cert fails closed.
    let no_ca_env: HashMap<&str, String> = [
        (
            CW_METAL_DISCOVERY_ENDPOINTSLICE_SERVICE_ENV,
            "cw-metal-worker".into(),
        ),
        (
            CW_METAL_DISCOVERY_ENDPOINTSLICE_NAMESPACE_ENV,
            "prod".into(),
        ),
        (CW_METAL_AUTH_TOKEN_ENV, "tok".into()),
        (
            CW_METAL_TLS_SERVER_NAME_ENV,
            "cw-metal-worker.prod.svc.cluster.local".into(),
        ),
    ]
    .into();
    assert!(MetalDriverConfig::from_env_lookup(|k| no_ca_env.get(k).cloned()).is_err());
}

#[tokio::test]
async fn endpoint_slice_dynamic_discovery_adds_removes_marks_not_ready_and_rotates_ip_without_restart()
 {
    let token = "dynamic-discovery-token";
    let (_dir_a, port_a) = spawn_plain_worker("node-a", token).await;
    let (_dir_b1, port_b1) = spawn_plain_worker("node-b", token).await;
    let (_dir_b2, port_b2) = spawn_plain_worker("node-b", token).await;

    // Construct MetalDriver with ZERO static endpoints and dynamic discovery enabled.
    let driver = MetalDriver::new_with_manual_discovery(MetalDriverConfig {
        endpoints: Vec::new(),
        discovery: Some(MetalEndpointSliceDiscoveryConfig {
            namespace: "prod".to_owned(),
            service_name: "cw-metal-worker".to_owned(),
            port_name: Some("control".to_owned()),
            explicit_port: None,
            scheme: "http".to_owned(),
        }),
        auth_token: token.to_owned(),
        default_golden_snapshot_id: None,
        org_gate: MetalV2OrgGate::parse("org-dyn").expect("gate"),
        request_timeout: Duration::from_secs(5),
        tls: None,
        epoch_authority: None,
        default_igvm_path: None,
        r2_gateway_url: None,
        confidential_render: None,
    })
    .expect("construct dynamic MetalDriver with empty initial endpoints");

    let placement = Placement::new("metal-v2");
    assert!(driver.active_endpoints().is_empty());
    assert!(
        driver
            .claim_with_details(&placement, &make_claim("org-dyn", "env-empty"))
            .await
            .is_err(),
        "creating a VM with zero discovered workers must fail cleanly"
    );

    // 1. Discover node-a via EndpointSlice without restarting MetalDriver.
    let delta = driver
        .reconcile_endpoint_slices(&[make_slice(
            "cw-metal-worker-a",
            "prod",
            "cw-metal-worker",
            port_a,
            vec![make_ep("node-a", "127.0.0.1", true, false)],
        )])
        .expect("reconcile add node-a");
    assert_eq!(delta.added, vec!["node-a"]);
    assert!(driver.has_node("node-a"));

    let created_1 = driver
        .claim_with_details(&placement, &make_claim("org-dyn", "env-dyn-1"))
        .await
        .expect("create on dynamically added node-a");
    assert_eq!(created_1.node_name.as_deref(), Some("node-a"));

    // 2. Discover node-b alongside cross-namespace, cross-service, not-ready, and
    //    terminating slices — only valid ready endpoints in namespace `prod` are admitted.
    let delta = driver
        .reconcile_endpoint_slices(&[
            make_slice(
                "cw-metal-worker-a",
                "prod",
                "cw-metal-worker",
                port_a,
                vec![
                    make_ep("node-a", "127.0.0.1", true, false),
                    make_ep("node-not-ready", "127.0.0.1", false, false),
                    make_ep("node-terminating", "127.0.0.1", true, true),
                ],
            ),
            make_slice(
                "cw-metal-worker-b",
                "prod",
                "cw-metal-worker",
                port_b1,
                vec![make_ep("node-b", "127.0.0.1", true, false)],
            ),
            // Cross-namespace injection attempt must be dropped fail-closed.
            make_slice(
                "cw-metal-worker-evil-ns",
                "attacker-ns",
                "cw-metal-worker",
                port_b1,
                vec![make_ep("node-evil-ns", "127.0.0.1", true, false)],
            ),
            // Cross-service slice must be dropped fail-closed.
            make_slice(
                "other-service",
                "prod",
                "other-service",
                port_b1,
                vec![make_ep("node-evil-svc", "127.0.0.1", true, false)],
            ),
        ])
        .expect("reconcile add node-b + reject invalid slices");
    assert_eq!(delta.added, vec!["node-b"]);
    assert!(delta.removed.is_empty());
    let active_names: Vec<String> = driver
        .active_endpoints()
        .into_iter()
        .map(|ep| ep.node_name)
        .collect();
    assert_eq!(active_names, vec!["node-a", "node-b"]);

    // Because org-dyn already has 1 VM on node-a, HA spread routes the next VM to node-b.
    let created_2 = driver
        .claim_with_details(&placement, &make_claim("org-dyn", "env-dyn-2"))
        .await
        .expect("create on newly discovered node-b");
    assert_eq!(created_2.node_name.as_deref(), Some("node-b"));

    // 3. Mark node-a not-ready -> immediately removed from active fleet without restart.
    let delta = driver
        .reconcile_endpoint_slices(&[
            make_slice(
                "cw-metal-worker-a",
                "prod",
                "cw-metal-worker",
                port_a,
                vec![make_ep("node-a", "127.0.0.1", false, false)],
            ),
            make_slice(
                "cw-metal-worker-b",
                "prod",
                "cw-metal-worker",
                port_b1,
                vec![make_ep("node-b", "127.0.0.1", true, false)],
            ),
        ])
        .expect("reconcile node-a not-ready");
    assert_eq!(delta.removed, vec!["node-a"]);
    assert!(!driver.has_node("node-a"));
    assert!(driver.has_node("node-b"));

    let created_3 = driver
        .claim_with_details(&placement, &make_claim("org-dyn", "env-dyn-3"))
        .await
        .expect("create routes exclusively to remaining ready node-b");
    assert_eq!(created_3.node_name.as_deref(), Some("node-b"));

    // 4. Rotate node-b endpoint (simulating DaemonSet pod restart on new port/IP)
    //    and verify traffic routes seamlessly to the new worker instance.
    let delta = driver
        .reconcile_endpoint_slices(&[make_slice(
            "cw-metal-worker-b",
            "prod",
            "cw-metal-worker",
            port_b2,
            vec![make_ep("node-b", "127.0.0.1", true, false)],
        )])
        .expect("reconcile node-b rotated endpoint");
    assert_eq!(delta.updated, vec!["node-b"]);
    assert_eq!(
        driver.active_endpoints()[0].base_url,
        format!("http://127.0.0.1:{port_b2}")
    );

    let created_4 = driver
        .claim_with_details(&placement, &make_claim("org-dyn", "env-dyn-4"))
        .await
        .expect("create on rotated node-b instance");
    assert_eq!(created_4.node_name.as_deref(), Some("node-b"));

    // Verify env-dyn-4 exists on the new node-b instance (and not old ones).
    let vms_on_b2 = driver
        .list_vms_on_node("node-b")
        .await
        .expect("list VMs on rotated node-b");
    assert!(
        vms_on_b2.iter().any(|vm| vm.environment_id == "env-dyn-4"),
        "rotated node-b instance must own env-dyn-4"
    );

    // 5. Remove all endpoints -> fleet becomes empty cleanly.
    let delta = driver
        .reconcile_endpoint_slices(&[])
        .expect("reconcile empty fleet");
    assert_eq!(delta.removed, vec!["node-b"]);
    assert!(driver.active_endpoints().is_empty());
}

#[tokio::test]
async fn endpoint_slice_dynamic_discovery_over_mtls_with_shared_daemonset_cert_and_role_dns_san() {
    let token = "mtls-discovery-token";
    let shared_dns = "cw-metal-worker.prod.svc.cluster.local";
    let role_spiffe =
        spiffe_peer_role_san("cluster.local", "prod", "cw-metal-worker").expect("spiffe role");
    let orch_san = "codewire-orchestration.prod.svc.cluster.local";

    let pki = SyntheticPki::new(shared_dns);
    let (worker_cert, worker_key) = pki.workload_identity_with_dns_and_uri_sans(
        "daemonset-worker",
        vec![shared_dns.to_owned()],
        vec![role_spiffe.clone()],
    );
    let (orch_cert, orch_key) = pki.client_identity(orch_san);

    let dir = tempfile::tempdir().expect("tempdir");
    let manager = Arc::new(
        MetalVmManager::new(
            WorkerConfig {
                node_name: "metal-mtls-1".to_owned(),
                state_root: dir.path().join("state"),
                kernel_path: PathBuf::from("/opt/codewire/vmlinux"),
                snapshot_root: dir.path().join("snapshots"),
                total_vcpus: 32,
                total_memory_mib: 65_536,
                max_vms: 64,
                uid_base: DEFAULT_UID_BASE,
            },
            Arc::new(InMemoryCgroupManager::default()),
            Arc::new(InMemoryNetnsManager::default()),
            Arc::new(InProcessVmmBackend::new()),
        )
        .expect("manager"),
    );

    let server_files = ServerTlsFiles::new(worker_cert, worker_key)
        .expect("server files")
        .with_client_roots(pki.roots.clone())
        .expect("client roots");
    server_files.validate().await.expect("validate server tls");

    let authorizer = MtlsAuthorizer::from_csv_with_roles(Some(orch_san), None, Some(&role_spiffe))
        .expect("authorizer");
    let router = build_mtls_router(
        ServerState {
            manager,
            auth_token: Arc::new(token.to_owned()),
        },
        authorizer,
    );

    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = tcp.local_addr().expect("addr").port();
    let tls_listener = PeerTlsListener::new(tcp, server_files).expect("tls listener");
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(
            tls_listener,
            router.into_make_service_with_connect_info::<TlsPeer>(),
        )
        .await;
    });

    // Build MetalDriverConfig purely through env vars (no CW_METAL_WORKER_ENDPOINTS).
    let env: HashMap<&str, String> = [
        (
            CW_METAL_DISCOVERY_ENDPOINTSLICE_SERVICE_ENV,
            "cw-metal-worker".into(),
        ),
        (
            CW_METAL_DISCOVERY_ENDPOINTSLICE_NAMESPACE_ENV,
            "prod".into(),
        ),
        (CW_METAL_AUTH_TOKEN_ENV, token.into()),
        (CW_METAL_V2_ALLOWED_ORGS_ENV, "org-mtls".into()),
        (CW_METAL_REQUIRE_TLS_ENV, "true".into()),
        (
            CW_METAL_TLS_CA_CERT_PATH_ENV,
            pki.roots.display().to_string(),
        ),
        (
            CW_METAL_TLS_CLIENT_CERT_PATH_ENV,
            orch_cert.display().to_string(),
        ),
        (
            CW_METAL_TLS_CLIENT_KEY_PATH_ENV,
            orch_key.display().to_string(),
        ),
        (CW_METAL_TLS_SERVER_NAME_ENV, shared_dns.into()),
    ]
    .into();
    let cfg = MetalDriverConfig::from_env_lookup(|k| env.get(k).cloned())
        .expect("parse mTLS discovery config")
        .expect("some config");
    assert!(cfg.endpoints.is_empty());
    assert!(cfg.discovery.is_some());

    let driver =
        MetalDriver::new_with_manual_discovery(cfg).expect("construct mTLS dynamic MetalDriver");
    let slice = make_slice(
        "cw-metal-worker-1",
        "prod",
        "cw-metal-worker",
        port,
        vec![make_ep("metal-mtls-1", "127.0.0.1", true, false)],
    );
    driver
        .reconcile_endpoint_slices(std::slice::from_ref(&slice))
        .expect("reconcile mTLS Pod IP slice");
    assert_eq!(
        driver.active_endpoints()[0].base_url,
        format!("https://127.0.0.1:{port}")
    );

    // End-to-end mTLS capacity query and VM create over Pod IP verifying the
    // shared DaemonSet DNS SAN against the pinned CA.
    let caps = driver
        .node_capacities()
        .await
        .expect("query capacities over role-scoped mTLS");
    assert_eq!(caps.len(), 1);
    assert_eq!(caps[0].node_name, "metal-mtls-1");

    let created = driver
        .claim_with_details(
            &Placement::new("metal-v2"),
            &make_claim("org-mtls", "env-mtls-dyn"),
        )
        .await
        .expect("create VM over role-scoped mTLS Pod IP");
    assert_eq!(created.node_name.as_deref(), Some("metal-mtls-1"));

    // A driver configured with a mismatched expected server DNS SAN fails closed.
    let mut wrong_env = env;
    wrong_env.insert(
        CW_METAL_TLS_SERVER_NAME_ENV,
        "wrong-worker.prod.svc.cluster.local".into(),
    );
    let wrong_cfg = MetalDriverConfig::from_env_lookup(|k| wrong_env.get(k).cloned())
        .expect("parse wrong server name cfg")
        .expect("some cfg");
    let wrong_driver = MetalDriver::new_with_manual_discovery(wrong_cfg).expect("driver");
    wrong_driver
        .reconcile_endpoint_slices(&[slice])
        .expect("reconcile");
    assert!(
        wrong_driver.node_capacities().await.is_err(),
        "mismatched CW_METAL_TLS_SERVER_NAME must fail TLS verification closed"
    );

    server_task.abort();
}

#[tokio::test]
async fn endpoint_slice_kube_watcher_streams_live_list_and_watch_events_without_restart() {
    use axum::Router;
    use axum::body::Body;
    use axum::extract::Query;
    use axum::http::{Method, StatusCode, Uri};
    use axum::response::IntoResponse;
    use tokio::sync::mpsc;

    let token = "live-watch-token";
    let (_dir_1, port_1) = spawn_plain_worker("node-watch-1", token).await;
    let (_dir_2, port_2) = spawn_plain_worker("node-watch-2", token).await;

    let initial_slice = make_slice(
        "cw-metal-worker-1",
        "prod",
        "cw-metal-worker",
        port_1,
        vec![make_ep("node-watch-1", "127.0.0.1", true, false)],
    );

    let (watch_tx, watch_rx) = mpsc::channel::<String>(16);
    let watch_rx = Arc::new(tokio::sync::Mutex::new(Some(watch_rx)));
    let initial_list = serde_json::json!({
        "apiVersion": "discovery.k8s.io/v1",
        "kind": "EndpointSliceList",
        "metadata": { "resourceVersion": "10" },
        "items": [initial_slice],
    });
    let initial_list = Arc::new(initial_list);

    let fake_k8s = Router::new().fallback({
        let initial_list = Arc::clone(&initial_list);
        let watch_rx = Arc::clone(&watch_rx);
        move |method: Method, uri: Uri, Query(params): Query<HashMap<String, String>>| {
            let initial_list = Arc::clone(&initial_list);
            let watch_rx = Arc::clone(&watch_rx);
            async move {
                if method != Method::GET
                    || uri.path() != "/apis/discovery.k8s.io/v1/namespaces/prod/endpointslices"
                {
                    return StatusCode::NOT_FOUND.into_response();
                }
                if params.get("watch").map(String::as_str) == Some("true") {
                    use futures_util::StreamExt as _;
                    let rx = watch_rx.lock().await.take();
                    let body = match rx {
                        Some(rx) => Body::from_stream(
                            tokio_stream::wrappers::ReceiverStream::new(rx)
                                .map(|line| Ok::<_, std::io::Error>(bytes::Bytes::from(line))),
                        ),
                        None => Body::empty(),
                    };
                    return axum::http::Response::builder()
                        .status(StatusCode::OK)
                        .header(axum::http::header::CONTENT_TYPE, "application/json")
                        .body(body)
                        .expect("watch response")
                        .into_response();
                }
                axum::Json((*initial_list).clone()).into_response()
            }
        }
    });

    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fake k8s");
    let k8s_addr = tcp.local_addr().expect("k8s addr");
    let k8s_task = tokio::spawn(async move {
        let _ = axum::serve(tcp, fake_k8s).await;
    });

    let kube_cfg = kube::Config::new(format!("http://{k8s_addr}").parse().expect("valid k8s uri"));
    let kube_client = kube::Client::try_from(kube_cfg).expect("kube client");

    let driver = MetalDriver::new_with_kube(
        MetalDriverConfig {
            endpoints: Vec::new(),
            discovery: Some(MetalEndpointSliceDiscoveryConfig {
                namespace: "prod".to_owned(),
                service_name: "cw-metal-worker".to_owned(),
                port_name: Some("control".to_owned()),
                explicit_port: None,
                scheme: "http".to_owned(),
            }),
            auth_token: token.to_owned(),
            default_golden_snapshot_id: None,
            org_gate: MetalV2OrgGate::parse("org-watch").expect("gate"),
            request_timeout: Duration::from_secs(5),
            tls: None,
            epoch_authority: None,
            default_igvm_path: None,
            r2_gateway_url: None,
            confidential_render: None,
        },
        Some(kube_client),
    )
    .expect("construct MetalDriver with live kube watcher");

    // 1. Wait for initial List to populate node-watch-1 automatically.
    let mut saw_node_1 = false;
    for _ in 0..80 {
        if driver.has_node("node-watch-1") {
            saw_node_1 = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(saw_node_1, "live K8s List must populate node-watch-1");

    // 2. Push WatchEvent ADDED for node-watch-2 + a cross-namespace slice that must be ignored.
    let slice_2 = make_slice(
        "cw-metal-worker-2",
        "prod",
        "cw-metal-worker",
        port_2,
        vec![make_ep("node-watch-2", "127.0.0.1", true, false)],
    );
    let evil_slice = make_slice(
        "cw-metal-worker-evil",
        "other-ns",
        "cw-metal-worker",
        port_2,
        vec![make_ep("node-evil", "127.0.0.1", true, false)],
    );
    watch_tx
        .send(format!(
            "{}\n{}\n",
            serde_json::json!({ "type": "ADDED", "object": slice_2 }),
            serde_json::json!({ "type": "ADDED", "object": evil_slice }),
        ))
        .await
        .expect("send added watch events");

    let mut saw_node_2 = false;
    for _ in 0..80 {
        if driver.has_node("node-watch-2") {
            saw_node_2 = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        saw_node_2,
        "live K8s Watch ADDED must populate node-watch-2"
    );
    assert!(
        !driver.has_node("node-evil"),
        "cross-namespace slice on watch stream must be rejected fail-closed"
    );

    // 3. Push WatchEvent MODIFIED marking node-watch-1 not-ready -> removed immediately.
    let slice_1_not_ready = make_slice(
        "cw-metal-worker-1",
        "prod",
        "cw-metal-worker",
        port_1,
        vec![make_ep("node-watch-1", "127.0.0.1", false, false)],
    );
    watch_tx
        .send(format!(
            "{}\n",
            serde_json::json!({ "type": "MODIFIED", "object": slice_1_not_ready }),
        ))
        .await
        .expect("send modified event");

    let mut removed_node_1 = false;
    for _ in 0..80 {
        if !driver.has_node("node-watch-1") {
            removed_node_1 = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        removed_node_1,
        "live K8s Watch MODIFIED (ready=false) must remove node-watch-1"
    );
    assert!(driver.has_node("node-watch-2"));

    // Prove a real VM creates cleanly on the dynamically watched node-watch-2.
    let created = driver
        .claim_with_details(
            &Placement::new("metal-v2"),
            &make_claim("org-watch", "env-live-watch"),
        )
        .await
        .expect("create VM on live-watched node-watch-2");
    assert_eq!(created.node_name.as_deref(), Some("node-watch-2"));

    k8s_task.abort();
}
