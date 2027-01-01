use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::Router;
use axum::extract::Request;
use axum::middleware::{self, Next};
use codewire_metal_worker::cgroup::InMemoryCgroupManager;
use codewire_metal_worker::manager::{MetalVmManager, WorkerConfig};
use codewire_metal_worker::mtls::MtlsAuthorizer;
use codewire_metal_worker::netns::InMemoryNetnsManager;
use codewire_metal_worker::server::{ServerState, build_mtls_router, build_router};
use codewire_metal_worker::vmm::InProcessVmmBackend;
use codewire_tls::test_support::SyntheticPki;
use codewire_tls::{PeerTlsListener, TlsPeer};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::{TcpListener, TcpStream, UnixListener};

use crate::runtime::metal::{MetalDriver, MetalDriverConfig, MetalTlsConfig, MetalWorkerEndpoint};
use crate::runtime::{Placement, RuntimeAccess as _, RuntimeClaims as _};
use crate::sandbox::ClaimOpts;
use crate::sandbox::template::{MetalV2OrgGate, RUNTIME_PROFILE_METAL_V2};

struct CountingTcpListener {
    inner: TcpListener,
    accepts: Arc<AtomicUsize>,
}

impl axum::serve::Listener for CountingTcpListener {
    type Io = TcpStream;
    type Addr = std::net::SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            match self.inner.accept().await {
                Ok(conn) => {
                    self.accepts.fetch_add(1, Ordering::SeqCst);
                    return conn;
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(5)).await,
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.inner.local_addr()
    }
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

fn build_test_manager(dir: &tempfile::TempDir, node_name: &str) -> Arc<MetalVmManager> {
    let cfg = WorkerConfig {
        node_name: node_name.to_owned(),
        state_root: dir.path().to_path_buf(),
        kernel_path: dir.path().join("vmlinux"),
        snapshot_root: dir.path().join("snapshots"),
        total_vcpus: 16,
        total_memory_mib: 32_768,
        max_vms: 32,
        uid_base: 220_000,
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

fn with_vm_get_counter(router: Router, vm_gets: Arc<AtomicUsize>) -> Router {
    router.layer(middleware::from_fn(move |req: Request, next: Next| {
        let vm_gets = Arc::clone(&vm_gets);
        async move {
            if req.method() == axum::http::Method::GET && req.uri().path().starts_with("/v1/vms/") {
                vm_gets.fetch_add(1, Ordering::SeqCst);
            }
            next.run(req).await
        }
    }))
}

fn spawn_mock_vsock(
    vsock_path: std::path::PathBuf,
    expected_conns: usize,
) -> tokio::task::JoinHandle<()> {
    let listener = UnixListener::bind(&vsock_path).expect("bind mock vsock.sock");
    tokio::spawn(async move {
        for _ in 0..expected_conns {
            let (stream, _) = listener.accept().await.expect("accept vsock");
            tokio::spawn(async move {
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                reader.read_line(&mut line).await.expect("read CONNECT");
                let mut stream = reader.into_inner();
                match line.trim() {
                    "CONNECT 7781" => {
                        stream.write_all(b"OK 40001\n").await.expect("write OK");
                        let mut buf = [0_u8; 64];
                        let n = stream.read(&mut buf).await.expect("read daemon payload");
                        stream
                            .write_all(
                                format!("daemon:{}", String::from_utf8_lossy(&buf[..n])).as_bytes(),
                            )
                            .await
                            .expect("write daemon reply");
                    }
                    "CONNECT 7782" => {
                        stream
                            .write_all(b"OK 40002\nSSH-2.0-Codewire\r\n")
                            .await
                            .expect("write OK+banner");
                        let mut buf = [0_u8; 64];
                        let n = stream.read(&mut buf).await.expect("read ssh payload");
                        stream.write_all(&buf[..n]).await.expect("echo ssh");
                    }
                    other => panic!("unexpected vsock CONNECT line: {other:?}"),
                }
            });
        }
    })
}

#[tokio::test]
async fn pooled_h2_tunnels_multiplex_over_single_tcp_connection_without_pre_tunnel_get() {
    let dir = tempfile::tempdir().expect("tempdir");
    let manager = build_test_manager(&dir, "metal-h2-pool-0");
    let vm_gets = Arc::new(AtomicUsize::new(0));
    let tcp_accepts = Arc::new(AtomicUsize::new(0));

    let state = ServerState {
        manager,
        auth_token: Arc::new("pool-tok".into()),
    };
    let router = with_vm_get_counter(build_router(state), Arc::clone(&vm_gets));

    let tcp = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = tcp.local_addr().expect("local_addr");
    let listener = CountingTcpListener {
        inner: tcp,
        accepts: Arc::clone(&tcp_accepts),
    };
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let driver = MetalDriver::new(MetalDriverConfig {
        endpoints: vec![MetalWorkerEndpoint {
            node_name: "metal-h2-pool-0".into(),
            base_url: format!("http://{addr}"),
        }],
        discovery: None,
        auth_token: "pool-tok".into(),
        default_golden_snapshot_id: None,
        org_gate: MetalV2OrgGate::parse("org-pool").expect("gate"),
        request_timeout: Duration::from_secs(5),
        tls: None,
        epoch_authority: None,
        default_igvm_path: None,
        r2_gateway_url: None,
        confidential_render: None,
    })
    .expect("MetalDriver");

    let placement = Placement::new(RUNTIME_PROFILE_METAL_V2);
    let created = driver
        .claim_with_details(&placement, &sample_claim("org-pool", "env-pool"))
        .await
        .expect("claim VM");
    let vm_id = created.claim.name;
    let vsock_path = dir.path().join("vms").join(&vm_id).join("vsock.sock");
    let vsock_server = spawn_mock_vsock(vsock_path, 9);

    let accepts_before_tunnels = tcp_accepts.load(Ordering::SeqCst);
    assert_eq!(
        vm_gets.load(Ordering::SeqCst),
        0,
        "fresh single-worker create must not issue pre-POST GET /v1/vms/{{vm_id}}"
    );

    // 1. Open three concurrent interactive `exec` tunnels: all three must
    //    multiplex over the single dedicated low-latency interactive H2
    //    connection without opening additional TCP connections.
    let mut e0 = driver
        .exec_daemon_stream(&placement, "env-pool")
        .await
        .expect("open initial interactive H2 exec tunnel");
    let accepts_after_interactive = tcp_accepts.load(Ordering::SeqCst);
    assert!(
        accepts_after_interactive - accepts_before_tunnels <= 1,
        "first interactive tunnel must reuse the pre-warmed interactive H2 connection or open at most 1"
    );
    let mut e1 = driver
        .exec_daemon_stream(&placement, "env-pool")
        .await
        .expect("open second concurrent interactive H2 exec tunnel");
    let mut e2 = driver
        .exec_daemon_stream(&placement, "env-pool")
        .await
        .expect("open third concurrent interactive H2 exec tunnel");
    assert_eq!(
        tcp_accepts.load(Ordering::SeqCst),
        accepts_after_interactive,
        "3 simultaneous interactive exec tunnels must multiplex on 1 dedicated interactive H2 TCP connection"
    );

    e0.write_all(b"e0").await.expect("write e0");
    e1.write_all(b"e1").await.expect("write e1");
    e2.write_all(b"e2").await.expect("write e2");
    for (stream, expected) in [
        (&mut e0, b"daemon:e0".as_slice()),
        (&mut e1, b"daemon:e1".as_slice()),
        (&mut e2, b"daemon:e2".as_slice()),
    ] {
        let mut reply = [0_u8; 32];
        let n = stream.read(&mut reply).await.expect("read exec reply");
        assert_eq!(&reply[..n], expected);
    }
    drop(e0);
    drop(e1);
    drop(e2);

    // 2. Open bulk tunnels (`daemon` + `ssh`): they shard across the bounded
    //    `BULK_H2_LANE_COUNT` bulk H2 connections (isolated from the
    //    interactive lane) and reuse those pooled bulk lanes once all lanes
    //    are warm.
    let mut d0 = driver
        .daemon_stream(&placement, "env-pool")
        .await
        .expect("open bulk daemon tunnel 0");
    let mut d1 = driver
        .daemon_stream(&placement, "env-pool")
        .await
        .expect("open bulk daemon tunnel 1");
    let mut s1 = driver
        .ssh_stream(&placement, "env-pool")
        .await
        .expect("open bulk ssh tunnel 2");
    let mut d2 = driver
        .daemon_stream(&placement, "env-pool")
        .await
        .expect("open bulk daemon tunnel 3");
    let accepts_after_bulk_lanes = tcp_accepts.load(Ordering::SeqCst);
    assert_eq!(
        accepts_after_bulk_lanes - accepts_after_interactive,
        crate::runtime::metal::worker_pool::BULK_H2_LANE_COUNT,
        "bulk tunnels must shard across BULK_H2_LANE_COUNT dedicated bulk H2 connections"
    );

    let mut banner = [0_u8; 18];
    s1.read_exact(&mut banner).await.expect("ssh banner");
    assert_eq!(&banner, b"SSH-2.0-Codewire\r\n");

    d0.write_all(b"warm").await.expect("write d0");
    d1.write_all(b"first").await.expect("write d1");
    s1.write_all(b"ssh-1").await.expect("write s1");
    d2.write_all(b"third").await.expect("write d2");

    let mut d0_reply = [0_u8; 32];
    let n = d0.read(&mut d0_reply).await.expect("read d0");
    assert_eq!(&d0_reply[..n], b"daemon:warm");

    let mut d1_reply = [0_u8; 32];
    let n = d1.read(&mut d1_reply).await.expect("read d1");
    assert_eq!(&d1_reply[..n], b"daemon:first");

    let mut s1_reply = [0_u8; 5];
    s1.read_exact(&mut s1_reply).await.expect("read s1");
    assert_eq!(&s1_reply, b"ssh-1");

    let mut d2_reply = [0_u8; 32];
    let n = d2.read(&mut d2_reply).await.expect("read d2");
    assert_eq!(&d2_reply[..n], b"daemon:third");
    drop(d0);
    drop(d1);
    drop(s1);
    drop(d2);

    // 3. Subsequent bulk and interactive tunnels reuse the existing pooled H2
    //    connections with zero new TCP accepts.
    {
        let mut d3 = driver
            .daemon_stream(&placement, "env-pool")
            .await
            .expect("open reused bulk H2 tunnel");
        d3.write_all(b"reused-bulk").await.expect("write payload");
        let mut reply = [0_u8; 32];
        let n = d3.read(&mut reply).await.expect("read reply");
        assert_eq!(&reply[..n], b"daemon:reused-bulk");
    }
    {
        let mut e3 = driver
            .exec_daemon_stream(&placement, "env-pool")
            .await
            .expect("open reused interactive H2 tunnel");
        e3.write_all(b"reused-exec").await.expect("write payload");
        let mut reply = [0_u8; 32];
        let n = e3.read(&mut reply).await.expect("read reply");
        assert_eq!(&reply[..n], b"daemon:reused-exec");
    }

    vsock_server.await.expect("vsock server");

    assert_eq!(
        tcp_accepts.load(Ordering::SeqCst),
        accepts_after_bulk_lanes,
        "subsequent bulk and interactive tunnels must reuse pooled H2 lanes without new TCP accepts"
    );
    assert_eq!(
        vm_gets.load(Ordering::SeqCst),
        0,
        "cached placement_index must skip pre-tunnel GET /v1/vms/{{vm_id}}"
    );

    server.abort();
}

#[tokio::test]
async fn pooled_h2_tunnels_preserve_mtls_and_san_verification() {
    let dir = tempfile::tempdir().expect("tempdir");
    let manager = build_test_manager(&dir, "metal-h2-mtls");
    let pki = SyntheticPki::new("localhost");
    let (control_cert, control_key) = pki.client_identity("codewire-orchestration");
    let (peer_cert, peer_key) = pki.client_identity("cw-metal-worker-peer");

    let server_files = pki
        .files
        .clone()
        .with_client_roots(pki.roots.clone())
        .expect("attach client roots");
    server_files.validate().await.expect("validate server TLS");

    let authorizer =
        MtlsAuthorizer::from_csv(Some("codewire-orchestration"), Some("cw-metal-worker-peer"))
            .expect("authorizer");

    let tcp = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = tcp.local_addr().expect("local_addr").port();
    let tls_listener = PeerTlsListener::new(tcp, server_files).expect("PeerTlsListener");
    let state = ServerState {
        manager,
        auth_token: Arc::new("mtls-h2-tok".into()),
    };
    let server = tokio::spawn(async move {
        let _ = axum::serve(
            tls_listener,
            build_mtls_router(state, authorizer).into_make_service_with_connect_info::<TlsPeer>(),
        )
        .await;
    });

    let base_url = format!("https://localhost:{port}");
    let placement = Placement::new(RUNTIME_PROFILE_METAL_V2);

    // 1. Authorized control-plane SAN opens pooled H2 tunnels over mTLS.
    let ok_driver = MetalDriver::new(MetalDriverConfig {
        endpoints: vec![MetalWorkerEndpoint {
            node_name: "metal-h2-mtls".into(),
            base_url: base_url.clone(),
        }],
        discovery: None,
        auth_token: "mtls-h2-tok".into(),
        default_golden_snapshot_id: None,
        org_gate: MetalV2OrgGate::parse("org-mtls-h2").expect("gate"),
        request_timeout: Duration::from_secs(5),
        tls: Some(MetalTlsConfig {
            ca_cert_path: Some(pki.roots.clone()),
            client_cert_path: Some(control_cert),
            client_key_path: Some(control_key),
            server_dns_name: None,
        }),
        epoch_authority: None,
        default_igvm_path: None,
        r2_gateway_url: None,
        confidential_render: None,
    })
    .expect("authorized mTLS driver");

    let created = ok_driver
        .claim_with_details(&placement, &sample_claim("org-mtls-h2", "env-mtls-h2"))
        .await
        .expect("claim over mTLS");
    let vm_id = created.claim.name;
    let vsock_path = dir.path().join("vms").join(&vm_id).join("vsock.sock");
    let vsock_server = spawn_mock_vsock(vsock_path, 2);

    for payload in [b"mtls-1".as_slice(), b"mtls-2".as_slice()] {
        let mut stream = ok_driver
            .daemon_stream(&placement, "env-mtls-h2")
            .await
            .expect("open mTLS H2 tunnel");
        stream.write_all(payload).await.expect("write");
        let mut reply = [0_u8; 32];
        let n = stream.read(&mut reply).await.expect("read");
        assert_eq!(
            &reply[..n],
            format!("daemon:{}", String::from_utf8_lossy(payload)).as_bytes()
        );
    }
    vsock_server.await.expect("vsock server");

    // 2. Peer-worker SAN is refused fail-closed on POST /v1/vms/{vm_id}/tunnel/daemon.
    let peer_driver = MetalDriver::new(MetalDriverConfig {
        endpoints: vec![MetalWorkerEndpoint {
            node_name: "metal-h2-mtls".into(),
            base_url,
        }],
        discovery: None,
        auth_token: "mtls-h2-tok".into(),
        default_golden_snapshot_id: None,
        org_gate: MetalV2OrgGate::parse("org-mtls-h2").expect("gate"),
        request_timeout: Duration::from_secs(5),
        tls: Some(MetalTlsConfig {
            ca_cert_path: Some(pki.roots.clone()),
            client_cert_path: Some(peer_cert),
            client_key_path: Some(peer_key),
            server_dns_name: None,
        }),
        epoch_authority: None,
        default_igvm_path: None,
        r2_gateway_url: None,
        confidential_render: None,
    })
    .expect("peer mTLS driver");

    // Pre-populate placement_index so peer_driver hits the tunnel endpoint directly.
    peer_driver.record_vm_endpoint(&vm_id, "metal-h2-mtls");
    let err = peer_driver
        .open_vm_tunnel(&vm_id, "daemon")
        .await
        .err()
        .expect("peer SAN must be forbidden on H2 tunnel route");
    assert!(
        err.to_string().contains("403"),
        "expected 403 Forbidden for peer SAN, got: {err}"
    );

    server.abort();
}

#[tokio::test]
async fn pooled_h2_tunnel_reconnects_cleanly_after_worker_restart() {
    let dir = tempfile::tempdir().expect("tempdir");
    let manager = build_test_manager(&dir, "metal-h2-restart");
    let state = ServerState {
        manager: Arc::clone(&manager),
        auth_token: Arc::new("restart-tok".into()),
    };

    let tcp1 = TcpListener::bind("127.0.0.1:0").await.expect("bind 1");
    let addr = tcp1.local_addr().expect("local_addr");
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let state1 = state.clone();
    let server1 = tokio::spawn(async move {
        let _ = axum::serve(tcp1, build_router(state1))
            .with_graceful_shutdown(async move {
                let _ = (&mut shutdown_rx).await;
            })
            .await;
    });

    let driver = MetalDriver::new(MetalDriverConfig {
        endpoints: vec![MetalWorkerEndpoint {
            node_name: "metal-h2-restart".into(),
            base_url: format!("http://{addr}"),
        }],
        discovery: None,
        auth_token: "restart-tok".into(),
        default_golden_snapshot_id: None,
        org_gate: MetalV2OrgGate::parse("org-restart").expect("gate"),
        request_timeout: Duration::from_secs(5),
        tls: None,
        epoch_authority: None,
        default_igvm_path: None,
        r2_gateway_url: None,
        confidential_render: None,
    })
    .expect("MetalDriver");

    let placement = Placement::new(RUNTIME_PROFILE_METAL_V2);
    let created = driver
        .claim_with_details(&placement, &sample_claim("org-restart", "env-restart"))
        .await
        .expect("claim VM");
    let vm_id = created.claim.name;
    let vsock_path = dir.path().join("vms").join(&vm_id).join("vsock.sock");
    let vsock_server = spawn_mock_vsock(vsock_path, 2);

    // 1. Open and use tunnel on generation 1 server.
    {
        let mut s = driver
            .daemon_stream(&placement, "env-restart")
            .await
            .expect("initial tunnel");
        s.write_all(b"before").await.expect("write before");
        let mut reply = [0_u8; 32];
        let n = s.read(&mut reply).await.expect("read before");
        assert_eq!(&reply[..n], b"daemon:before");
    }

    // 2. Gracefully stop server 1 (closing the pooled H2 connection) and
    //    rebind a fresh server 2 on the exact same address.
    manager.signal_shutdown();
    let _ = shutdown_tx.send(());
    let _ = server1.await;

    let tcp2 = TcpListener::bind(addr).await.expect("rebind same addr");
    let server2 = tokio::spawn(async move {
        let _ = axum::serve(tcp2, build_router(state)).await;
    });

    // 3. Next tunnel call must reconnect cleanly without surfacing stale-pool error.
    {
        let mut s = driver
            .daemon_stream(&placement, "env-restart")
            .await
            .expect("reconnected tunnel");
        s.write_all(b"after").await.expect("write after");
        let mut reply = [0_u8; 32];
        let n = s.read(&mut reply).await.expect("read after");
        assert_eq!(&reply[..n], b"daemon:after");
    }

    vsock_server.await.expect("vsock server");
    server2.abort();
}

#[tokio::test]
async fn multi_worker_fresh_create_skips_pre_post_find_vm_scans() {
    let mut dirs = Vec::new();
    let mut endpoints = Vec::new();
    let mut get_counters = Vec::new();
    let mut servers = Vec::new();

    for i in 0..3 {
        let dir = tempfile::tempdir().expect("tempdir");
        let node_name = format!("metal-fleet-{i}");
        let manager = build_test_manager(&dir, &node_name);
        let vm_gets = Arc::new(AtomicUsize::new(0));
        let state = ServerState {
            manager,
            auth_token: Arc::new("fleet-tok".into()),
        };
        let router = with_vm_get_counter(build_router(state), Arc::clone(&vm_gets));
        let tcp = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = tcp.local_addr().expect("local_addr");
        servers.push(tokio::spawn(async move {
            let _ = axum::serve(tcp, router).await;
        }));
        endpoints.push(MetalWorkerEndpoint {
            node_name,
            base_url: format!("http://{addr}"),
        });
        get_counters.push(vm_gets);
        dirs.push(dir);
    }

    let driver = MetalDriver::new(MetalDriverConfig {
        endpoints,
        discovery: None,
        auth_token: "fleet-tok".into(),
        default_golden_snapshot_id: None,
        org_gate: MetalV2OrgGate::parse("org-fleet").expect("gate"),
        request_timeout: Duration::from_secs(5),
        tls: None,
        epoch_authority: None,
        default_igvm_path: None,
        r2_gateway_url: None,
        confidential_render: None,
    })
    .expect("MetalDriver");

    let placement = Placement::new(RUNTIME_PROFILE_METAL_V2);

    // 1. Fresh create across a 3-worker fleet must perform ZERO pre-POST
    //    `GET /v1/vms/{vm_id}` scans on any worker.
    let created = driver
        .claim_with_details(&placement, &sample_claim("org-fleet", "env-fleet-1"))
        .await
        .expect("fresh create");
    assert!(created.freshly_created);
    let total_gets_after_create: usize =
        get_counters.iter().map(|c| c.load(Ordering::SeqCst)).sum();
    assert_eq!(
        total_gets_after_create, 0,
        "fresh create on 3-worker fleet must not issue pre-POST find_vm() scans"
    );

    // 2. Retry on the same driver hits ONLY the 1 cached worker (never
    //    scanning the other 2 workers) and returns freshly_created = false.
    let retried = driver
        .claim_with_details(&placement, &sample_claim("org-fleet", "env-fleet-1"))
        .await
        .expect("idempotent retry");
    assert!(!retried.freshly_created);
    assert_eq!(retried.claim.name, created.claim.name);
    let total_gets_after_retry: usize = get_counters.iter().map(|c| c.load(Ordering::SeqCst)).sum();
    assert_eq!(
        total_gets_after_retry, 1,
        "same-driver retry must probe only the single cached worker"
    );

    for s in servers {
        s.abort();
    }
}

#[test]
fn classify_h2_tunnel_not_found_distinguishes_route_404_from_worker_json_vm_not_found() {
    use super::{H2TunnelOutcome, classify_h2_tunnel_not_found};

    assert!(matches!(
        classify_h2_tunnel_not_found(None, ""),
        H2TunnelOutcome::UnsupportedRoute
    ));
    assert!(matches!(
        classify_h2_tunnel_not_found(Some("text/plain; charset=utf-8"), "404 Not Found"),
        H2TunnelOutcome::UnsupportedRoute
    ));
    assert!(matches!(
        classify_h2_tunnel_not_found(Some("application/json"), ""),
        H2TunnelOutcome::UnsupportedRoute
    ));
    assert!(matches!(
        classify_h2_tunnel_not_found(Some("application/json"), "{}"),
        H2TunnelOutcome::UnsupportedRoute
    ));
    assert!(matches!(
        classify_h2_tunnel_not_found(Some("application/json"), r#"{"error":"   "}"#),
        H2TunnelOutcome::UnsupportedRoute
    ));
    assert!(matches!(
        classify_h2_tunnel_not_found(
            Some("application/json"),
            r#"{"error":"VM vm-123 not found"}"#
        ),
        H2TunnelOutcome::VmNotFound
    ));
    assert!(matches!(
        classify_h2_tunnel_not_found(
            Some("application/json; charset=utf-8"),
            r#"{"error":"VM vm-123 not found"}"#
        ),
        H2TunnelOutcome::VmNotFound
    ));
}

#[tokio::test]
async fn route_404_from_older_worker_falls_back_to_legacy_connect_upgrade() {
    use axum::http::StatusCode;
    use axum::response::IntoResponse as _;

    let dir = tempfile::tempdir().expect("tempdir");
    let manager = build_test_manager(&dir, "metal-legacy-404");
    let legacy_connect_hits = Arc::new(AtomicUsize::new(0));
    let h2_tunnel_hits = Arc::new(AtomicUsize::new(0));

    let state = ServerState {
        manager,
        auth_token: Arc::new("legacy-tok".into()),
    };
    let legacy_hits_layer = Arc::clone(&legacy_connect_hits);
    let h2_hits_layer = Arc::clone(&h2_tunnel_hits);
    // Simulate an older `cw-metal-worker` pod that has not registered
    // `POST /v1/vms/{vm_id}/tunnel/{target}` yet: Axum returns a bare empty 404.
    let router = build_router(state).layer(middleware::from_fn(move |req: Request, next: Next| {
        let legacy_hits = Arc::clone(&legacy_hits_layer);
        let h2_hits = Arc::clone(&h2_hits_layer);
        async move {
            let path = req.uri().path();
            if req.method() == axum::http::Method::POST && path.contains("/tunnel/") {
                h2_hits.fetch_add(1, Ordering::SeqCst);
                return StatusCode::NOT_FOUND.into_response();
            }
            if req.method() == axum::http::Method::GET && path.contains("/connect/") {
                legacy_hits.fetch_add(1, Ordering::SeqCst);
            }
            next.run(req).await
        }
    }));

    let tcp = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = tcp.local_addr().expect("local_addr");
    let server = tokio::spawn(async move {
        let _ = axum::serve(tcp, router).await;
    });

    let driver = MetalDriver::new(MetalDriverConfig {
        endpoints: vec![MetalWorkerEndpoint {
            node_name: "metal-legacy-404".into(),
            base_url: format!("http://{addr}"),
        }],
        discovery: None,
        auth_token: "legacy-tok".into(),
        default_golden_snapshot_id: None,
        org_gate: MetalV2OrgGate::parse("org-legacy-404").expect("gate"),
        request_timeout: Duration::from_secs(5),
        tls: None,
        epoch_authority: None,
        default_igvm_path: None,
        r2_gateway_url: None,
        confidential_render: None,
    })
    .expect("MetalDriver");

    let placement = Placement::new(RUNTIME_PROFILE_METAL_V2);
    let created = driver
        .claim_with_details(
            &placement,
            &sample_claim("org-legacy-404", "env-legacy-404"),
        )
        .await
        .expect("claim VM");
    let vm_id = created.claim.name;
    let vsock_path = dir.path().join("vms").join(&vm_id).join("vsock.sock");
    let vsock_server = spawn_mock_vsock(vsock_path, 1);

    let mut stream = driver
        .daemon_stream(&placement, "env-legacy-404")
        .await
        .expect("route-404 must fall back to legacy /connect/ upgrade");
    stream.write_all(b"fallback").await.expect("write");
    let mut reply = [0_u8; 32];
    let n = stream.read(&mut reply).await.expect("read");
    assert_eq!(&reply[..n], b"daemon:fallback");

    assert_eq!(h2_tunnel_hits.load(Ordering::SeqCst), 1);
    assert_eq!(legacy_connect_hits.load(Ordering::SeqCst), 1);

    vsock_server.await.expect("vsock server");
    server.abort();
}

#[tokio::test]
async fn json_vm_not_found_404_does_not_fall_back_to_legacy_connect() {
    let dir = tempfile::tempdir().expect("tempdir");
    let manager = build_test_manager(&dir, "metal-missing-vm");
    let legacy_connect_hits = Arc::new(AtomicUsize::new(0));
    let h2_tunnel_hits = Arc::new(AtomicUsize::new(0));

    let state = ServerState {
        manager,
        auth_token: Arc::new("missing-tok".into()),
    };
    let legacy_hits_layer = Arc::clone(&legacy_connect_hits);
    let h2_hits_layer = Arc::clone(&h2_tunnel_hits);
    let router = build_router(state).layer(middleware::from_fn(move |req: Request, next: Next| {
        let legacy_hits = Arc::clone(&legacy_hits_layer);
        let h2_hits = Arc::clone(&h2_hits_layer);
        async move {
            let path = req.uri().path();
            if req.method() == axum::http::Method::POST && path.contains("/tunnel/") {
                h2_hits.fetch_add(1, Ordering::SeqCst);
            }
            if req.method() == axum::http::Method::GET && path.contains("/connect/") {
                legacy_hits.fetch_add(1, Ordering::SeqCst);
            }
            next.run(req).await
        }
    }));

    let tcp = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = tcp.local_addr().expect("local_addr");
    let server = tokio::spawn(async move {
        let _ = axum::serve(tcp, router).await;
    });

    let driver = MetalDriver::new(MetalDriverConfig {
        endpoints: vec![MetalWorkerEndpoint {
            node_name: "metal-missing-vm".into(),
            base_url: format!("http://{addr}"),
        }],
        discovery: None,
        auth_token: "missing-tok".into(),
        default_golden_snapshot_id: None,
        org_gate: MetalV2OrgGate::parse("org-missing-vm").expect("gate"),
        request_timeout: Duration::from_secs(5),
        tls: None,
        epoch_authority: None,
        default_igvm_path: None,
        r2_gateway_url: None,
        confidential_render: None,
    })
    .expect("MetalDriver");

    // Pre-populate placement_index for a VM that does not exist on the worker
    // so `open_vm_tunnel` hits `POST /v1/vms/vm-missing/tunnel/daemon` directly.
    driver.record_vm_endpoint("vm-missing", "metal-missing-vm");
    let err = driver
        .open_vm_tunnel("vm-missing", "daemon")
        .await
        .err()
        .expect("missing VM must return not-found error");
    assert!(
        err.to_string().contains("not found"),
        "expected not-found error, got: {err}"
    );
    assert_eq!(h2_tunnel_hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        legacy_connect_hits.load(Ordering::SeqCst),
        0,
        "genuine JSON VM-not-found 404 must not fall back to legacy /connect/"
    );

    server.abort();
}

#[tokio::test]
async fn vsock_h2_tunnel_rides_across_migration_cutover_without_error() {
    use codewire_metal_worker::migration::EpochAuthority;
    use codewire_metal_worker::overlay::InMemoryOverlayDataplane;

    let authority = EpochAuthority::generate();
    let verifier = authority.verifier();
    let overlay = Arc::new(InMemoryOverlayDataplane::new(verifier.clone()));

    let dir_a = tempfile::tempdir().expect("dir a");
    let dir_b = tempfile::tempdir().expect("dir b");
    std::fs::write(dir_a.path().join("vmlinux"), b"k").expect("vmlinux a");
    std::fs::write(dir_b.path().join("vmlinux"), b"k").expect("vmlinux b");

    let mgr_a = Arc::new(
        MetalVmManager::new_with_epoch_verifier(
            WorkerConfig {
                node_name: "cutover-node-a".into(),
                state_root: dir_a.path().to_path_buf(),
                kernel_path: dir_a.path().join("vmlinux"),
                snapshot_root: dir_a.path().join("snapshots"),
                total_vcpus: 16,
                total_memory_mib: 32_768,
                max_vms: 32,
                uid_base: 220_000,
            },
            Arc::new(InMemoryCgroupManager::default()),
            Arc::new(InMemoryNetnsManager::default()),
            Arc::new(InProcessVmmBackend::default()),
            Some(verifier.clone()),
        )
        .expect("mgr a"),
    );
    let mgr_b = Arc::new(
        MetalVmManager::new_with_epoch_verifier(
            WorkerConfig {
                node_name: "cutover-node-b".into(),
                state_root: dir_b.path().to_path_buf(),
                kernel_path: dir_b.path().join("vmlinux"),
                snapshot_root: dir_b.path().join("snapshots"),
                total_vcpus: 16,
                total_memory_mib: 32_768,
                max_vms: 32,
                uid_base: 220_000,
            },
            Arc::new(InMemoryCgroupManager::default()),
            Arc::new(InMemoryNetnsManager::default()),
            Arc::new(InProcessVmmBackend::default()),
            Some(verifier),
        )
        .expect("mgr b"),
    );

    let token = "cutover-tok";
    let listener_a = TcpListener::bind("127.0.0.1:0").await.expect("bind a");
    let addr_a = listener_a.local_addr().expect("addr a");
    tokio::spawn(async move {
        let _ = axum::serve(
            listener_a,
            build_router(ServerState {
                manager: mgr_a,
                auth_token: Arc::new(token.to_owned()),
            }),
        )
        .await;
    });

    let listener_b = TcpListener::bind("127.0.0.1:0").await.expect("bind b");
    let addr_b = listener_b.local_addr().expect("addr b");
    tokio::spawn(async move {
        let _ = axum::serve(
            listener_b,
            build_router(ServerState {
                manager: mgr_b,
                auth_token: Arc::new(token.to_owned()),
            }),
        )
        .await;
    });

    let driver = Arc::new(
        MetalDriver::new_with_overlay(
            MetalDriverConfig {
                endpoints: vec![
                    MetalWorkerEndpoint {
                        node_name: "cutover-node-a".into(),
                        base_url: format!("http://{addr_a}"),
                    },
                    MetalWorkerEndpoint {
                        node_name: "cutover-node-b".into(),
                        base_url: format!("http://{addr_b}"),
                    },
                ],
                discovery: None,
                auth_token: token.to_owned(),
                default_golden_snapshot_id: None,
                org_gate: MetalV2OrgGate::parse("org-cutover").expect("gate"),
                request_timeout: Duration::from_secs(5),
                tls: None,
                epoch_authority: Some(authority.clone()),
                default_igvm_path: None,
                r2_gateway_url: None,
                confidential_render: None,
            },
            authority,
            overlay,
        )
        .expect("driver"),
    );

    // Pin initial claim onto cutover-node-a by temporarily cordoning node-b.
    driver
        .cordon_node("cutover-node-b")
        .await
        .expect("cordon b");
    let placement = Placement::new(RUNTIME_PROFILE_METAL_V2);
    let created = driver
        .claim_with_details(&placement, &sample_claim("org-cutover", "env-cutover-1"))
        .await
        .expect("claim");
    let vm_id = created.claim.name.clone();
    driver
        .uncordon_node("cutover-node-b")
        .await
        .expect("uncordon b");

    // Pre-create a hybrid-vsock echo listener on target node-b so once
    // migration commits, the retried H2 tunnel connects to node-b's vsock.sock.
    let target_vm_dir = dir_b.path().join("vms").join(&vm_id);
    std::fs::create_dir_all(&target_vm_dir).expect("mkdir target vm");
    let vsock_path = target_vm_dir.join("vsock.sock");
    let vsock_listener = UnixListener::bind(&vsock_path).expect("bind target vsock");
    tokio::spawn(async move {
        if let Ok((stream, _)) = vsock_listener.accept().await {
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            if reader.read_line(&mut line).await.is_ok() {
                let mut stream = reader.into_inner();
                let _ = stream.write_all(b"OK 7782\n").await;
                let mut buf = [0u8; 64];
                if let Ok(n) = stream.read(&mut buf).await {
                    let _ = stream.write_all(&buf[..n]).await;
                }
                let _ = stream.shutdown().await;
            }
        }
    });

    // Live-migrate node-a -> node-b, then open an SSH vsock tunnel immediately
    // through `ssh_stream` (exercises migration-aware cutover and target routing).
    let receipt = driver
        .live_migrate_vm(&vm_id, "cutover-node-b")
        .await
        .expect("live migrate");
    assert_eq!(receipt.target_node, "cutover-node-b");

    let mut stream = driver
        .ssh_stream(&placement, "env-cutover-1")
        .await
        .expect("ssh_stream succeeds on target after cutover");
    stream
        .write_all(b"ping-after-cutover")
        .await
        .expect("write");
    stream.shutdown().await.expect("shutdown");
    let mut echoed = Vec::new();
    stream.read_to_end(&mut echoed).await.expect("read");
    assert_eq!(echoed, b"ping-after-cutover");
}

#[tokio::test]
async fn exec_daemon_stream_uses_pooled_h2_exec_tunnel_for_standard_and_refuses_confidential() {
    use codewire_metal_worker::confidential::ConfidentialLaunchSpec;
    use codewire_metal_worker::types::{CreateVmRequest, LaunchMode, VmResources};

    let dir = tempfile::tempdir().expect("tempdir");
    let vmm = Arc::new(InProcessVmmBackend::new());
    vmm.set_sev_snp_capable(true);
    let cfg = WorkerConfig {
        node_name: "metal-d2-exec-0".to_owned(),
        state_root: dir.path().to_path_buf(),
        kernel_path: dir.path().join("vmlinux"),
        snapshot_root: dir.path().join("snapshots"),
        total_vcpus: 16,
        total_memory_mib: 32_768,
        max_vms: 32,
        uid_base: 220_000,
    };
    let manager = Arc::new(
        MetalVmManager::new(
            cfg,
            Arc::new(InMemoryCgroupManager::default()),
            Arc::new(InMemoryNetnsManager::default()),
            vmm,
        )
        .expect("MetalVmManager")
        .with_igvm_path(std::path::PathBuf::from(
            "/opt/codewire/runtime/artifacts/stage0.igvm",
        )),
    );

    // Pre-create a confidential SEV-SNP VM directly on the worker so we verify
    // MetalDriver::exec_daemon_stream refuses it fail-closed (never falling back
    // to /tunnel/daemon).
    let conf = ConfidentialLaunchSpec::from_init_data(
        "version = \"0.1.0\"\nalgorithm = \"sha256\"\n".to_owned(),
        None,
    )
    .expect("valid ConfidentialLaunchSpec");
    manager
        .create_vm(CreateVmRequest {
            vm_id: "sandbox-env-conf-d2".to_owned(),
            environment_id: "env-conf-d2".to_owned(),
            organization_id: "org-d2".to_owned(),
            claim_uid: "claim-conf-d2".to_owned(),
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
        })
        .await
        .expect("create confidential VM");

    let exec_tunnel_hits = Arc::new(AtomicUsize::new(0));
    let daemon_tunnel_hits = Arc::new(AtomicUsize::new(0));
    let vm_gets = Arc::new(AtomicUsize::new(0));
    let exec_hits_mw = Arc::clone(&exec_tunnel_hits);
    let daemon_hits_mw = Arc::clone(&daemon_tunnel_hits);

    let router = with_vm_get_counter(
        build_router(ServerState {
            manager,
            auth_token: Arc::new("d2-tok".into()),
        }),
        Arc::clone(&vm_gets),
    )
    .layer(middleware::from_fn(move |req: Request, next: Next| {
        let exec_hits_mw = Arc::clone(&exec_hits_mw);
        let daemon_hits_mw = Arc::clone(&daemon_hits_mw);
        async move {
            let p = req.uri().path();
            if p.ends_with("/tunnel/exec") {
                exec_hits_mw.fetch_add(1, Ordering::SeqCst);
            } else if p.ends_with("/tunnel/daemon") {
                daemon_hits_mw.fetch_add(1, Ordering::SeqCst);
            }
            next.run(req).await
        }
    }));

    let tcp = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = tcp.local_addr().expect("local_addr");
    let server = tokio::spawn(async move {
        let _ = axum::serve(tcp, router).await;
    });

    let driver = MetalDriver::new(MetalDriverConfig {
        endpoints: vec![MetalWorkerEndpoint {
            node_name: "metal-d2-exec-0".into(),
            base_url: format!("http://{addr}"),
        }],
        discovery: None,
        auth_token: "d2-tok".into(),
        default_golden_snapshot_id: None,
        org_gate: MetalV2OrgGate::parse("org-d2").expect("gate"),
        request_timeout: Duration::from_secs(5),
        tls: None,
        epoch_authority: None,
        default_igvm_path: None,
        r2_gateway_url: None,
        confidential_render: None,
    })
    .expect("MetalDriver");

    let placement = Placement::new(RUNTIME_PROFILE_METAL_V2);
    let created = driver
        .claim_with_details(&placement, &sample_claim("org-d2", "env-std-d2"))
        .await
        .expect("claim standard VM");
    let vsock_path = dir
        .path()
        .join("vms")
        .join(&created.claim.name)
        .join("vsock.sock");
    let vsock_server = spawn_mock_vsock(vsock_path, 1);

    // 1. Standard VM opens pooled H2 POST /v1/vms/{id}/tunnel/exec directly
    //    with 0 pre-tunnel GET /v1/vms calls.
    let mut stream = driver
        .exec_daemon_stream(&placement, "env-std-d2")
        .await
        .expect("standard VM exec_daemon_stream");
    stream.write_all(b"exec-ping").await.expect("write");
    let mut reply = [0_u8; 32];
    let n = stream.read(&mut reply).await.expect("read");
    assert_eq!(&reply[..n], b"daemon:exec-ping");
    drop(stream);
    vsock_server.await.expect("vsock server");

    assert_eq!(exec_tunnel_hits.load(Ordering::SeqCst), 1);
    assert_eq!(daemon_tunnel_hits.load(Ordering::SeqCst), 0);
    assert_eq!(vm_gets.load(Ordering::SeqCst), 0);

    // 2. Confidential SEV-SNP VM MUST be refused fail-closed by
    //    exec_daemon_stream without ever falling back to /tunnel/daemon.
    let err = match driver.exec_daemon_stream(&placement, "env-conf-d2").await {
        Ok(_) => panic!("confidential SEV-SNP VM must be refused by exec_daemon_stream"),
        Err(err) => err,
    };
    assert!(
        err.to_string()
            .to_ascii_lowercase()
            .contains("confidential"),
        "expected confidential refusal error, got: {err}"
    );
    assert_eq!(
        daemon_tunnel_hits.load(Ordering::SeqCst),
        0,
        "confidential exec refusal must NEVER fall back to /tunnel/daemon"
    );

    server.abort();
}

#[test]
fn classify_unsupported_exec_tunnel_target_handles_json_and_refuses_403_or_confidential() {
    use super::is_unsupported_exec_tunnel_target;

    let older_worker_json = r#"{"error":"invalid request: unsupported tunnel target \"exec\"; expected \"daemon\" or \"ssh\""}"#;
    assert!(is_unsupported_exec_tunnel_target(
        reqwest::StatusCode::BAD_REQUEST,
        "exec",
        older_worker_json
    ));
    assert!(is_unsupported_exec_tunnel_target(
        reqwest::StatusCode::BAD_REQUEST,
        "exec",
        r#"invalid request: unsupported tunnel target "exec"; expected "daemon" or "ssh""#
    ));
    // Never fall back on 403 Forbidden, even if body mentions unsupported target.
    assert!(!is_unsupported_exec_tunnel_target(
        reqwest::StatusCode::FORBIDDEN,
        "exec",
        older_worker_json
    ));
    // Never fall back on confidential refusal.
    assert!(!is_unsupported_exec_tunnel_target(
        reqwest::StatusCode::BAD_REQUEST,
        "exec",
        r#"{"error":"invalid request: direct host exec tunnel is disabled for confidential SEV-SNP VMs; use guest-terminated WireGuard tailnet"}"#
    ));
    assert!(!is_unsupported_exec_tunnel_target(
        reqwest::StatusCode::BAD_REQUEST,
        "daemon",
        older_worker_json
    ));
}

#[tokio::test]
async fn exec_daemon_stream_falls_back_on_400_unsupported_exec_and_fails_closed_on_403_or_confidential()
 {
    use axum::response::IntoResponse as _;
    use codewire_metal_worker::confidential::ConfidentialLaunchSpec;
    use codewire_metal_worker::types::{CreateVmRequest, LaunchMode, VmResources};

    let dir = tempfile::tempdir().expect("tempdir");
    let vmm = Arc::new(InProcessVmmBackend::new());
    vmm.set_sev_snp_capable(true);
    let cfg = WorkerConfig {
        node_name: "metal-d2-fallback-0".to_owned(),
        state_root: dir.path().to_path_buf(),
        kernel_path: dir.path().join("vmlinux"),
        snapshot_root: dir.path().join("snapshots"),
        total_vcpus: 16,
        total_memory_mib: 32_768,
        max_vms: 32,
        uid_base: 225_000,
    };
    let manager = Arc::new(
        MetalVmManager::new(
            cfg,
            Arc::new(InMemoryCgroupManager::default()),
            Arc::new(InMemoryNetnsManager::default()),
            vmm,
        )
        .expect("MetalVmManager")
        .with_igvm_path(std::path::PathBuf::from(
            "/opt/codewire/runtime/artifacts/stage0.igvm",
        )),
    );

    // Pre-create a confidential SEV-SNP VM on the simulated older worker.
    let conf = ConfidentialLaunchSpec::from_init_data(
        "version = \"0.1.0\"\nalgorithm = \"sha256\"\n".to_owned(),
        None,
    )
    .expect("valid ConfidentialLaunchSpec");
    manager
        .create_vm(CreateVmRequest {
            vm_id: "sandbox-env-conf-older".to_owned(),
            environment_id: "env-conf-older".to_owned(),
            organization_id: "org-fb".to_owned(),
            claim_uid: "claim-conf-older".to_owned(),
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
        })
        .await
        .expect("create confidential VM");

    // Pre-create a second standard VM whose /tunnel/exec endpoint returns 403.
    let exec_tunnel_hits = Arc::new(AtomicUsize::new(0));
    let daemon_tunnel_hits = Arc::new(AtomicUsize::new(0));
    let return_403_for_exec = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let exec_hits_mw = Arc::clone(&exec_tunnel_hits);
    let daemon_hits_mw = Arc::clone(&daemon_tunnel_hits);
    let return_403_mw = Arc::clone(&return_403_for_exec);

    let router = build_router(ServerState {
        manager,
        auth_token: Arc::new("fb-tok".into()),
    })
    .layer(middleware::from_fn(move |req: Request, next: Next| {
        let exec_hits_mw = Arc::clone(&exec_hits_mw);
        let daemon_hits_mw = Arc::clone(&daemon_hits_mw);
        let return_403_mw = Arc::clone(&return_403_mw);
        async move {
            let p = req.uri().path().to_owned();
            if p.ends_with("/tunnel/exec") {
                exec_hits_mw.fetch_add(1, Ordering::SeqCst);
                if return_403_mw.load(Ordering::SeqCst) {
                    return (
                        axum::http::StatusCode::FORBIDDEN,
                        axum::Json(serde_json::json!({
                            "error": "forbidden: direct host exec tunnel is disabled for confidential SEV-SNP VMs"
                        })),
                    )
                        .into_response();
                }
                // Exact wire response from pre-#8849 cw-metal-worker.
                return (
                    axum::http::StatusCode::BAD_REQUEST,
                    axum::Json(serde_json::json!({
                        "error": "invalid request: unsupported tunnel target \"exec\"; expected \"daemon\" or \"ssh\""
                    })),
                )
                    .into_response();
            }
            if p.ends_with("/tunnel/daemon") {
                daemon_hits_mw.fetch_add(1, Ordering::SeqCst);
            }
            next.run(req).await
        }
    }));

    let tcp = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = tcp.local_addr().expect("local_addr");
    let server = tokio::spawn(async move {
        let _ = axum::serve(tcp, router).await;
    });

    let driver = MetalDriver::new(MetalDriverConfig {
        endpoints: vec![MetalWorkerEndpoint {
            node_name: "metal-d2-fallback-0".into(),
            base_url: format!("http://{addr}"),
        }],
        discovery: None,
        auth_token: "fb-tok".into(),
        default_golden_snapshot_id: None,
        org_gate: MetalV2OrgGate::parse("org-fb").expect("gate"),
        request_timeout: Duration::from_secs(5),
        tls: None,
        epoch_authority: None,
        default_igvm_path: None,
        r2_gateway_url: None,
        confidential_render: None,
    })
    .expect("MetalDriver");

    let placement = Placement::new(RUNTIME_PROFILE_METAL_V2);
    let created = driver
        .claim_with_details(&placement, &sample_claim("org-fb", "env-std-older"))
        .await
        .expect("claim standard VM");
    let vsock_path = dir
        .path()
        .join("vms")
        .join(&created.claim.name)
        .join("vsock.sock");
    let vsock_server = spawn_mock_vsock(vsock_path, 1);

    // 1. Older worker returns 400 JSON unsupported tunnel target "exec":
    //    standard VM cleanly falls back to /tunnel/daemon and streams bytes.
    let mut stream = driver
        .exec_daemon_stream(&placement, "env-std-older")
        .await
        .expect("standard VM should fall back to /tunnel/daemon on 400 unsupported exec");
    stream.write_all(b"fallback-ping").await.expect("write");
    let mut reply = [0_u8; 32];
    let n = stream.read(&mut reply).await.expect("read");
    assert_eq!(&reply[..n], b"daemon:fallback-ping");
    drop(stream);
    vsock_server.await.expect("vsock server");

    assert_eq!(exec_tunnel_hits.load(Ordering::SeqCst), 1);
    assert_eq!(daemon_tunnel_hits.load(Ordering::SeqCst), 1);

    // 2. Confidential SEV-SNP VM on that same older worker (400 unsupported
    //    exec) MUST still fail closed after checking !rec.confidential and
    //    NEVER touch /tunnel/daemon.
    let err = match driver
        .exec_daemon_stream(&placement, "env-conf-older")
        .await
    {
        Ok(_) => panic!("confidential SEV-SNP VM must be refused even on older worker"),
        Err(err) => err,
    };
    assert!(
        err.to_string()
            .to_ascii_lowercase()
            .contains("confidential"),
        "expected confidential refusal error, got: {err}"
    );
    assert_eq!(
        daemon_tunnel_hits.load(Ordering::SeqCst),
        1,
        "confidential VM must NEVER fall back to /tunnel/daemon"
    );

    // 3. 403 Forbidden on /tunnel/exec MUST fail closed immediately and NEVER
    //    fall back to /tunnel/daemon (even for a standard VM).
    return_403_for_exec.store(true, Ordering::SeqCst);
    let err = match driver.exec_daemon_stream(&placement, "env-std-older").await {
        Ok(_) => panic!("403 Forbidden on /tunnel/exec must fail closed"),
        Err(err) => err,
    };
    assert!(
        err.to_string().contains("403"),
        "expected 403 error to propagate, got: {err}"
    );
    assert_eq!(
        daemon_tunnel_hits.load(Ordering::SeqCst),
        1,
        "403 refusal must NEVER fall back to /tunnel/daemon"
    );

    server.abort();
}

#[tokio::test]
async fn direct_h2_tunnel_stream_adapter_handles_partial_reads_half_close_and_large_writes() {
    use bytes::Bytes;
    use futures::StreamExt as _;
    use futures::channel::mpsc;

    let (upload_tx, mut upload_rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(4);
    let download_chunks: Vec<Result<Bytes, reqwest::Error>> = vec![
        Ok(Bytes::new()),
        Ok(Bytes::from_static(b"hello-world")),
        Ok(Bytes::from_static(b"!12345")),
    ];
    let download_stream = Box::pin(futures_util::stream::iter(download_chunks));
    let mut stream = super::H2TunnelStream::new(upload_tx, download_stream);

    // Partial reads slice the incoming Bytes chunk without dropping remainder bytes.
    let mut part = [0_u8; 5];
    stream.read_exact(&mut part).await.expect("read part 1");
    assert_eq!(&part, b"hello");
    stream.read_exact(&mut part).await.expect("read part 2");
    assert_eq!(&part, b"-worl");
    let mut tail = Vec::new();
    stream.read_to_end(&mut tail).await.expect("read tail");
    assert_eq!(&tail, b"d!12345");

    // Large write (> 256 KiB) streams cleanly through the adaptive slab.
    let payload = vec![0xCD_u8; 300 * 1024];
    let reader_task = tokio::spawn(async move {
        let mut received = Vec::new();
        while let Some(item) = upload_rx.next().await {
            let chunk = item.expect("upload chunk ok");
            received.extend_from_slice(&chunk);
        }
        received
    });

    stream.write_all(&payload).await.expect("write 300 KiB");
    stream.flush().await.expect("flush");
    stream.shutdown().await.expect("half-close shutdown");

    let received = reader_task.await.expect("reader task");
    assert_eq!(received.len(), payload.len());
    assert_eq!(received, payload);

    // Writing after shutdown returns BrokenPipe.
    let err = stream
        .write_all(b"after-close")
        .await
        .expect_err("write after shutdown must fail");
    assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);
}

#[test]
fn tunnel_traffic_class_isolates_exec_from_bulk_targets() {
    use crate::runtime::metal::worker_pool::TunnelTrafficClass;

    assert_eq!(
        TunnelTrafficClass::for_target("exec"),
        TunnelTrafficClass::Interactive
    );
    assert_eq!(
        TunnelTrafficClass::for_target("daemon"),
        TunnelTrafficClass::Bulk
    );
    assert_eq!(
        TunnelTrafficClass::for_target("ssh"),
        TunnelTrafficClass::Bulk
    );
}
