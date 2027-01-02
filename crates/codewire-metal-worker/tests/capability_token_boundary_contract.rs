//! End-to-end PR CI boundary contract tests for short-lived Ed25519 data-plane
//! capability tokens and `EdgeGateway` mTLS isolation on `cw-metal-worker`
//! (#9266).
//!
//! Exercises the real HTTP/2 + mTLS Axum router (`build_mtls_router` &
//! `build_router`), `MtlsAuthorizer`, `MetalVmManager`, and live Unix hybrid
//! vsock sockets to prove:
//! - Valid capability tokens verify locally on `cw-metal-worker` with zero
//!   network RTT (`POST /v1/attest` count == 0) and open real full-duplex vsock
//!   tunnels (`exec`, `daemon`, `ssh`).
//! - `EdgeGateway` mTLS callers can only access data-plane tunnel routes using
//!   signed capability tokens and are denied on static `auth_token`, all
//!   control-plane routes, and all peer snapshot routes.
//! - Tampered, expired, clock-skewed, untrusted-key, cross-org, cross-VM,
//!   cross-env, cross-node, wrong-scope, header-smuggled, replayed single-use,
//!   stale-epoch, quarantined, and confidential SEV-SNP requests all fail
//!   closed.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::Router;
use axum::extract::Request;
use axum::middleware::{self, Next};
use codewire_metal_types::capability::{
    CAPABILITY_TOKEN_HEADER, CAPABILITY_TOKEN_PREFIX, CapabilityAudience, CapabilityAuthority,
    CapabilityIssueParams, CapabilityScope, CapabilityVerifier,
};
use codewire_metal_worker::cgroup::InMemoryCgroupManager;
use codewire_metal_worker::confidential::ConfidentialLaunchSpec;
use codewire_metal_worker::manager::{MetalVmManager, WorkerConfig};
use codewire_metal_worker::mtls::MtlsAuthorizer;
use codewire_metal_worker::netns::InMemoryNetnsManager;
use codewire_metal_worker::server::{ServerState, build_mtls_router, build_router};
use codewire_metal_worker::server_capability::parse_capability_verifier_from_config;
use codewire_metal_worker::telemetry::QuarantineVmRequest;
use codewire_metal_worker::types::{CreateVmRequest, LaunchMode, VmResources};
use codewire_metal_worker::vmm::InProcessVmmBackend;
use codewire_tls::test_support::SyntheticPki;
use codewire_tls::{PeerTlsListener, ServerTlsFiles, TlsPeer, role_scoped_mtls_client_config};
use futures::SinkExt as _;
use reqwest::StatusCode;
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::{TcpListener, UnixListener};

const CONTROL_AUTH_TOKEN: &str = "control-plane-static-secret-token";
const NODE_NAME: &str = "metal-node-cap-1";

fn make_manager(
    dir: &tempfile::TempDir,
    capability_verifier: Option<CapabilityVerifier>,
) -> Arc<MetalVmManager> {
    let config = WorkerConfig {
        node_name: NODE_NAME.to_owned(),
        state_root: dir.path().join("state"),
        kernel_path: PathBuf::from("/opt/codewire/vmlinux"),
        snapshot_root: dir.path().join("snapshots"),
        total_vcpus: 16,
        total_memory_mib: 32_768,
        max_vms: 16,
        uid_base: 20_000,
    };
    let vmm = Arc::new(InProcessVmmBackend::new());
    vmm.set_sev_snp_capable(true);
    let manager = MetalVmManager::new(
        config,
        Arc::new(InMemoryCgroupManager::default()),
        Arc::new(InMemoryNetnsManager::default()),
        vmm,
    )
    .expect("create MetalVmManager")
    .with_igvm_path(PathBuf::from("/opt/codewire/runtime/artifacts/stage0.igvm"))
    .with_capability_verifier(capability_verifier);
    Arc::new(manager)
}

async fn create_test_vm(
    manager: &MetalVmManager,
    vm_id: &str,
    env_id: &str,
    org_id: &str,
    migration_epoch: u64,
    confidential: Option<ConfidentialLaunchSpec>,
) {
    manager
        .create_vm(CreateVmRequest {
            vm_id: vm_id.to_owned(),
            environment_id: env_id.to_owned(),
            organization_id: org_id.to_owned(),
            claim_uid: format!("claim-{vm_id}"),
            operation_generation: 1,
            resources: VmResources {
                vcpus: 1,
                memory_mib: 512,
                disk_gib: 10,
            },
            launch_mode: LaunchMode::ColdBoot,
            daemon_token: format!("daemon-{vm_id}"),
            egress_token: format!("egress-{vm_id}"),
            sandbox_api_token: None,
            image_digest: None,
            image_ref: None,
            virtual_ip: None,
            tenant_vni: None,
            migration_epoch: Some(migration_epoch),
            dedicated_cpu: false,
            inline_binding: None,
            confidential,
            nested_kvm: false,
            volumes: Vec::new(),
            vmm_backend: Default::default(),
        })
        .await
        .expect("create test VM");
}

fn spawn_echo_vsock(vsock_path: PathBuf) -> tokio::task::JoinHandle<()> {
    let listener = UnixListener::bind(&vsock_path).expect("bind vsock.sock");
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                if reader.read_line(&mut line).await.is_err() {
                    return;
                }
                let mut stream = reader.into_inner();
                let prefix = match line.trim() {
                    "CONNECT 7781" => {
                        let _ = stream.write_all(b"OK 40001\n").await;
                        "daemon:"
                    }
                    "CONNECT 7782" => {
                        let _ = stream.write_all(b"OK 40002\n").await;
                        "ssh:"
                    }
                    _ => return,
                };
                let mut buf = [0_u8; 128];
                if let Ok(n) = stream.read(&mut buf).await
                    && n > 0
                {
                    let reply = format!("{prefix}{}", String::from_utf8_lossy(&buf[..n]));
                    let _ = stream.write_all(reply.as_bytes()).await;
                    let _ = stream.shutdown().await;
                }
            });
        }
    })
}

fn with_attest_counter(router: Router, attest_hits: Arc<AtomicUsize>) -> Router {
    router.layer(middleware::from_fn(move |req: Request, next: Next| {
        let hits = Arc::clone(&attest_hits);
        async move {
            if req.uri().path() == "/v1/attest" {
                hits.fetch_add(1, Ordering::SeqCst);
            }
            next.run(req).await
        }
    }))
}

#[allow(clippy::too_many_arguments)]
fn mint_token(
    authority: &CapabilityAuthority,
    org_id: &str,
    env_id: &str,
    vm_id: &str,
    node_id: &str,
    scope: CapabilityScope,
    migration_epoch: u64,
    now: i64,
    ttl_secs: i64,
    single_use: bool,
) -> String {
    authority
        .mint(CapabilityIssueParams {
            org_id: org_id.to_owned(),
            environment_id: env_id.to_owned(),
            vm_id: vm_id.to_owned(),
            node_id: node_id.to_owned(),
            scope,
            aud: CapabilityAudience::MetalWorkerDataPlane,
            migration_epoch,
            now_unix_secs: now,
            ttl_secs,
            single_use,
        })
        .expect("mint capability token")
        .into_token()
}

async fn open_h2_tunnel_and_exchange(
    client: &reqwest::Client,
    url: &str,
    bearer: Option<&str>,
    cap_header: Option<&str>,
    payload: &[u8],
) -> (StatusCode, String) {
    let (mut tx, rx) = futures::channel::mpsc::channel::<Result<bytes::Bytes, std::io::Error>>(4);
    let mut builder = client
        .post(url)
        .header(reqwest::header::CONTENT_TYPE, "application/octet-stream");
    if let Some(b) = bearer {
        builder = builder.bearer_auth(b);
    }
    if let Some(cap) = cap_header {
        builder = builder.header(CAPABILITY_TOKEN_HEADER, cap);
    }
    let _ = tx.send(Ok(bytes::Bytes::copy_from_slice(payload))).await;
    drop(tx);
    let resp = builder
        .body(reqwest::Body::wrap_stream(rx))
        .send()
        .await
        .expect("send H2 tunnel request");
    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();
    (status, body)
}

#[tokio::test]
async fn edge_gateway_mtls_capability_tunnel_verifies_locally_with_zero_attest_rtt_and_enforces_role_isolation()
 {
    let dir = tempfile::tempdir().expect("tempdir");
    let authority = CapabilityAuthority::from_seed([0xA1; 32]);
    let manager = make_manager(&dir, Some(authority.verifier()));
    create_test_vm(&manager, "sandbox-env-a", "env-a", "org-alpha", 1, None).await;
    let vsock_path = dir
        .path()
        .join("state")
        .join("vms")
        .join("sandbox-env-a")
        .join("vsock.sock");
    let _vsock_task = spawn_echo_vsock(vsock_path);

    let shared_dns = "cw-metal-worker.prod.svc.cluster.local";
    let pki = SyntheticPki::new(shared_dns);
    let (server_cert, server_key) = pki.workload_identity_with_dns_and_uri_sans(
        "worker-server",
        vec![shared_dns.to_owned()],
        Vec::new(),
    );
    let (control_cert, control_key) =
        pki.client_identity("codewire-orchestration.prod.svc.cluster.local");
    let (peer_cert, peer_key) =
        pki.client_identity("cw-metal-worker-peer-1.prod.svc.cluster.local");
    let (edge_cert, edge_key) = pki.client_identity("codewire-edge-gw.prod.svc.cluster.local");

    let server_files = ServerTlsFiles::new(server_cert, server_key)
        .expect("server files")
        .with_client_roots(pki.roots.clone())
        .expect("client roots");
    server_files.validate().await.expect("validate server TLS");

    let authorizer = MtlsAuthorizer::from_csv_with_all_roles(
        Some("codewire-orchestration.prod.svc.cluster.local"),
        Some("cw-metal-worker-peer-1.prod.svc.cluster.local"),
        None,
        Some("codewire-edge-gw.prod.svc.cluster.local"),
    )
    .expect("mTLS authorizer with EdgeGateway role");

    let attest_hits = Arc::new(AtomicUsize::new(0));
    let state = ServerState {
        manager: Arc::clone(&manager),
        auth_token: Arc::new(CONTROL_AUTH_TOKEN.to_owned()),
    };
    let router = with_attest_counter(
        build_mtls_router(state, authorizer),
        Arc::clone(&attest_hits),
    );

    let tcp = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = tcp.local_addr().expect("addr");
    let tls_listener = PeerTlsListener::new(tcp, server_files).expect("tls listener");
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(
            tls_listener,
            router.into_make_service_with_connect_info::<TlsPeer>(),
        )
        .await;
    });

    let ca_pem = std::fs::read(&pki.roots).expect("read ca");
    let build_mtls_client = |cert: &std::path::Path, key: &std::path::Path| {
        let cert_pem = std::fs::read(cert).expect("read cert");
        let key_pem = std::fs::read(key).expect("read key");
        let tls = role_scoped_mtls_client_config(
            &ca_pem,
            Some((&cert_pem, &key_pem)),
            shared_dns,
            &[b"h2"],
        )
        .expect("tls config");
        reqwest::Client::builder()
            .use_preconfigured_tls(tls)
            .timeout(Duration::from_secs(5))
            .build()
            .expect("reqwest client")
    };

    let edge_client = build_mtls_client(&edge_cert, &edge_key);
    let control_client = build_mtls_client(&control_cert, &control_key);
    let peer_client = build_mtls_client(&peer_cert, &peer_key);
    let base_url = format!("https://127.0.0.1:{}", addr.port());
    let now = time::OffsetDateTime::now_utc().unix_timestamp();

    // 1. EdgeGateway opens /tunnel/exec, /tunnel/daemon (files & shell), and /tunnel/ssh
    //    directly with short-lived Ed25519 capability tokens — ZERO POST /v1/attest RTTs!
    for (scope, target, expected_prefix) in [
        (CapabilityScope::Exec, "exec", "daemon:ping-exec"),
        (CapabilityScope::Files, "daemon", "daemon:ping-files"),
        (CapabilityScope::Shell, "daemon", "daemon:ping-shell"),
        (CapabilityScope::Ssh, "ssh", "ssh:ping-ssh"),
    ] {
        let tok = mint_token(
            &authority,
            "org-alpha",
            "env-a",
            "sandbox-env-a",
            NODE_NAME,
            scope,
            1,
            now,
            60,
            false,
        );
        let url = format!("{base_url}/v1/vms/sandbox-env-a/tunnel/{target}");
        let payload = expected_prefix
            .split_once(':')
            .expect("prefix")
            .1
            .as_bytes();
        let (status, body) =
            open_h2_tunnel_and_exchange(&edge_client, &url, Some(&tok), None, payload).await;
        assert_eq!(status, StatusCode::OK, "edge {scope:?} -> {target}: {body}");
        assert_eq!(body, expected_prefix);
    }
    assert_eq!(
        attest_hits.load(Ordering::SeqCst),
        0,
        "local capability verification must incur zero POST /v1/attest network RTTs"
    );

    // 2. EdgeGateway presenting the static control-plane auth_token is rejected (401).
    let (static_edge_status, _) = open_h2_tunnel_and_exchange(
        &edge_client,
        &format!("{base_url}/v1/vms/sandbox-env-a/tunnel/exec"),
        Some(CONTROL_AUTH_TOKEN),
        None,
        b"nope",
    )
    .await;
    assert_eq!(
        static_edge_status,
        StatusCode::UNAUTHORIZED,
        "EdgeGateway must never be allowed to authenticate with static CW_METAL_AUTH_TOKEN"
    );

    // 3. EdgeGateway is strictly forbidden (403) on ALL control-plane routes.
    for (method, path) in [
        ("GET", "/v1/capacity"),
        ("GET", "/v1/vms"),
        ("DELETE", "/v1/vms/sandbox-env-a"),
        ("POST", "/v1/attest"),
    ] {
        let url = format!("{base_url}{path}");
        let req = match method {
            "GET" => edge_client.get(&url),
            "DELETE" => edge_client.delete(&url),
            "POST" => edge_client.post(&url),
            _ => unreachable!(),
        };
        let status = req
            .bearer_auth(CONTROL_AUTH_TOKEN)
            .send()
            .await
            .expect("send control route as edge")
            .status();
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "EdgeGateway must be forbidden on {method} {path}"
        );
    }

    // 4. PeerWorker is strictly forbidden (403) on tunnel routes even with a valid capability token.
    let valid_exec_tok = mint_token(
        &authority,
        "org-alpha",
        "env-a",
        "sandbox-env-a",
        NODE_NAME,
        CapabilityScope::Exec,
        1,
        now,
        60,
        false,
    );
    let (peer_tunnel_status, _) = open_h2_tunnel_and_exchange(
        &peer_client,
        &format!("{base_url}/v1/vms/sandbox-env-a/tunnel/exec"),
        Some(&valid_exec_tok),
        None,
        b"nope",
    )
    .await;
    assert_eq!(peer_tunnel_status, StatusCode::FORBIDDEN);

    // 5. ControlPlane remains 100% backwards-compatible with static bearer (without cap token)
    //    AND enforces X-Codewire-Capability-Token when presented.
    let (compat_status, compat_body) = open_h2_tunnel_and_exchange(
        &control_client,
        &format!("{base_url}/v1/vms/sandbox-env-a/tunnel/exec"),
        Some(CONTROL_AUTH_TOKEN),
        None,
        b"legacy-ok",
    )
    .await;
    assert_eq!(compat_status, StatusCode::OK);
    assert_eq!(compat_body, "daemon:legacy-ok");

    let (cap_ctrl_status, cap_ctrl_body) = open_h2_tunnel_and_exchange(
        &control_client,
        &format!("{base_url}/v1/vms/sandbox-env-a/tunnel/exec"),
        Some(CONTROL_AUTH_TOKEN),
        Some(&valid_exec_tok),
        b"cap-ok",
    )
    .await;
    assert_eq!(cap_ctrl_status, StatusCode::OK);
    assert_eq!(cap_ctrl_body, "daemon:cap-ok");

    // Only the explicit negative `POST /v1/attest` probe from step 3 (rejected
    // with 403 Forbidden) touched `/v1/attest`; zero attestation calls occurred
    // during any tunnel authorization.
    assert_eq!(attest_hits.load(Ordering::SeqCst), 1);
    server_task.abort();
}

#[tokio::test]
async fn tampered_expired_skew_cross_org_cross_vm_scope_epoch_replay_and_confidential_fail_closed()
{
    let dir = tempfile::tempdir().expect("tempdir");
    let authority_old = CapabilityAuthority::from_seed([0xB1; 32]);
    let authority_new = CapabilityAuthority::from_seed([0xB2; 32]);
    let authority_evil = CapabilityAuthority::from_seed([0xEE; 32]);

    let rotation_csv = format!(
        "{},{}",
        authority_old.verifying_key_hex(),
        authority_new.verifying_key_hex()
    );
    let verifier = parse_capability_verifier_from_config(Some(&rotation_csv), None)
        .expect("parse rotation keys");
    let manager = make_manager(&dir, verifier);

    create_test_vm(&manager, "sandbox-env-a", "env-a", "org-alpha", 2, None).await;
    create_test_vm(&manager, "sandbox-env-b", "env-b", "org-beta", 1, None).await;
    create_test_vm(
        &manager,
        "sandbox-env-conf",
        "env-conf",
        "org-alpha",
        1,
        Some(
            ConfidentialLaunchSpec::from_init_data(
                "version = \"0.1.0\"\nalgorithm = \"sha256\"\n[data]\n\"environment_id\" = \"env-conf\"\n"
                    .to_owned(),
                None,
            )
            .expect("confidential launch spec"),
        ),
    )
    .await;

    let vsock_a = dir
        .path()
        .join("state")
        .join("vms")
        .join("sandbox-env-a")
        .join("vsock.sock");
    let _vsock_task_a = spawn_echo_vsock(vsock_a);

    let attest_hits = Arc::new(AtomicUsize::new(0));
    let state = ServerState {
        manager: Arc::clone(&manager),
        auth_token: Arc::new(CONTROL_AUTH_TOKEN.to_owned()),
    };
    let router = with_attest_counter(build_router(state), Arc::clone(&attest_hits));

    let tcp = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = tcp.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let _ = axum::serve(tcp, router).await;
    });

    let client = reqwest::Client::builder()
        .http2_prior_knowledge()
        .timeout(Duration::from_secs(5))
        .build()
        .expect("h2 client");
    let base_url = format!("http://{addr}");
    let url_a_exec = format!("{base_url}/v1/vms/sandbox-env-a/tunnel/exec");
    let url_a_ssh = format!("{base_url}/v1/vms/sandbox-env-a/tunnel/ssh");
    let url_a_daemon = format!("{base_url}/v1/vms/sandbox-env-a/tunnel/daemon");
    let url_conf_daemon = format!("{base_url}/v1/vms/sandbox-env-conf/tunnel/daemon");
    let now = time::OffsetDateTime::now_utc().unix_timestamp();

    // 0. Key rotation: both old and new signing keys succeed with zero /v1/attest calls.
    for auth in [&authority_old, &authority_new] {
        let tok = mint_token(
            auth,
            "org-alpha",
            "env-a",
            "sandbox-env-a",
            NODE_NAME,
            CapabilityScope::Exec,
            2,
            now,
            60,
            false,
        );
        let (status, body) =
            open_h2_tunnel_and_exchange(&client, &url_a_exec, Some(&tok), None, b"rot").await;
        assert_eq!(status, StatusCode::OK, "rotation key failed: {body}");
        assert_eq!(body, "daemon:rot");
    }

    // 1. Tampered signature -> 401.
    let valid_tok = mint_token(
        &authority_new,
        "org-alpha",
        "env-a",
        "sandbox-env-a",
        NODE_NAME,
        CapabilityScope::Exec,
        2,
        now,
        60,
        false,
    );
    let mut tampered = valid_tok.clone();
    let last = tampered.pop().expect("non-empty");
    tampered.push(if last == 'A' { 'B' } else { 'A' });
    let (status, _) =
        open_h2_tunnel_and_exchange(&client, &url_a_exec, Some(&tampered), None, b"x").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // 2. Untrusted signing key -> 401.
    let evil_tok = mint_token(
        &authority_evil,
        "org-alpha",
        "env-a",
        "sandbox-env-a",
        NODE_NAME,
        CapabilityScope::Exec,
        2,
        now,
        60,
        false,
    );
    let (status, _) =
        open_h2_tunnel_and_exchange(&client, &url_a_exec, Some(&evil_tok), None, b"x").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // 3. Expired token -> 401.
    let expired_tok = mint_token(
        &authority_new,
        "org-alpha",
        "env-a",
        "sandbox-env-a",
        NODE_NAME,
        CapabilityScope::Exec,
        2,
        now - 61,
        60,
        false,
    );
    let (status, _) =
        open_h2_tunnel_and_exchange(&client, &url_a_exec, Some(&expired_tok), None, b"x").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // 4. Future clock skew (> 5s ahead) -> 401 fail-closed.
    let skewed_tok = mint_token(
        &authority_new,
        "org-alpha",
        "env-a",
        "sandbox-env-a",
        NODE_NAME,
        CapabilityScope::Exec,
        2,
        now + 15,
        60,
        false,
    );
    let (status, _) =
        open_h2_tunnel_and_exchange(&client, &url_a_exec, Some(&skewed_tok), None, b"x").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // 5. Cross-org token (org-beta token targeting org-alpha VM) -> 403.
    let cross_org_tok = mint_token(
        &authority_new,
        "org-beta",
        "env-a",
        "sandbox-env-a",
        NODE_NAME,
        CapabilityScope::Exec,
        2,
        now,
        60,
        false,
    );
    let (status, _) =
        open_h2_tunnel_and_exchange(&client, &url_a_exec, Some(&cross_org_tok), None, b"x").await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // 6. Cross-VM token (minted for sandbox-env-b, presented to sandbox-env-a) -> 403.
    let cross_vm_tok = mint_token(
        &authority_new,
        "org-beta",
        "env-b",
        "sandbox-env-b",
        NODE_NAME,
        CapabilityScope::Exec,
        1,
        now,
        60,
        false,
    );
    let (status, _) =
        open_h2_tunnel_and_exchange(&client, &url_a_exec, Some(&cross_vm_tok), None, b"x").await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // 7. Cross-environment token -> 403.
    let cross_env_tok = mint_token(
        &authority_new,
        "org-alpha",
        "env-wrong",
        "sandbox-env-a",
        NODE_NAME,
        CapabilityScope::Exec,
        2,
        now,
        60,
        false,
    );
    let (status, _) =
        open_h2_tunnel_and_exchange(&client, &url_a_exec, Some(&cross_env_tok), None, b"x").await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // 8. Cross-node token -> 403.
    let cross_node_tok = mint_token(
        &authority_new,
        "org-alpha",
        "env-a",
        "sandbox-env-a",
        "metal-node-other",
        CapabilityScope::Exec,
        2,
        now,
        60,
        false,
    );
    let (status, _) =
        open_h2_tunnel_and_exchange(&client, &url_a_exec, Some(&cross_node_tok), None, b"x").await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // 9. Wrong scope (Exec token on /ssh and /daemon) -> 403.
    for wrong_url in [&url_a_ssh, &url_a_daemon] {
        let (status, _) =
            open_h2_tunnel_and_exchange(&client, wrong_url, Some(&valid_tok), None, b"x").await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    // 10. Stale migration epoch (epoch 1 token against epoch 2 VM) -> 409 Conflict.
    let stale_epoch_tok = mint_token(
        &authority_new,
        "org-alpha",
        "env-a",
        "sandbox-env-a",
        NODE_NAME,
        CapabilityScope::Exec,
        1,
        now,
        60,
        false,
    );
    let (status, _) =
        open_h2_tunnel_and_exchange(&client, &url_a_exec, Some(&stale_epoch_tok), None, b"x").await;
    assert_eq!(status, StatusCode::CONFLICT);

    // 11. Single-use jti replay: first redemption succeeds, second fails closed (401).
    let single_use_tok = mint_token(
        &authority_new,
        "org-alpha",
        "env-a",
        "sandbox-env-a",
        NODE_NAME,
        CapabilityScope::Exec,
        2,
        now,
        60,
        true,
    );
    let (first_status, first_body) =
        open_h2_tunnel_and_exchange(&client, &url_a_exec, Some(&single_use_tok), None, b"once")
            .await;
    assert_eq!(first_status, StatusCode::OK);
    assert_eq!(first_body, "daemon:once");
    let (replay_status, _) =
        open_h2_tunnel_and_exchange(&client, &url_a_exec, Some(&single_use_tok), None, b"twice")
            .await;
    assert_eq!(replay_status, StatusCode::UNAUTHORIZED);

    // 12. Header smuggling (empty X-Codewire-Capability-Token alongside valid static bearer) -> 401.
    let (empty_hdr_status, _) = open_h2_tunnel_and_exchange(
        &client,
        &url_a_exec,
        Some(CONTROL_AUTH_TOKEN),
        Some(""),
        b"x",
    )
    .await;
    assert_eq!(empty_hdr_status, StatusCode::UNAUTHORIZED);

    // 13. Duplicate X-Codewire-Capability-Token headers -> 401.
    let dup_resp = client
        .post(&url_a_exec)
        .bearer_auth(CONTROL_AUTH_TOKEN)
        .header(CAPABILITY_TOKEN_HEADER, &valid_tok)
        .header(CAPABILITY_TOKEN_HEADER, &valid_tok)
        .send()
        .await
        .expect("send duplicate header request");
    assert_eq!(dup_resp.status(), StatusCode::UNAUTHORIZED);

    // 14. Confidential SEV-SNP VM strictly refuses data-plane capability tokens (403).
    let conf_tok = mint_token(
        &authority_new,
        "org-alpha",
        "env-conf",
        "sandbox-env-conf",
        NODE_NAME,
        CapabilityScope::Files,
        1,
        now,
        60,
        false,
    );
    let (conf_status, _) =
        open_h2_tunnel_and_exchange(&client, &url_conf_daemon, Some(&conf_tok), None, b"x").await;
    assert_eq!(conf_status, StatusCode::FORBIDDEN);

    // 15. Quarantined VM fails closed (403) even with a fresh valid token.
    manager
        .quarantine_vm(
            "sandbox-env-a",
            QuarantineVmRequest {
                pause_vm: false,
                lock_tap: true,
                capture_forensic_snapshot: false,
                snapshot_id: None,
                reason: Some("abuse-test".into()),
            },
        )
        .await
        .expect("quarantine VM");
    let (quarantined_status, _) =
        open_h2_tunnel_and_exchange(&client, &url_a_exec, Some(&valid_tok), None, b"x").await;
    assert_eq!(quarantined_status, StatusCode::FORBIDDEN);

    // 16. Malformed bearer prefix fails closed (401).
    let (malformed_status, _) = open_h2_tunnel_and_exchange(
        &client,
        &url_a_exec,
        Some(&format!("{CAPABILITY_TOKEN_PREFIX}not-valid-base64")),
        None,
        b"x",
    )
    .await;
    assert_eq!(malformed_status, StatusCode::UNAUTHORIZED);

    assert_eq!(
        attest_hits.load(Ordering::SeqCst),
        0,
        "zero POST /v1/attest calls must occur across all capability checks"
    );
    server.abort();
}

#[tokio::test]
async fn unconfigured_verifier_fails_closed_for_capability_tokens_while_keeping_static_compat() {
    let dir = tempfile::tempdir().expect("tempdir");
    let authority = CapabilityAuthority::from_seed([0xC1; 32]);
    let manager = make_manager(&dir, None);
    create_test_vm(&manager, "sandbox-env-nocap", "env-nocap", "org-a", 1, None).await;
    let vsock_path = dir
        .path()
        .join("state")
        .join("vms")
        .join("sandbox-env-nocap")
        .join("vsock.sock");
    let _vsock_task = spawn_echo_vsock(vsock_path);

    let state = ServerState {
        manager,
        auth_token: Arc::new(CONTROL_AUTH_TOKEN.to_owned()),
    };
    let tcp = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = tcp.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let _ = axum::serve(tcp, build_router(state)).await;
    });

    let client = reqwest::Client::builder()
        .http2_prior_knowledge()
        .timeout(Duration::from_secs(5))
        .build()
        .expect("h2 client");
    let url = format!("http://{addr}/v1/vms/sandbox-env-nocap/tunnel/exec");
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let tok = mint_token(
        &authority,
        "org-a",
        "env-nocap",
        "sandbox-env-nocap",
        NODE_NAME,
        CapabilityScope::Exec,
        1,
        now,
        60,
        false,
    );

    // Capability token presented to a worker with no verifier -> 403 fail-closed.
    let (cap_status, _) =
        open_h2_tunnel_and_exchange(&client, &url, Some(&tok), None, b"nope").await;
    assert_eq!(cap_status, StatusCode::FORBIDDEN);

    // Static bearer + capability header on unconfigured worker -> 403 fail-closed.
    let (both_status, _) =
        open_h2_tunnel_and_exchange(&client, &url, Some(CONTROL_AUTH_TOKEN), Some(&tok), b"nope")
            .await;
    assert_eq!(both_status, StatusCode::FORBIDDEN);

    // Legacy static bearer without capability token -> 200 OK (backwards compatible).
    let (legacy_status, legacy_body) =
        open_h2_tunnel_and_exchange(&client, &url, Some(CONTROL_AUTH_TOKEN), None, b"compat").await;
    assert_eq!(legacy_status, StatusCode::OK);
    assert_eq!(legacy_body, "daemon:compat");

    server.abort();
}
