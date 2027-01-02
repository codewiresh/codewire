//! End-to-end orchestration `MetalDriver` <-> `cw-metal-worker` capability token
//! minting and zero-RTT verification tests (#9266).

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::Router;
use axum::extract::Request;
use axum::middleware::{self, Next};
use codewire_metal_types::capability::{
    CAPABILITY_TOKEN_HEADER, CapabilityAuthority, CapabilityScope,
};
use codewire_metal_worker::cgroup::InMemoryCgroupManager;
use codewire_metal_worker::manager::{MetalVmManager, WorkerConfig};
use codewire_metal_worker::migration::EpochAuthority;
use codewire_metal_worker::netns::InMemoryNetnsManager;
use codewire_metal_worker::server::{ServerState, build_router};
use codewire_metal_worker::vmm::InProcessVmmBackend;
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::{TcpListener, UnixListener};

use crate::runtime::metal::{
    CW_METAL_CAPABILITY_SIGNING_SEED_FILE_ENV, CW_METAL_CAPABILITY_SIGNING_SEED_HEX_ENV,
    CW_METAL_CAPABILITY_TOKENS_ENV, CW_METAL_CAPABILITY_TTL_SECS_ENV, CapabilityMintConfig,
    MetalDriver, MetalDriverConfig, MetalWorkerEndpoint,
};
use crate::runtime::{Placement, RuntimeAccess as _, RuntimeClaims as _};
use crate::sandbox::ClaimOpts;
use crate::sandbox::template::{MetalV2OrgGate, RUNTIME_PROFILE_METAL_V2};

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

fn spawn_mock_vsock(vsock_path: PathBuf) -> tokio::task::JoinHandle<()> {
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
                let mut buf = [0_u8; 64];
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

#[test]
fn capability_mint_config_parses_env_and_rejects_invalid_inputs() {
    let default_cfg = CapabilityMintConfig::from_env_lookup(|_| None).expect("default");
    assert!(!default_cfg.enabled);
    assert!(default_cfg.authority.is_none());
    assert_eq!(default_cfg.ttl_secs, 60);

    let seed_hex = "ab".repeat(32);
    let enabled_cfg = CapabilityMintConfig::from_env_lookup(|k| match k {
        CW_METAL_CAPABILITY_TOKENS_ENV => Some("true".into()),
        CW_METAL_CAPABILITY_TTL_SECS_ENV => Some("30".into()),
        CW_METAL_CAPABILITY_SIGNING_SEED_HEX_ENV => Some(seed_hex.clone()),
        _ => None,
    })
    .expect("enabled config");
    assert!(enabled_cfg.enabled);
    assert_eq!(enabled_cfg.ttl_secs, 30);
    assert!(enabled_cfg.authority.is_some());

    // TTL > 60 must fail closed.
    assert!(
        CapabilityMintConfig::from_env_lookup(|k| match k {
            CW_METAL_CAPABILITY_TTL_SECS_ENV => Some("61".into()),
            _ => None,
        })
        .is_err()
    );
    // TTL == 0 must fail closed.
    assert!(
        CapabilityMintConfig::from_env_lookup(|k| match k {
            CW_METAL_CAPABILITY_TTL_SECS_ENV => Some("0".into()),
            _ => None,
        })
        .is_err()
    );
    // Mutually exclusive seed file + seed hex must fail closed.
    assert!(
        CapabilityMintConfig::from_env_lookup(|k| match k {
            CW_METAL_CAPABILITY_SIGNING_SEED_FILE_ENV => Some("/tmp/does-not-matter".into()),
            CW_METAL_CAPABILITY_SIGNING_SEED_HEX_ENV => Some(seed_hex.clone()),
            _ => None,
        })
        .is_err()
    );

    // Seed file loads cleanly.
    let dir = tempfile::tempdir().expect("tempdir");
    let seed_path = dir.path().join("cap.seed");
    std::fs::write(&seed_path, &seed_hex).expect("write seed");
    let from_file = CapabilityMintConfig::from_env_lookup(|k| match k {
        CW_METAL_CAPABILITY_SIGNING_SEED_FILE_ENV => Some(seed_path.display().to_string()),
        _ => None,
    })
    .expect("load seed file");
    assert_eq!(
        from_file.authority.expect("file auth").key_id(),
        enabled_cfg.authority.expect("hex auth").key_id()
    );
}

#[tokio::test]
async fn metal_driver_mints_and_attaches_capability_tokens_with_zero_attest_or_vm_get_rtts() {
    let dir = tempfile::tempdir().expect("tempdir");
    let epoch_auth = EpochAuthority::from_seed([0xD1; 32]);
    let config = WorkerConfig {
        node_name: "metal-cap-driver-0".into(),
        state_root: dir.path().join("state"),
        kernel_path: PathBuf::from("/opt/codewire/vmlinux"),
        snapshot_root: dir.path().join("snapshots"),
        total_vcpus: 8,
        total_memory_mib: 16_384,
        max_vms: 8,
        uid_base: 21_000,
    };
    let manager = Arc::new(
        MetalVmManager::new_with_epoch_verifier(
            config,
            Arc::new(InMemoryCgroupManager::default()),
            Arc::new(InMemoryNetnsManager::default()),
            Arc::new(InProcessVmmBackend::new()),
            Some(epoch_auth.verifier()),
        )
        .expect("manager"),
    );

    let attest_hits = Arc::new(AtomicUsize::new(0));
    let vm_get_hits = Arc::new(AtomicUsize::new(0));
    let cap_header_hits = Arc::new(AtomicUsize::new(0));
    let state = ServerState {
        manager,
        auth_token: Arc::new("cap-driver-tok".into()),
    };
    let router: Router = build_router(state).layer(middleware::from_fn({
        let attest_hits = Arc::clone(&attest_hits);
        let vm_get_hits = Arc::clone(&vm_get_hits);
        let cap_header_hits = Arc::clone(&cap_header_hits);
        move |req: Request, next: Next| {
            let attest_hits = Arc::clone(&attest_hits);
            let vm_get_hits = Arc::clone(&vm_get_hits);
            let cap_header_hits = Arc::clone(&cap_header_hits);
            async move {
                let path = req.uri().path();
                if path == "/v1/attest" {
                    attest_hits.fetch_add(1, Ordering::SeqCst);
                }
                if req.method() == axum::http::Method::GET && path.starts_with("/v1/vms/") {
                    vm_get_hits.fetch_add(1, Ordering::SeqCst);
                }
                if path.contains("/tunnel/") && req.headers().contains_key(CAPABILITY_TOKEN_HEADER)
                {
                    cap_header_hits.fetch_add(1, Ordering::SeqCst);
                }
                next.run(req).await
            }
        }
    }));

    let tcp = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = tcp.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let _ = axum::serve(tcp, router).await;
    });

    let driver = MetalDriver::new(MetalDriverConfig {
        endpoints: vec![MetalWorkerEndpoint {
            node_name: "metal-cap-driver-0".into(),
            base_url: format!("http://{addr}"),
        }],
        discovery: None,
        auth_token: "cap-driver-tok".into(),
        default_golden_snapshot_id: None,
        org_gate: MetalV2OrgGate::parse("org-cap").expect("gate"),
        request_timeout: Duration::from_secs(5),
        tls: None,
        epoch_authority: Some(epoch_auth),
        default_igvm_path: None,
        r2_gateway_url: None,
        confidential_render: None,
    })
    .expect("MetalDriver")
    .with_capability_tokens_enabled(true);

    let placement = Placement::new(RUNTIME_PROFILE_METAL_V2);
    let created = driver
        .claim_with_details(&placement, &sample_claim("org-cap", "env-cap-1"))
        .await
        .expect("claim VM");
    let vm_id = created.claim.name;
    let vsock_path = dir
        .path()
        .join("state")
        .join("vms")
        .join(&vm_id)
        .join("vsock.sock");
    let _vsock_task = spawn_mock_vsock(vsock_path);

    // 1. Open exec, daemon (files/shell), and ssh tunnels through MetalDriver:
    //    every tunnel attaches a locally-verified X-Codewire-Capability-Token
    //    with zero POST /v1/attest and zero GET /v1/vms/{id} RTTs!
    let mut exec_stream = driver
        .exec_daemon_stream(&placement, "env-cap-1")
        .await
        .expect("open exec tunnel");
    exec_stream.write_all(b"run").await.expect("write");
    exec_stream.shutdown().await.expect("shutdown");
    let mut exec_out = String::new();
    exec_stream
        .read_to_string(&mut exec_out)
        .await
        .expect("read");
    assert_eq!(exec_out, "daemon:run");

    let mut daemon_stream = driver
        .daemon_stream(&placement, "env-cap-1")
        .await
        .expect("open daemon tunnel");
    daemon_stream.write_all(b"cp").await.expect("write");
    daemon_stream.shutdown().await.expect("shutdown");
    let mut daemon_out = String::new();
    daemon_stream
        .read_to_string(&mut daemon_out)
        .await
        .expect("read");
    assert_eq!(daemon_out, "daemon:cp");

    let mut ssh_stream = driver
        .ssh_stream(&placement, "env-cap-1")
        .await
        .expect("open ssh tunnel");
    ssh_stream.write_all(b"sh").await.expect("write");
    ssh_stream.shutdown().await.expect("shutdown");
    let mut ssh_out = String::new();
    ssh_stream.read_to_string(&mut ssh_out).await.expect("read");
    assert_eq!(ssh_out, "ssh:sh");

    assert_eq!(cap_header_hits.load(Ordering::SeqCst), 3);
    assert_eq!(attest_hits.load(Ordering::SeqCst), 0);
    assert_eq!(vm_get_hits.load(Ordering::SeqCst), 0);

    // 2. Direct Edge minting API returns valid <=60s token with zero network RTT
    //    and rejects cross-org mint attempts fail-closed.
    let minted = driver
        .mint_data_plane_capability("org-cap", "env-cap-1", CapabilityScope::Exec, false)
        .await
        .expect("mint direct edge capability");
    assert_eq!(minted.node_name, "metal-cap-driver-0");
    assert_eq!(minted.vm_id, vm_id);
    assert_eq!(minted.token.claims.org_id, "org-cap");
    assert_eq!(attest_hits.load(Ordering::SeqCst), 0);
    assert_eq!(vm_get_hits.load(Ordering::SeqCst), 0);

    assert!(
        driver
            .mint_data_plane_capability("org-other", "env-cap-1", CapabilityScope::Exec, false)
            .await
            .is_err(),
        "cross-org capability mint must fail closed"
    );

    // 3. Mismatched capability signing key on MetalDriver fails closed (never silently degrades).
    let wrong_driver = driver.with_capability_authority(CapabilityAuthority::from_seed([0xFF; 32]));
    assert!(
        wrong_driver
            .exec_daemon_stream(&placement, "env-cap-1")
            .await
            .is_err(),
        "worker must reject tunnel when capability token is signed by an untrusted key"
    );

    server.abort();
}
