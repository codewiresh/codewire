#![allow(clippy::unwrap_used)]
#![cfg(target_os = "linux")]

//! PR CI contract tests for `cw-metal-holder` protocol v2 version/capability
//! negotiation, structured `ErrorCode::UnsupportedOperation`, and N-1 / N+1
//! golden wire compatibility (#8109 Pillar 1).

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::thread;

use codewire_metal_holder::client::linux::HolderClient;
use codewire_metal_holder::error::HolderError;
use codewire_metal_holder::peer_auth::PeerAuthPolicy;
use codewire_metal_holder::protocol::{
    AdoptInventoryResponse, ErrorCode, HealthResponse, HolderCapability, HolderRequest,
    HolderResponse, MIN_SUPPORTED_PROTOCOL_VERSION, NegotiatedHolderProtocol, PROTOCOL_VERSION,
    UpdateCgroupRequest, VmStatusResponse, advertised_capabilities,
};
use codewire_metal_holder::server::linux::{HolderConfig, HolderServer};

#[test]
fn holder_v2_negotiates_capabilities_and_handles_unknown_op_without_disconnecting() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("holder.sock");
    let fake_binary_sha = "a".repeat(64);
    // SAFETY: `geteuid` has no preconditions and cannot fail on Linux.
    let uid = unsafe { libc::geteuid() };

    let mut server = HolderServer::bind(HolderConfig {
        socket_path: sock.clone(),
        cgroup_root: None,
        peer_auth: PeerAuthPolicy::for_uid(uid),
    })
    .expect("bind HolderServer")
    .with_binary_sha256(Some(fake_binary_sha.clone()));
    let shutdown = server.shutdown_handle().expect("shutdown handle");
    let server_thread = thread::spawn(move || {
        let _ = server.run();
    });

    let mut client = HolderClient::connect(&sock).expect("connect HolderClient");
    let (health, negotiated) = client.negotiate().expect("negotiate holder protocol");
    assert!(health.ready);
    assert_eq!(health.protocol_version, PROTOCOL_VERSION);
    assert_eq!(
        health.min_protocol_version,
        Some(MIN_SUPPORTED_PROTOCOL_VERSION)
    );
    assert_eq!(health.max_protocol_version, Some(PROTOCOL_VERSION));
    assert_eq!(
        health.binary_sha256.as_deref(),
        Some(fake_binary_sha.as_str())
    );
    assert_eq!(health.capabilities, advertised_capabilities());
    assert_eq!(negotiated.protocol_version, PROTOCOL_VERSION);
    assert!(!negotiated.legacy_v1_holder);
    for &cap in HolderCapability::ALL {
        assert!(
            negotiated.supports(cap),
            "v2 holder must advertise capability {}",
            cap.as_str()
        );
    }

    // Sending an unrecognized future RPC `op` must return structured
    // `ErrorCode::UnsupportedOperation` and keep the Unix socket open.
    let unknown_op = br#"{"op":"hot_upgrade_v99","payload":{"binary_sha256":"bbbb"}}"#;
    let err = client
        .call_raw_json(unknown_op)
        .expect_err("unknown op must return UnsupportedOperation");
    assert!(
        matches!(
            err,
            HolderError::Remote {
                code: ErrorCode::UnsupportedOperation,
                ..
            }
        ),
        "expected ErrorCode::UnsupportedOperation, got {err:?}"
    );
    assert!(err.is_unsupported_operation());

    // The exact same connection stays alive and serves subsequent RPCs.
    let ping_after = client
        .ping()
        .expect("ping on same connection after unknown op");
    assert!(ping_after.ready);
    let inv = client
        .adopt_inventory()
        .expect("adopt_inventory after unknown op");
    assert!(inv.vms.is_empty());

    // Forward-compatibility: SpawnVmRequest carrying an unknown optional field
    // from a newer worker must be accepted cleanly without rejecting the spawn.
    let spawn_with_future_field = serde_json::json!({
        "op": "spawn_vm",
        "payload": {
            "vm_id": "vm-forward-compat-1",
            "role": "workload",
            "supervisor": {
                "program": "/bin/sleep",
                "args": ["30"],
                "env": [],
                "working_dir": dir.path(),
                "future_process_hint": "ignored"
            },
            "capture_stdio": false,
            "runtime_artifact_sha256": "b".repeat(64),
            "future_pillar2_flag": true,
            "future_nested": { "epoch": 7 }
        }
    });
    let (resp, _fds) = client
        .call_raw_json(&serde_json::to_vec(&spawn_with_future_field).unwrap())
        .expect("SpawnVm with future unknown fields must succeed");
    let spawned = match resp {
        HolderResponse::SpawnVm(s) => s,
        other => panic!("expected SpawnVm response, got {other:?}"),
    };
    assert_eq!(spawned.vm_id, "vm-forward-compat-1");

    let inv = client.adopt_inventory().expect("adopt_inventory");
    assert_eq!(inv.vms.len(), 1);
    assert_eq!(
        inv.vms[0].runtime_artifact_sha256.as_deref(),
        Some("b".repeat(64).as_str())
    );

    let torn = client
        .teardown_vm("vm-forward-compat-1", Some(1_000))
        .expect("teardown spawned VM");
    assert_eq!(torn.vm_id, "vm-forward-compat-1");

    drop(client);
    shutdown.trigger().expect("trigger shutdown");
    server_thread.join().expect("join server");
}

#[test]
fn golden_n_minus_1_and_n_plus_1_holder_wire_fixtures_decode_and_negotiate() {
    // 1. Golden N-1 (legacy v1) Pong JSON with no capability or range fields.
    let legacy_v1_pong = r#"{
        "op": "pong",
        "payload": {
            "protocol_version": 1,
            "holder_pid": 1,
            "uptime_secs": 3600,
            "live_vms": 12,
            "ready": true
        }
    }"#;
    let decoded_v1: HolderResponse =
        serde_json::from_str(legacy_v1_pong).expect("decode legacy v1 Pong");
    let HolderResponse::Pong(health_v1) = decoded_v1 else {
        panic!("expected Pong");
    };
    let neg_v1 = NegotiatedHolderProtocol::negotiate(&health_v1).expect("negotiate legacy v1");
    assert_eq!(neg_v1.protocol_version, 1);
    assert!(neg_v1.legacy_v1_holder);
    assert!(neg_v1.capabilities.is_empty());
    assert!(neg_v1.supports(HolderCapability::RuntimeCacheExec));
    assert!(!neg_v1.supports(HolderCapability::UnsupportedOpError));
    assert!(!neg_v1.supports(HolderCapability::UpgradeVmm));

    // Known `upgrade_vmm` op with malformed payload classifies as InvalidRequest
    // (NOT UnsupportedOperation).
    let malformed_upgrade = br#"{"op":"upgrade_vmm","payload":{"vm_id":123}}"#;
    let err = serde_json::from_slice::<HolderRequest>(malformed_upgrade).unwrap_err();
    let (code, _) =
        codewire_metal_holder::protocol::classify_request_decode_error(malformed_upgrade, &err);
    assert_eq!(code, ErrorCode::InvalidRequest);

    // 2. Golden N+1 (future v3) Pong JSON with extra unknown fields and future capability.
    let future_v3_pong = r#"{
        "op": "pong",
        "payload": {
            "protocol_version": 3,
            "min_protocol_version": 2,
            "max_protocol_version": 3,
            "binary_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "capabilities": ["memory_telemetry", "vm_status", "bind_vsock_api", "update_cgroup", "runtime_cache_exec", "hot_upgrade"],
            "holder_pid": 2,
            "uptime_secs": 5,
            "live_vms": 12,
            "ready": true,
            "future_security_epoch": 42
        }
    }"#;
    let decoded_v3: HolderResponse =
        serde_json::from_str(future_v3_pong).expect("decode future v3 Pong");
    let HolderResponse::Pong(health_v3) = decoded_v3 else {
        panic!("expected Pong");
    };
    let neg_v3 = NegotiatedHolderProtocol::negotiate(&health_v3).expect("negotiate future v3");
    assert_eq!(neg_v3.protocol_version, PROTOCOL_VERSION);
    assert_eq!(neg_v3.holder_protocol_version, 3);
    assert!(!neg_v3.legacy_v1_holder);
    assert!(neg_v3.has_advertised_capability("hot_upgrade"));
    assert!(neg_v3.supports(HolderCapability::UpdateCgroup));

    // 3. Incompatible protocol range fails closed.
    let incompatible = HealthResponse {
        protocol_version: 99,
        min_protocol_version: Some(99),
        max_protocol_version: Some(100),
        binary_sha256: None,
        capabilities: BTreeSet::new(),
        holder_pid: 1,
        uptime_secs: 1,
        live_vms: 0,
        ready: true,
    };
    let err = NegotiatedHolderProtocol::negotiate(&incompatible)
        .expect_err("non-overlapping protocol range must fail closed");
    assert!(
        err.to_string().contains("incompatible"),
        "unexpected err: {err}"
    );

    // 4. Unknown future ErrorCode decodes into ErrorCode::Unknown cleanly.
    let future_err_json = r#"{"op":"error","payload":{"code":"future_rate_limited","message":"try again","extra":1}}"#;
    let future_err: HolderResponse =
        serde_json::from_str(future_err_json).expect("decode future ErrorCode");
    assert!(matches!(
        future_err,
        HolderResponse::Error {
            code: ErrorCode::Unknown,
            ..
        }
    ));

    // 5. Golden N-1 / N+1 request and response payloads ignore unknown fields.
    let adopt_n_plus_1 = r#"{
        "vms": [{
            "vm_id": "vm-1",
            "holder_vm_token": "tok-1",
            "role": "workload",
            "supervisor_pid": 100,
            "supervisor_start_ticks": 5000,
            "has_vsock_api_fd": true,
            "has_log_fds": false,
            "future_vmm_version": "v56"
        }],
        "future_inventory_cursor": "abc"
    }"#;
    let inv: AdoptInventoryResponse =
        serde_json::from_str(adopt_n_plus_1).expect("decode N+1 AdoptInventoryResponse");
    assert_eq!(inv.vms.len(), 1);
    assert_eq!(inv.vms[0].vm_id, "vm-1");

    let status_n_plus_1 = r#"{
        "vm_id": "vm-1",
        "alive": true,
        "supervisor_alive": true,
        "future_rss_bytes": 1048576
    }"#;
    let status: VmStatusResponse =
        serde_json::from_str(status_n_plus_1).expect("decode N+1 VmStatusResponse");
    assert!(status.alive);

    let update_cg_n_plus_1 = r#"{
        "vm_id": "standby-1",
        "cpu_weight": 250,
        "future_io_latency": 5
    }"#;
    let upd: UpdateCgroupRequest =
        serde_json::from_str(update_cg_n_plus_1).expect("decode N+1 UpdateCgroupRequest");
    assert_eq!(upd.cpu_weight, Some(250));

    // Verify wire omission of false optional bools on SpawnVmRequest.
    let req = HolderRequest::SpawnVm(Box::new(codewire_metal_holder::protocol::SpawnVmRequest {
        vm_id: "vm-min".to_owned(),
        role: codewire_metal_holder::protocol::VmRole::Workload,
        supervisor: codewire_metal_holder::protocol::ProcessSpec {
            program: PathBuf::from("/bin/true"),
            args: Vec::new(),
            env: Vec::new(),
            working_dir: PathBuf::from("/tmp"),
            uid: None,
            gid: None,
        },
        launcher: None,
        cgroup_limits: None,
        direct_udp_port: None,
        vsock_api_socket_path: None,
        capture_stdio: false,
        pipe_stdin: false,
        launcher_fd_env_var: None,
        launcher_isolate_netns: false,
        runtime_artifact_sha256: None,
        image_disk_build_id: None,
    }));
    let wire = serde_json::to_string(&req).unwrap();
    assert!(!wire.contains("pipe_stdin"));
    assert!(!wire.contains("launcher_isolate_netns"));
}
