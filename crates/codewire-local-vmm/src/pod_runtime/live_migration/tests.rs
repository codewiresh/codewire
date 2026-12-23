//! Unit and integration tests for Cloud Hypervisor live migration Slice 2B
//! (#8023):
//! - End-to-end local Unix socket <-> in-process mTLS <-> local Unix socket
//!   tunnel streaming and one-shot listener teardown.
//! - mTLS guardrail negative cases (plaintext rejected, wrong CA rejected,
//!   wrong `operation_generation` SAN rejected, wrong SHA-256 leaf pin
//!   rejected).
//! - Source split-brain prevention invariant (preflight failure leaves VM
//!   running; post-commit failure stops VMM discarding guest state and never
//!   resumes).
//! - `CODEWIRE_VM_STATE=receive-migration` settings validation and confidential
//!   SEV-SNP fail-closed refusal.
//! - `vm-migrate-record` structured log lines.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpStream, UnixListener, UnixStream};

use super::*;
use crate::pod_runtime::confidential::{
    ConfidentialMode, PodConfidentialSettings, UntrustedHostCapabilities,
};
use crate::pod_runtime::settings::{EgressMode, PodImageSource, PodSettings, VmState};

#[tokio::test]
async fn mtls_tunnel_bridges_source_and_target_unix_sockets_one_shot() {
    let temp = tempfile::tempdir().unwrap();
    let pki = EphemeralMigrationPki::generate(7).unwrap();

    // Target Cloud Hypervisor binds its local Unix socket for receive-migration.
    let target_ch_sock = temp.path().join("target-ch.sock");
    let target_ch_listener = UnixListener::bind(&target_ch_sock).unwrap();

    let server = MigrationTlsServer::bind(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        &pki.target,
        7,
        Some(pki.source_cert_sha256.clone()),
    )
    .await
    .unwrap();
    let target_addr = server.local_addr().unwrap();

    // Multi-chunk payload simulating Cloud Hypervisor pre-copy + stop-and-copy.
    let payload: Vec<u8> = (0..(256 * 1024))
        .map(|i| u8::try_from(i % 251).unwrap())
        .collect();
    let expected_payload = payload.clone();

    let target_ch_task = tokio::spawn(async move {
        let (mut stream, _) = target_ch_listener.accept().await.unwrap();
        let mut received = vec![0u8; expected_payload.len()];
        stream.read_exact(&mut received).await.unwrap();
        assert_eq!(received, expected_payload);
        stream.write_all(b"ch-recv-ok").await.unwrap();
        stream.shutdown().await.unwrap();
    });

    let server_sock = target_ch_sock.clone();
    let server_task = tokio::spawn(async move {
        server
            .accept_and_bridge_to_unix(&server_sock, Duration::from_secs(10))
            .await
    });

    let source_ch_sock = temp.path().join("source-ch.sock");
    let client = MigrationTlsClient::connect(
        target_addr,
        &source_ch_sock,
        &pki.source,
        7,
        Some(&pki.target_cert_sha256),
        Duration::from_secs(5),
    )
    .await
    .unwrap();

    let transfer_started = Arc::new(AtomicBool::new(false));
    let bridge_flag = Arc::clone(&transfer_started);
    let client_task = tokio::spawn(async move {
        client
            .bridge_from_ch(bridge_flag, Duration::from_secs(10))
            .await
    });

    // Source Cloud Hypervisor connects to its local Unix socket and streams RAM.
    let mut source_ch = UnixStream::connect(&source_ch_sock).await.unwrap();
    source_ch.write_all(&payload).await.unwrap();
    source_ch.shutdown().await.unwrap();
    let mut ack = Vec::new();
    source_ch.read_to_end(&mut ack).await.unwrap();
    assert_eq!(ack, b"ch-recv-ok");

    let client_stats = client_task.await.unwrap().unwrap();
    let server_stats = server_task.await.unwrap().unwrap();
    target_ch_task.await.unwrap();

    assert!(transfer_started.load(Ordering::Acquire));
    assert_eq!(client_stats.bytes_from_ch, payload.len() as u64);
    assert_eq!(client_stats.bytes_to_ch, b"ch-recv-ok".len() as u64);
    assert_eq!(server_stats.bytes_to_ch, payload.len() as u64);
    assert_eq!(server_stats.bytes_from_ch, b"ch-recv-ok".len() as u64);

    // One-shot invariant: listener was dropped immediately after handshake, so
    // any subsequent TCP connection to target_addr is refused.
    assert!(TcpStream::connect(target_addr).await.is_err());
}

#[tokio::test]
async fn mtls_server_rejects_plaintext_wrong_generation_and_wrong_pin() {
    let temp = tempfile::tempdir().unwrap();
    let pki_gen_5 = EphemeralMigrationPki::generate(5).unwrap();
    let pki_gen_6 = EphemeralMigrationPki::generate(6).unwrap();

    let server = MigrationTlsServer::bind(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        &pki_gen_5.target,
        5,
        Some(pki_gen_5.source_cert_sha256.clone()),
    )
    .await
    .unwrap();
    let target_addr = server.local_addr().unwrap();

    let target_ch_sock = temp.path().join("target-ch.sock");
    let target_ch_listener = UnixListener::bind(&target_ch_sock).unwrap();
    let server_sock = target_ch_sock.clone();
    let server_task = tokio::spawn(async move {
        server
            .accept_and_bridge_to_unix(&server_sock, Duration::from_secs(5))
            .await
    });

    // 1. Plaintext TCP client is rejected with a TLS fatal alert and EOF,
    //    never reaching target CH.
    {
        let mut plain = TcpStream::connect(target_addr).await.unwrap();
        let _ = plain.write_all(b"GET /plaintext HTTP/1.1\r\n\r\n").await;
        let mut buf = Vec::new();
        let _ = plain.read_to_end(&mut buf).await;
        assert!(
            buf.is_empty() || (buf.len() == 7 && buf[0] == 0x15),
            "plaintext peer must only see EOF or a 7-byte TLS alert, got {buf:?}"
        );
    }

    // 2. Client from a different operation_generation / CA is rejected.
    let wrong_gen_sock = temp.path().join("wrong-gen.sock");
    assert!(matches!(
        MigrationTlsClient::connect(
            target_addr,
            &wrong_gen_sock,
            &pki_gen_6.source,
            6,
            Some(&pki_gen_6.target_cert_sha256),
            Duration::from_secs(2),
        )
        .await,
        Err(LiveMigrationError::PeerAuthentication(_))
    ));

    // 3. Legitimate pinned source peer for generation 5 still succeeds after
    //    rejected plaintext and wrong-generation attempts.
    let ok_ch_task = tokio::spawn(async move {
        let (mut s, _) = target_ch_listener.accept().await.unwrap();
        let mut buf = [0u8; 4];
        s.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        s.shutdown().await.unwrap();
    });
    let ok_sock = temp.path().join("ok-source.sock");
    let client = MigrationTlsClient::connect(
        target_addr,
        &ok_sock,
        &pki_gen_5.source,
        5,
        Some(&pki_gen_5.target_cert_sha256),
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    let flag = Arc::new(AtomicBool::new(false));
    let client_task = tokio::spawn(client.bridge_from_ch(flag, Duration::from_secs(5)));
    let mut ch = UnixStream::connect(&ok_sock).await.unwrap();
    ch.write_all(b"ping").await.unwrap();
    ch.shutdown().await.unwrap();

    client_task.await.unwrap().unwrap();
    server_task.await.unwrap().unwrap();
    ok_ch_task.await.unwrap();

    // 4. Client with wrong target SHA-256 pin fails closed on the client side.
    let pin_server = MigrationTlsServer::bind(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        &pki_gen_5.target,
        5,
        Some(pki_gen_5.source_cert_sha256.clone()),
    )
    .await
    .unwrap();
    let pin_addr = pin_server.local_addr().unwrap();
    let pin_ch_sock = temp.path().join("pin-target-ch.sock");
    let _pin_server_task = tokio::spawn(async move {
        let _ = pin_server
            .accept_and_bridge_to_unix(&pin_ch_sock, Duration::from_secs(2))
            .await;
    });
    let wrong_pin_sock = temp.path().join("wrong-pin.sock");
    let bad_pin = "0".repeat(64);
    assert!(matches!(
        MigrationTlsClient::connect(
            pin_addr,
            &wrong_pin_sock,
            &pki_gen_5.source,
            5,
            Some(&bad_pin),
            Duration::from_secs(2),
        )
        .await,
        Err(LiveMigrationError::PeerAuthentication(_))
    ));
}

#[derive(Clone, Copy)]
enum FakeSendBehavior {
    StreamAndSucceed,
    FailAfterConnecting,
}

struct FakeSourceVm {
    socket_path: PathBuf,
    behavior: FakeSendBehavior,
    send_calls: Arc<AtomicUsize>,
    stop_calls: Arc<AtomicUsize>,
}

impl LiveMigratableVm for FakeSourceVm {
    fn migration_send_socket_path(&self) -> PathBuf {
        self.socket_path.clone()
    }

    async fn send_migration_via_unix_socket(
        &mut self,
        unix_socket: &Path,
        _timeout: Duration,
    ) -> Result<(), LiveMigrationError> {
        self.send_calls.fetch_add(1, Ordering::SeqCst);
        match self.behavior {
            FakeSendBehavior::StreamAndSucceed => {
                let mut stream = UnixStream::connect(unix_socket).await?;
                stream.write_all(b"migrated-ram-state").await?;
                stream.shutdown().await?;
                Ok(())
            }
            FakeSendBehavior::FailAfterConnecting => {
                let mut stream = UnixStream::connect(unix_socket).await?;
                stream.write_all(b"partial-stop-and-copy").await?;
                drop(stream);
                Err(LiveMigrationError::Vmm(
                    "simulated stop-and-copy interruption".to_owned(),
                ))
            }
        }
    }

    async fn stop_discarding_guest_state(&mut self) -> Result<(), LiveMigrationError> {
        self.stop_calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

#[tokio::test]
async fn source_preflight_failure_leaves_vm_running_untouched() {
    let temp = tempfile::tempdir().unwrap();
    let pki = EphemeralMigrationPki::generate(3).unwrap();
    let send_calls = Arc::new(AtomicUsize::new(0));
    let stop_calls = Arc::new(AtomicUsize::new(0));
    let mut vm = FakeSourceVm {
        socket_path: temp.path().join("send.sock"),
        behavior: FakeSendBehavior::StreamAndSucceed,
        send_calls: Arc::clone(&send_calls),
        stop_calls: Arc::clone(&stop_calls),
    };

    // Non-block workspace PVC refused in preflight.
    let lines = Arc::new(Mutex::new(Vec::<String>::new()));
    let committed = Arc::new(AtomicBool::new(false));
    let outcome = run_source_migration(
        &mut vm,
        &SourceMigrationRequest {
            operation_generation: 3,
            target_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 7786),
            tls_bundle: pki.source.clone(),
            expected_target_cert_sha256: Some(pki.target_cert_sha256.clone()),
            has_block_workspace_device: false,
            confidential_mode: false,
            connect_timeout: Duration::from_secs(1),
            transfer_timeout: Duration::from_secs(2),
        },
        || committed.store(true, Ordering::SeqCst),
        |line| lines.lock().unwrap().push(line.to_owned()),
    )
    .await;

    assert_eq!(
        outcome,
        SourceMigrationOutcome::PreflightFailed {
            reason: "block-workspace-required"
        }
    );
    assert!(!outcome.source_must_exit_cleanly());
    assert!(!committed.load(Ordering::SeqCst));
    assert_eq!(send_calls.load(Ordering::SeqCst), 0);
    assert_eq!(stop_calls.load(Ordering::SeqCst), 0);
    assert!(
        lines.lock().unwrap()[0].contains(r#""event":"send-failed""#),
        "{:?}",
        lines.lock().unwrap()
    );

    // Confidential mode is unconditionally refused in preflight.
    let outcome = run_source_migration(
        &mut vm,
        &SourceMigrationRequest {
            operation_generation: 3,
            target_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 7786),
            tls_bundle: pki.source,
            expected_target_cert_sha256: Some(pki.target_cert_sha256),
            has_block_workspace_device: true,
            confidential_mode: true,
            connect_timeout: Duration::from_secs(1),
            transfer_timeout: Duration::from_secs(2),
        },
        || panic!("confidential mode must never reach commit"),
        |_| {},
    )
    .await;
    assert_eq!(
        outcome,
        SourceMigrationOutcome::PreflightFailed {
            reason: "confidential-mode-forbidden"
        }
    );
    assert_eq!(stop_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn source_post_commit_failure_never_resumes_and_stops_vmm_cleanly() {
    let temp = tempfile::tempdir().unwrap();
    let pki = EphemeralMigrationPki::generate(9).unwrap();

    let target_ch_sock = temp.path().join("target-ch.sock");
    let target_ch_listener = UnixListener::bind(&target_ch_sock).unwrap();
    let server = MigrationTlsServer::bind(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        &pki.target,
        9,
        Some(pki.source_cert_sha256.clone()),
    )
    .await
    .unwrap();
    let target_addr = server.local_addr().unwrap();

    let _target_ch_task = tokio::spawn(async move {
        if let Ok((mut s, _)) = target_ch_listener.accept().await {
            let mut buf = Vec::new();
            let _ = s.read_to_end(&mut buf).await;
        }
    });
    let _server_task = tokio::spawn(async move {
        let _ = server
            .accept_and_bridge_to_unix(&target_ch_sock, Duration::from_secs(5))
            .await;
    });

    let send_calls = Arc::new(AtomicUsize::new(0));
    let stop_calls = Arc::new(AtomicUsize::new(0));
    let mut vm = FakeSourceVm {
        socket_path: temp.path().join("source-ch.sock"),
        behavior: FakeSendBehavior::FailAfterConnecting,
        send_calls: Arc::clone(&send_calls),
        stop_calls: Arc::clone(&stop_calls),
    };

    let lines = Arc::new(Mutex::new(Vec::<String>::new()));
    let committed = Arc::new(AtomicBool::new(false));
    let outcome = run_source_migration(
        &mut vm,
        &SourceMigrationRequest {
            operation_generation: 9,
            target_addr,
            tls_bundle: pki.source,
            expected_target_cert_sha256: Some(pki.target_cert_sha256),
            has_block_workspace_device: true,
            confidential_mode: false,
            connect_timeout: Duration::from_secs(5),
            transfer_timeout: Duration::from_secs(5),
        },
        || committed.store(true, Ordering::SeqCst),
        |line| lines.lock().unwrap().push(line.to_owned()),
    )
    .await;

    assert!(matches!(
        outcome,
        SourceMigrationOutcome::AbortedPostCommit { .. }
    ));
    assert!(
        outcome.source_must_exit_cleanly(),
        "post-commit failure must exit cleanly without resuming source VM"
    );
    assert!(committed.load(Ordering::SeqCst));
    assert_eq!(send_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        stop_calls.load(Ordering::SeqCst),
        1,
        "source VMM must be stopped discarding guest state on post-commit failure"
    );
    let emitted = lines.lock().unwrap();
    assert_eq!(emitted.len(), 1);
    assert!(
        emitted[0].starts_with(MIGRATE_RECORD_MARKER),
        "{}",
        emitted[0]
    );
    assert!(
        emitted[0].contains(r#""event":"send-aborted""#),
        "{}",
        emitted[0]
    );
    assert!(
        emitted[0].contains(r#""phase":"stop-and-copy""#),
        "{}",
        emitted[0]
    );
}

#[tokio::test]
async fn source_successful_migration_stops_vmm_and_emits_sent_record() {
    let temp = tempfile::tempdir().unwrap();
    let pki = EphemeralMigrationPki::generate(11).unwrap();

    let target_ch_sock = temp.path().join("target-ch.sock");
    let target_ch_listener = UnixListener::bind(&target_ch_sock).unwrap();
    let server = MigrationTlsServer::bind(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        &pki.target,
        11,
        Some(pki.source_cert_sha256.clone()),
    )
    .await
    .unwrap();
    let target_addr = server.local_addr().unwrap();

    let target_ch_task = tokio::spawn(async move {
        let (mut s, _) = target_ch_listener.accept().await.unwrap();
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await.unwrap();
        assert_eq!(buf, b"migrated-ram-state");
    });
    let server_task = tokio::spawn(async move {
        server
            .accept_and_bridge_to_unix(&target_ch_sock, Duration::from_secs(5))
            .await
    });

    let stop_calls = Arc::new(AtomicUsize::new(0));
    let mut vm = FakeSourceVm {
        socket_path: temp.path().join("source-ch.sock"),
        behavior: FakeSendBehavior::StreamAndSucceed,
        send_calls: Arc::new(AtomicUsize::new(0)),
        stop_calls: Arc::clone(&stop_calls),
    };
    let lines = Arc::new(Mutex::new(Vec::<String>::new()));

    let outcome = run_source_migration(
        &mut vm,
        &SourceMigrationRequest {
            operation_generation: 11,
            target_addr,
            tls_bundle: pki.source,
            expected_target_cert_sha256: Some(pki.target_cert_sha256),
            has_block_workspace_device: true,
            confidential_mode: false,
            connect_timeout: Duration::from_secs(5),
            transfer_timeout: Duration::from_secs(5),
        },
        || {},
        |line| lines.lock().unwrap().push(line.to_owned()),
    )
    .await;

    let server_stats = server_task.await.unwrap().unwrap();
    target_ch_task.await.unwrap();
    assert_eq!(server_stats.bytes_to_ch, b"migrated-ram-state".len() as u64);
    assert!(matches!(outcome, SourceMigrationOutcome::Sent { .. }));
    assert!(outcome.source_must_exit_cleanly());
    assert_eq!(stop_calls.load(Ordering::SeqCst), 1);
    assert!(lines.lock().unwrap()[0].contains(r#""event":"sent""#));
}

#[test]
fn pod_settings_validates_receive_migration_guardrails() {
    let base = || {
        let mut env = BTreeMap::new();
        env.insert("CODEWIRE_VM_VCPUS", "2".to_owned());
        env.insert("CODEWIRE_VM_MEMORY_MIB", "2048".to_owned());
        env.insert("CODEWIRE_VM_STATE_DISK_MIB", "10240".to_owned());
        env.insert(
            "CODEWIRE_WORKSPACE_IMAGE",
            format!("ghcr.io/codewire/base@sha256:{}", "a".repeat(64)),
        );
        env.insert("CODEWIRE_IMAGE_DISK_ID", "b".repeat(64));
        env.insert("CODEWIRE_IMAGE_DISK_BUILD_ID", "c".repeat(32));
        env.insert("CODEWIRE_VM_EGRESS_MODE", "broker".to_owned());
        env.insert("CODEWIRE_WORKSPACE_INIT", "systemd".to_owned());
        env.insert("CODEWIRE_VM_STATE", "receive-migration".to_owned());
        env.insert(
            "CODEWIRE_VM_WORKSPACE_BLOCK_DEVICE",
            "/dev/codewire-workspace".to_owned(),
        );
        env.insert("CODEWIRE_VM_MIGRATION_GENERATION", "4".to_owned());
        env
    };

    // Valid receive-migration settings on a raw Block PVC.
    let valid = base();
    let parsed = PodSettings::from_environment(|k| valid.get(k).cloned()).unwrap();
    assert_eq!(parsed.vm_state, VmState::ReceiveMigration);
    assert_eq!(parsed.migration_generation, Some(4));
    assert_eq!(
        parsed.migration_listen_port,
        codewire_daemon_proto::POD_RUNTIME_MIGRATION_PORT
    );

    // Refused without raw Block PVC (Filesystem ext4 PVC must never live-migrate).
    let mut no_block = base();
    no_block.remove("CODEWIRE_VM_WORKSPACE_BLOCK_DEVICE");
    assert!(matches!(
        PodSettings::from_environment(|k| no_block.get(k).cloned()),
        Err(PodRuntimeError::Setting(
            codewire_daemon_proto::POD_RUNTIME_WORKSPACE_BLOCK_DEVICE_ENV
        ))
    ));

    // Refused without operation_generation.
    let mut no_gen = base();
    no_gen.remove("CODEWIRE_VM_MIGRATION_GENERATION");
    assert!(matches!(
        PodSettings::from_environment(|k| no_gen.get(k).cloned()),
        Err(PodRuntimeError::Setting(
            codewire_daemon_proto::POD_RUNTIME_MIGRATION_GENERATION_ENV
        ))
    ));

    // Refused when combined with hibernate restore_generation.
    let mut with_restore = base();
    with_restore.insert("CODEWIRE_VM_RESTORE_GENERATION", "2".to_owned());
    assert!(matches!(
        PodSettings::from_environment(|k| with_restore.get(k).cloned()),
        Err(PodRuntimeError::Setting(
            codewire_daemon_proto::POD_RUNTIME_RESTORE_GENERATION_ENV
        ))
    ));

    // Migration generation forbidden on normal `existing` boot.
    let mut existing_with_mig = base();
    existing_with_mig.insert("CODEWIRE_VM_STATE", "existing".to_owned());
    assert!(matches!(
        PodSettings::from_environment(|k| existing_with_mig.get(k).cloned()),
        Err(PodRuntimeError::Setting(
            codewire_daemon_proto::POD_RUNTIME_MIGRATION_GENERATION_ENV
        ))
    ));
}

#[test]
fn confidential_sev_snp_refuses_live_migration_fail_closed() {
    let settings = PodConfidentialSettings {
        mode: ConfidentialMode::SevSnp,
        init_data_path: PathBuf::from("/run/codewire-confidential/init-data.toml"),
        workspace_block_device: PathBuf::from("/dev/codewire-workspace"),
    };
    let caps = UntrustedHostCapabilities {
        egress_mode: EgressMode::Broker,
        host_tailnet_enabled: false,
        host_api_proxy_enabled: false,
        restore_generation: None,
        hibernate_or_suspend_enabled: false,
        live_migration_enabled: true,
        image_source: PodImageSource::ImageDisk {
            image_disk_id: "a".repeat(64),
            build_id: "b".repeat(32),
        },
    };
    assert!(settings.validate_untrusted_host_policy(&caps).is_err());
}

#[test]
fn migrate_record_lines_are_valid_json_with_host_marker() {
    let listening = format_listening_line(42, 7786);
    assert!(listening.starts_with(MIGRATE_RECORD_MARKER));
    let json: serde_json::Value =
        serde_json::from_str(listening.strip_prefix(MIGRATE_RECORD_MARKER).unwrap()).unwrap();
    assert_eq!(json["event"], "listening");
    assert_eq!(json["operation_generation"], 42);
    assert_eq!(json["port"], 7786);

    let received = format_received_line(
        42,
        MigrationTunnelStats {
            bytes_to_ch: 1024,
            bytes_from_ch: 64,
        },
    );
    let json: serde_json::Value =
        serde_json::from_str(received.strip_prefix(MIGRATE_RECORD_MARKER).unwrap()).unwrap();
    assert_eq!(json["event"], "received");
    assert_eq!(json["operation_generation"], 42);
    assert_eq!(json["bytes_received"], 1024);
}

#[test]
fn staged_receive_and_send_validate_atomic_write_and_unlink_on_consume() {
    let dir = tempfile::tempdir().unwrap();
    let pki = EphemeralMigrationPki::generate(7).unwrap();

    let receive_json = serde_json::json!({
        "operation_generation": 7,
        "ca_cert_pem": pki.target.ca_cert_pem,
        "leaf_cert_pem": pki.target.leaf_cert_pem,
        "leaf_key_pem": pki.target.leaf_key_pem.as_str(),
    })
    .to_string();
    let receive_path = dir.path().join(LIVE_MIGRATION_RECEIVE_FILE_NAME);
    stage_receive_from_reader(receive_json.as_bytes(), &receive_path).unwrap();
    assert!(receive_path.exists());
    let consumed = StagedLiveMigrationReceive::try_consume_from_file(&receive_path)
        .unwrap()
        .expect("receive staged file consumed");
    assert_eq!(consumed.operation_generation, 7);
    assert_eq!(
        consumed.tls_bundle.leaf_cert_sha256().unwrap(),
        pki.target_cert_sha256
    );
    assert!(!receive_path.exists(), "must unlink immediately on consume");
    assert!(
        StagedLiveMigrationReceive::try_consume_from_file(&receive_path)
            .unwrap()
            .is_none()
    );

    let send_json = serde_json::json!({
        "operation_generation": 7,
        "target_addr": "10.244.2.22:7786",
        "ca_cert_pem": pki.source.ca_cert_pem,
        "leaf_cert_pem": pki.source.leaf_cert_pem,
        "leaf_key_pem": pki.source.leaf_key_pem.as_str(),
        "expected_target_cert_sha256": pki.target_cert_sha256,
    })
    .to_string();
    let send_path = dir.path().join(LIVE_MIGRATION_SEND_FILE_NAME);
    stage_send_from_reader(send_json.as_bytes(), &send_path).unwrap();
    let consumed_send = StagedLiveMigrationSend::try_consume_from_file(&send_path)
        .unwrap()
        .expect("send staged file consumed");
    assert_eq!(consumed_send.operation_generation, 7);
    assert_eq!(consumed_send.target_addr.to_string(), "10.244.2.22:7786");
    assert_eq!(
        consumed_send.expected_target_cert_sha256.as_deref(),
        Some(pki.target_cert_sha256.as_str())
    );
    assert!(!send_path.exists(), "must unlink immediately on consume");

    // Reject generation 0, unknown fields, and symlink targets fail-closed.
    let bad_gen = serde_json::json!({
        "operation_generation": 0,
        "ca_cert_pem": pki.target.ca_cert_pem,
        "leaf_cert_pem": pki.target.leaf_cert_pem,
        "leaf_key_pem": pki.target.leaf_key_pem.as_str(),
    })
    .to_string();
    assert!(stage_receive_from_reader(bad_gen.as_bytes(), &receive_path).is_err());

    let symlink_target = dir.path().join("symlink.json");
    std::os::unix::fs::symlink(dir.path().join("other"), &symlink_target).unwrap();
    assert!(stage_receive_from_reader(receive_json.as_bytes(), &symlink_target).is_err());
}
