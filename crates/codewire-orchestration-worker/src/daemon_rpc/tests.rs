use super::*;
use crate::runtime::ControllerFact;
use crate::runtime::fake::FakeRuntimeDriver;

fn current_direct_record() -> RuntimePodRecord {
    RuntimePodRecord {
        claim_name: format!("{DIRECT_CLAIM_PREFIX}env-123"),
        pod_name: "cw-dpool-pod-1".to_owned(),
        pod_ip: "10.92.2.45".to_owned(),
        pod_uid: "uid-live-1".to_owned(),
        binding_pod_uid: "uid-live-1".to_owned(),
    }
}

fn current_direct_member() -> MemberFacts {
    MemberFacts {
        name: Some("cw-dpool-pod-1".to_owned()),
        namespace: Some("dev-sandboxes".to_owned()),
        uid: Some("uid-live-1".to_owned()),
        terminating: false,
        service_account: Some(codewire_daemon_proto::SANDBOX_SERVICE_ACCOUNT.to_owned()),
        controllers: Vec::new(),
        labels: BTreeMap::from([
            (DIRECT_WARM_POOL_LABEL.to_owned(), "pool-a".to_owned()),
            (LABEL_ENV_ID.to_owned(), "env-123".to_owned()),
        ]),
        annotations: BTreeMap::new(),
        has_spec: false,
        volumes: Vec::new(),
        containers: Vec::new(),
        init_containers: Vec::new(),
        image_ids: Vec::new(),
        ip: "10.92.2.45".to_owned(),
        ips: vec!["10.92.2.45".to_owned()],
        phase: Some("Running".to_owned()),
        node_name: None,
        spec_json: serde_json::Value::Null,
    }
}

fn current_claim_record() -> RuntimePodRecord {
    RuntimePodRecord {
        claim_name: "sandbox-env-123".to_owned(),
        pod_name: "sandbox-env-123-pod".to_owned(),
        pod_ip: "10.92.2.88".to_owned(),
        pod_uid: "uid-claim-1".to_owned(),
        binding_pod_uid: "uid-claim-1".to_owned(),
    }
}

fn current_claim_probe() -> RuntimeProbe {
    RuntimeProbe {
        claim_exists: true,
        claim_ready: true,
        pod_exists: true,
        pod_phase: "Running".to_owned(),
        pod_name: "sandbox-env-123-pod".to_owned(),
        pod_uid: "uid-claim-1".to_owned(),
        pod_ip: "10.92.2.88".to_owned(),
        ..RuntimeProbe::default()
    }
}

#[test]
fn runtime_daemon_endpoints_prefer_verified_pod_ip_with_cluster_service_fallback() {
    let cluster = cluster_daemon_endpoint("dev-sandboxes", "env-123");
    assert_eq!(
        runtime_daemon_endpoints("dev-sandboxes", "env-123", Some("10.92.2.45")),
        vec![
            format!("http://10.92.2.45:{WORKSPACE_DAEMON_PORT}"),
            cluster.clone(),
        ]
    );
    assert_eq!(
        runtime_daemon_endpoints("dev-sandboxes", "env-123", Some("fd00::7")),
        vec![
            format!("http://[fd00::7]:{WORKSPACE_DAEMON_PORT}"),
            cluster.clone(),
        ]
    );
    assert_eq!(
        runtime_daemon_endpoints("dev-sandboxes", "env-123", None),
        vec![cluster.clone()]
    );
    assert_eq!(
        runtime_daemon_endpoints("dev-sandboxes", "env-123", Some("not-an-ip")),
        vec![cluster]
    );
}

#[tokio::test]
async fn verify_live_pod_ip_accepts_verified_direct_member_and_rejects_unverified_or_mismatched() {
    let record = current_direct_record();

    // Without a runtime driver, never trust a DB pod_ip unverified.
    assert_eq!(
        verify_live_pod_ip(None, "dev-sandboxes", "env-123", &record).await,
        None
    );

    let valid = FakeRuntimeDriver {
        member_facts: std::sync::Mutex::new(Some(current_direct_member())),
        ..FakeRuntimeDriver::default()
    };
    assert_eq!(
        verify_live_pod_ip(Some(&valid), "dev-sandboxes", "env-123", &record).await,
        Some("10.92.2.45".to_owned())
    );

    // Missing or mismatched live workspace binding refuses direct Pod IP.
    let mut stale_binding = record.clone();
    stale_binding.binding_pod_uid = "uid-other".to_owned();
    assert_eq!(
        verify_live_pod_ip(Some(&valid), "dev-sandboxes", "env-123", &stale_binding).await,
        None
    );
    stale_binding.binding_pod_uid.clear();
    assert_eq!(
        verify_live_pod_ip(Some(&valid), "dev-sandboxes", "env-123", &stale_binding).await,
        None
    );

    // Recycled IP on another tenant's Pod (wrong UID, wrong env label, wrong IP, terminating,
    // wrong SA, unexpected controller, or missing pool label) must never be dialed directly.
    let mut wrong_uid = current_direct_member();
    wrong_uid.uid = Some("uid-recycled".to_owned());
    let mut wrong_ip = current_direct_member();
    wrong_ip.ip = "10.92.2.99".to_owned();
    let mut terminating = current_direct_member();
    terminating.terminating = true;
    let mut wrong_sa = current_direct_member();
    wrong_sa.service_account = Some("other-sa".to_owned());
    let mut owned = current_direct_member();
    owned.controllers.push(ControllerFact {
        api_version: "agents.x-k8s.io/v1beta1".to_owned(),
        kind: "Sandbox".to_owned(),
        name: "sb-1".to_owned(),
        uid: "uid-live-1".to_owned(),
    });
    let mut no_pool_label = current_direct_member();
    no_pool_label.labels.remove(DIRECT_WARM_POOL_LABEL);
    let mut wrong_env = current_direct_member();
    wrong_env
        .labels
        .insert(LABEL_ENV_ID.to_owned(), "env-other-tenant".to_owned());

    for bad_member in [
        wrong_uid,
        wrong_ip,
        terminating,
        wrong_sa,
        owned,
        no_pool_label,
        wrong_env,
    ] {
        let driver = FakeRuntimeDriver {
            member_facts: std::sync::Mutex::new(Some(bad_member)),
            ..FakeRuntimeDriver::default()
        };
        assert_eq!(
            verify_live_pod_ip(Some(&driver), "dev-sandboxes", "env-123", &record).await,
            None
        );
    }

    // Kubernetes observe_member failure falls back to cluster Service (None).
    let failing = FakeRuntimeDriver::default();
    assert_eq!(
        verify_live_pod_ip(Some(&failing), "dev-sandboxes", "env-123", &record).await,
        None
    );

    // Direct confidential cold Pod (cw-dpool-*, isolation-tier=confidential, no direct-warm-pool)
    // is accepted, while a non-cw-dpool- confidential Pod is refused.
    let mut conf_member = current_direct_member();
    conf_member.labels.remove(DIRECT_WARM_POOL_LABEL);
    conf_member.labels.insert(
        crate::sandbox::direct_pool::ISOLATION_TIER_LABEL.to_owned(),
        crate::sandbox::direct_pool::ISOLATION_TIER_CONFIDENTIAL.to_owned(),
    );
    let conf_driver = FakeRuntimeDriver {
        member_facts: std::sync::Mutex::new(Some(conf_member.clone())),
        ..FakeRuntimeDriver::default()
    };
    assert_eq!(
        verify_live_pod_ip(Some(&conf_driver), "dev-sandboxes", "env-123", &record).await,
        Some("10.92.2.45".to_owned())
    );
    let mut bad_conf_name = conf_member;
    bad_conf_name.name = Some("sandbox-env-123".to_owned());
    let bad_conf_driver = FakeRuntimeDriver {
        member_facts: std::sync::Mutex::new(Some(bad_conf_name)),
        ..FakeRuntimeDriver::default()
    };
    assert_eq!(
        verify_live_pod_ip(Some(&bad_conf_driver), "dev-sandboxes", "env-123", &record).await,
        None
    );
}

#[tokio::test]
async fn verify_live_pod_ip_accepts_verified_claim_probe_and_rejects_mismatched() {
    let record = current_claim_record();
    let valid = FakeRuntimeDriver {
        probe: current_claim_probe(),
        ..FakeRuntimeDriver::default()
    };
    assert_eq!(
        verify_live_pod_ip(Some(&valid), "dev-sandboxes", "env-123", &record).await,
        Some("10.92.2.88".to_owned())
    );

    let mut wrong_uid = current_claim_probe();
    wrong_uid.pod_uid = "uid-recycled".to_owned();
    let mut wrong_ip = current_claim_probe();
    wrong_ip.pod_ip = "10.92.2.99".to_owned();
    let mut wrong_name = current_claim_probe();
    wrong_name.pod_name = "sandbox-other".to_owned();
    let mut not_ready = current_claim_probe();
    not_ready.claim_ready = false;
    let mut not_running = current_claim_probe();
    not_running.pod_phase = "Pending".to_owned();

    for bad_probe in [wrong_uid, wrong_ip, wrong_name, not_ready, not_running] {
        let driver = FakeRuntimeDriver {
            probe: bad_probe,
            ..FakeRuntimeDriver::default()
        };
        assert_eq!(
            verify_live_pod_ip(Some(&driver), "dev-sandboxes", "env-123", &record).await,
            None
        );
    }
}

#[tokio::test]
async fn verify_live_pod_ip_for_uid_requires_exact_expected_pod_uid() {
    let record = current_direct_record();
    let valid = FakeRuntimeDriver {
        member_facts: std::sync::Mutex::new(Some(current_direct_member())),
        ..FakeRuntimeDriver::default()
    };
    assert_eq!(
        verify_live_pod_ip_for_uid(
            Some(&valid),
            "dev-sandboxes",
            "env-123",
            "uid-live-1",
            &record,
        )
        .await,
        Some("10.92.2.45".to_owned())
    );
    assert_eq!(
        verify_live_pod_ip_for_uid(
            Some(&valid),
            "dev-sandboxes",
            "env-123",
            "uid-older-relay",
            &record,
        )
        .await,
        None
    );
    assert_eq!(
        verify_live_pod_ip_for_uid(Some(&valid), "dev-sandboxes", "env-123", "", &record).await,
        None
    );
}

#[test]
fn daemon_session_error_preserves_runtime_failed_precondition_without_upgrade_hint() {
    let cases = [
        (
            "session session-0193f12a-0000-7000-8000-000000000001 is not a PTY session",
            "environment session is not a PTY session",
        ),
        (
            "session is not a PTY session",
            "environment session is not a PTY session",
        ),
        (
            "older terminal output is unavailable; retained history starts at 4096; opt in to history gaps or resume from that cursor",
            "older terminal output is unavailable; retained history starts at 4096; opt in to history gaps or resume from that cursor",
        ),
        (
            "input at offset 128 would skip bytes: the session has written its stream to 64",
            "input at offset 128 would skip bytes: the session has written its stream to 64",
        ),
        (
            "session session-1 is not accepting input",
            "environment session is not accepting input",
        ),
        (
            "session session-1 stopped while accepting input",
            "environment session stopped while accepting input",
        ),
        (
            "the desktop's session takes no input",
            "the desktop's session takes no input",
        ),
        (
            "the browser's session takes no input",
            "the browser's session takes no input",
        ),
        (
            "the desktop's session is restarted by starting the desktop",
            "the desktop's session is restarted by starting the desktop",
        ),
        (
            "the browser's session is restarted by starting the browser",
            "the browser's session is restarted by starting the browser",
        ),
        (
            "the launch environment projection is no longer available after daemon recovery; launch a new session with the required environment overrides",
            "the launch environment projection is no longer available after daemon recovery; launch a new session with the required environment overrides",
        ),
        (
            "session launch cleanup is unconfirmed; restart is unavailable",
            "session launch cleanup is unconfirmed; restart is unavailable",
        ),
        (
            "session process cleanup is unconfirmed; restart is unavailable",
            "session process cleanup is unconfirmed; restart is unavailable",
        ),
        (
            "session launch cancelled before completion",
            "session launch cancelled before completion",
        ),
        (
            "session session-1 is not accepting resize requests",
            "environment session is not accepting resize requests",
        ),
        (
            "session session-1 stopped while resizing",
            "environment session stopped while resizing",
        ),
        (
            "session session-1 has no controllable process",
            "environment session has no controllable process",
        ),
        (
            "platform managed control requires its original incarnation and guardian",
            "environment session is platform-managed and cannot take this request",
        ),
        (
            "member managed restart requires its exact guardian and target-owned generation transaction",
            "environment session is member-managed and cannot take this request",
        ),
    ];

    for (raw, expected) in cases {
        let error = daemon_session_error(tonic::Status::failed_precondition(raw));
        match error {
            AppError::Precondition(message) => {
                assert_eq!(message.as_ref(), expected, "raw status: {raw}");
                assert!(
                    !message.contains("cw daemon repair") && !message.contains("upgrade"),
                    "runtime precondition must not ask for daemon repair: {message}"
                );
            }
            other => panic!("expected Precondition for {raw:?}, got {other:?}"),
        }
    }
}

#[test]
fn daemon_session_error_redacts_unrecognized_failed_precondition_and_keeps_unimplemented_upgrade() {
    let private_cases = [
        "/home/codewire/.codewire is a directory with mode 0775",
        "workload-chosen-text-not-for-callers",
        "older terminal output is unavailable; retained history starts at /etc/passwd; opt in to history gaps or resume from that cursor",
        "input at offset /etc/passwd would skip bytes: the session has written its stream to 64",
        "session /etc/passwd is not a PTY session",
    ];
    for raw in private_cases {
        let error = daemon_session_error(tonic::Status::failed_precondition(raw));
        match &error {
            AppError::Precondition(message) => {
                assert_eq!(message.as_ref(), SESSION_PRECONDITION_FAILED, "raw: {raw}");
                assert!(!message.contains("cw daemon repair"));
                assert!(!message.contains("upgrade"));
            }
            other => panic!("expected fallback Precondition for {raw:?}, got {other:?}"),
        }
        assert!(
            !format!("{error:?}").contains(raw),
            "raw daemon text leaked: {raw}"
        );
    }

    let unimplemented = daemon_session_error(tonic::Status::unimplemented("private-method-name"));
    assert!(matches!(
        &unimplemented,
        AppError::Precondition(message) if message.as_ref() == DAEMON_UPGRADE_REQUIRED
    ));
    assert!(!format!("{unimplemented:?}").contains("private-method-name"));

    let refused_store = daemon_session_error(tonic::Status::data_loss("private-store-path"));
    assert!(matches!(
        &refused_store,
        AppError::Precondition(message) if message.as_ref() == SESSION_STORE_REFUSED
    ));
    assert!(!format!("{refused_store:?}").contains("private-store-path"));
}

#[test]
fn daemon_run_error_only_maps_unimplemented_to_daemon_upgrade_and_redacts_failed_precondition() {
    let private_host_reason = "/private/host/root/workspace is a symlink";
    let precondition = daemon_run_error(tonic::Status::failed_precondition(private_host_reason));
    match &precondition {
        AppError::Precondition(message) => {
            assert_eq!(
                message.as_ref(),
                "environment daemon is not ready; run `cw daemon status`"
            );
            assert!(
                !message.contains("cw daemon repair") && !message.contains("upgrade"),
                "runtime FailedPrecondition must not report upgrade required: {message}"
            );
        }
        other => panic!("expected Precondition for FailedPrecondition, got {other:?}"),
    }
    assert!(
        !format!("{precondition:?}").contains(private_host_reason),
        "raw daemon text leaked: {precondition:?}"
    );

    let unimplemented = daemon_run_error(tonic::Status::unimplemented("private-method-name"));
    assert!(matches!(
        &unimplemented,
        AppError::Precondition(message) if message.as_ref() == DAEMON_UPGRADE_REQUIRED
    ));
    assert!(!format!("{unimplemented:?}").contains("private-method-name"));
}

const TEST_DAEMON_TOKEN: &str = "synthetic-daemon-precondition-token";

struct LiveDaemonHarness {
    channel: Channel,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
    _temp: tempfile::TempDir,
}

impl LiveDaemonHarness {
    async fn spawn(runtime_state: codewire_daemon::service::DaemonRuntimeState) -> Self {
        use codewire_daemon::{Config, DaemonAuthToken, server};
        use tokio::net::TcpListener;
        use tokio::sync::oneshot;
        use tokio_stream::wrappers::TcpListenerStream;

        let temp = tempfile::tempdir().expect("daemon tempdir");
        let workspace_root = temp.path().join("workspace");
        let home_root = temp.path().join("home");
        std::fs::create_dir_all(&workspace_root).expect("workspace root");
        std::fs::create_dir_all(&home_root).expect("home root");
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("daemon listener");
        let address = listener.local_addr().expect("daemon address");
        let config = Config {
            interception: None,
            listen_addr: address.to_string(),
            workspace_root,
            home_root,
            mount_roots: Vec::new(),
            file_roots: Vec::new(),
            auth_token: DaemonAuthToken::new(TEST_DAEMON_TOKEN).expect("test token"),
            process_execution: codewire_daemon::execution::ProcessExecution::Native,
            credential_bridge: None,
            managed_credential_clients: Default::default(),
            host: None,
            launch_projection: None,
            session_working_dir: None,
            sandbox_server_url: None,
            cache_env: Vec::new(),
        };
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let task = tokio::spawn(async move {
            server::serve_grpc_with_incoming_and_runtime_state(
                config,
                runtime_state,
                TcpListenerStream::new(listener),
                async {
                    // Closing the sender also triggers graceful shutdown.
                    let _ = shutdown_rx.await;
                },
            )
            .await
            .expect("serve test daemon");
        });
        let channel = Endpoint::from_shared(format!("http://{address}"))
            .expect("daemon endpoint")
            .connect()
            .await
            .expect("connect test daemon");
        Self {
            channel,
            shutdown: Some(shutdown_tx),
            task,
            _temp: temp,
        }
    }

    async fn shutdown(mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            // Receiver may already be gone if the server exited on drop.
            let _ = shutdown.send(());
        }
        self.task.await.expect("join test daemon");
    }
}

#[tokio::test]
async fn non_pty_resize_against_live_daemon_maps_to_session_precondition() {
    use codewire_daemon::service::DaemonRuntimeState;
    use tokio::sync::mpsc;
    use tokio_stream::wrappers::ReceiverStream;

    let harness = LiveDaemonHarness::spawn(DaemonRuntimeState::ready()).await;
    let mut client = v1::daemon_service_client::DaemonServiceClient::new(harness.channel.clone());
    require_ready_daemon(
        &mut client,
        TEST_DAEMON_TOKEN,
        &[DAEMON_CAPABILITY_SESSIONS, DAEMON_CAPABILITY_ATTACH],
    )
    .await
    .expect("healthy daemon is ready");

    let launched = client
        .launch_session(
            authorize(
                v1::LaunchSessionRequest {
                    command: vec!["/bin/sh".into(), "-c".into(), "exec sleep 30".into()],
                    pty: false,
                    ..Default::default()
                },
                TEST_DAEMON_TOKEN,
            )
            .expect("authorize launch"),
        )
        .await
        .expect("launch non-PTY session")
        .into_inner()
        .session
        .expect("launched session");

    let (input_tx, input_rx) = mpsc::channel(8);
    input_tx
        .send(v1::SessionAttachMessage {
            payload: Some(v1::session_attach_message::Payload::Attach(
                v1::AttachSessionRequest {
                    session_id: launched.session_id.clone(),
                    output_offset: 0,
                    ..Default::default()
                },
            )),
        })
        .await
        .expect("queue attach");
    let mut stream = client
        .attach_session(
            authorize(ReceiverStream::new(input_rx), TEST_DAEMON_TOKEN).expect("authorize"),
        )
        .await
        .expect("open attach stream")
        .into_inner();
    let _initial = tokio::time::timeout(Duration::from_secs(5), stream.message())
        .await
        .expect("initial status deadline")
        .expect("initial status frame");

    input_tx
        .send(v1::SessionAttachMessage {
            payload: Some(v1::session_attach_message::Payload::Resize(
                v1::ResizeRequest {
                    width: 80,
                    height: 24,
                },
            )),
        })
        .await
        .expect("queue non-PTY resize");

    let status = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match stream.message().await {
                Ok(Some(_)) => continue,
                Ok(None) => panic!("stream closed without non-PTY resize error"),
                Err(status) => return status,
            }
        }
    })
    .await
    .expect("resize refusal deadline");
    assert_eq!(status.code(), tonic::Code::FailedPrecondition);

    let mapped = daemon_session_error(status);
    assert!(
        matches!(
            &mapped,
            AppError::Precondition(message)
                if message.as_ref() == "environment session is not a PTY session"
        ),
        "expected non-PTY precondition, got {mapped:?}"
    );

    client
        .stop_session(
            authorize(
                v1::StopSessionRequest {
                    session_id: launched.session_id,
                },
                TEST_DAEMON_TOKEN,
            )
            .expect("authorize stop"),
        )
        .await
        .expect("stop non-PTY session");

    drop(input_tx);
    drop(stream);
    drop(client);
    harness.shutdown().await;
}

#[tokio::test]
async fn require_ready_daemon_maps_unsupported_and_upgrade_required_to_daemon_upgrade() {
    use codewire_daemon::service::DaemonRuntimeState;

    let ready_harness = LiveDaemonHarness::spawn(DaemonRuntimeState::ready()).await;
    let mut ready_client =
        v1::daemon_service_client::DaemonServiceClient::new(ready_harness.channel.clone());
    let unsupported = require_ready_daemon(
        &mut ready_client,
        TEST_DAEMON_TOKEN,
        &["unsupported.capability.v99"],
    )
    .await
    .expect_err("missing capability must fail");
    assert!(
        matches!(
            &unsupported,
            AppError::Precondition(message) if message.as_ref() == DAEMON_UPGRADE_REQUIRED
        ),
        "expected upgrade required for Unsupported, got {unsupported:?}"
    );
    drop(ready_client);
    ready_harness.shutdown().await;

    let upgrade_harness = LiveDaemonHarness::spawn(DaemonRuntimeState::new(
        v1::DaemonState::UpgradeRequired,
        "daemon upgrade required",
        Vec::new(),
    ))
    .await;
    let mut upgrade_client =
        v1::daemon_service_client::DaemonServiceClient::new(upgrade_harness.channel.clone());
    let upgrade_err = require_ready_daemon(
        &mut upgrade_client,
        TEST_DAEMON_TOKEN,
        &[DAEMON_CAPABILITY_SESSIONS],
    )
    .await
    .expect_err("UpgradeRequired must fail");
    assert!(
        matches!(
            &upgrade_err,
            AppError::Precondition(message) if message.as_ref() == DAEMON_UPGRADE_REQUIRED
        ),
        "expected upgrade required for UpgradeRequired, got {upgrade_err:?}"
    );
    drop(upgrade_client);
    upgrade_harness.shutdown().await;
}

#[tokio::test]
async fn daemon_channel_pool_reuses_same_key_and_isolates_environment_ids_and_budgets() {
    let pool = DaemonChannelPool::default();
    let now = Instant::now();
    let endpoint = "http://10.42.0.10:7777";
    let channel = Endpoint::from_static("http://127.0.0.1:1").connect_lazy();

    pool.insert_at(
        "env-a",
        endpoint,
        DaemonRequestBudget::Control,
        channel,
        now,
    );

    assert!(
        pool.get_at("env-a", endpoint, DaemonRequestBudget::Control, now)
            .is_some(),
        "same (environment_id, endpoint, budget) must hit the pool"
    );
    assert!(
        pool.get_at("env-b", endpoint, DaemonRequestBudget::Control, now)
            .is_none(),
        "different environment_id sharing a recycled Pod IP must never reuse a pooled channel"
    );
    assert!(
        pool.get_at("env-a", endpoint, DaemonRequestBudget::Launch, now)
            .is_none(),
        "different request budget must not reuse a pooled channel with the wrong timeout"
    );
    assert!(
        pool.get_at(
            "env-a",
            "http://10.42.0.11:7777",
            DaemonRequestBudget::Control,
            now
        )
        .is_none(),
        "different endpoint must miss"
    );

    pool.invalidate_environment("env-a");
    assert!(
        pool.get_at("env-a", endpoint, DaemonRequestBudget::Control, now)
            .is_none(),
        "invalidate_environment must evict the environment's pooled channels"
    );
}

#[tokio::test]
async fn daemon_channel_pool_expires_idle_entries_and_bounds_capacity() {
    let pool = DaemonChannelPool::default();
    let start = Instant::now();
    let channel = Endpoint::from_static("http://127.0.0.1:1").connect_lazy();

    pool.insert_at(
        "env-ttl",
        "http://10.42.0.20:7777",
        DaemonRequestBudget::Control,
        channel.clone(),
        start,
    );
    assert!(
        pool.get_at(
            "env-ttl",
            "http://10.42.0.20:7777",
            DaemonRequestBudget::Control,
            start + DAEMON_CHANNEL_IDLE_TTL - Duration::from_secs(1),
        )
        .is_some(),
        "entry within idle TTL must remain cached"
    );
    assert!(
        pool.get_at(
            "env-ttl",
            "http://10.42.0.20:7777",
            DaemonRequestBudget::Control,
            start + DAEMON_CHANNEL_IDLE_TTL * 2,
        )
        .is_none(),
        "entry past idle TTL must expire and be evicted"
    );

    for idx in 0..=MAX_DAEMON_CHANNELS {
        pool.insert_at(
            &format!("env-{idx}"),
            "http://10.42.0.30:7777",
            DaemonRequestBudget::Control,
            channel.clone(),
            start + Duration::from_millis(idx as u64),
        );
    }
    let len = pool
        .entries
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .len();
    assert_eq!(len, MAX_DAEMON_CHANNELS, "pool size must stay bounded");
    assert!(
        pool.get_at(
            "env-0",
            "http://10.42.0.30:7777",
            DaemonRequestBudget::Control,
            start + Duration::from_millis(MAX_DAEMON_CHANNELS as u64),
        )
        .is_none(),
        "oldest entry must be evicted when pool reaches MAX_DAEMON_CHANNELS"
    );
}

#[tokio::test]
async fn daemon_channel_pool_caches_ready_capabilities_and_evicts_on_ttl_or_invalidation() {
    let pool = DaemonChannelPool::default();
    let now = Instant::now();
    let endpoint = "http://10.42.0.40:7777";
    let channel = Endpoint::from_static("http://127.0.0.1:1").connect_lazy();

    pool.insert_at(
        "env-cap",
        endpoint,
        DaemonRequestBudget::Control,
        channel,
        now,
    );

    // Non-Ready capabilities must never be cached.
    pool.record_capabilities_at(
        "env-cap",
        endpoint,
        DaemonRequestBudget::Control,
        v1::GetCapabilitiesResponse {
            protocol_version: DAEMON_PROTOCOL_VERSION,
            minimum_protocol_version: DAEMON_PROTOCOL_VERSION,
            daemon_version: "test".into(),
            capabilities: vec!["exec".into()],
            state: v1::DaemonState::Starting as i32,
            message: "starting".into(),
            ..Default::default()
        },
        now,
    );
    assert!(
        pool.capabilities_at("env-cap", endpoint, DaemonRequestBudget::Control, now)
            .is_none(),
        "non-Ready capabilities must not be cached"
    );

    // Ready capabilities are cached strictly by (environment_id, endpoint, budget).
    pool.record_capabilities_at(
        "env-cap",
        endpoint,
        DaemonRequestBudget::Control,
        v1::GetCapabilitiesResponse {
            protocol_version: DAEMON_PROTOCOL_VERSION,
            minimum_protocol_version: DAEMON_PROTOCOL_VERSION,
            daemon_version: "test".into(),
            capabilities: vec!["exec".into()],
            state: v1::DaemonState::Ready as i32,
            message: String::new(),
            ..Default::default()
        },
        now,
    );
    assert!(
        pool.capabilities_at("env-cap", endpoint, DaemonRequestBudget::Control, now)
            .is_some(),
        "Ready capabilities must hit for the same key"
    );
    assert!(
        pool.capabilities_at("env-other", endpoint, DaemonRequestBudget::Control, now)
            .is_none(),
        "different environment_id must never read another environment's cached capabilities"
    );
    assert!(
        pool.capabilities_at(
            "env-cap",
            endpoint,
            DaemonRequestBudget::Control,
            now + DAEMON_CHANNEL_IDLE_TTL,
        )
        .is_none(),
        "cached capabilities must expire at idle TTL"
    );
}

#[tokio::test]
async fn evict_daemon_channels_on_upstream_error_evicts_only_on_upstream_failures() {
    let env_id = "env-evict-test-unique";
    let endpoint = "http://10.42.0.55:7777";
    let channel = Endpoint::from_static("http://127.0.0.1:1").connect_lazy();

    daemon_channel_pool().insert_at(
        env_id,
        endpoint,
        DaemonRequestBudget::Control,
        channel.clone(),
        Instant::now(),
    );
    assert!(has_cached_daemon_channel(
        env_id,
        endpoint,
        DaemonRequestBudget::Control
    ));

    // Ok and non-transport errors must retain the healthy pooled channel.
    let ok_res = evict_daemon_channels_on_upstream_error(env_id, Ok::<_, AppError>(42));
    assert_eq!(ok_res.unwrap(), 42);
    assert!(has_cached_daemon_channel(
        env_id,
        endpoint,
        DaemonRequestBudget::Control
    ));

    let not_found_res = evict_daemon_channels_on_upstream_error(
        env_id,
        Err::<(), _>(AppError::NotFound("gone".into())),
    );
    assert!(matches!(not_found_res, Err(AppError::NotFound(_))));
    assert!(has_cached_daemon_channel(
        env_id,
        endpoint,
        DaemonRequestBudget::Control
    ));

    // Upstream transport/timeout errors must evict the pooled channel immediately.
    let upstream_res = evict_daemon_channels_on_upstream_error(
        env_id,
        Err::<(), _>(AppError::Upstream(
            "environment daemon is unavailable".into(),
        )),
    );
    assert!(matches!(upstream_res, Err(AppError::Upstream(_))));
    assert!(
        !has_cached_daemon_channel(env_id, endpoint, DaemonRequestBudget::Control),
        "upstream failure must evict the pooled channel immediately"
    );
}

#[test]
fn daemon_http2_keepalive_detects_dead_connections_well_within_idle_ttl() {
    assert!(
        DAEMON_HTTP2_KEEP_ALIVE_INTERVAL + DAEMON_HTTP2_KEEP_ALIVE_TIMEOUT
            < DAEMON_CHANNEL_IDLE_TTL / 2
    );
}

#[tokio::test]
async fn connect_metal_daemon_channel_pools_channel_and_caches_capabilities_until_invalidated() {
    let env_id = "env-metal-pool-test";
    let ns = crate::sandbox::template::RUNTIME_PROFILE_METAL_V2;
    let pool_endpoint = metal_daemon_pool_endpoint(ns, env_id);
    invalidate_daemon_channels_for_environment(env_id);

    let (client_1, _server_1) = tokio::io::duplex(4096);
    let (client_2, _server_2) = tokio::io::duplex(4096);
    let driver = FakeRuntimeDriver::default();
    {
        let mut streams = driver
            .daemon_streams
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        streams.push_back(crate::runtime::RuntimeStream::from_stream(client_1));
        streams.push_back(crate::runtime::RuntimeStream::from_stream(client_2));
    }

    let _ch1 = connect_metal_daemon_channel(&driver, ns, env_id, DaemonRequestBudget::Control)
        .await
        .expect("first metal channel connect");
    assert_eq!(
        driver
            .daemon_stream_calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len(),
        1
    );
    assert!(has_cached_daemon_channel(
        env_id,
        &pool_endpoint,
        DaemonRequestBudget::Control
    ));

    // Second connect for the same environment must reuse the pooled channel
    // without opening a second vsock/H2 tunnel.
    let _ch2 = connect_metal_daemon_channel(&driver, ns, env_id, DaemonRequestBudget::Control)
        .await
        .expect("second metal channel connect hits pool");
    assert_eq!(
        driver
            .daemon_stream_calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len(),
        1
    );

    // Capabilities recorded against the canonical metal pool key must be
    // retained on the pooled channel entry.
    let ready_caps = v1::GetCapabilitiesResponse {
        state: v1::DaemonState::Ready as i32,
        protocol_version: DAEMON_PROTOCOL_VERSION,
        minimum_protocol_version: DAEMON_PROTOCOL_VERSION,
        capabilities: vec![DAEMON_CAPABILITY_FILES.to_owned()],
        ..Default::default()
    };
    record_daemon_capabilities(
        env_id,
        &pool_endpoint,
        DaemonRequestBudget::Control,
        ready_caps.clone(),
    );
    assert_eq!(
        cached_daemon_capabilities(env_id, &pool_endpoint, DaemonRequestBudget::Control),
        Some(ready_caps)
    );

    // Invalidation must evict both the pooled channel and its capabilities so
    // the next call opens a fresh tunnel.
    invalidate_daemon_channels_for_environment(env_id);
    assert!(!has_cached_daemon_channel(
        env_id,
        &pool_endpoint,
        DaemonRequestBudget::Control
    ));
    assert_eq!(
        cached_daemon_capabilities(env_id, &pool_endpoint, DaemonRequestBudget::Control),
        None
    );
    let _ch3 = connect_metal_daemon_channel(&driver, ns, env_id, DaemonRequestBudget::Control)
        .await
        .expect("connect after invalidation opens fresh tunnel");
    assert_eq!(
        driver
            .daemon_stream_calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len(),
        2
    );
    invalidate_daemon_channels_for_environment(env_id);
}

#[tokio::test]
async fn daemon_channel_pool_healthy_pod_uid_fast_path_and_fail_closed() {
    let pool = DaemonChannelPool::default();
    let now = Instant::now();
    let endpoint = "http://10.0.0.42:7777";
    let channel = Endpoint::from_static("http://127.0.0.1:1").connect_lazy();
    let ready_caps = v1::GetCapabilitiesResponse {
        state: v1::DaemonState::Ready as i32,
        protocol_version: DAEMON_PROTOCOL_VERSION,
        minimum_protocol_version: DAEMON_PROTOCOL_VERSION,
        capabilities: vec![DAEMON_CAPABILITY_FILES.to_owned()],
        ..Default::default()
    };

    // Missing entry fails closed.
    assert!(!pool.has_healthy_channel_for_pod_at(
        "env-1",
        endpoint,
        DaemonRequestBudget::Control,
        "pod-uid-1",
        now,
    ));

    // Entry without Ready capabilities or pod_uid fails closed.
    pool.insert_at(
        "env-1",
        endpoint,
        DaemonRequestBudget::Control,
        channel,
        now,
    );
    assert!(!pool.has_healthy_channel_for_pod_at(
        "env-1",
        endpoint,
        DaemonRequestBudget::Control,
        "pod-uid-1",
        now,
    ));

    // Ready capabilities alone without attested pod_uid still fails closed.
    pool.record_capabilities_at(
        "env-1",
        endpoint,
        DaemonRequestBudget::Control,
        ready_caps,
        now,
    );
    assert!(!pool.has_healthy_channel_for_pod_at(
        "env-1",
        endpoint,
        DaemonRequestBudget::Control,
        "pod-uid-1",
        now,
    ));

    // Recording exact pod_uid enables the fast-path only for that pod_uid.
    pool.record_pod_uid_at(
        "env-1",
        endpoint,
        DaemonRequestBudget::Control,
        "pod-uid-1",
        now,
    );
    assert!(pool.has_healthy_channel_for_pod_at(
        "env-1",
        endpoint,
        DaemonRequestBudget::Control,
        "pod-uid-1",
        now,
    ));
    assert!(!pool.has_healthy_channel_for_pod_at(
        "env-1",
        endpoint,
        DaemonRequestBudget::Control,
        "pod-uid-other",
        now,
    ));
    assert!(!pool.has_healthy_channel_for_pod_at(
        "env-1",
        endpoint,
        DaemonRequestBudget::Control,
        "",
        now,
    ));

    // Expired TTL fails closed and evicts the entry.
    assert!(!pool.has_healthy_channel_for_pod_at(
        "env-1",
        endpoint,
        DaemonRequestBudget::Control,
        "pod-uid-1",
        now + DAEMON_CHANNEL_IDLE_TTL,
    ));
}

#[tokio::test]
async fn metal_v2_suspend_transport_retry_and_dead_channel_eviction() {
    let consumed = tonic::Status::unknown("metal-v2 daemon tunnel already consumed");
    assert!(suspend::is_retryable_daemon_transport_status(&consumed));
    assert!(suspend::is_retryable_daemon_transport_status(
        &tonic::Status::unavailable("transport closed")
    ));
    assert!(!suspend::is_retryable_daemon_transport_status(
        &tonic::Status::unimplemented("this daemon can't suspend")
    ));
    assert!(!suspend::is_retryable_daemon_transport_status(
        &tonic::Status::failed_precondition("not in frozen workload")
    ));
    assert!(!suspend::is_retryable_daemon_transport_status(
        &tonic::Status::unauthenticated("bad token")
    ));

    // When a pooled metal-v2 daemon tunnel closes (e.g. VM paused/resumed),
    // the next connect must evict the dead channel and open a fresh stream
    // instead of reusing the consumed single-use tunnel.
    let env_id = "env-metal-closed-evict-test";
    let ns = crate::sandbox::template::RUNTIME_PROFILE_METAL_V2;
    invalidate_daemon_channels_for_environment(env_id);

    let (client_1, server_1) = tokio::io::duplex(4096);
    let (client_2, _server_2) = tokio::io::duplex(4096);
    let driver = FakeRuntimeDriver::default();
    {
        let mut streams = driver
            .daemon_streams
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        streams.push_back(crate::runtime::RuntimeStream::from_stream(client_1));
        streams.push_back(crate::runtime::RuntimeStream::from_stream(client_2));
    }

    let _ch1 = connect_metal_daemon_channel(&driver, ns, env_id, DaemonRequestBudget::Control)
        .await
        .expect("initial metal tunnel connect");
    assert_eq!(
        driver
            .daemon_stream_calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len(),
        1
    );

    // Drop the server end so the HTTP/2 connection over tunnel #1 closes.
    drop(server_1);
    tokio::task::yield_now().await;
    tokio::time::sleep(Duration::from_millis(20)).await;

    let _ch2 = connect_metal_daemon_channel(&driver, ns, env_id, DaemonRequestBudget::Control)
        .await
        .expect("reconnect after tunnel close opens fresh stream");
    assert_eq!(
        driver
            .daemon_stream_calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len(),
        2,
        "dead pooled metal-v2 channel must be evicted so a fresh daemon_stream is opened"
    );
    invalidate_daemon_channels_for_environment(env_id);
}

#[tokio::test]
async fn connect_metal_daemon_channel_confidential_bypass_never_pools_and_refuses_exec() {
    assert_eq!(
        DaemonPoolPolicy::from_isolation_tier(
            crate::sandbox::template::RUNTIME_PROFILE_CONFIDENTIAL
        ),
        DaemonPoolPolicy::ConfidentialBypass
    );
    assert_eq!(
        DaemonPoolPolicy::from_isolation_tier("standard"),
        DaemonPoolPolicy::Pooled
    );

    let env_id = "env-metal-confidential-no-pool";
    let ns = crate::sandbox::template::RUNTIME_PROFILE_METAL_V2;
    let pool_endpoint = metal_daemon_pool_endpoint(ns, env_id);
    invalidate_daemon_channels_for_environment(env_id);

    let (client_1, _server_1) = tokio::io::duplex(4096);
    let (client_2, _server_2) = tokio::io::duplex(4096);
    let driver = FakeRuntimeDriver::default();
    {
        let mut streams = driver
            .daemon_streams
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        streams.push_back(crate::runtime::RuntimeStream::from_stream(client_1));
        streams.push_back(crate::runtime::RuntimeStream::from_stream(client_2));
    }

    let _ch1 = connect_metal_daemon_channel_for_claim(
        &driver,
        ns,
        env_id,
        Some("claim-conf-1"),
        DaemonPoolPolicy::ConfidentialBypass,
        DaemonRequestBudget::Control,
    )
    .await
    .expect("first confidential connect");
    let _ch2 = connect_metal_daemon_channel_for_claim(
        &driver,
        ns,
        env_id,
        Some("claim-conf-1"),
        DaemonPoolPolicy::ConfidentialBypass,
        DaemonRequestBudget::Control,
    )
    .await
    .expect("second confidential connect must open a fresh stream");

    assert_eq!(
        driver
            .daemon_stream_calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len(),
        2,
        "confidential SEV-SNP sandboxes must never reuse a pooled daemon channel"
    );
    assert!(
        !has_cached_daemon_channel_for_claim(
            env_id,
            Some("claim-conf-1"),
            &pool_endpoint,
            DaemonRequestBudget::Control
        ),
        "confidential SEV-SNP channel must never be stored in DaemonChannelPool"
    );

    let exec_err = connect_metal_exec_daemon_channel_for_claim(
        &driver,
        ns,
        env_id,
        Some("claim-conf-1"),
        DaemonPoolPolicy::ConfidentialBypass,
        DaemonRequestBudget::Stream,
    )
    .await
    .expect_err("confidential SEV-SNP exec channel must fail closed");
    assert!(
        matches!(exec_err, AppError::Precondition(ref msg) if msg == CONFIDENTIAL_EXEC_REFUSAL),
        "expected CONFIDENTIAL_EXEC_REFUSAL, got {exec_err:?}"
    );
    invalidate_daemon_channels_for_environment(env_id);
}

#[tokio::test]
async fn daemon_channel_pool_invalidates_prior_generation_on_claim_uid_bump() {
    let pool = DaemonChannelPool::default();
    let now = Instant::now();
    let env_id = "env-claim-gen-bump";
    let endpoint =
        metal_exec_daemon_pool_endpoint(crate::sandbox::template::RUNTIME_PROFILE_METAL_V2, env_id);
    let ch_gen1 = Endpoint::from_static("http://127.0.0.1:1").connect_lazy();
    let ch_gen2 = Endpoint::from_static("http://127.0.0.1:2").connect_lazy();

    pool.insert_for_claim_with_closed_at(
        env_id,
        Some("claim-uid-gen-1"),
        &endpoint,
        DaemonRequestBudget::Stream,
        ch_gen1,
        None,
        now,
    );
    pool.record_capabilities_for_claim_at(
        env_id,
        Some("claim-uid-gen-1"),
        &endpoint,
        DaemonRequestBudget::Stream,
        metal_v2_default_exec_capabilities(),
        now,
    );

    assert!(
        pool.get_for_claim_at(
            env_id,
            Some("claim-uid-gen-1"),
            &endpoint,
            DaemonRequestBudget::Stream,
            now
        )
        .is_some()
    );
    assert!(
        pool.get_for_claim_at(
            env_id,
            Some("claim-uid-gen-2"),
            &endpoint,
            DaemonRequestBudget::Stream,
            now
        )
        .is_none(),
        "bumped claim_uid/generation must miss the prior generation's pooled channel"
    );

    // Inserting the new generation immediately evicts the superseded generation.
    pool.insert_for_claim_with_closed_at(
        env_id,
        Some("claim-uid-gen-2"),
        &endpoint,
        DaemonRequestBudget::Stream,
        ch_gen2,
        None,
        now + Duration::from_millis(5),
    );
    assert!(
        pool.get_for_claim_at(
            env_id,
            Some("claim-uid-gen-1"),
            &endpoint,
            DaemonRequestBudget::Stream,
            now + Duration::from_millis(5)
        )
        .is_none(),
        "superseded generation must be evicted when the new claim_uid is inserted"
    );
    assert!(
        pool.get_for_claim_at(
            env_id,
            Some("claim-uid-gen-2"),
            &endpoint,
            DaemonRequestBudget::Stream,
            now + Duration::from_millis(5)
        )
        .is_some()
    );
}

#[test]
fn metal_v2_default_exec_capabilities_advertises_ready_exec_and_pty() {
    let caps = metal_v2_default_exec_capabilities();
    assert_eq!(
        v1::DaemonState::try_from(caps.state).ok(),
        Some(v1::DaemonState::Ready)
    );
    assert_eq!(caps.protocol_version, DAEMON_PROTOCOL_VERSION);
    assert_eq!(caps.minimum_protocol_version, DAEMON_PROTOCOL_VERSION);
    assert!(
        caps.capabilities
            .iter()
            .any(|c| c == DAEMON_CAPABILITY_EXEC)
    );
    assert!(caps.capabilities.iter().any(|c| c == DAEMON_CAPABILITY_PTY));
}

#[tokio::test]
async fn daemon_channel_pool_enforces_lru_bound_and_promotes_recently_used() {
    let pool = DaemonChannelPool::default();
    let base = Instant::now();
    for idx in 0..MAX_DAEMON_CHANNELS {
        let env_id = format!("env-lru-{idx}");
        let claim = format!("claim-{idx}");
        let endpoint =
            metal_daemon_pool_endpoint(crate::sandbox::template::RUNTIME_PROFILE_METAL_V2, &env_id);
        let ch = Endpoint::from_static("http://127.0.0.1:1").connect_lazy();
        pool.insert_for_claim_with_closed_at(
            &env_id,
            Some(&claim),
            &endpoint,
            DaemonRequestBudget::Control,
            ch,
            None,
            base + Duration::from_micros(u64::try_from(idx).unwrap()),
        );
    }

    // Touch env-lru-0 so env-lru-1 becomes the least-recently-used entry.
    let ep0 = metal_daemon_pool_endpoint(
        crate::sandbox::template::RUNTIME_PROFILE_METAL_V2,
        "env-lru-0",
    );
    let touch_at = base + Duration::from_secs(1);
    assert!(
        pool.get_for_claim_at(
            "env-lru-0",
            Some("claim-0"),
            &ep0,
            DaemonRequestBudget::Control,
            touch_at,
        )
        .is_some()
    );

    // Insert one more entry beyond MAX_DAEMON_CHANNELS.
    let overflow_ep = metal_daemon_pool_endpoint(
        crate::sandbox::template::RUNTIME_PROFILE_METAL_V2,
        "env-lru-overflow",
    );
    let overflow_ch = Endpoint::from_static("http://127.0.0.1:2").connect_lazy();
    let insert_at = base + Duration::from_secs(2);
    pool.insert_for_claim_with_closed_at(
        "env-lru-overflow",
        Some("claim-overflow"),
        &overflow_ep,
        DaemonRequestBudget::Control,
        overflow_ch,
        None,
        insert_at,
    );

    assert_eq!(
        pool.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len(),
        MAX_DAEMON_CHANNELS,
        "pool must remain strictly bounded to MAX_DAEMON_CHANNELS"
    );
    assert!(
        pool.get_for_claim_at(
            "env-lru-0",
            Some("claim-0"),
            &ep0,
            DaemonRequestBudget::Control,
            insert_at,
        )
        .is_some(),
        "recently-touched entry must survive LRU eviction"
    );
    let ep1 = metal_daemon_pool_endpoint(
        crate::sandbox::template::RUNTIME_PROFILE_METAL_V2,
        "env-lru-1",
    );
    assert!(
        pool.get_for_claim_at(
            "env-lru-1",
            Some("claim-1"),
            &ep1,
            DaemonRequestBudget::Control,
            insert_at,
        )
        .is_none(),
        "least-recently-used entry must be evicted when bound is exceeded"
    );
}

fn spawn_test_daemon_over_duplex(
    token: &str,
    stream: tokio::io::DuplexStream,
) -> (tokio::task::JoinHandle<()>, tempfile::TempDir) {
    let temp = tempfile::tempdir().expect("tempdir");
    let config = codewire_daemon::Config {
        interception: None,
        listen_addr: "unused:0".into(),
        workspace_root: temp.path().to_path_buf(),
        home_root: temp.path().to_path_buf(),
        mount_roots: Vec::new(),
        file_roots: Vec::new(),
        auth_token: codewire_daemon::DaemonAuthToken::new(token).expect("valid token"),
        process_execution: codewire_daemon::execution::ProcessExecution::Native,
        credential_bridge: None,
        managed_credential_clients: Default::default(),
        host: None,
        launch_projection: None,
        session_working_dir: None,
        sandbox_server_url: None,
        cache_env: Vec::new(),
    };
    let daemon = codewire_daemon::service::DaemonServiceImpl::new(config);
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<tokio::io::DuplexStream, std::io::Error>>(1);
    tx.try_send(Ok(stream)).expect("queue duplex stream");
    let handle = tokio::spawn(async move {
        let _keep_tx = tx;
        let _ = tonic::transport::Server::builder()
            .add_service(v1::daemon_service_server::DaemonServiceServer::new(daemon))
            .serve_with_incoming(tokio_stream::wrappers::ReceiverStream::new(rx))
            .await;
    });
    (handle, temp)
}

#[tokio::test]
async fn environment_daemon_status_for_metal_warms_claim_keyed_pool_and_bypasses_confidential() {
    let ns = crate::sandbox::template::RUNTIME_PROFILE_METAL_V2;
    let token = "test-metal-readiness-token";

    // 1. Standard non-confidential sandbox: readiness probe warms the claim-keyed
    //    channel, capabilities, and pod_uid for immediate reuse by the first RPC.
    let env_id = "env-metal-readiness-handoff";
    let claim_uid = "claim-readiness-1";
    let pool_endpoint = metal_daemon_pool_endpoint(ns, env_id);
    invalidate_daemon_channels_for_environment(env_id);

    let (client_1, server_1) = tokio::io::duplex(64 * 1024);
    let (h1, _t1) = spawn_test_daemon_over_duplex(token, server_1);
    let driver = FakeRuntimeDriver::default();
    driver
        .daemon_streams
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push_back(crate::runtime::RuntimeStream::from_stream(client_1));

    let status = environment_daemon_status_for_metal_with_token(
        &driver,
        ns,
        env_id,
        Some(claim_uid),
        DaemonPoolPolicy::Pooled,
        token.to_owned(),
    )
    .await
    .expect("standard metal readiness status");
    assert_eq!(status.state, v1::DaemonState::Ready);
    assert!(
        has_cached_daemon_channel_for_claim(
            env_id,
            Some(claim_uid),
            &pool_endpoint,
            DaemonRequestBudget::Control,
        ),
        "readiness probe must populate claim-keyed channel pool"
    );
    assert!(
        cached_daemon_capabilities_for_claim(
            env_id,
            Some(claim_uid),
            &pool_endpoint,
            DaemonRequestBudget::Control,
        )
        .is_some(),
        "readiness probe must cache Ready capabilities under claim_uid"
    );
    assert!(
        has_healthy_daemon_channel_for_pod(
            env_id,
            &pool_endpoint,
            DaemonRequestBudget::Control,
            claim_uid,
        ),
        "readiness probe must satisfy healthy pod-channel fast path"
    );
    // First post-create RPC with the same claim_uid reuses the warmed tunnel.
    let _reused = connect_metal_daemon_channel_for_claim(
        &driver,
        ns,
        env_id,
        Some(claim_uid),
        DaemonPoolPolicy::Pooled,
        DaemonRequestBudget::Control,
    )
    .await
    .expect("reuse warmed metal daemon channel");
    assert_eq!(
        driver
            .daemon_stream_calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len(),
        1,
        "first post-create RPC must reuse the channel warmed during readiness"
    );
    // A bumped claim_uid must miss capabilities and healthy-pod checks.
    assert!(
        cached_daemon_capabilities_for_claim(
            env_id,
            Some("claim-readiness-2"),
            &pool_endpoint,
            DaemonRequestBudget::Control,
        )
        .is_none()
    );
    assert!(!has_healthy_daemon_channel_for_pod(
        env_id,
        &pool_endpoint,
        DaemonRequestBudget::Control,
        "claim-readiness-2",
    ));
    invalidate_daemon_channels_for_environment(env_id);
    h1.abort();

    // 2. Confidential SEV-SNP sandbox (#8399): strictly bypasses pool and
    //    never caches channels or capabilities.
    let conf_env = "env-metal-readiness-confidential";
    let conf_claim = "claim-conf-readiness-1";
    let conf_endpoint = metal_daemon_pool_endpoint(ns, conf_env);
    invalidate_daemon_channels_for_environment(conf_env);

    let (c_client_1, c_server_1) = tokio::io::duplex(64 * 1024);
    let (c_client_2, c_server_2) = tokio::io::duplex(64 * 1024);
    let (ch1, _ct1) = spawn_test_daemon_over_duplex(token, c_server_1);
    let (ch2, _ct2) = spawn_test_daemon_over_duplex(token, c_server_2);
    let conf_driver = FakeRuntimeDriver::default();
    {
        let mut streams = conf_driver
            .daemon_streams
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        streams.push_back(crate::runtime::RuntimeStream::from_stream(c_client_1));
        streams.push_back(crate::runtime::RuntimeStream::from_stream(c_client_2));
    }

    for _ in 0..2 {
        let conf_status = environment_daemon_status_for_metal_with_token(
            &conf_driver,
            ns,
            conf_env,
            Some(conf_claim),
            DaemonPoolPolicy::ConfidentialBypass,
            token.to_owned(),
        )
        .await
        .expect("confidential readiness status");
        assert_eq!(conf_status.state, v1::DaemonState::Ready);
    }
    assert_eq!(
        conf_driver
            .daemon_stream_calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len(),
        2,
        "confidential SEV-SNP readiness probes must open a fresh stream every time"
    );
    assert!(!has_cached_daemon_channel_for_claim(
        conf_env,
        Some(conf_claim),
        &conf_endpoint,
        DaemonRequestBudget::Control,
    ));
    assert!(
        cached_daemon_capabilities_for_claim(
            conf_env,
            Some(conf_claim),
            &conf_endpoint,
            DaemonRequestBudget::Control,
        )
        .is_none()
    );
    assert!(!has_healthy_daemon_channel_for_pod(
        conf_env,
        &conf_endpoint,
        DaemonRequestBudget::Control,
        conf_claim,
    ));
    invalidate_daemon_channels_for_environment(conf_env);
    ch1.abort();
    ch2.abort();
}
