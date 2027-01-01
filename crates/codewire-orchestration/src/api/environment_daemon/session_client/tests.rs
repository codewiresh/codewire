use std::sync::Arc;

use codewire_daemon::service::DaemonServiceImpl;
use codewire_daemon::{Config, DaemonAuthToken};
use codewire_daemon_proto::daemon::v1;
use codewire_orchestration_core::runtime::RuntimeStream;
use codewire_orchestration_core::runtime::fake::FakeRuntimeDriver;
use codewire_orchestration_core::sandbox::template::{
    RUNTIME_PROFILE_CONFIDENTIAL, RUNTIME_PROFILE_METAL_V2,
};
use codewire_server_core::AppError;
use sqlx::postgres::PgPoolOptions;
use tokio::io::DuplexStream;

use super::*;
use crate::api::proxy::{RunningTarget, SandboxTarget};
use crate::worker::environment_auth::{WorkspaceCredentialScope, daemon_credential_for};

fn spawn_duplex_daemon(
    token: &str,
    stream: DuplexStream,
) -> (tokio::task::JoinHandle<()>, tempfile::TempDir) {
    let temp = tempfile::tempdir().expect("tempdir");
    let config = Config {
        interception: None,
        listen_addr: "unused:0".into(),
        workspace_root: temp.path().to_path_buf(),
        home_root: temp.path().to_path_buf(),
        mount_roots: Vec::new(),
        file_roots: Vec::new(),
        auth_token: DaemonAuthToken::new(token).expect("valid token"),
        process_execution: codewire_daemon::execution::ProcessExecution::Native,
        credential_bridge: None,
        managed_credential_clients: Default::default(),
        host: None,
        launch_projection: None,
        session_working_dir: None,
        sandbox_server_url: None,
        cache_env: Vec::new(),
    };
    let daemon = DaemonServiceImpl::new(config);
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<DuplexStream, std::io::Error>>(1);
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

async fn test_state_with_driver(driver: Arc<FakeRuntimeDriver>) -> ApiState {
    let pool = PgPoolOptions::new()
        .connect_lazy("postgres://127.0.0.1:1/unused")
        .expect("lazy pool");
    let mut state = crate::api::test_state::offline(pool).await;
    state.runtime = Some(driver);
    state
}

fn metal_sandbox_target(env_id: &str, pod_uid: &str, isolation_tier: &str) -> SandboxTarget {
    SandboxTarget {
        environment_id: env_id.to_owned(),
        namespace: RUNTIME_PROFILE_METAL_V2.to_owned(),
        pod_name: format!("sandbox-{env_id}"),
        pod_ip: "100.64.1.10".to_owned(),
        isolation_tier: isolation_tier.to_owned(),
        node_name: "metal-node-a".to_owned(),
        daemon_binding: Some((pod_uid.to_owned(), WorkspaceCredentialScope::Pod)),
    }
}

#[tokio::test]
async fn bridge_client_pools_claim_keyed_metal_channel_and_caches_capabilities() {
    let env_id = "env-session-client-metal-pool";
    let pod_uid = "claim-uid-session-1";
    let endpoint = crate::daemon_rpc::metal_daemon_pool_endpoint(RUNTIME_PROFILE_METAL_V2, env_id);
    crate::daemon_rpc::invalidate_daemon_channels_for_environment(env_id);

    let driver = Arc::new(FakeRuntimeDriver::default());
    let state = test_state_with_driver(Arc::clone(&driver)).await;
    let token = daemon_credential_for(
        &state.session_secret,
        env_id,
        pod_uid,
        WorkspaceCredentialScope::Pod,
    )
    .expect("derive daemon token");

    let (client_stream, server_stream) = tokio::io::duplex(64 * 1024);
    let (server_handle, _temp) = spawn_duplex_daemon(&token, server_stream);
    driver
        .daemon_streams
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push_back(RuntimeStream::from_stream(client_stream));

    let target = metal_sandbox_target(env_id, pod_uid, "standard");

    let _client_1 = connect_environment_daemon_bridge_client(&state, &target)
        .await
        .expect("first bridge client");
    assert_eq!(
        driver
            .daemon_stream_calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len(),
        1
    );
    assert!(
        crate::daemon_rpc::cached_daemon_capabilities_for_claim(
            env_id,
            Some(pod_uid),
            &endpoint,
            DaemonRequestBudget::Control,
        )
        .is_some(),
        "bridge client must cache verified Ready capabilities under claim pod_uid"
    );
    assert!(
        crate::daemon_rpc::has_healthy_daemon_channel_for_pod(
            env_id,
            &endpoint,
            DaemonRequestBudget::Control,
            pod_uid,
        ),
        "bridge client must satisfy healthy pod-channel fast path"
    );
    assert!(daemon_channel_is_cached(
        &state,
        &RunningTarget::Sandbox(metal_sandbox_target(env_id, pod_uid, "standard")),
        DaemonRequestBudget::Control,
    ));
    assert!(
        !daemon_channel_is_cached(
            &state,
            &RunningTarget::Sandbox(metal_sandbox_target(
                env_id,
                "claim-uid-session-2",
                "standard",
            )),
            DaemonRequestBudget::Control,
        ),
        "bumped claim pod_uid must not report a cached channel"
    );

    // Second bridge client reuses the exact pooled channel with zero new streams.
    let _client_2 = connect_environment_daemon_bridge_client(&state, &target)
        .await
        .expect("second bridge client reuses pooled channel");
    assert_eq!(
        driver
            .daemon_stream_calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len(),
        1,
        "second standard bridge client must reuse pooled claim-keyed channel"
    );

    crate::daemon_rpc::invalidate_daemon_channels_for_environment(env_id);
    server_handle.abort();
}

#[tokio::test]
async fn confidential_sev_snp_target_bypasses_bridge_pool_and_refuses_exec() {
    let env_id = "env-session-client-sev-snp";
    let pod_uid = "claim-uid-sev-snp-1";
    let endpoint = crate::daemon_rpc::metal_daemon_pool_endpoint(RUNTIME_PROFILE_METAL_V2, env_id);
    crate::daemon_rpc::invalidate_daemon_channels_for_environment(env_id);

    let driver = Arc::new(FakeRuntimeDriver::default());
    let state = test_state_with_driver(Arc::clone(&driver)).await;
    let token = daemon_credential_for(
        &state.session_secret,
        env_id,
        pod_uid,
        WorkspaceCredentialScope::Pod,
    )
    .expect("derive daemon token");

    let (c1, s1) = tokio::io::duplex(64 * 1024);
    let (c2, s2) = tokio::io::duplex(64 * 1024);
    let (h1, _t1) = spawn_duplex_daemon(&token, s1);
    let (h2, _t2) = spawn_duplex_daemon(&token, s2);
    {
        let mut streams = driver
            .daemon_streams
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        streams.push_back(RuntimeStream::from_stream(c1));
        streams.push_back(RuntimeStream::from_stream(c2));
    }

    let target = metal_sandbox_target(env_id, pod_uid, RUNTIME_PROFILE_CONFIDENTIAL);

    let _client_1 = connect_environment_daemon_bridge_client(&state, &target)
        .await
        .expect("first confidential bridge client");
    let _client_2 = connect_environment_daemon_bridge_client(&state, &target)
        .await
        .expect("second confidential bridge client");
    assert_eq!(
        driver
            .daemon_stream_calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len(),
        2,
        "confidential SEV-SNP targets must never reuse a pooled daemon channel"
    );
    assert!(!daemon_channel_is_cached(
        &state,
        &RunningTarget::Sandbox(metal_sandbox_target(
            env_id,
            pod_uid,
            RUNTIME_PROFILE_CONFIDENTIAL,
        )),
        DaemonRequestBudget::Control,
    ));
    assert!(
        crate::daemon_rpc::cached_daemon_capabilities_for_claim(
            env_id,
            Some(pod_uid),
            &endpoint,
            DaemonRequestBudget::Control,
        )
        .is_none(),
        "confidential SEV-SNP targets must never cache capabilities in DaemonChannelPool"
    );

    let exec_err = connect_environment_exec_daemon_bridge_client(&state, &target)
        .await
        .err()
        .expect("confidential SEV-SNP exec must fail closed");
    assert!(
        matches!(exec_err, AppError::Precondition(ref msg) if msg == CONFIDENTIAL_EXEC_REFUSAL),
        "expected CONFIDENTIAL_EXEC_REFUSAL, got {exec_err:?}"
    );
    assert_eq!(
        driver
            .daemon_stream_calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len(),
        2,
        "confidential SEV-SNP exec refusal must happen before opening any stream"
    );

    crate::daemon_rpc::invalidate_daemon_channels_for_environment(env_id);
    h1.abort();
    h2.abort();
}

/// Real cross-process/vsock boundary contract test proving:
/// 1. Persistent `orchestration -> cw-metal-worker (H2) -> vsock -> cw-daemon`
///    pooling across sequential and concurrent `ExecService.Run` and initial
///    `CreateAndExec` commands (`vsock_accepts == 1`).
/// 2. Mid-flight cancellation of one stream leaves sibling concurrent streams
///    and the shared pooled vsock connection healthy (`vsock_accepts == 1`).
/// 3. Zero cross-tenant session/channel leakage across two tenants on the same
///    worker and same `ApiState`, plus claim-generation isolation on `pod_uid`
///    rotation and fail-closed confidential SEV-SNP refusal.
/// 4. Transparent single reconnect after vsock/daemon transport drop
///    (`vsock_accepts == 2`).
#[tokio::test]
async fn metal_exec_pooled_vsock_boundary_contract_pooling_cancellation_reconnect_and_tenant_isolation()
 {
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use axum::Router;
    use axum::body::Body;
    use axum::extract::{Request, State};
    use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
    use axum::response::{IntoResponse, Response};
    use codewire_daemon_bridge::client::{DaemonRunInput, DaemonRunOutput, DaemonRunStart};
    use codewire_orchestration_core::runtime::metal::{
        MetalDriver, MetalDriverConfig, MetalWorkerEndpoint,
    };
    use codewire_orchestration_core::sandbox::template::MetalV2OrgGate;
    use futures::StreamExt as _;
    use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
    use tokio::net::{TcpListener, UnixListener, UnixStream};

    #[derive(Clone)]
    struct MockWorkerState {
        vsock_paths: Arc<HashMap<String, (std::path::PathBuf, bool)>>,
    }

    async fn mock_tunnel_h2(State(state): State<MockWorkerState>, req: Request) -> Response {
        let Some(rest) = req.uri().path().strip_prefix("/v1/vms/") else {
            return StatusCode::NOT_FOUND.into_response();
        };
        let Some((vm_id, target)) = rest.split_once("/tunnel/") else {
            return StatusCode::NOT_FOUND.into_response();
        };
        let Some((vsock_path, confidential)) = state.vsock_paths.get(vm_id) else {
            return (
                StatusCode::NOT_FOUND,
                [(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                )],
                r#"{"error":"VM not found"}"#,
            )
                .into_response();
        };
        if target == "exec" && *confidential {
            return (
                StatusCode::BAD_REQUEST,
                [(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                )],
                r#"{"error":"direct host exec tunnel is disabled for confidential SEV-SNP VMs"}"#,
            )
                .into_response();
        }
        let mut vsock = match UnixStream::connect(vsock_path).await {
            Ok(stream) => stream,
            Err(err) => {
                return (StatusCode::BAD_GATEWAY, format!("vsock connect: {err}")).into_response();
            }
        };
        if let Err(err) = vsock.write_all(b"CONNECT 7781\n").await {
            return (StatusCode::BAD_GATEWAY, format!("vsock handshake: {err}")).into_response();
        }
        let mut line = Vec::new();
        let mut byte = [0_u8; 1];
        loop {
            match vsock.read(&mut byte).await {
                Ok(0) => return (StatusCode::BAD_GATEWAY, "vsock eof").into_response(),
                Ok(_) if byte[0] == b'\n' => break,
                Ok(_) => line.push(byte[0]),
                Err(err) => {
                    return (StatusCode::BAD_GATEWAY, format!("vsock read: {err}")).into_response();
                }
            }
        }
        if !line.starts_with(b"OK ") {
            return (StatusCode::BAD_GATEWAY, "vsock rejected").into_response();
        }

        let (mut vsock_read, mut vsock_write) = vsock.into_split();
        let (cancel_tx, mut cancel_rx) = tokio::sync::watch::channel(false);
        let mut body_stream = req.into_body().into_data_stream();
        tokio::spawn(async move {
            loop {
                let chunk = tokio::select! {
                    biased;
                    changed = cancel_rx.changed() => {
                        if changed.is_err() || *cancel_rx.borrow() {
                            return;
                        }
                        continue;
                    }
                    next = body_stream.next() => next,
                };
                match chunk {
                    Some(Ok(bytes)) if !bytes.is_empty() => {
                        if vsock_write.write_all(&bytes).await.is_err() {
                            return;
                        }
                    }
                    Some(Ok(_)) => {}
                    Some(Err(_)) | None => break,
                }
            }
            let _ = vsock_write.shutdown().await;
        });

        let (tx, rx) = tokio::sync::mpsc::channel::<Result<axum::body::Bytes, std::io::Error>>(4);
        tokio::spawn(async move {
            let mut buf = vec![0_u8; 16 * 1024];
            loop {
                let read_res = tokio::select! {
                    () = tx.closed() => {
                        let _ = cancel_tx.send(true);
                        break;
                    }
                    res = vsock_read.read(&mut buf) => res,
                };
                match read_res {
                    Ok(0) => break,
                    Ok(n) => {
                        if tx
                            .send(Ok(axum::body::Bytes::copy_from_slice(&buf[..n])))
                            .await
                            .is_err()
                        {
                            let _ = cancel_tx.send(true);
                            break;
                        }
                    }
                    Err(err) => {
                        let _ = tx.send(Err(err)).await;
                        break;
                    }
                }
            }
        });
        let stream = futures::stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|item| (item, rx))
        });
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
        (StatusCode::OK, headers, Body::from_stream(stream)).into_response()
    }

    struct TenantVsockDaemon {
        accepts: Arc<AtomicUsize>,
        drop_active: tokio::sync::watch::Sender<u64>,
        _temp: tempfile::TempDir,
        task: tokio::task::JoinHandle<()>,
    }

    fn spawn_vsock_daemon(
        vsock_path: std::path::PathBuf,
        token: String,
        canary: &str,
    ) -> TenantVsockDaemon {
        let temp = tempfile::tempdir().expect("tenant workspace tempdir");
        std::fs::write(temp.path().join("canary.txt"), canary).expect("write tenant canary");
        let listener = UnixListener::bind(&vsock_path).expect("bind tenant vsock.sock");
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_for_task = Arc::clone(&accepts);
        let (drop_active, mut drop_rx) = tokio::sync::watch::channel(0_u64);
        let workspace_root = temp.path().to_path_buf();
        let home_root = temp.path().to_path_buf();

        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                accepts_for_task.fetch_add(1, Ordering::SeqCst);
                let token = token.clone();
                let workspace_root = workspace_root.clone();
                let home_root = home_root.clone();
                let mut conn_drop_rx = drop_rx.clone();
                let initial_epoch = *conn_drop_rx.borrow_and_update();
                tokio::spawn(async move {
                    let mut reader = BufReader::new(stream);
                    let mut line = String::new();
                    if reader.read_line(&mut line).await.is_err() {
                        return;
                    }
                    if line.trim() != "CONNECT 7781" {
                        return;
                    }
                    let mut stream = reader.into_inner();
                    if stream.write_all(b"OK 40001\n").await.is_err() {
                        return;
                    }
                    let config = Config {
                        interception: None,
                        listen_addr: "unused:0".into(),
                        workspace_root,
                        home_root,
                        mount_roots: Vec::new(),
                        file_roots: Vec::new(),
                        auth_token: DaemonAuthToken::new(&token).expect("valid token"),
                        process_execution: codewire_daemon::execution::ProcessExecution::Native,
                        credential_bridge: None,
                        managed_credential_clients: Default::default(),
                        host: None,
                        launch_projection: None,
                        session_working_dir: None,
                        sandbox_server_url: None,
                        cache_env: Vec::new(),
                    };
                    let daemon = DaemonServiceImpl::new(config);
                    let (mut bridge_side, daemon_side) = tokio::io::duplex(64 * 1024);
                    let (tx, rx) = tokio::sync::mpsc::channel::<
                        Result<tokio::io::DuplexStream, std::io::Error>,
                    >(1);
                    let _ = tx.try_send(Ok(daemon_side));
                    let server = tokio::spawn(async move {
                        let _keep_tx = tx;
                        let _ = tonic::transport::Server::builder()
                            .add_service(v1::daemon_service_server::DaemonServiceServer::new(
                                daemon,
                            ))
                            .serve_with_incoming(tokio_stream::wrappers::ReceiverStream::new(rx))
                            .await;
                    });
                    // Pump the real UnixStream into the daemon until either
                    // side closes or `drop_active` fires (dropping `stream` to
                    // simulate a real vsock/worker disconnect).
                    tokio::select! {
                        _ = tokio::io::copy_bidirectional(&mut stream, &mut bridge_side) => {}
                        _ = async {
                            while conn_drop_rx.changed().await.is_ok() {
                                if *conn_drop_rx.borrow() != initial_epoch {
                                    break;
                                }
                            }
                        } => {}
                    }
                    drop(stream);
                    drop(bridge_side);
                    server.abort();
                });
                let _ = drop_rx.borrow_and_update();
            }
        });

        TenantVsockDaemon {
            accepts,
            drop_active,
            _temp: temp,
            task,
        }
    }

    let sock_dir = tempfile::tempdir().expect("vsock tempdir");
    let env_a = "env-contract-tenant-a";
    let uid_a = "claim-uid-contract-a-1";
    let env_b = "env-contract-tenant-b";
    let uid_b = "claim-uid-contract-b-1";
    let env_c = "env-contract-conf-c";
    let uid_c = "claim-uid-contract-c-1";
    for env_id in [env_a, env_b, env_c] {
        crate::daemon_rpc::invalidate_daemon_channels_for_environment(env_id);
    }

    let pool = PgPoolOptions::new()
        .connect_lazy("postgres://127.0.0.1:1/unused")
        .expect("lazy pool");
    let mut state = crate::api::test_state::offline(pool).await;

    let token_a = daemon_credential_for(
        &state.session_secret,
        env_a,
        uid_a,
        WorkspaceCredentialScope::Pod,
    )
    .expect("token a");
    let token_b = daemon_credential_for(
        &state.session_secret,
        env_b,
        uid_b,
        WorkspaceCredentialScope::Pod,
    )
    .expect("token b");

    let vsock_a = sock_dir.path().join("tenant-a-vsock.sock");
    let vsock_b = sock_dir.path().join("tenant-b-vsock.sock");
    let vsock_c = sock_dir.path().join("tenant-c-vsock.sock");
    let daemon_a = spawn_vsock_daemon(vsock_a.clone(), token_a, "tenant-a-canary");
    let daemon_b = spawn_vsock_daemon(vsock_b.clone(), token_b, "tenant-b-canary");

    let mut vsock_paths = HashMap::new();
    vsock_paths.insert(format!("sandbox-{env_a}"), (vsock_a, false));
    vsock_paths.insert(format!("sandbox-{env_b}"), (vsock_b, false));
    vsock_paths.insert(format!("sandbox-{env_c}"), (vsock_c, true));

    let app = Router::new()
        .fallback(mock_tunnel_h2)
        .with_state(MockWorkerState {
            vsock_paths: Arc::new(vsock_paths),
        });
    let tcp = TcpListener::bind("127.0.0.1:0").await.expect("bind worker");
    let addr = tcp.local_addr().expect("worker addr");
    let worker_server = tokio::spawn(async move {
        let _ = axum::serve(tcp, app).await;
    });

    let driver = Arc::new(
        MetalDriver::new(MetalDriverConfig {
            endpoints: vec![MetalWorkerEndpoint {
                node_name: "metal-contract-node-0".into(),
                base_url: format!("http://{addr}"),
            }],
            discovery: None,
            auth_token: "contract-worker-tok".into(),
            default_golden_snapshot_id: None,
            org_gate: MetalV2OrgGate::parse("org-tenant-a,org-tenant-b,org-tenant-c")
                .expect("gate"),
            request_timeout: Duration::from_secs(5),
            tls: None,
            epoch_authority: None,
            default_igvm_path: None,
            r2_gateway_url: None,
            confidential_render: None,
        })
        .expect("MetalDriver"),
    );
    state.runtime = Some(driver);

    let target_a = SandboxTarget {
        node_name: "metal-contract-node-0".into(),
        ..metal_sandbox_target(env_a, uid_a, "standard")
    };
    let target_b = SandboxTarget {
        node_name: "metal-contract-node-0".into(),
        ..metal_sandbox_target(env_b, uid_b, "standard")
    };
    let target_c_conf = SandboxTarget {
        node_name: "metal-contract-node-0".into(),
        ..metal_sandbox_target(env_c, uid_c, RUNTIME_PROFILE_CONFIDENTIAL)
    };

    // 1. CreateAndExec initial command core (`run_initial_exec_on_target`) +
    //    subsequent pooled executions reuse ONE persistent vsock connection.
    let ctx = connectrpc::RequestContext::default();
    let initial = crate::connect::exec::run_initial_exec_on_target(
        &state,
        &ctx,
        "org-tenant-a",
        &target_a,
        vec!["/bin/sh".into(), "-c".into(), "cat canary.txt".into()],
        String::new(),
        std::iter::empty(),
        String::new(),
        Duration::from_secs(5),
    )
    .await
    .expect("CreateAndExec initial command on tenant A");
    assert_eq!(initial.exit_code, 0);
    assert_eq!(initial.stdout, b"tenant-a-canary");
    assert_eq!(
        daemon_a.accepts.load(Ordering::SeqCst),
        1,
        "initial exec opens exactly 1 persistent vsock connection"
    );

    // 2. Concurrent Run streams + mid-flight cancellation on tenant A's shared
    //    pooled vsock connection: cancelling stream 1 must NOT disrupt sibling
    //    stream 2 or open a second vsock connection.
    let client_a1 = connect_environment_exec_daemon_bridge_client(&state, &target_a)
        .await
        .expect("pooled client a1");
    let client_a2 = connect_environment_exec_daemon_bridge_client(&state, &target_a)
        .await
        .expect("pooled client a2");
    let cancelled_session = client_a1
        .start_run(DaemonRunStart {
            command: vec!["/bin/sh".into(), "-c".into(), "sleep 30".into()],
            ..Default::default()
        })
        .await
        .expect("start long-running session");
    let mut sibling_session = client_a2
        .start_run(DaemonRunStart {
            command: vec!["/bin/cat".into()],
            ..Default::default()
        })
        .await
        .expect("start sibling cat session");

    // Cancel stream 1 mid-flight by dropping it without CloseStdin.
    let _ = cancelled_session
        .send_input(DaemonRunInput::Stdin(b"noop".to_vec()))
        .await;
    drop(cancelled_session);

    // Sibling stream 2 on the exact same pooled vsock connection completes cleanly.
    sibling_session
        .send_input(DaemonRunInput::Stdin(b"sibling-ok\n".to_vec()))
        .await
        .expect("write sibling stdin");
    sibling_session
        .send_input(DaemonRunInput::CloseStdin)
        .await
        .expect("close sibling stdin");
    let mut sibling_out = Vec::new();
    let mut sibling_exit = None;
    while let Some(frame) = sibling_session
        .next_output()
        .await
        .expect("read sibling frame")
    {
        match frame {
            DaemonRunOutput::Stdout(bytes) => sibling_out.extend_from_slice(&bytes),
            DaemonRunOutput::Stderr(_) => {}
            DaemonRunOutput::Exit(code) => {
                sibling_exit = Some(code);
                break;
            }
        }
    }
    assert_eq!(sibling_out, b"sibling-ok\n");
    assert_eq!(sibling_exit, Some(0));
    assert_eq!(
        daemon_a.accepts.load(Ordering::SeqCst),
        1,
        "sequential, concurrent, and cancelled exec streams must all share 1 persistent vsock connection"
    );

    // 3. Zero cross-tenant session/channel leakage + claim-generation isolation.
    let (res_a, res_b) = tokio::join!(
        crate::connect::exec::run_initial_exec_on_target(
            &state,
            &ctx,
            "org-tenant-a",
            &target_a,
            vec!["/bin/sh".into(), "-c".into(), "cat canary.txt".into()],
            String::new(),
            std::iter::empty(),
            String::new(),
            Duration::from_secs(5),
        ),
        crate::connect::exec::run_initial_exec_on_target(
            &state,
            &ctx,
            "org-tenant-b",
            &target_b,
            vec!["/bin/sh".into(), "-c".into(), "cat canary.txt".into()],
            String::new(),
            std::iter::empty(),
            String::new(),
            Duration::from_secs(5),
        ),
    );
    let res_a = res_a.expect("tenant A exec");
    let res_b = res_b.expect("tenant B exec");
    assert_eq!(res_a.stdout, b"tenant-a-canary");
    assert_eq!(res_b.stdout, b"tenant-b-canary");
    assert_eq!(daemon_a.accepts.load(Ordering::SeqCst), 1);
    assert_eq!(daemon_b.accepts.load(Ordering::SeqCst), 1);

    // Claim UID bump must NOT reuse prior generation's pooled channel (wrong
    // Pod-scoped daemon credential is rejected by the old daemon).
    let bumped_target_a = SandboxTarget {
        daemon_binding: Some((
            "claim-uid-contract-a-2".into(),
            WorkspaceCredentialScope::Pod,
        )),
        ..metal_sandbox_target(env_a, "claim-uid-contract-a-2", "standard")
    };
    let bumped_err = crate::connect::exec::run_initial_exec_on_target(
        &state,
        &ctx,
        "org-tenant-a",
        &bumped_target_a,
        vec!["/bin/true".into()],
        String::new(),
        std::iter::empty(),
        String::new(),
        Duration::from_secs(5),
    )
    .await
    .expect_err("bumped claim_uid must miss old generation pool and fail token verification");
    assert!(
        matches!(
            bumped_err.code,
            connectrpc::ErrorCode::Internal
                | connectrpc::ErrorCode::Unauthenticated
                | connectrpc::ErrorCode::Unavailable
        ),
        "unexpected error code for mismatched claim_uid token: {:?}",
        bumped_err.code
    );
    assert!(
        daemon_a.accepts.load(Ordering::SeqCst) >= 2,
        "bumped claim_uid must not reuse prior generation's pooled vsock channel"
    );

    // Re-seed target_a's valid generation, then drop its active vsock daemon
    // connection and verify transparent single reconnect.
    crate::daemon_rpc::invalidate_daemon_channels_for_environment(env_a);
    let before_drop = daemon_a.accepts.load(Ordering::SeqCst);
    let warmed = crate::connect::exec::run_initial_exec_on_target(
        &state,
        &ctx,
        "org-tenant-a",
        &target_a,
        vec!["/bin/sh".into(), "-c".into(), "printf before".into()],
        String::new(),
        std::iter::empty(),
        String::new(),
        Duration::from_secs(5),
    )
    .await
    .expect("warm tenant A channel before drop");
    assert_eq!(warmed.stdout, b"before");
    assert_eq!(daemon_a.accepts.load(Ordering::SeqCst), before_drop + 1);

    // 4. Simulate vsock/daemon reset mid-idle and prove transparent reconnect.
    let _ = daemon_a.drop_active.send(1);
    tokio::time::sleep(Duration::from_millis(50)).await;
    let recovered = crate::connect::exec::run_initial_exec_on_target(
        &state,
        &ctx,
        "org-tenant-a",
        &target_a,
        vec![
            "/bin/sh".into(),
            "-c".into(),
            "printf after-reconnect".into(),
        ],
        String::new(),
        std::iter::empty(),
        String::new(),
        Duration::from_secs(5),
    )
    .await
    .expect("exec must reconnect transparently after vsock reset");
    assert_eq!(recovered.exit_code, 0);
    assert_eq!(recovered.stdout, b"after-reconnect");
    assert_eq!(
        daemon_a.accepts.load(Ordering::SeqCst),
        before_drop + 2,
        "exactly one new vsock connection must be opened on reconnect"
    );

    // 5. Confidential SEV-SNP target fails closed before touching metal-worker.
    let conf_err = crate::connect::exec::run_initial_exec_on_target(
        &state,
        &ctx,
        "org-tenant-c",
        &target_c_conf,
        vec!["/bin/true".into()],
        String::new(),
        std::iter::empty(),
        String::new(),
        Duration::from_secs(5),
    )
    .await
    .expect_err("confidential SEV-SNP target must fail closed");
    assert_eq!(conf_err.code, connectrpc::ErrorCode::FailedPrecondition);
    assert!(
        conf_err
            .message
            .as_deref()
            .unwrap_or_default()
            .contains("confidential")
    );

    for env_id in [env_a, env_b, env_c] {
        crate::daemon_rpc::invalidate_daemon_channels_for_environment(env_id);
    }
    daemon_a.task.abort();
    daemon_b.task.abort();
    worker_server.abort();
}
