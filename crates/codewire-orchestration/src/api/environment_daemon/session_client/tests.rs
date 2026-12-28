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
