use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::process::Child;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use crate::control::v1;
use crate::transport::{
    AuthorityRuntimeConfig, AuthorityRuntimeError, ProbeTimeouts, bind_owner_only,
    remove_bound_socket,
};
use crate::{AuthorityPeerInspection, LocalCredentialClient, inspect_authority_socket_peer};

use super::runtime_config;

/// A tonic service that accepts HTTP/2 connections and then stalls forever on
/// `GetAuthorityInfo`, simulating a wedged authority daemon.
#[derive(Clone, Default)]
struct HangingInfoService;

impl tonic::server::NamedService for HangingInfoService {
    const NAME: &'static str = v1::local_credential_authority_service_server::SERVICE_NAME;
}

impl tower::Service<http::Request<tonic::body::Body>> for HangingInfoService {
    type Response = http::Response<tonic::body::Body>;
    type Error = std::convert::Infallible;
    type Future = tonic::codegen::BoxFuture<Self::Response, Self::Error>;

    fn poll_ready(
        &mut self,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn call(&mut self, _request: http::Request<tonic::body::Body>) -> Self::Future {
        Box::pin(std::future::pending())
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn stalled_socket_handshake_times_out_within_bound_without_spawning() {
    let temp = tempfile::tempdir().unwrap();
    let sockets = temp.path().join("sockets");
    fs::create_dir(&sockets).unwrap();
    fs::set_permissions(&sockets, fs::Permissions::from_mode(0o700)).unwrap();
    let config = AuthorityRuntimeConfig {
        socket_dir: sockets,
        ..runtime_config(&temp)
    };
    config.prepare_root().unwrap();

    // Bind a mode-0600 listener that accepts connections and never sends any
    // HTTP/2 frames, simulating a deadlocked/stalled authority daemon.
    let listener = tokio::net::UnixListener::bind(config.socket()).unwrap();
    fs::set_permissions(config.socket(), fs::Permissions::from_mode(0o600)).unwrap();
    let hold = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            held.push(stream);
        }
    });

    let spawns = AtomicUsize::new(0);
    let started = Instant::now();
    let error = LocalCredentialClient::connect_or_start_with_timeouts(
        &config,
        ProbeTimeouts {
            connect: Duration::from_millis(200),
            info: Duration::from_millis(200),
        },
        Duration::from_secs(2),
        |_| -> Result<Child, AuthorityRuntimeError> {
            spawns.fetch_add(1, Ordering::SeqCst);
            Err(AuthorityRuntimeError::Spawn)
        },
    )
    .await
    .unwrap_err();
    let elapsed = started.elapsed();

    assert!(
        matches!(error, AuthorityRuntimeError::TimedOut),
        "expected TimedOut, got {error:?}"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "stalled handshake took too long: {elapsed:?}"
    );
    assert_eq!(spawns.load(Ordering::SeqCst), 0);

    // Peer inspection sees the live same-UID listener but refuses to verify
    // this test binary as `__local-credential-authority --root <root>`.
    let inspection = inspect_authority_socket_peer(&config).await.unwrap();
    assert!(
        matches!(
            inspection,
            AuthorityPeerInspection::Unverified { pid: Some(pid), .. }
                if pid == std::process::id()
        ),
        "expected Unverified peer with test PID, got {inspection:?}"
    );

    hold.abort();
    let _ = hold.await;
}

#[tokio::test(flavor = "multi_thread")]
async fn stalled_get_authority_info_rpc_times_out_within_bound() {
    let temp = tempfile::tempdir().unwrap();
    let sockets = temp.path().join("sockets");
    fs::create_dir(&sockets).unwrap();
    fs::set_permissions(&sockets, fs::Permissions::from_mode(0o700)).unwrap();
    let config = AuthorityRuntimeConfig {
        socket_dir: sockets,
        ..runtime_config(&temp)
    };
    config.prepare_root().unwrap();

    let (incoming, bound) = bind_owner_only(&config).unwrap();
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
    let server = tokio::spawn({
        let config = config.clone();
        async move {
            tonic::transport::Server::builder()
                .add_service(HangingInfoService)
                .serve_with_incoming_shutdown(incoming, async move {
                    while !*shutdown_rx.borrow_and_update() {
                        if shutdown_rx.changed().await.is_err() {
                            break;
                        }
                    }
                })
                .await
                .unwrap();
            let _ = remove_bound_socket(&config, &bound);
        }
    });

    let started = Instant::now();
    let error = LocalCredentialClient::connect_or_start_with_timeouts(
        &config,
        ProbeTimeouts {
            connect: Duration::from_millis(500),
            info: Duration::from_millis(200),
        },
        Duration::from_secs(2),
        |_| -> Result<Child, AuthorityRuntimeError> {
            panic!("stalled authority must not spawn without explicit recovery")
        },
    )
    .await
    .unwrap_err();
    let elapsed = started.elapsed();

    assert!(
        matches!(error, AuthorityRuntimeError::TimedOut),
        "expected TimedOut, got {error:?}"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "stalled GetAuthorityInfo took too long: {elapsed:?}"
    );

    let _ = shutdown_tx.send(true);
    server.abort();
    let _ = server.await;
    // After the server stops, socket inspection reports Absent once unlinked
    // or refused.
    let _ = fs::remove_file(config.socket());
    assert!(matches!(
        inspect_authority_socket_peer(&config).await.unwrap(),
        AuthorityPeerInspection::Absent
    ));
}
