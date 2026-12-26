//! Bounded recovery for unresponsive, protocol-mismatched, or deleted-binary
//! local credential authority daemons.

use std::time::Duration;

use anyhow::Context as _;
use codewire_local_credentials::{
    AuthorityPeerInspection, AuthorityProtectedStore, AuthorityRuntimeConfig,
    AuthorityRuntimeError, LocalCredentialClient, LocalCredentialError, ProbeTimeouts,
    SpawnedAuthority, inspect_authority_socket_peer,
};
use codewire_protected_store::ProtectedStoreError;

use super::local_config_path_hint;

pub(super) const AUTHORITY_START_TIMEOUT: Duration = Duration::from_secs(30);
const AUTHORITY_RECOVERY_GRACEFUL_TIMEOUT: Duration = Duration::from_secs(5);
const AUTHORITY_RECOVERY_FORCE_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum UnusableAuthorityReason {
    Unresponsive,
    ProtocolMismatch,
    ShutdownStalled,
}

impl UnusableAuthorityReason {
    const fn label(self) -> &'static str {
        match self {
            Self::Unresponsive => "unresponsive",
            Self::ProtocolMismatch => "protocol-incompatible",
            Self::ShutdownStalled => "stalled",
        }
    }
}

/// Connect to or start an authority, automatically replacing a verified
/// same-UID `cw __local-credential-authority --root <root>` daemon if the
/// existing listener is unresponsive or protocol-incompatible. Never kills
/// unverified or unrelated processes.
pub(super) async fn start_authority_with_recovery<F, C>(
    config: &AuthorityRuntimeConfig,
    store: &AuthorityProtectedStore,
    timeouts: ProbeTimeouts,
    start_timeout: Duration,
    spawn: F,
) -> anyhow::Result<LocalCredentialClient>
where
    F: FnMut(&AuthorityRuntimeConfig) -> Result<C, AuthorityRuntimeError>,
    C: SpawnedAuthority,
{
    start_authority_with_recovery_using(
        config,
        store,
        timeouts,
        start_timeout,
        |cfg, reason| Box::pin(recover_unusable_authority(cfg, reason)),
        spawn,
    )
    .await
}

async fn start_authority_with_recovery_using<'a, R, F, C>(
    config: &'a AuthorityRuntimeConfig,
    store: &AuthorityProtectedStore,
    timeouts: ProbeTimeouts,
    start_timeout: Duration,
    mut recover: R,
    mut spawn: F,
) -> anyhow::Result<LocalCredentialClient>
where
    R: FnMut(
        &'a AuthorityRuntimeConfig,
        UnusableAuthorityReason,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = anyhow::Result<()>> + Send + 'a>,
    >,
    F: FnMut(&AuthorityRuntimeConfig) -> Result<C, AuthorityRuntimeError>,
    C: SpawnedAuthority,
{
    match LocalCredentialClient::connect_or_start_with_timeouts(
        config,
        timeouts,
        start_timeout,
        |cfg| spawn(cfg),
    )
    .await
    {
        Ok(client) => Ok(client),
        Err(AuthorityRuntimeError::TimedOut) => {
            recover(config, UnusableAuthorityReason::Unresponsive).await?;
            map_start_result(
                LocalCredentialClient::connect_or_start_with_timeouts(
                    config,
                    timeouts,
                    start_timeout,
                    |cfg| spawn(cfg),
                )
                .await,
                store,
            )
        }
        Err(AuthorityRuntimeError::ProtocolMismatch) => {
            recover(config, UnusableAuthorityReason::ProtocolMismatch).await?;
            map_start_result(
                LocalCredentialClient::connect_or_start_with_timeouts(
                    config,
                    timeouts,
                    start_timeout,
                    |cfg| spawn(cfg),
                )
                .await,
                store,
            )
        }
        other => map_start_result(other, store),
    }
}

/// Inspect the live peer on `config`'s authority socket and terminate it ONLY
/// when it is verified as a same-UID `cw __local-credential-authority` for
/// `config.root`. Returns an actionable error if an unverified process holds
/// the socket or if termination fails.
pub(super) async fn recover_unusable_authority(
    config: &AuthorityRuntimeConfig,
    reason: UnusableAuthorityReason,
) -> anyhow::Result<()> {
    let label = reason.label();
    match inspect_authority_socket_peer(config)
        .await
        .with_context(|| {
            format!(
                "inspect {label} local credential authority socket {}",
                config.socket().display()
            )
        })? {
        AuthorityPeerInspection::Absent => Ok(()),
        AuthorityPeerInspection::Verified(peer) => {
            eprintln!(
                "Replacing {label} local credential authority (pid {}).",
                peer.pid()
            );
            peer.terminate(
                config,
                AUTHORITY_RECOVERY_GRACEFUL_TIMEOUT,
                AUTHORITY_RECOVERY_FORCE_TIMEOUT,
            )
            .await
            .with_context(|| {
                format!(
                    "replace {label} local credential authority (pid {}) on {}; stop it manually (`kill {}`) and retry",
                    peer.pid(),
                    config.socket().display(),
                    peer.pid()
                )
            })
        }
        AuthorityPeerInspection::Unverified { pid, socket } => {
            if let Some(pid) = pid {
                anyhow::bail!(
                    "local credential authority socket {} is held by an {label} process (pid {pid}) \
                     that could not be verified as a cw authority for {}; stop it manually (`kill {pid}`) and retry",
                    socket.display(),
                    config.root.display()
                );
            }
            anyhow::bail!(
                "local credential authority socket {} is held by an {label} process \
                 that could not be verified as a cw authority for {}; stop it manually and retry",
                socket.display(),
                config.root.display()
            );
        }
    }
}

/// Whether no local VM may currently be running on the local VM supervisor.
/// Connects only to an already-running supervisor so callers like `cw proxy`
/// never launch the VM supervisor just to check whether an authority can be
/// replaced.
pub(super) async fn no_local_vm_may_run() -> anyhow::Result<bool> {
    let config = crate::commands::native_runtime_config()?;
    let supervisor_socket = config.supervisor_socket();
    if !supervisor_socket.exists() {
        return Ok(true);
    }
    if let Err(error) = std::os::unix::net::UnixStream::connect(&supervisor_socket)
        && matches!(
            error.kind(),
            std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::NotFound
        )
    {
        return Ok(true);
    }
    let mut supervisor =
        codewire_local_vmm::supervisor::NativeSupervisorClient::connect_runtime(&config)
            .await
            .context("ask the local VM supervisor which VMs run")?;
    codewire_local_vmm::supervisor_upgrade::may_replace_older_authority(&mut supervisor)
        .await
        .map_err(anyhow::Error::from)
}

fn map_start_result(
    result: Result<LocalCredentialClient, AuthorityRuntimeError>,
    store: &AuthorityProtectedStore,
) -> anyhow::Result<LocalCredentialClient> {
    match result {
        Ok(client) => Ok(client),
        Err(AuthorityRuntimeError::Credential(LocalCredentialError::ProtectedStoreSwitch(
            error,
        ))) => anyhow::bail!(
            "local credentials could not move to the configured store ({store}): {error}. Stored \
             values were left unchanged where they were; fix the cause and retry, or set \
             local_credential_store back in {}",
            local_config_path_hint()
        ),
        Err(AuthorityRuntimeError::Credential(LocalCredentialError::ProtectedStore(
            ProtectedStoreError::AccessDenied,
        ))) => anyhow::bail!(
            "local protected storage ({store}) is locked or inaccessible; unlock it and retry"
        ),
        Err(AuthorityRuntimeError::Credential(LocalCredentialError::ProtectedStore(error))) => {
            anyhow::bail!("local credential authority could not open its store ({store}): {error}")
        }
        Err(error) => Err(error).context("connect to local credential authority"),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;
    use std::os::unix::process::ExitStatusExt as _;
    use std::process::{Child, ExitStatus};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    use codewire_local_credentials::{
        AuthorityProtectedStore, AuthorityRuntimeConfig, AuthorityRuntimeError, ProbeTimeouts,
        SpawnedAuthority, serve_local_credential_authority,
    };
    use codewire_protected_store::{FileProtectedStore, ProtectedStoreBackend};
    use tokio::sync::Mutex;

    use super::{
        UnusableAuthorityReason, start_authority_with_recovery, start_authority_with_recovery_using,
    };
    use crate::commands::credential_authority::canonical_current_executable;

    struct InProcessAuthority;

    impl SpawnedAuthority for InProcessAuthority {
        fn try_wait(&mut self) -> std::io::Result<Option<ExitStatus>> {
            Ok(None)
        }

        fn kill(&mut self) -> std::io::Result<()> {
            Ok(())
        }

        fn wait(&mut self) -> std::io::Result<ExitStatus> {
            Ok(ExitStatus::from_raw(0))
        }
    }

    fn test_config(temp: &tempfile::TempDir) -> (AuthorityRuntimeConfig, AuthorityProtectedStore) {
        let root = temp.path().join("credentials-v1");
        let sockets = temp.path().join("sockets");
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        fs::create_dir(&sockets).unwrap();
        fs::set_permissions(&sockets, fs::Permissions::from_mode(0o700)).unwrap();
        let config = AuthorityRuntimeConfig {
            root,
            executable: canonical_current_executable().unwrap(),
            socket_dir: sockets,
        };
        let store = AuthorityProtectedStore {
            backend: ProtectedStoreBackend::File,
            keychain: None,
        };
        (config, store)
    }

    fn spawn_in_process_authority(
        config: &AuthorityRuntimeConfig,
        store_dir: std::path::PathBuf,
        slot: &Arc<Mutex<Option<tokio::task::JoinHandle<()>>>>,
    ) -> Result<InProcessAuthority, AuthorityRuntimeError> {
        let config = config.clone();
        let slot = Arc::clone(slot);
        let handle = tokio::spawn(async move {
            let store = FileProtectedStore::new(store_dir).unwrap();
            let _ = serve_local_credential_authority(
                config,
                store,
                codewire_access::builtin_provider_catalog(),
            )
            .await;
        });
        if let Ok(mut guard) = slot.try_lock() {
            *guard = Some(handle);
        }
        Ok(InProcessAuthority)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn unverified_stalled_listener_fails_within_bound_with_actionable_error() {
        let temp = tempfile::tempdir().unwrap();
        let (config, store) = test_config(&temp);

        // Hold accepted connections open without sending any HTTP/2 frames.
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
        let error = start_authority_with_recovery(
            &config,
            &store,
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
            elapsed < Duration::from_secs(2),
            "unverified stalled listener took too long: {elapsed:?}"
        );
        assert_eq!(spawns.load(Ordering::SeqCst), 0);
        let message = error.to_string();
        assert!(
            message.contains("unresponsive")
                && message.contains("could not be verified")
                && message.contains(&std::process::id().to_string()),
            "expected actionable refusal naming pid and reason, got: {message}"
        );

        hold.abort();
        let _ = hold.await;
    }

    #[derive(Clone, Default)]
    struct MismatchedInfoService;

    impl tonic::server::NamedService for MismatchedInfoService {
        const NAME: &'static str = "codewire.local.credentials.v1.LocalCredentialAuthorityService";
    }

    impl tower::Service<http::Request<tonic::body::Body>> for MismatchedInfoService {
        type Response = http::Response<tonic::body::Body>;
        type Error = std::convert::Infallible;
        type Future = std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<Self::Response, Self::Error>> + Send>,
        >;

        fn poll_ready(
            &mut self,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn call(&mut self, _request: http::Request<tonic::body::Body>) -> Self::Future {
            Box::pin(async move {
                // Protobuf AuthorityInfo { protocol_version: 1 } => [0x08, 0x01].
                let body = tonic::body::Body::new(axum::body::Body::from(
                    &[0u8, 0, 0, 0, 2, 0x08, 0x01][..],
                ));
                let response = http::Response::builder()
                    .status(200)
                    .header("content-type", "application/grpc")
                    .header("grpc-status", "0")
                    .body(body)
                    .unwrap();
                Ok(response)
            })
        }
    }

    /// Minimal HTTP/2 gRPC server that responds to `GetAuthorityInfo` with
    /// `protocol_version = 1` (below minimum), triggering `ProtocolMismatch`.
    async fn spawn_mismatched_protocol_server(
        socket: std::path::PathBuf,
    ) -> (
        tokio::sync::oneshot::Sender<()>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        fs::set_permissions(&socket, fs::Permissions::from_mode(0o600)).unwrap();
        let incoming = tokio_stream::wrappers::UnixListenerStream::new(listener);
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let handle = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(MismatchedInfoService)
                .serve_with_incoming_shutdown(incoming, async move {
                    let _ = stop_rx.await;
                })
                .await;
            let _ = fs::remove_file(&socket);
        });
        (stop_tx, handle)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn protocol_mismatched_daemon_recovers_cleanly_within_bound() {
        let temp = tempfile::tempdir().unwrap();
        let (config, store) = test_config(&temp);
        let store_dir = temp.path().join("protected-store");
        fs::create_dir(&store_dir).unwrap();
        fs::set_permissions(&store_dir, fs::Permissions::from_mode(0o700)).unwrap();

        let (stop_tx, mismatched_handle) = spawn_mismatched_protocol_server(config.socket()).await;
        let mismatched = Arc::new(Mutex::new(Some((stop_tx, mismatched_handle))));
        let replacement_handle = Arc::new(Mutex::new(None));
        let recovered_reason = Arc::new(Mutex::new(None));

        let started = Instant::now();
        let client = start_authority_with_recovery_using(
            &config,
            &store,
            ProbeTimeouts {
                connect: Duration::from_millis(500),
                info: Duration::from_millis(500),
            },
            Duration::from_secs(5),
            {
                let mismatched = Arc::clone(&mismatched);
                let recovered_reason = Arc::clone(&recovered_reason);
                move |_cfg, reason| {
                    let mismatched = Arc::clone(&mismatched);
                    let recovered_reason = Arc::clone(&recovered_reason);
                    Box::pin(async move {
                        *recovered_reason.lock().await = Some(reason);
                        if let Some((tx, handle)) = mismatched.lock().await.take() {
                            let _ = tx.send(());
                            let _ = handle.await;
                        }
                        Ok(())
                    })
                }
            },
            |cfg| spawn_in_process_authority(cfg, store_dir.clone(), &replacement_handle),
        )
        .await
        .expect("client must recover from protocol-mismatched daemon");
        let elapsed = started.elapsed();

        assert_eq!(
            *recovered_reason.lock().await,
            Some(UnusableAuthorityReason::ProtocolMismatch)
        );
        assert!(
            elapsed < Duration::from_secs(5),
            "protocol-mismatch recovery took too long: {elapsed:?}"
        );
        assert!(client.info().protocol_version >= 15);

        client.shutdown().await.unwrap();
        if let Some(handle) = replacement_handle.lock().await.take() {
            let _ = handle.await;
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread")]
    async fn verified_stalled_authority_process_is_terminated_and_replaced() {
        let temp = tempfile::tempdir().unwrap();
        let (config, store) = test_config(&temp);
        let store_dir = temp.path().join("protected-store");
        fs::create_dir(&store_dir).unwrap();
        fs::set_permissions(&store_dir, fs::Permissions::from_mode(0o700)).unwrap();

        let ready_file = temp.path().join("stalled-ready");
        let script = r#"
import fcntl, os, socket, sys, time
sock_path, lock_path, ready_path = sys.argv[1], sys.argv[2], sys.argv[3]
lock = open(lock_path, "a+")
os.chmod(lock_path, 0o600)
fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(sock_path)
os.chmod(sock_path, 0o600)
srv.listen(8)
open(ready_path, "w").write("ready")
held = []
while True:
    conn, _ = srv.accept()
    held.append(conn)
"#;
        let mut stalled_child = crate::process::command("python3", &[])
            .arg("-c")
            .arg(script)
            .arg(config.socket())
            .arg(config.root.join("authority.lock"))
            .arg(&ready_file)
            .arg("__local-credential-authority")
            .arg("--root")
            .arg(&config.root)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn stalled authority fixture");

        let wait_ready = Instant::now();
        while !ready_file.exists() {
            assert!(
                stalled_child.try_wait().unwrap().is_none(),
                "stalled fixture exited prematurely"
            );
            assert!(
                wait_ready.elapsed() < Duration::from_secs(5),
                "stalled fixture did not become ready"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        let replacement_handle = Arc::new(Mutex::new(None));
        let started = Instant::now();
        let client = start_authority_with_recovery(
            &config,
            &store,
            ProbeTimeouts {
                connect: Duration::from_millis(200),
                info: Duration::from_millis(200),
            },
            Duration::from_secs(5),
            |cfg| spawn_in_process_authority(cfg, store_dir.clone(), &replacement_handle),
        )
        .await
        .expect("client must terminate verified stalled authority and start replacement");
        let elapsed = started.elapsed();

        assert!(
            elapsed < Duration::from_secs(5),
            "verified stalled authority recovery took too long: {elapsed:?}"
        );
        assert!(client.info().protocol_version >= 15);
        // Reap the terminated child and confirm it actually exited.
        let status = stalled_child.wait().unwrap();
        assert!(
            !status.success(),
            "stalled child should have been terminated"
        );

        client.shutdown().await.unwrap();
        if let Some(handle) = replacement_handle.lock().await.take() {
            let _ = handle.await;
        }
    }
}
