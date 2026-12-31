//! Fast-path tests for `bound -> access_ready` SSH probing on `standard` Pods (#6790).

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use tokio::sync::watch;

use super::*;
use crate::runtime::BoundPodHint;
use crate::workspace_binding::HostKeyNotifications;

const ENVIRONMENT: &str = "6f1d1e9a-0b1c-4a52-9a4e-2c1f00000001";
const POD_UID: &str = "7e7b20f6-0bd2-4f11-8b16-9c239851eb52";
const TEST_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

struct RecordedWithPod {
    pod_uid: String,
    key: String,
    reads: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl HostKeyStore for RecordedWithPod {
    async fn current_host_key(
        &self,
        _environment_id: &str,
    ) -> Result<Option<(i64, String)>, sqlx::Error> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        Ok(Some((1, self.key.clone())))
    }

    async fn current_host_key_with_pod(
        &self,
        _environment_id: &str,
    ) -> Result<Option<(i64, Option<String>, String)>, sqlx::Error> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        Ok(Some((1, Some(self.pod_uid.clone()), self.key.clone())))
    }
}

#[derive(Default)]
struct KeyExchangeOnly {
    auth_calls: Arc<AtomicUsize>,
}

impl russh::server::Handler for KeyExchangeOnly {
    type Error = russh::Error;

    async fn auth_none(&mut self, _user: &str) -> Result<russh::server::Auth, Self::Error> {
        self.auth_calls.fetch_add(1, Ordering::SeqCst);
        Ok(russh::server::Auth::Reject {
            proceed_with_methods: None,
            partial_success: false,
        })
    }
}

fn host_key(seed: u8) -> russh::keys::PrivateKey {
    use russh::keys::ssh_key::private::Ed25519Keypair;
    russh::keys::PrivateKey::from(Ed25519Keypair::from_seed(&[seed; 32]))
}

fn unused_kube_client() -> SandboxClient {
    let service = axum::Router::new().fallback(|| async {
        panic!("direct BoundPodHint probe must not fall back to kube-apiserver GETs")
    });
    SandboxClient::new(kube::Client::new(service, "default"), "synthetic-sandboxes")
}

/// On a `standard` Pod, `pod-runtime` binds `:2222` from birth and closes
/// connections with immediate EOF until the guest daemon opens its SSH
/// listener. Those early disconnects must retry on the fast adaptive cadence
/// rather than stalling 100 ms per attempt on `ACCESS_READY_POLL`.
#[tokio::test]
async fn proxy_eof_before_guest_ssh_bind_retries_fast_instead_of_polling() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let key = host_key(11);
    let key_openssh = key.public_key().to_openssh().unwrap();

    // First 3 accepted connections close immediately (0 bytes, simulating
    // `pod-runtime` -> `hosted_ingress` ECONNREFUSED before guest SSH binds);
    // the 4th connection serves the pinned SSH key exchange without SFTP.
    let attempts = Arc::new(AtomicUsize::new(0));
    let auth_calls = Arc::new(AtomicUsize::new(0));
    let server_attempts = Arc::clone(&attempts);
    let server_auth_calls = Arc::clone(&auth_calls);
    let config = Arc::new(russh::server::Config {
        keys: vec![key],
        auth_rejection_time: Duration::ZERO,
        auth_rejection_time_initial: Some(Duration::ZERO),
        ..Default::default()
    });
    let server = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let n = server_attempts.fetch_add(1, Ordering::SeqCst);
            if n < 3 {
                drop(stream);
                continue;
            }
            let config = Arc::clone(&config);
            let handler = KeyExchangeOnly {
                auth_calls: Arc::clone(&server_auth_calls),
            };
            tokio::spawn(async move {
                if let Ok(session) = russh::server::run_stream(config, stream, handler).await {
                    let _ = session.await;
                }
            });
        }
    });

    let client = unused_kube_client();
    let host_key_reads = Arc::new(AtomicUsize::new(0));
    let host_keys = RecordedWithPod {
        pod_uid: POD_UID.to_owned(),
        key: key_openssh,
        reads: Arc::clone(&host_key_reads),
    };
    let (_tx, bound_pod) = watch::channel(Some(BoundPodHint {
        pod_name: "workspace-standard".to_owned(),
        pod_uid: POD_UID.to_owned(),
        pod_ip: "127.0.0.1".to_owned(),
    }));
    let hub = Arc::new(HostKeyNotifications::default());
    let wakeups = AccessWakeups {
        host_keys: Some(hub.subscribe(ENVIRONMENT)),
        bound_pod: Some(bound_pod),
        transport_retries: 0,
    };
    let probe = AccessProbe {
        env_id: ENVIRONMENT,
        port,
        connect_timeout: TEST_CONNECT_TIMEOUT,
        host_keys: &host_keys,
    };

    let started = Instant::now();
    let proven_uid = client
        .wait_for_workspace_access_ready_with(probe, Duration::from_secs(5), wakeups)
        .await
        .expect("probe must succeed once guest SSH starts listening");
    let elapsed = started.elapsed();

    server.abort();
    assert_eq!(proven_uid, POD_UID);
    assert_eq!(attempts.load(Ordering::SeqCst), 4);
    assert_eq!(
        host_key_reads.load(Ordering::SeqCst),
        1,
        "transport retries must reuse the cached pinned host key instead of re-querying Postgres"
    );
    assert_eq!(
        auth_calls.load(Ordering::SeqCst),
        0,
        "create's access probe must complete on key exchange without extra login/SFTP RTTs"
    );
    // Exact adaptive retry intervals are proven deterministically under paused
    // time below; bound the real TCP+SSH round-trip generously for debug CI load.
    assert!(
        elapsed < Duration::from_secs(2),
        "3 early proxy EOFs took {elapsed:?}; expected fast adaptive retry without stalling"
    );
}

/// Presenting a different host key must classify as a deterministic
/// `ProbeFailure::HostKeyMismatch` on the same Pod, fail fast instead of
/// waiting out the full readiness timeout, and remain a retryable
/// `ProbeFailure::Key` when the dialed Pod UID differs from the recorded one.
#[tokio::test]
async fn wrong_host_key_still_classifies_as_key_failure_and_refuses() {
    let key_line = host_key(21).public_key().to_openssh().unwrap();
    assert!(matches!(
        classify_handshake_error(
            russh::Error::Disconnect,
            Some(POD_UID.to_owned()),
            key_line.clone(),
            true,
        ),
        ProbeFailure::Transport(_)
    ));
    assert!(matches!(
        classify_handshake_error(
            russh::Error::HUP,
            Some(POD_UID.to_owned()),
            key_line.clone(),
            true,
        ),
        ProbeFailure::Transport(_)
    ));
    assert!(matches!(
        classify_handshake_error(
            russh::Error::IO(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                "reset",
            )),
            Some(POD_UID.to_owned()),
            key_line.clone(),
            true,
        ),
        ProbeFailure::Transport(_)
    ));
    assert!(matches!(
        classify_handshake_error(
            russh::Error::UnknownKey,
            Some(POD_UID.to_owned()),
            key_line.clone(),
            true,
        ),
        ProbeFailure::HostKeyMismatch { .. }
    ));
    assert!(matches!(
        classify_handshake_error(
            russh::Error::UnknownKey,
            Some(POD_UID.to_owned()),
            key_line.clone(),
            false,
        ),
        ProbeFailure::Key(_)
    ));
    assert!(matches!(
        classify_handshake_error(
            russh::Error::WrongServerSig,
            Some(POD_UID.to_owned()),
            key_line,
            true,
        ),
        ProbeFailure::Key(_)
    ));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let config = Arc::new(russh::server::Config {
        keys: vec![host_key(22)],
        auth_rejection_time: Duration::ZERO,
        auth_rejection_time_initial: Some(Duration::ZERO),
        ..Default::default()
    });
    let server = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let config = Arc::clone(&config);
            tokio::spawn(async move {
                if let Ok(session) =
                    russh::server::run_stream(config, stream, KeyExchangeOnly::default()).await
                {
                    let _ = session.await;
                }
            });
        }
    });

    let client = unused_kube_client();
    let wrong_key_reads = Arc::new(AtomicUsize::new(0));
    let host_keys = RecordedWithPod {
        pod_uid: POD_UID.to_owned(),
        key: host_key(21).public_key().to_openssh().unwrap(),
        reads: Arc::clone(&wrong_key_reads),
    };
    let (_tx, bound_pod) = watch::channel(Some(BoundPodHint {
        pod_name: "workspace-standard".to_owned(),
        pod_uid: POD_UID.to_owned(),
        pod_ip: "127.0.0.1".to_owned(),
    }));
    let wakeups = AccessWakeups {
        host_keys: None,
        bound_pod: Some(bound_pod),
        transport_retries: 0,
    };
    let probe = AccessProbe {
        env_id: ENVIRONMENT,
        port,
        connect_timeout: TEST_CONNECT_TIMEOUT,
        host_keys: &host_keys,
    };

    // Use a long 10s timeout to prove confirmed UnknownKey fails fast instead
    // of hanging for the full readiness budget.
    let started = Instant::now();
    let error = client
        .wait_for_workspace_access_ready_with(probe, Duration::from_secs(10), wakeups)
        .await
        .expect_err("wrong host key must be refused");
    let elapsed = started.elapsed();
    server.abort();
    assert!(
        is_host_key_mismatch(&error),
        "confirmed UnknownKey on the recorded Pod must return HostKeyMismatchError: {error:#}"
    );
    assert!(
        error.to_string().contains("recorded host key"),
        "error must preserve the recorded host key reason: {error}"
    );
    assert_eq!(
        wrong_key_reads.load(Ordering::SeqCst),
        HOST_KEY_MISMATCH_CONFIRM_ATTEMPTS,
        "mismatch guard must re-read Postgres once to confirm before failing fast"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "confirmed host-key mismatch must fail fast instead of waiting out the 10s timeout (took {elapsed:?})"
    );
}

/// Direct warm-Pod creates pass a pre-populated live `BoundPodHint` and have
/// no `SandboxClaim`; `prove_workspace_access_fast` must not issue kube-apiserver
/// `SandboxClaim` refusal reads while waiting on the guest host key.
#[tokio::test]
async fn live_bound_pod_hint_skips_sandbox_claim_refusal_watchers() {
    struct MissingHostKey;
    #[async_trait::async_trait]
    impl HostKeyStore for MissingHostKey {
        async fn current_host_key(
            &self,
            _environment_id: &str,
        ) -> Result<Option<(i64, String)>, sqlx::Error> {
            Ok(None)
        }
    }

    let client = unused_kube_client();
    let (_tx, bound_pod) = watch::channel(Some(BoundPodHint {
        pod_name: "cw-dpool-test-abc".to_owned(),
        pod_uid: POD_UID.to_owned(),
        pod_ip: "127.0.0.1".to_owned(),
    }));
    let err = client
        .prove_workspace_access_fast(
            ENVIRONMENT,
            Duration::from_millis(30),
            &MissingHostKey,
            None,
            Some(bound_pod),
        )
        .await
        .expect_err("missing host key must time out cleanly without kube-apiserver calls");
    assert!(err.to_string().contains("timed out"), "{err}");
}

/// Fast transport retries start tight for the immediate post-bind startup
/// window, cap at `ACCESS_READY_POLL` so broken Pods do not spin, and reset
/// once a key failure occurs.
#[tokio::test(start_paused = true)]
async fn adaptive_transport_retry_starts_fast_caps_at_poll_and_resets_on_key() {
    let (_tx, bound_pod) = watch::channel(Some(BoundPodHint {
        pod_name: "workspace-standard".to_owned(),
        pod_uid: POD_UID.to_owned(),
        pod_ip: "127.0.0.1".to_owned(),
    }));
    let hub = Arc::new(HostKeyNotifications::default());
    let mut wakeups = AccessWakeups {
        host_keys: Some(hub.subscribe(ENVIRONMENT)),
        bound_pod: Some(bound_pod),
        transport_retries: 0,
    };

    for expected in ACCESS_REFUSED_RETRY_STEPS {
        let before = tokio::time::Instant::now();
        wakeups
            .pause(&ProbeFailure::Transport(anyhow::anyhow!("proxy eof")))
            .await;
        assert_eq!(before.elapsed(), expected);
    }
    // Past the adaptive ladder, retries cap at ACCESS_READY_POLL.
    let before = tokio::time::Instant::now();
    wakeups
        .pause(&ProbeFailure::Transport(anyhow::anyhow!("still down")))
        .await;
    assert_eq!(before.elapsed(), ACCESS_READY_POLL);

    // A key wakeup resets the fast retry counter back to the first step.
    hub.notify(ENVIRONMENT);
    wakeups
        .pause(&ProbeFailure::Key(anyhow::anyhow!("no key")))
        .await;
    let before = tokio::time::Instant::now();
    wakeups
        .pause(&ProbeFailure::Transport(anyhow::anyhow!("proxy eof")))
        .await;
    assert_eq!(before.elapsed(), ACCESS_REFUSED_RETRY_STEPS[0]);
}

#[test]
fn direct_connect_timeout_ramps_adaptively_for_bound_pod_and_caps_at_max() {
    let (_tx, bound_pod) = watch::channel(Some(BoundPodHint {
        pod_name: "workspace-standard".to_owned(),
        pod_uid: POD_UID.to_owned(),
        pod_ip: "127.0.0.1".to_owned(),
    }));
    let mut wakeups = AccessWakeups {
        host_keys: None,
        bound_pod: Some(bound_pod),
        transport_retries: 0,
    };

    for (attempt, expected) in ACCESS_DIRECT_CONNECT_TIMEOUT_STEPS.into_iter().enumerate() {
        wakeups.transport_retries = attempt;
        assert_eq!(
            wakeups.direct_connect_timeout(ACCESS_DIRECT_CONNECT_TIMEOUT),
            expected
        );
    }
    wakeups.transport_retries = ACCESS_DIRECT_CONNECT_TIMEOUT_STEPS.len() + 3;
    assert_eq!(
        wakeups.direct_connect_timeout(ACCESS_DIRECT_CONNECT_TIMEOUT),
        ACCESS_DIRECT_CONNECT_TIMEOUT
    );
    // Respects a caller-supplied max_timeout smaller than the first step.
    wakeups.transport_retries = 0;
    assert_eq!(
        wakeups.direct_connect_timeout(Duration::from_millis(25)),
        Duration::from_millis(25)
    );

    // Without a bound Pod hint, the timeout stays at max_timeout.
    let unbound = AccessWakeups::default();
    assert_eq!(
        unbound.direct_connect_timeout(ACCESS_DIRECT_CONNECT_TIMEOUT),
        ACCESS_DIRECT_CONNECT_TIMEOUT
    );
}
