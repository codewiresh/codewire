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
}

#[async_trait::async_trait]
impl HostKeyStore for RecordedWithPod {
    async fn current_host_key(
        &self,
        _environment_id: &str,
    ) -> Result<Option<(i64, String)>, sqlx::Error> {
        Ok(Some((1, self.key.clone())))
    }

    async fn current_host_key_with_pod(
        &self,
        _environment_id: &str,
    ) -> Result<Option<(i64, Option<String>, String)>, sqlx::Error> {
        Ok(Some((1, Some(self.pod_uid.clone()), self.key.clone())))
    }
}

#[derive(Default)]
struct Serving {
    channels: std::collections::HashMap<russh::ChannelId, russh::Channel<russh::server::Msg>>,
}

impl russh::server::Handler for Serving {
    type Error = russh::Error;

    async fn auth_none(&mut self, _user: &str) -> Result<russh::server::Auth, Self::Error> {
        Ok(russh::server::Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        channel: russh::Channel<russh::server::Msg>,
        reply: russh::server::ChannelOpenHandle,
        _session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        self.channels.insert(channel.id(), channel);
        reply.accept().await;
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel: russh::ChannelId,
        name: &str,
        session: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        let Some(open) = self.channels.remove(&channel).filter(|_| name == "sftp") else {
            session.channel_failure(channel)?;
            return Ok(());
        };
        session.channel_success(channel)?;
        tokio::spawn(russh_sftp::server::run(open.into_stream(), Realpath));
        Ok(())
    }
}

struct Realpath;

impl russh_sftp::server::Handler for Realpath {
    type Error = russh_sftp::protocol::StatusCode;

    fn unimplemented(&self) -> Self::Error {
        russh_sftp::protocol::StatusCode::OpUnsupported
    }

    async fn realpath(
        &mut self,
        id: u32,
        _path: String,
    ) -> Result<russh_sftp::protocol::Name, Self::Error> {
        Ok(russh_sftp::protocol::Name {
            id,
            files: vec![russh_sftp::protocol::File::dummy("/workspace")],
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
    // the 4th connection serves the pinned SSH + SFTP handshake.
    let attempts = Arc::new(AtomicUsize::new(0));
    let server_attempts = Arc::clone(&attempts);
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
            tokio::spawn(async move {
                if let Ok(session) =
                    russh::server::run_stream(config, stream, Serving::default()).await
                {
                    let _ = session.await;
                }
            });
        }
    });

    let client = unused_kube_client();
    let host_keys = RecordedWithPod {
        pod_uid: POD_UID.to_owned(),
        key: key_openssh,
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
        proof: AccessProof::LoginAndSftp,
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
    // Under the old `ProbeFailure::Key` classification, 3 early EOFs slept
    // 3 * ACCESS_READY_POLL (300 ms). Adaptive fast retries finish in ~10 ms.
    assert!(
        elapsed < Duration::from_millis(200),
        "3 early proxy EOFs took {elapsed:?}; expected fast adaptive retry well under 200 ms"
    );
}

/// Presenting a different host key must remain a `ProbeFailure::Key` failure
/// and fail closed without ever succeeding.
#[tokio::test]
async fn wrong_host_key_still_classifies_as_key_failure_and_refuses() {
    assert!(matches!(
        classify_handshake_error(russh::Error::Disconnect),
        ProbeFailure::Transport(_)
    ));
    assert!(matches!(
        classify_handshake_error(russh::Error::HUP),
        ProbeFailure::Transport(_)
    ));
    assert!(matches!(
        classify_handshake_error(russh::Error::IO(std::io::Error::new(
            std::io::ErrorKind::ConnectionReset,
            "reset",
        ))),
        ProbeFailure::Transport(_)
    ));
    assert!(matches!(
        classify_handshake_error(russh::Error::UnknownKey),
        ProbeFailure::Key(_)
    ));
    assert!(matches!(
        classify_handshake_error(russh::Error::WrongServerSig),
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
                    russh::server::run_stream(config, stream, Serving::default()).await
                {
                    let _ = session.await;
                }
            });
        }
    });

    let client = unused_kube_client();
    let host_keys = RecordedWithPod {
        pod_uid: POD_UID.to_owned(),
        key: host_key(21).public_key().to_openssh().unwrap(),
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
        proof: AccessProof::LoginAndSftp,
    };

    let error = client
        .wait_for_workspace_access_ready_with(probe, Duration::from_millis(250), wakeups)
        .await
        .expect_err("wrong host key must be refused");
    server.abort();
    assert!(
        error.to_string().contains("recorded host key"),
        "timeout must preserve the recorded host key reason: {error}"
    );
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
