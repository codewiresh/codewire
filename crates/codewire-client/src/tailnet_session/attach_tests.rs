//! Tests for bounded timeouts and daemon answer verification in `attach_over`.

use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;

use russh::keys::PrivateKey;
use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::{ChannelId, server};
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};

use super::*;
use crate::{AttachSessionStatus, EnvironmentSession, attach_session_response};

#[derive(Clone, Copy)]
enum ServerMode {
    /// Never reply to `subsystem_request`.
    HangSubsystem,
    /// Accept `session@codewire.sh` subsystem, read the `Open` frame, and stay silent.
    SilentAfterOpen,
    /// Accept `session@codewire.sh` subsystem, read the `Open` frame, and reply
    /// with one `Status` event.
    AnswerWithStatus,
}

struct SessionServer {
    mode: ServerMode,
    frames: FrameDecoder,
    answered: bool,
}

impl SessionServer {
    fn new(mode: ServerMode) -> Self {
        Self {
            mode,
            frames: FrameDecoder::default(),
            answered: false,
        }
    }
}

impl server::Handler for SessionServer {
    type Error = russh::Error;

    async fn auth_none(&mut self, _user: &str) -> Result<server::Auth, Self::Error> {
        Ok(server::Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        _channel: russh::Channel<server::Msg>,
        reply: server::ChannelOpenHandle,
        _session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        if name != SESSION_SUBSYSTEM {
            session.channel_failure(channel)?;
            return Ok(());
        }
        match self.mode {
            ServerMode::HangSubsystem => Ok(()),
            ServerMode::SilentAfterOpen | ServerMode::AnswerWithStatus => {
                session.channel_success(channel)?;
                Ok(())
            }
        }
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut server::Session,
    ) -> Result<(), Self::Error> {
        if !matches!(self.mode, ServerMode::AnswerWithStatus) || self.answered {
            return Ok(());
        }
        self.frames.push(data);
        if let Ok(Some(request)) = self.frames.next_message::<AttachSessionRequest>()
            && matches!(request.input, Some(attach_session_request::Input::Open(_)))
        {
            self.answered = true;
            let response = AttachSessionResponse {
                event: Some(attach_session_response::Event::Status(Box::new(
                    AttachSessionStatus {
                        session: Some(EnvironmentSession {
                            session_id: "sess-1".into(),
                            ..Default::default()
                        })
                        .into(),
                        ..Default::default()
                    },
                ))),
                ..Default::default()
            };
            let encoded = encode_frame(&response).expect("encode response");
            session.data(channel, encoded)?;
        }
        Ok(())
    }
}

struct CuttableStream {
    inner: DuplexStream,
    cut: Arc<AtomicBool>,
}

impl AsyncRead for CuttableStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.cut.load(Ordering::SeqCst) {
            return Poll::Pending;
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for CuttableStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.cut.load(Ordering::SeqCst) {
            return Poll::Ready(Ok(buf.len()));
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        if self.cut.load(Ordering::SeqCst) {
            return Poll::Pending;
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.cut.load(Ordering::SeqCst) {
            return Poll::Pending;
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

async fn connect_test_ssh(
    mode: ServerMode,
) -> (
    EnvironmentSsh,
    Arc<AtomicBool>,
    tokio::task::JoinHandle<Result<(), russh::Error>>,
) {
    let key = PrivateKey::from(Ed25519Keypair::from_seed(&[11; 32]));
    let host_key = key.public_key().to_openssh().expect("host key");
    let config = Arc::new(server::Config {
        keys: vec![key],
        ..Default::default()
    });
    let (client_end, server_end) = tokio::io::duplex(64 * 1024);
    let server = tokio::spawn(async move {
        let running = server::run_stream(config, server_end, SessionServer::new(mode)).await?;
        running.await
    });
    let cut = Arc::new(AtomicBool::new(false));
    let ssh = EnvironmentSsh::connect(
        CuttableStream {
            inner: client_end,
            cut: Arc::clone(&cut),
        },
        &host_key,
    )
    .await
    .expect("SSH connects");
    (ssh, cut, server)
}

#[tokio::test]
async fn attach_over_times_out_when_channel_open_stalls_on_blackholed_connection() {
    let (ssh, cut, server) = connect_test_ssh(ServerMode::AnswerWithStatus).await;
    cut.store(true, Ordering::SeqCst);
    assert!(
        !ssh.is_closed(),
        "russh handle still reports open on a freshly blackholed tunnel"
    );

    tokio::time::pause();
    let started = tokio::time::Instant::now();
    let result = attach_over_with_timeout(
        &ssh.ssh,
        AttachSessionOpen::default(),
        TAILNET_ATTACH_TIMEOUT,
    )
    .await;
    let error = match result {
        Ok(_) => panic!("stalled channel open must fail with DeadlineExceeded"),
        Err(error) => error,
    };
    assert_eq!(error.code(), ErrorCode::DeadlineExceeded);
    assert!(
        started.elapsed() < INACTIVITY_TIMEOUT,
        "attach must fail within TAILNET_ATTACH_TIMEOUT ({:?}), not INACTIVITY_TIMEOUT",
        started.elapsed()
    );
    server.abort();
}

#[tokio::test]
async fn attach_over_times_out_when_subsystem_reply_never_arrives() {
    let (ssh, _cut, server) = connect_test_ssh(ServerMode::HangSubsystem).await;

    let result = attach_over_with_timeout(
        &ssh.ssh,
        AttachSessionOpen::default(),
        Duration::from_millis(150),
    )
    .await;
    let error = match result {
        Ok(_) => panic!("hung subsystem reply must fail with DeadlineExceeded"),
        Err(error) => error,
    };
    assert_eq!(error.code(), ErrorCode::DeadlineExceeded);
    server.abort();
}

#[tokio::test]
async fn attach_over_times_out_when_daemon_never_answers_after_open() {
    let (ssh, _cut, server) = connect_test_ssh(ServerMode::SilentAfterOpen).await;

    let result = attach_over_with_timeout(
        &ssh.ssh,
        AttachSessionOpen::default(),
        Duration::from_millis(150),
    )
    .await;
    let error = match result {
        Ok(_) => panic!("silent daemon after Open must fail with DeadlineExceeded"),
        Err(error) => error,
    };
    assert_eq!(error.code(), ErrorCode::DeadlineExceeded);
    server.abort();
}

#[tokio::test]
async fn attach_over_waits_for_daemon_answer_and_preserves_first_event() {
    let (ssh, _cut, server) = connect_test_ssh(ServerMode::AnswerWithStatus).await;

    let mut attachment = attach_over_with_timeout(
        &ssh.ssh,
        AttachSessionOpen::default(),
        Duration::from_secs(2),
    )
    .await
    .expect("answered attachment succeeds");
    let first = attachment
        .next_output()
        .await
        .expect("read first event")
        .expect("first event is buffered");
    match first.event {
        Some(attach_session_response::Event::Status(status)) => {
            assert_eq!(
                status.session.as_option().map(|s| s.session_id.as_str()),
                Some("sess-1")
            );
        }
        other => panic!("expected buffered Status event, got {other:?}"),
    }
    server.abort();
}
