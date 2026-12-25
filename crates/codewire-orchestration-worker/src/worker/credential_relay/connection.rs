//! A daemon connection the relay can sever.
//!
//! Each epoch dials the daemon on its own connection. When an ending epoch's
//! request body does not drain, because the daemon stopped reading, the epoch
//! severs that connection: the daemon cannot keep the body, and the frames
//! queued in it, alive inside this process.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use codewire_daemon::client::SessionClient;
use hyper_util::rt::TokioIo;
use sqlx::PgPool;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_util::sync::{CancellationToken, WaitForCancellationFutureOwned};
use tonic::transport::{Endpoint, Uri};
use zeroize::Zeroizing;

use crate::runtime::{Placement, RuntimeDriver};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(30);

pub use crate::credential_relay_client::inject_broker_trace_metadata;

/// How a credential-relay epoch resolves the bound workspace's daemon endpoint.
#[derive(Clone)]
pub(super) enum DaemonEndpoint {
    /// Fixed endpoint, used by unit tests and fallback-only relays.
    Static(String),
    /// Live-verified Pod IP resolved before each epoch dial so newly created
    /// direct warm/cold Sandboxes bypass deferred `cw-daemon-<env>` Service
    /// creation and EndpointSlice convergence, falling back to the cluster
    /// Service whenever live verification is unavailable or mismatches.
    LiveVerifiedPod {
        pool: PgPool,
        runtime: Arc<dyn RuntimeDriver>,
        namespace: String,
        environment_id: String,
        pod_uid: String,
    },
    /// `metal-v2` VM daemon reached over `MetalDriver::daemon_stream` tunnel,
    /// wrapped in [`Severable`] so an epoch that fails to drain still severs
    /// its connection immediately.
    MetalV2 {
        pool: PgPool,
        runtime: Arc<dyn RuntimeDriver>,
        namespace: String,
        environment_id: String,
    },
}

impl DaemonEndpoint {
    #[cfg(test)]
    pub(super) async fn resolve(&self) -> String {
        match self {
            Self::Static(endpoint) => endpoint.clone(),
            Self::LiveVerifiedPod {
                pool,
                runtime,
                namespace,
                environment_id,
                pod_uid,
            } => match tokio::time::timeout(
                CONNECT_TIMEOUT,
                crate::daemon_rpc::verified_pod_daemon_endpoint(
                    pool,
                    Some(runtime.as_ref()),
                    namespace,
                    environment_id,
                    pod_uid,
                ),
            )
            .await
            {
                Ok(endpoint) => endpoint,
                Err(_) => crate::daemon_rpc::cluster_daemon_endpoint(namespace, environment_id),
            },
            Self::MetalV2 { .. } => "http://codewire-metal-tunnel".to_owned(),
        }
    }

    pub(super) async fn connect(
        &self,
        credential: &str,
        severed: CancellationToken,
    ) -> Result<SessionClient, ()> {
        match self {
            Self::Static(endpoint) => connect_endpoint(endpoint, credential, severed),
            Self::LiveVerifiedPod {
                pool,
                runtime,
                namespace,
                environment_id,
                pod_uid,
            } => {
                let endpoint = match tokio::time::timeout(
                    CONNECT_TIMEOUT,
                    crate::daemon_rpc::verified_pod_daemon_endpoint(
                        pool,
                        Some(runtime.as_ref()),
                        namespace,
                        environment_id,
                        pod_uid,
                    ),
                )
                .await
                {
                    Ok(endpoint) => endpoint,
                    Err(_) => crate::daemon_rpc::cluster_daemon_endpoint(namespace, environment_id),
                };
                connect_endpoint(&endpoint, credential, severed)
            }
            Self::MetalV2 {
                pool,
                runtime,
                namespace,
                environment_id,
            } => {
                connect_metal_v2(
                    pool,
                    runtime.as_ref(),
                    namespace,
                    environment_id,
                    credential,
                    severed,
                )
                .await
            }
        }
    }
}

/// The bound Pod's daemon and the credential of exactly that Pod.
#[derive(Clone)]
pub(super) struct DaemonTarget {
    pub(super) endpoint: DaemonEndpoint,
    pub(super) credential: Zeroizing<String>,
}

/// A `metal-v2` daemon client for one epoch over `RuntimeDriver::daemon_stream`
/// wrapped in [`Severable`].
async fn connect_metal_v2(
    pool: &PgPool,
    runtime: &dyn RuntimeDriver,
    namespace: &str,
    environment_id: &str,
    credential: &str,
    severed: CancellationToken,
) -> Result<SessionClient, ()> {
    // Re-check admissibility right before dialing `/tunnel/daemon` so an
    // in-flight peer-replica epoch cannot race `pg_notify` and wake a
    // suspended VM or cancel a live-snapshot suspend during `ANSWER_LEAD`.
    let admissible = tokio::select! {
        biased;
        _ = severed.cancelled() => return Err(()),
        result = tokio::time::timeout(
            CONNECT_TIMEOUT,
            super::environment_admissible_for_relay(pool, environment_id),
        ) => result.unwrap_or(false),
    };
    if !admissible {
        return Err(());
    }
    let placement = Placement::new(namespace);
    let stream = tokio::select! {
        biased;
        _ = severed.cancelled() => return Err(()),
        result = tokio::time::timeout(
            CONNECT_TIMEOUT,
            runtime.daemon_stream(&placement, environment_id),
        ) => result.map_err(|_| ())?.map_err(|_| ())?,
    };
    let slot = Arc::new(std::sync::Mutex::new(Some(stream)));
    let channel = Endpoint::from_static("http://codewire-metal-tunnel")
        .connect_timeout(CONNECT_TIMEOUT)
        .executor(codewire_server_core::span_free::DetachedExecutor)
        .http2_keep_alive_interval(KEEP_ALIVE_INTERVAL)
        .keep_alive_while_idle(true)
        .connect_with_connector(tower::service_fn(move |_| {
            let slot = Arc::clone(&slot);
            let severed = severed.clone();
            async move {
                if severed.is_cancelled() {
                    return Err(severed_error());
                }
                let taken = slot
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take()
                    .ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "metal-v2 daemon tunnel already consumed",
                        )
                    })?;
                Ok::<_, io::Error>(TokioIo::new(Severable {
                    stream: taken,
                    severed: Box::pin(severed.cancelled_owned()),
                }))
            }
        }))
        .await
        .map_err(|_| ())?;
    SessionClient::from_channel(channel, credential).map_err(|_| ())
}

/// A client for one epoch. Its connection is opened on first use, closes in
/// order once the client is dropped, and closes at once, whatever the daemon
/// does, when `severed` is cancelled.
pub(super) fn connect_endpoint(
    endpoint: &str,
    credential: &str,
    severed: CancellationToken,
) -> Result<SessionClient, ()> {
    let endpoint = Endpoint::from_shared(endpoint.to_owned())
        .map_err(|_| ())?
        .connect_timeout(CONNECT_TIMEOUT)
        .executor(codewire_server_core::span_free::DetachedExecutor)
        .http2_keep_alive_interval(KEEP_ALIVE_INTERVAL)
        .keep_alive_while_idle(true);
    let channel = endpoint.connect_with_connector_lazy(tower::service_fn(move |uri: Uri| {
        let severed = severed.clone();
        async move {
            let host = uri.host().ok_or_else(|| io::Error::other("no host"))?;
            let port = uri.port_u16().unwrap_or(80);
            let stream = tokio::select! {
                _ = severed.cancelled() => return Err(severed_error()),
                stream = TcpStream::connect((host, port)) => stream?,
            };
            stream.set_nodelay(true)?;
            Ok::<_, io::Error>(TokioIo::new(Severable {
                stream,
                severed: Box::pin(severed.cancelled_owned()),
            }))
        }
    }));
    SessionClient::from_channel(channel, credential).map_err(|_| ())
}

fn severed_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::ConnectionAborted,
        "credential relay epoch ended",
    )
}

/// A stream that fails every operation once its epoch is severed, which wakes
/// and ends the HTTP/2 connection task that owns it.
struct Severable<S> {
    stream: S,
    severed: Pin<Box<WaitForCancellationFutureOwned>>,
}

impl<S> Severable<S> {
    fn severed(&mut self, context: &mut Context<'_>) -> bool {
        self.severed.as_mut().poll(context).is_ready()
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Severable<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.severed(context) {
            return Poll::Ready(Err(severed_error()));
        }
        Pin::new(&mut self.stream).poll_read(context, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Severable<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.severed(context) {
            return Poll::Ready(Err(severed_error()));
        }
        Pin::new(&mut self.stream).poll_write(context, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.severed(context) {
            return Poll::Ready(Err(severed_error()));
        }
        Pin::new(&mut self.stream).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(context)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn a_severed_stream_fails_a_pending_read_at_once() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let accepted = tokio::spawn(async move { listener.accept().await.unwrap().0 });
        let severed = CancellationToken::new();
        let mut stream = Severable {
            stream: TcpStream::connect(address).await.unwrap(),
            severed: Box::pin(severed.clone().cancelled_owned()),
        };
        let mut peer = accepted.await.unwrap();
        peer.write_all(b"x").await.unwrap();
        let mut byte = [0_u8; 1];
        stream.read_exact(&mut byte).await.unwrap();
        // The peer stays open and silent: only severing ends this read.
        let read = tokio::spawn(async move {
            let mut byte = [0_u8; 1];
            stream.read(&mut byte).await
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!read.is_finished());
        severed.cancel();
        let error = tokio::time::timeout(Duration::from_secs(5), read)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
        drop(peer);
    }

    #[tokio::test]
    async fn broker_trace_metadata_propagates_w3c_traceparent_only_when_exporting() {
        use codewire_server_core::obs::test_support::SpanCapture;
        use tonic::metadata::MetadataMap;

        let mut off = MetadataMap::new();
        inject_broker_trace_metadata(&mut off);
        assert!(off.get("traceparent").is_none());

        let capture = SpanCapture::install("codewire-orchestration").await;
        let span = tracing::debug_span!(
            "credential_relay.admit_epoch",
            otel.name = "credential_relay.admit_epoch",
            otel.kind = "producer",
            environment_id = "00000000-0000-0000-0000-000000000001",
        );
        let mut metadata = MetadataMap::new();
        span.in_scope(|| {
            inject_broker_trace_metadata(&mut metadata);
        });
        drop(span);

        let spans = capture.spans();
        let admit = spans
            .iter()
            .find(|s| s.name == "credential_relay.admit_epoch")
            .expect("producer span exported");
        let traceparent = metadata
            .get("traceparent")
            .and_then(|v| v.to_str().ok())
            .expect("traceparent injected into gRPC metadata");
        assert_eq!(
            traceparent,
            format!("00-{}-{}-01", admit.trace_id, admit.span_id)
        );
    }
}
