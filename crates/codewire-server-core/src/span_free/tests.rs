use std::sync::{Arc, Mutex};

use tracing_subscriber::layer::SubscriberExt as _;

/// Records which spans have closed.
#[derive(Clone, Default)]
struct Closed(Arc<Mutex<Vec<String>>>);

impl<S> tracing_subscriber::Layer<S> for Closed
where
    S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
{
    fn on_close(&self, id: tracing::span::Id, ctx: tracing_subscriber::layer::Context<'_, S>) {
        if let Some(span) = ctx.span(&id) {
            self.0.lock().unwrap().push(span.name().to_string());
        }
    }
}

/// Spawns a long-lived task inside `request` through `executor`, ends
/// the request, and says whether `request` closed while the task lives.
async fn request_closes_while_task_lives<E>(executor: E) -> bool
where
    E: hyper::rt::Executor<std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>>,
{
    let closed = Closed::default();
    let subscriber = tracing_subscriber::registry().with(closed.clone());
    let _default = tracing::subscriber::set_default(subscriber);
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    {
        let request = tracing::info_span!("request");
        let _entered = request.enter();
        // A connection driver: lives until its connection closes.
        executor.execute(Box::pin(async move {
            let _ = stopped.await; // test teardown may drop the sender
        }));
    }
    tokio::task::yield_now().await;
    let closed_early = closed
        .0
        .lock()
        .unwrap()
        .iter()
        .any(|name| name == "request");
    let _ = stop.send(()); // driver task may have already exited
    closed_early
}

#[tokio::test]
async fn the_detached_executor_never_holds_the_request_span() {
    assert!(request_closes_while_task_lives(super::DetachedExecutor).await);
}

/// A connection spawned through hyper-util's executor inside
/// [`super::detached`] does not hold the caller's span.
#[tokio::test]
async fn a_connection_opened_inside_detached_work_never_holds_the_caller_span() {
    use tracing::Instrument as _;

    let closed = Closed::default();
    let subscriber = tracing_subscriber::registry().with(closed.clone());
    let _default = tracing::subscriber::set_default(subscriber);
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    async move {
        super::detached(async move {
            hyper::rt::Executor::execute(&hyper_util::rt::TokioExecutor::new(), async move {
                let _ = stopped.await; // test teardown may drop the sender
            });
        })
        .await;
    }
    .instrument(tracing::info_span!("request"))
    .await;
    tokio::task::yield_now().await;
    let closed_early = closed
        .0
        .lock()
        .unwrap()
        .iter()
        .any(|name| name == "request");
    let _ = stop.send(()); // driver task may have already exited
    assert!(closed_early);
}

/// One Kubernetes API request through `client`, against a server that
/// keeps the connection open, made inside a `request` span. Says whether
/// `request` has closed once the response is read and the span dropped.
#[cfg(feature = "kubernetes-identity")]
async fn kube_request_span_closes(build: fn(kube::Config) -> kube::Client) -> bool {
    use tracing::Instrument as _;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let service = hyper::service::service_fn(|_| async {
                    Ok::<_, std::convert::Infallible>(hyper::Response::new(
                        http_body_util::Full::new(hyper::body::Bytes::from_static(b"{}")),
                    ))
                });
                // Client disconnects when the test finishes.
                let _ = hyper::server::conn::http1::Builder::new()
                    .keep_alive(true)
                    .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                    .await;
            });
        }
    });

    let closed = Closed::default();
    let subscriber = tracing_subscriber::registry().with(closed.clone());
    let _default = tracing::subscriber::set_default(subscriber);
    let client = build(kube::Config::new(
        format!("http://{address}").parse().unwrap(),
    ));
    async {
        let request = http::Request::get("/version").body(Vec::new()).unwrap();
        client.request_text(request).await.unwrap();
    }
    .instrument(tracing::info_span!("request"))
    .await;
    tokio::task::yield_now().await;
    closed
        .0
        .lock()
        .unwrap()
        .iter()
        .any(|name| name == "request")
}

#[cfg(feature = "kubernetes-identity")]
#[tokio::test]
async fn the_span_free_kube_client_releases_the_request_span() {
    assert!(kube_request_span_closes(|config| super::kube_client(config).unwrap()).await);
}

#[cfg(feature = "kubernetes-identity")]
mod http2_failover {
    use std::pin::Pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::task::{Context, Poll};
    use std::time::Duration;

    use crate::kube_api_dial::{PreferredApiServers, PreferredDialer};
    use crate::span_free::{KubeTransportKeepAlive, kube_client_dialing_with};

    /// Hang guard for local loopback recovery tests.
    const HANG_GUARD: Duration = Duration::from_secs(30);

    /// Wraps a TCP stream so flipping `blackholed` stops all reads and writes
    /// without closing the socket (no FIN, no RST, no HTTP/2 PING ACK), matching
    /// a powered-off control-plane node behind a silent conntrack entry.
    struct BlackholeableIo {
        inner: hyper_util::rt::TokioIo<tokio::net::TcpStream>,
        blackholed: Arc<AtomicBool>,
    }

    impl hyper::rt::Read for BlackholeableIo {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: hyper::rt::ReadBufCursor<'_>,
        ) -> Poll<std::io::Result<()>> {
            if self.blackholed.load(Ordering::Acquire) {
                return Poll::Pending;
            }
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl hyper::rt::Write for BlackholeableIo {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            if self.blackholed.load(Ordering::Acquire) {
                return Poll::Pending;
            }
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            if self.blackholed.load(Ordering::Acquire) {
                return Poll::Pending;
            }
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            if self.blackholed.load(Ordering::Acquire) {
                return Poll::Pending;
            }
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    struct MockH2Server {
        address: std::net::SocketAddr,
        accepted: Arc<AtomicUsize>,
        blackhole_first: Arc<AtomicBool>,
        tasks: tokio::task::JoinHandle<()>,
    }

    impl Drop for MockH2Server {
        fn drop(&mut self) {
            self.tasks.abort();
        }
    }

    async fn spawn_mock_h2_server() -> MockH2Server {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let blackhole_first = Arc::new(AtomicBool::new(false));

        let tasks = tokio::spawn({
            let accepted = accepted.clone();
            let blackhole_first = blackhole_first.clone();
            async move {
                // Keep every connection task alive for the duration of the test
                // so a blackholed socket is never dropped into sending FIN/RST.
                let mut connections = Vec::new();
                while let Ok((stream, _)) = listener.accept().await {
                    let conn_id = accepted.fetch_add(1, Ordering::SeqCst) + 1;
                    let blackholed = if conn_id == 1 {
                        blackhole_first.clone()
                    } else {
                        Arc::new(AtomicBool::new(false))
                    };
                    let handle = tokio::spawn(async move {
                        let io = BlackholeableIo {
                            inner: hyper_util::rt::TokioIo::new(stream),
                            blackholed,
                        };
                        let service = hyper::service::service_fn(move |_| async move {
                            let body = format!("{{\"connection\":{conn_id}}}");
                            Ok::<_, std::convert::Infallible>(hyper::Response::new(
                                http_body_util::Full::new(hyper::body::Bytes::from(body)),
                            ))
                        });
                        // Connection teardown on test drop is expected.
                        let _ = hyper::server::conn::http2::Builder::new(
                            hyper_util::rt::TokioExecutor::new(),
                        )
                        .serve_connection(io, service)
                        .await;
                    });
                    connections.push(handle);
                }
                drop(connections);
            }
        });

        MockH2Server {
            address,
            accepted,
            blackhole_first,
            tasks,
        }
    }

    fn h2_client(
        address: std::net::SocketAddr,
        keep_alive: KubeTransportKeepAlive,
    ) -> kube::Client {
        let config = kube::Config::new(format!("http://{address}").parse().unwrap());
        kube_client_dialing_with(
            config,
            PreferredDialer::new(PreferredApiServers::default()),
            keep_alive,
            true,
        )
        .unwrap()
    }

    fn fast_keep_alive() -> KubeTransportKeepAlive {
        KubeTransportKeepAlive {
            http2_interval: Some(Duration::from_millis(100)),
            http2_timeout: Duration::from_millis(150),
            ..KubeTransportKeepAlive::default()
        }
    }

    async fn get_version(client: &kube::Client) -> kube::Result<String> {
        let request = http::Request::get("/version").body(Vec::new()).unwrap();
        client.request_text(request).await
    }

    /// When an active HTTP/2 connection silently blackholes, HTTP/2 keepalive
    /// detects the unanswered PING, evicts the dead connection, and the next
    /// request opens a healthy connection automatically (#7481).
    #[tokio::test]
    async fn kube_client_recovers_from_blackholed_http2_connection() {
        let server = spawn_mock_h2_server().await;
        let client = h2_client(server.address, fast_keep_alive());

        let first = tokio::time::timeout(HANG_GUARD, get_version(&client))
            .await
            .expect("first request should not hang")
            .unwrap();
        assert_eq!(first, r#"{"connection":1}"#);
        assert_eq!(server.accepted.load(Ordering::SeqCst), 1);

        // Silently blackhole connection 1 without sending FIN or RST.
        server.blackhole_first.store(true, Ordering::Release);

        // Request 2 either fails promptly when keepalive evicts connection 1,
        // or lands directly on connection 2 if idle keepalive already evicted it.
        let second = tokio::time::timeout(HANG_GUARD, get_version(&client))
            .await
            .expect("blackholed request must not wedge indefinitely");
        let recovered = match second {
            Ok(body) => body,
            Err(_) => tokio::time::timeout(HANG_GUARD, get_version(&client))
                .await
                .expect("recovery request should not hang")
                .unwrap(),
        };

        assert_eq!(recovered, r#"{"connection":2}"#);
        assert!(server.accepted.load(Ordering::SeqCst) >= 2);
    }

    /// Even when callers repeatedly cancel in-flight requests before the
    /// keepalive timeout (sending only `RST_STREAM`, as `secret_readiness`'s
    /// timeout loop does), `http2_keep_alive_while_idle(true)` still detects
    /// the dead HTTP/2 connection and lets a later request reconnect (#7481).
    #[tokio::test]
    async fn kube_client_recovers_across_repeated_caller_cancellations() {
        let server = spawn_mock_h2_server().await;
        let client = h2_client(server.address, fast_keep_alive());

        let first = tokio::time::timeout(HANG_GUARD, get_version(&client))
            .await
            .expect("first request should not hang")
            .unwrap();
        assert_eq!(first, r#"{"connection":1}"#);

        server.blackhole_first.store(true, Ordering::Release);

        // Each attempt uses a 50 ms caller timeout, shorter than the 100 ms
        // ping interval + 150 ms ping timeout. Without keepalive while idle,
        // every cancelled stream would leave connection 1 wedged forever.
        let recovered = tokio::time::timeout(HANG_GUARD, async {
            loop {
                match tokio::time::timeout(Duration::from_millis(50), get_version(&client)).await {
                    Ok(Ok(body)) => return body,
                    Ok(Err(_)) | Err(_) => {
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    }
                }
            }
        })
        .await
        .expect("client must recover across repeated caller cancellations");

        assert_eq!(recovered, r#"{"connection":2}"#);
        assert!(server.accepted.load(Ordering::SeqCst) >= 2);
    }
}
