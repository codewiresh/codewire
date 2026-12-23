use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::ws::WebSocketUpgrade;
use axum::routing::get;
use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Mutex;

use super::{
    DaemonState, SSH_BRIDGE_CHANNEL_CAPACITY, SSH_WS_MAX_MESSAGE_BYTES,
    configure_ssh_websocket_upgrade, daemon_health_result, run_ssh_proxy_bridge,
    write_ssh_proxy_bytes,
};

const TEST_TIMEOUT: Duration = Duration::from_secs(5);

#[test]
fn typed_daemon_health_accepts_only_ready_state() {
    assert_eq!(
        daemon_health_result(DaemonState::Ready as i32, "ready"),
        (true, String::new())
    );
    assert_eq!(
        daemon_health_result(DaemonState::Unhealthy as i32, "filesystem unavailable"),
        (
            false,
            "daemon state Unhealthy: filesystem unavailable".into()
        )
    );
}

#[tokio::test]
async fn ssh_proxy_flushes_each_websocket_frame_to_stream() {
    let mut writer = FlushCountingWriter::default();

    write_ssh_proxy_bytes(&mut writer, b"SSH-2.0-OpenSSH_10.3\r\n")
        .await
        .expect("write banner");
    write_ssh_proxy_bytes(&mut writer, b"kexinit")
        .await
        .expect("write kex");

    assert_eq!(writer.bytes, b"SSH-2.0-OpenSSH_10.3\r\nkexinit");
    assert_eq!(writer.flushes, 2);
}

#[derive(Default)]
struct FlushCountingWriter {
    bytes: Vec<u8>,
    flushes: usize,
}

impl AsyncWrite for FlushCountingWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.bytes.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.flushes += 1;
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// `to_client` against a client whose received messages land on the
/// returned receiver; the SSH server's bytes go in on the sender.
fn client(
    restart: tokio::sync::oneshot::Receiver<()>,
) -> (
    tokio::sync::mpsc::Sender<Bytes>,
    futures::channel::mpsc::Receiver<super::Message>,
    tokio::task::JoinHandle<()>,
) {
    let (to_client_tx, received) = futures::channel::mpsc::channel(8);
    let (bytes, tcp_rx) = tokio::sync::mpsc::channel(SSH_BRIDGE_CHANNEL_CAPACITY);
    let restart: super::RestartSignal = Box::pin(async move {
        // Test helper: dropping the sender simply means no restart fires.
        let _ = restart.await;
    });
    let task = tokio::spawn(super::to_client(
        to_client_tx,
        tcp_rx,
        std::future::pending(),
        restart,
    ));
    (bytes, received, task)
}

#[tokio::test(start_paused = true)]
async fn a_quiet_ssh_session_is_pinged_every_30_seconds() {
    let (_restart, restarted) = tokio::sync::oneshot::channel();
    let (_bytes, mut received, _task) = client(restarted);
    let started = tokio::time::Instant::now();
    let every = crate::api::socket_keepalive::PING_EVERY;
    for n in 1..=2 {
        let message = tokio::time::timeout(every + Duration::from_secs(1), received.next())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(message, super::Message::Ping(_)), "{message:?}");
        assert_eq!(started.elapsed(), n * every);
    }
}

#[tokio::test]
async fn the_drain_deadline_closes_with_1012_and_says_to_connect_again() {
    let (restart, restarted) = tokio::sync::oneshot::channel();
    let (bytes, mut received, task) = client(restarted);
    bytes
        .send(Bytes::from_static(b"SSH-2.0-test"))
        .await
        .unwrap();
    let first = tokio::time::timeout(TEST_TIMEOUT, received.next())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        first,
        super::Message::Binary(Bytes::from_static(b"SSH-2.0-test"))
    );
    restart.send(()).unwrap();
    let close = tokio::time::timeout(TEST_TIMEOUT, received.next())
        .await
        .unwrap()
        .unwrap();
    let super::Message::Close(Some(frame)) = close else {
        panic!("expected a close, got {close:?}");
    };
    assert_eq!(frame.code, 1012);
    assert_eq!(frame.reason.as_str(), "server restarting; connect again");
    tokio::time::timeout(TEST_TIMEOUT, task)
        .await
        .unwrap()
        .unwrap();
}

/// Controllable in-memory stream for testing backpressure and bidirectional
/// liveness in `run_ssh_proxy_bridge`.
struct ControlledStream {
    read_rx: tokio::sync::mpsc::Receiver<Bytes>,
    reads_completed: Arc<AtomicUsize>,
    write_stalled: Arc<AtomicBool>,
    write_waker: Arc<Mutex<Option<Waker>>>,
    written_tx: tokio::sync::mpsc::UnboundedSender<Bytes>,
}

impl ControlledStream {
    fn unstall_writes(stalled: &AtomicBool, waker: &Mutex<Option<Waker>>) {
        stalled.store(false, Ordering::SeqCst);
        if let Ok(mut guard) = waker.try_lock()
            && let Some(waker) = guard.take()
        {
            waker.wake();
        }
    }
}

impl AsyncRead for ControlledStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.read_rx.poll_recv(cx) {
            Poll::Ready(Some(chunk)) => {
                let len = chunk.len().min(buf.remaining());
                buf.put_slice(&chunk[..len]);
                self.reads_completed.fetch_add(1, Ordering::SeqCst);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for ControlledStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.write_stalled.load(Ordering::SeqCst) {
            if let Ok(mut guard) = self.write_waker.try_lock() {
                *guard = Some(cx.waker().clone());
            }
            // Re-check after registering the waker to avoid a lost wakeup.
            if self.write_stalled.load(Ordering::SeqCst) {
                return Poll::Pending;
            }
        }
        let _ = self.written_tx.send(Bytes::copy_from_slice(buf));
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn server_to_client_backpressure_bounds_queue_when_ws_tx_stalls() {
    let channel_capacity = 4;
    let total_chunks: usize = 32;

    // Rendezvous sink (`capacity = 0`): `ws_tx.send(...)` stalls until the
    // test explicitly drains `ws_out_rx`.
    let (ws_out_tx, mut ws_out_rx) = futures::channel::mpsc::channel(0);
    let (_ws_in_tx, ws_in_rx) = futures::channel::mpsc::channel::<Result<super::Message, ()>>(0);

    let (tcp_in_tx, tcp_in_rx) = tokio::sync::mpsc::channel::<Bytes>(total_chunks);
    let (written_tx, _written_rx) = tokio::sync::mpsc::unbounded_channel();
    let reads_completed = Arc::new(AtomicUsize::new(0));
    let stream = ControlledStream {
        read_rx: tcp_in_rx,
        reads_completed: Arc::clone(&reads_completed),
        write_stalled: Arc::new(AtomicBool::new(false)),
        write_waker: Arc::new(Mutex::new(None)),
        written_tx,
    };

    for i in 0..total_chunks {
        tcp_in_tx
            .send(Bytes::from(format!("chunk-{i:03}")))
            .await
            .unwrap();
    }
    drop(tcp_in_tx);

    let bridge = tokio::spawn(run_ssh_proxy_bridge(
        ws_out_tx,
        ws_in_rx,
        stream,
        std::future::pending(),
        Box::pin(std::future::pending()),
        channel_capacity,
    ));

    // Give `tcp_read_task` time to fill the bounded queue and hit backpressure.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let read_while_stalled = reads_completed.load(Ordering::SeqCst);
    // At most: 1 buffered in `ws_out_tx` (sender slot), 1 in `ws_write_task`,
    // `channel_capacity` in `tcp_to_ws`, and 1 held by `tcp_read_task` awaiting `.send()`.
    let max_in_flight = channel_capacity + 3;
    assert!(
        read_while_stalled <= max_in_flight,
        "expected bounded reads <= {max_in_flight} while ws_tx stalled, got {read_while_stalled}"
    );
    assert!(
        read_while_stalled < total_chunks,
        "tcp_read_task drained all {total_chunks} chunks without backpressure"
    );

    // Drain the WebSocket receiver and verify all chunks arrive in order,
    // followed by the clean 1000 Close frame.
    let mut received = Vec::with_capacity(total_chunks);
    while received.len() < total_chunks {
        let msg = tokio::time::timeout(TEST_TIMEOUT, ws_out_rx.next())
            .await
            .unwrap()
            .unwrap();
        match msg {
            super::Message::Binary(bytes) => received.push(bytes),
            other => panic!("expected Binary chunk, got {other:?}"),
        }
    }
    for (i, chunk) in received.iter().enumerate() {
        assert_eq!(chunk.as_ref(), format!("chunk-{i:03}").as_bytes());
    }

    let close = tokio::time::timeout(TEST_TIMEOUT, ws_out_rx.next())
        .await
        .unwrap()
        .unwrap();
    assert!(
        matches!(close, super::Message::Close(Some(ref frame)) if frame.code == 1000),
        "expected Close(1000), got {close:?}"
    );
    tokio::time::timeout(TEST_TIMEOUT, bridge)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn client_to_server_backpressure_bounds_queue_when_tcp_writer_stalls() {
    let channel_capacity = 4;
    let total_frames: usize = 32;

    let (ws_out_tx, _ws_out_rx) = futures::channel::mpsc::channel(8);
    let (mut ws_in_tx, ws_in_rx) = futures::channel::mpsc::channel::<Result<super::Message, ()>>(0);

    let (_tcp_in_tx, tcp_in_rx) = tokio::sync::mpsc::channel::<Bytes>(4);
    let (written_tx, mut written_rx) = tokio::sync::mpsc::unbounded_channel();
    let write_stalled = Arc::new(AtomicBool::new(true));
    let write_waker = Arc::new(Mutex::new(None));
    let stream = ControlledStream {
        read_rx: tcp_in_rx,
        reads_completed: Arc::new(AtomicUsize::new(0)),
        write_stalled: Arc::clone(&write_stalled),
        write_waker: Arc::clone(&write_waker),
        written_tx,
    };

    let bridge = tokio::spawn(run_ssh_proxy_bridge(
        ws_out_tx,
        ws_in_rx,
        stream,
        std::future::pending(),
        Box::pin(std::future::pending()),
        channel_capacity,
    ));

    let frames_sent = Arc::new(AtomicUsize::new(0));
    let frames_sent_producer = Arc::clone(&frames_sent);
    let producer = tokio::spawn(async move {
        for i in 0..total_frames {
            let payload = Bytes::from(format!("frame-{i:03}"));
            ws_in_tx
                .send(Ok(super::Message::Binary(payload)))
                .await
                .unwrap();
            frames_sent_producer.fetch_add(1, Ordering::SeqCst);
        }
        ws_in_tx
            .send(Ok(super::Message::Close(None)))
            .await
            .unwrap();
    });

    // Give `ws_read_task` time to fill `ws_to_tcp` and block on backpressure.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let sent_while_stalled = frames_sent.load(Ordering::SeqCst);
    // At most: 1 in `tcp_write_task`, `channel_capacity` in `ws_to_tcp`,
    // 1 held by `ws_read_task`, and 1 buffered in the sender slot of `ws_in_tx`.
    let max_in_flight = channel_capacity + 3;
    assert!(
        sent_while_stalled <= max_in_flight,
        "expected bounded frames <= {max_in_flight} while tcp_writer stalled, got {sent_while_stalled}"
    );
    assert!(
        sent_while_stalled < total_frames,
        "ws_read_task accepted all {total_frames} frames without backpressure"
    );

    // Unstall `tcp_writer` and verify all frames are delivered in order.
    ControlledStream::unstall_writes(&write_stalled, &write_waker);
    tokio::time::timeout(TEST_TIMEOUT, producer)
        .await
        .unwrap()
        .unwrap();

    for i in 0..total_frames {
        let written = tokio::time::timeout(TEST_TIMEOUT, written_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(written.as_ref(), format!("frame-{i:03}").as_bytes());
    }

    tokio::time::timeout(TEST_TIMEOUT, bridge)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn stalled_direction_does_not_deadlock_opposite_direction() {
    let channel_capacity = 2;

    // Part A: `ws_tx` is stalled and `tcp_to_ws` is full; client -> server
    // frames must still flow to `tcp_writer` without deadlocking.
    {
        let (ws_out_tx, _ws_out_rx) = futures::channel::mpsc::channel(0);
        let (mut ws_in_tx, ws_in_rx) =
            futures::channel::mpsc::channel::<Result<super::Message, ()>>(4);
        let (tcp_in_tx, tcp_in_rx) = tokio::sync::mpsc::channel::<Bytes>(16);
        let (written_tx, mut written_rx) = tokio::sync::mpsc::unbounded_channel();
        let stream = ControlledStream {
            read_rx: tcp_in_rx,
            reads_completed: Arc::new(AtomicUsize::new(0)),
            write_stalled: Arc::new(AtomicBool::new(false)),
            write_waker: Arc::new(Mutex::new(None)),
            written_tx,
        };

        for _ in 0..10 {
            tcp_in_tx
                .send(Bytes::from_static(b"server-flood"))
                .await
                .unwrap();
        }

        let bridge = tokio::spawn(run_ssh_proxy_bridge(
            ws_out_tx,
            ws_in_rx,
            stream,
            std::future::pending(),
            Box::pin(std::future::pending()),
            channel_capacity,
        ));

        // Wait until `tcp_read_task` is blocked on the full `tcp_to_ws` queue.
        tokio::time::sleep(Duration::from_millis(30)).await;

        for i in 0..5 {
            let payload = Bytes::from(format!("client-msg-{i}"));
            ws_in_tx
                .send(Ok(super::Message::Binary(payload.clone())))
                .await
                .unwrap();
            let got = tokio::time::timeout(TEST_TIMEOUT, written_rx.recv())
                .await
                .expect("client->server deadlocked while ws_tx stalled")
                .unwrap();
            assert_eq!(got, payload);
        }

        ws_in_tx
            .send(Ok(super::Message::Close(None)))
            .await
            .unwrap();
        tokio::time::timeout(TEST_TIMEOUT, bridge)
            .await
            .unwrap()
            .unwrap();
    }

    // Part B: `tcp_writer` is stalled and `ws_to_tcp` is full; server -> client
    // chunks must still flow to `ws_tx` without deadlocking.
    {
        let (ws_out_tx, mut ws_out_rx) = futures::channel::mpsc::channel(4);
        let (mut ws_in_tx, ws_in_rx) =
            futures::channel::mpsc::channel::<Result<super::Message, ()>>(16);
        let (tcp_in_tx, tcp_in_rx) = tokio::sync::mpsc::channel::<Bytes>(16);
        let (written_tx, _written_rx) = tokio::sync::mpsc::unbounded_channel();
        let stream = ControlledStream {
            read_rx: tcp_in_rx,
            reads_completed: Arc::new(AtomicUsize::new(0)),
            write_stalled: Arc::new(AtomicBool::new(true)),
            write_waker: Arc::new(Mutex::new(None)),
            written_tx,
        };

        for _ in 0..10 {
            ws_in_tx
                .send(Ok(super::Message::Binary(Bytes::from_static(
                    b"client-flood",
                ))))
                .await
                .unwrap();
        }

        let bridge = tokio::spawn(run_ssh_proxy_bridge(
            ws_out_tx,
            ws_in_rx,
            stream,
            std::future::pending(),
            Box::pin(std::future::pending()),
            channel_capacity,
        ));

        // Wait until `ws_read_task` is blocked on the full `ws_to_tcp` queue.
        tokio::time::sleep(Duration::from_millis(30)).await;

        for i in 0..5 {
            let payload = Bytes::from(format!("server-msg-{i}"));
            tcp_in_tx.send(payload.clone()).await.unwrap();
            let got = tokio::time::timeout(TEST_TIMEOUT, ws_out_rx.next())
                .await
                .expect("server->client deadlocked while tcp_writer stalled")
                .unwrap();
            assert_eq!(got, super::Message::Binary(payload));
        }

        drop(tcp_in_tx);
        let close = tokio::time::timeout(TEST_TIMEOUT, ws_out_rx.next())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(close, super::Message::Close(Some(f)) if f.code == 1000));
        tokio::time::timeout(TEST_TIMEOUT, bridge)
            .await
            .unwrap()
            .unwrap();
    }
}

#[tokio::test]
async fn ssh_websocket_upgrade_enforces_message_size_limit() {
    use tokio_tungstenite::tungstenite::Message as ClientMessage;

    let app = Router::new().fallback(get(|ws: WebSocketUpgrade| async move {
        configure_ssh_websocket_upgrade(ws).on_upgrade(|mut socket| async move {
            while let Some(Ok(msg)) = socket.recv().await {
                if let super::Message::Binary(bytes) = msg
                    && socket.send(super::Message::Binary(bytes)).await.is_err()
                {
                    break;
                }
            }
        })
    }));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let url = format!("ws://{addr}/ssh");
    let (mut ws_stream, _) = tokio_tungstenite::connect_async(&url).await.unwrap();

    // A message at the exact 64 KiB cap succeeds.
    let at_limit = vec![b'a'; SSH_WS_MAX_MESSAGE_BYTES];
    ws_stream
        .send(ClientMessage::Binary(at_limit.clone().into()))
        .await
        .unwrap();
    let echoed = tokio::time::timeout(TEST_TIMEOUT, ws_stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(echoed, ClientMessage::Binary(at_limit.into()));

    // A message 1 byte above the 64 KiB cap is rejected by the server.
    let over_limit = vec![b'b'; SSH_WS_MAX_MESSAGE_BYTES + 1];
    ws_stream
        .send(ClientMessage::Binary(over_limit.into()))
        .await
        .unwrap();
    let response = tokio::time::timeout(TEST_TIMEOUT, ws_stream.next())
        .await
        .unwrap();
    match response {
        None | Some(Err(_)) => {}
        Some(Ok(ClientMessage::Close(Some(frame)))) => {
            assert_eq!(
                frame.code,
                tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode::Size
            );
        }
        Some(Ok(other)) => panic!("expected oversized message to close socket, got {other:?}"),
    }

    server.abort();
}
