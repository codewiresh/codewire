use std::convert::Infallible;
use std::pin::Pin;
use std::task::{Context, Poll};

use axum::http::HeaderValue;
use serde_json::{Value, json};
use tokio_stream::wrappers::ReceiverStream;

use super::*;

const SESSION: &str = "session-12345678-1234-1234-1234-123456789abc";
const ORIGIN: &str = "https://codewire-dev.sh";

fn headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(header::ORIGIN, HeaderValue::from_static(ORIGIN));
    headers.insert(
        header::COOKIE,
        format!("{SESSION_COOKIE_NAME}=synthetic-session")
            .parse()
            .unwrap(),
    );
    headers.insert(
        header::SEC_WEBSOCKET_PROTOCOL,
        HeaderValue::from_static(PROTOCOL),
    );
    headers
}

fn query() -> String {
    format!("account_id=synthetic-account&session_id={SESSION}&output_offset=0")
}

fn chunk(offset: u64, bytes: &[u8]) -> v1::SessionOutputChunk {
    v1::SessionOutputChunk {
        offset,
        next_offset: offset + bytes.len() as u64,
        // The real durable PTY writer emits Pty, not Stdout. Keep every
        // browser relay fixture on that wire contract.
        stream: v1::SessionOutputStream::Pty.into(),
        data: bytes.to_vec(),
    }
}

fn output(offset: u64, bytes: &[u8]) -> v1::SessionAttachMessage {
    v1::SessionAttachMessage {
        payload: Some(v1::session_attach_message::Payload::Output(chunk(
            offset, bytes,
        ))),
    }
}

fn status(state: v1::SessionLifecycleState, offset: u64) -> v1::SessionAttachMessage {
    v1::SessionAttachMessage {
        payload: Some(v1::session_attach_message::Payload::Status(
            v1::SessionStatus {
                session_id: SESSION.into(),
                state: state.into(),
                exit_code: (state == v1::SessionLifecycleState::Exited).then_some(0),
                output_end_offset: offset,
                output_start_offset: 0,
                message: "private daemon diagnostic must not reach browser".into(),
                input_end_offset: None,
                program_status: None,
            },
        )),
    }
}

#[test]
fn shared_browser_contract_matches_server_limits_and_examples() {
    let fixture: Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../packages/codewire-design/reference/contracts/durable-terminal-v1.json"
    )))
    .unwrap();
    assert_eq!(fixture["protocol"], PROTOCOL);
    assert_eq!(
        fixture["limits"],
        json!({
            "frameBytes": FRAME_BYTES, "inputBytes": INPUT_BYTES, "outputChunkBytes": CHUNK_BYTES,
            "unacknowledgedOutputBytes": WINDOW_BYTES, "unacknowledgedOutputFrames": WINDOW_FRAMES,
            "pendingInputFrames": INPUT_QUEUE_FRAMES, "pendingInputBytes": INPUT_QUEUE_BYTES,
        })
    );
    for example in fixture["client"].as_array().unwrap() {
        let frame: ClientFrame = serde_json::from_value(example.clone()).unwrap();
        if let ClientFrame::Ack { offset } = frame {
            assert!(cursor(&offset).is_some());
        }
    }
    for invalid in fixture["invalidOffsets"].as_array().unwrap() {
        assert_eq!(cursor(invalid.as_str().unwrap()), None);
    }
    assert_eq!(cursor("18446744073709551615"), Some(u64::MAX));
    let mut window = Window::new(0);
    assert_eq!(
        serde_json::to_value(window.output(chunk(0, b"hello\n")).unwrap()).unwrap(),
        fixture["server"][0]
    );
    assert_eq!(
        serde_json::to_value(ServerFrame::Status {
            state: "running",
            exit_code: None
        })
        .unwrap(),
        fixture["server"][1]
    );
    assert_eq!(
        serde_json::to_value(ServerFrame::Status {
            state: "exited",
            exit_code: Some(0)
        })
        .unwrap(),
        fixture["server"][2]
    );
    assert_eq!(
        serde_json::to_value(
            window
                .history_gap(v1::SessionOutputGap {
                    requested_offset: 6,
                    retained_start_offset: 4096
                })
                .unwrap()
        )
        .unwrap(),
        fixture["server"][3]
    );
    for state in fixture["states"].as_array().unwrap() {
        assert!(
            (1..=7)
                .filter_map(lifecycle)
                .any(|value| value == state.as_str().unwrap())
        );
    }
    assert_eq!(lifecycle(0), None);
    assert_eq!(lifecycle(999), None);
}

#[test]
fn durable_intent_cannot_downgrade_into_legacy_launch() {
    let headers = headers();
    let selected = coordinates(&headers, Some(&query())).unwrap().unwrap();
    assert_eq!(selected.session_id, SESSION);
    assert_eq!(selected.output_offset, 0);
    assert_eq!(selected.account_id, "synthetic-account");
    for invalid in [
        String::new(),
        format!("session_id={SESSION}"),
        "output_offset=0".into(),
        format!("{}&ticket=synthetic", query()),
        format!("{}&output_offset=1", query()),
        format!("{}&session_id={SESSION}", query()),
        format!("{}&account_id=other-account", query()),
        format!("account_id=&session_id={SESSION}&output_offset=0"),
        format!("account_id=bad%3Aaccount&session_id={SESSION}&output_offset=0"),
        format!("{}&unexpected=1", query()),
        format!("session_id={SESSION}&output_offset=01"),
        format!("session_id={}&output_offset=0", SESSION.to_uppercase()),
        "session_id=12345678123412341234123456789abc&output_offset=0".into(),
        format!("{}&{}", query(), "x".repeat(256)),
    ] {
        assert!(coordinates(&headers, Some(&invalid)).is_err(), "{invalid}");
    }
    for protocol in [
        None,
        Some("terminal"),
        Some("codewire.durable-terminal.v2"),
        Some("terminal, codewire.durable-terminal.v1"),
        Some("codewire.durable-terminal.v1, codewire.durable-terminal.v1"),
    ] {
        let mut changed = headers.clone();
        changed.remove(header::SEC_WEBSOCKET_PROTOCOL);
        if let Some(protocol) = protocol {
            changed.insert(header::SEC_WEBSOCKET_PROTOCOL, protocol.parse().unwrap());
        }
        assert!(coordinates(&changed, Some(&query())).is_err());
    }
    let mut duplicate = headers.clone();
    duplicate.append(
        header::SEC_WEBSOCKET_PROTOCOL,
        HeaderValue::from_static(PROTOCOL),
    );
    assert!(coordinates(&duplicate, Some(&query())).is_err());
    let mut legacy = HeaderMap::new();
    legacy.insert(
        header::SEC_WEBSOCKET_PROTOCOL,
        HeaderValue::from_static("terminal"),
    );
    assert!(
        coordinates(&legacy, Some("ticket=existing-legacy-ticket"))
            .unwrap()
            .is_none()
    );
    assert!(coordinates(&legacy, None).unwrap().is_none());
    legacy.insert(
        header::SEC_WEBSOCKET_PROTOCOL,
        HeaderValue::from_static("codewire.durable-terminal.v2"),
    );
    assert!(coordinates(&legacy, None).is_err());
}

#[test]
fn changed_authenticated_account_cannot_attach_a_saved_shell() {
    assert!(require_account("account-a", "account-a").is_ok());
    assert_eq!(
        require_account("account-a", "account-b"),
        Err(StatusCode::FORBIDDEN)
    );
    assert!(!valid_account_id(""));
    assert!(!valid_account_id(&"a".repeat(129)));
    assert!(!valid_account_id("account:other"));
    assert!(valid_account_id("account-0123_ABC"));
}

#[test]
fn browser_auth_requires_exact_single_origin_and_canonical_cookie_only() {
    let original = headers();
    assert_eq!(browser_cookie(&original, ORIGIN), Ok("synthetic-session"));
    for origin in [
        None,
        Some("null"),
        Some("http://codewire-dev.sh"),
        Some("https://codewire-dev.sh:444"),
        Some("https://codewire-dev.sh/"),
        Some("https://other.invalid"),
        Some("https://codewire-dev.sh https://other.invalid"),
    ] {
        let mut changed = original.clone();
        changed.remove(header::ORIGIN);
        changed.insert(
            header::REFERER,
            HeaderValue::from_static("https://codewire-dev.sh/"),
        );
        if let Some(origin) = origin {
            changed.insert(header::ORIGIN, origin.parse().unwrap());
        }
        assert!(browser_cookie(&changed, ORIGIN).is_err());
    }
    for configuration in [
        "*",
        "null",
        "https://codewire-dev.sh/",
        "https://codewire-dev.sh/path",
        "https://user@codewire-dev.sh",
        "https://codewire-dev.sh?query",
        "https://codewire-dev.sh#fragment",
    ] {
        assert!(browser_cookie(&original, configuration).is_err());
    }
    for name in [header::ORIGIN, header::COOKIE] {
        let mut changed = original.clone();
        changed.append(name.clone(), original[&name].clone());
        assert!(browser_cookie(&changed, ORIGIN).is_err());
    }
    let mut bearer = original.clone();
    bearer.insert(
        header::AUTHORIZATION,
        HeaderValue::from_static("Bearer synthetic"),
    );
    assert!(browser_cookie(&bearer, ORIGIN).is_err());
    for cookie in [
        "other=value".to_owned(),
        format!("{SESSION_COOKIE_NAME}="),
        format!("{SESSION_COOKIE_NAME}=a; {SESSION_COOKIE_NAME}=b"),
        format!("{SESSION_COOKIE_NAME} =a; {SESSION_COOKIE_NAME}=b"),
        format!("{SESSION_COOKIE_NAME}=a; {SESSION_COOKIE_NAME}"),
        format!("{SESSION_COOKIE_NAME}=a, {SESSION_COOKIE_NAME}=b"),
        format!("{SESSION_COOKIE_NAME}=\"quoted\""),
        format!("{SESSION_COOKIE_NAME}=a b"),
        format!("{SESSION_COOKIE_NAME}=a "),
        format!("{SESSION_COOKIE_NAME}={}", "a".repeat(4097)),
    ] {
        let mut changed = original.clone();
        changed.insert(header::COOKIE, cookie.parse().unwrap());
        assert!(browser_cookie(&changed, ORIGIN).is_err());
    }
    let mut local = original;
    local.insert(
        header::ORIGIN,
        HeaderValue::from_static("http://127.0.0.1:8090"),
    );
    assert!(browser_cookie(&local, "http://127.0.0.1:8090").is_ok());
}

#[test]
fn output_window_is_byte_and_frame_bounded_and_acks_are_cumulative_boundaries() {
    let mut window = Window::new(0);
    for i in 0..8 {
        window
            .output(chunk(i * CHUNK_BYTES as u64, &vec![0; CHUNK_BYTES]))
            .unwrap();
    }
    assert!(!window.has_capacity());
    assert_eq!(window.output(chunk(WINDOW_BYTES, b"x")), Err(End::Invalid));
    assert_eq!(window.acknowledge("1"), Err(End::Invalid));
    assert_eq!(window.acknowledge("262145"), Err(End::Invalid));
    window.acknowledge("65536").unwrap();
    assert!(window.has_capacity());
    window.acknowledge("65536").unwrap();
    assert_eq!(window.acknowledge("32768"), Err(End::Invalid));
    assert_eq!(window.ends.len(), 6);
    let mut tiny = Window::new(0);
    for i in 0..WINDOW_FRAMES as u64 {
        tiny.output(chunk(i, b"x")).unwrap();
    }
    assert!(!tiny.has_capacity());
    tiny.acknowledge("64").unwrap();
    assert!(tiny.has_capacity());
    let mut irregular = Window::new(0);
    irregular.output(chunk(0, b"x")).unwrap();
    for i in 0..7 {
        irregular
            .output(chunk(1 + i * CHUNK_BYTES as u64, &vec![0; CHUNK_BYTES]))
            .unwrap();
    }
    assert!(!irregular.has_capacity());
    irregular.acknowledge("1").unwrap();
    irregular
        .output(chunk(1 + 7 * CHUNK_BYTES as u64, &vec![0; CHUNK_BYTES]))
        .unwrap();
    assert_eq!(irregular.issued - irregular.acknowledged, WINDOW_BYTES);
    let mut maximum = Window::new(u64::MAX - 1);
    maximum.output(chunk(u64::MAX - 1, b"x")).unwrap();
    maximum.acknowledge(&u64::MAX.to_string()).unwrap();
    assert_eq!(
        maximum.output(v1::SessionOutputChunk {
            offset: u64::MAX,
            next_offset: 0,
            data: vec![0],
            stream: 1
        }),
        Err(End::Invalid)
    );
}

#[test]
fn pty_replay_preserves_nonzero_byte_cursor_and_ack_boundary() {
    let bytes = b"\x1b[31m\xf0\x9f\x8c\x88\x1b[0m\r\n";
    let offset = 173;
    let next = offset + bytes.len() as u64;
    let mut window = Window::new(offset);
    assert_eq!(
        window.output(chunk(offset, bytes)),
        Ok(ServerFrame::Output {
            offset: offset.to_string(),
            next_offset: next.to_string(),
            data: STANDARD.encode(bytes),
        })
    );
    assert_eq!(
        window.acknowledge(&(next - 1).to_string()),
        Err(End::Invalid)
    );
    assert_eq!(window.acknowledge(&next.to_string()), Ok(()));
    assert_eq!(window.acknowledged, next);
    assert!(window.ends.is_empty());
}

#[test]
fn rejects_invalid_chunk_continuity_and_client_shapes() {
    // Admission requires a PTY record; pipe/unspecified/unknown streams are
    // not the output of that authorized interactive session.
    for stream in [
        v1::SessionOutputStream::Unspecified as i32,
        v1::SessionOutputStream::Stdout as i32,
        v1::SessionOutputStream::Stderr as i32,
        999,
    ] {
        assert_eq!(
            Window::new(0).output(v1::SessionOutputChunk {
                stream,
                ..chunk(0, b"x")
            }),
            Err(End::Invalid)
        );
    }
    for invalid in [
        chunk(1, b"x"),
        chunk(0, b""),
        chunk(0, &vec![0; CHUNK_BYTES + 1]),
        v1::SessionOutputChunk {
            next_offset: 3,
            ..chunk(0, b"x")
        },
        v1::SessionOutputChunk {
            stream: 0,
            ..chunk(0, b"x")
        },
    ] {
        assert_eq!(Window::new(0).output(invalid), Err(End::Invalid));
    }
    for invalid in [
        json!({"type":"stop"}),
        json!({"type":"input","data":"x","token":"not accepted"}),
        json!({"type":"ack","offset":1}),
        json!({"type":"resize","columns":65536,"rows":24}),
        json!({"type":"resize","columns":-1,"rows":24}),
        json!({"type":"input","data":[1]}),
    ] {
        assert!(serde_json::from_value::<ClientFrame>(invalid).is_err());
    }
    assert!(
        serde_json::from_str::<ClientFrame>(r#"{"type":"input","data":"a","data":"b"}"#).is_err()
    );
}

struct TestSink {
    sent: mpsc::UnboundedSender<Message>,
    block_flush: bool,
}
impl Sink<Message> for TestSink {
    type Error = Infallible;
    fn poll_ready(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }
    fn start_send(self: Pin<&mut Self>, item: Message) -> Result<(), Self::Error> {
        self.sent.send(item).unwrap();
        Ok(())
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        if self.block_flush {
            Poll::Pending
        } else {
            Poll::Ready(Ok(()))
        }
    }
    fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }
}

struct Harness {
    browser: mpsc::Sender<Result<Message, ()>>,
    daemon_output: mpsc::Sender<Result<v1::SessionAttachMessage, tonic::Status>>,
    daemon_input: mpsc::Receiver<v1::SessionAttachMessage>,
    rendered: mpsc::UnboundedReceiver<Message>,
    status_changes: mpsc::Receiver<()>,
    task: tokio::task::JoinHandle<End>,
}

fn harness(block_flush: bool, io_timeout: Duration) -> Harness {
    let (browser, browser_rx) = mpsc::channel(128);
    let (daemon_output, output_rx) = mpsc::channel(128);
    let (input_tx, daemon_input) = mpsc::channel(1);
    let (sent, rendered) = mpsc::unbounded_channel();
    let (status_changed_tx, status_changes) = mpsc::channel(16);
    let task = tokio::spawn(async move {
        relay(
            &mut TestSink { sent, block_flush },
            &mut ReceiverStream::new(browser_rx),
            input_tx,
            ReceiverStream::new(output_rx),
            RelayOptions {
                coordinates: Coordinates {
                    account_id: "synthetic-account".into(),
                    session_id: SESSION.into(),
                    output_offset: 0,
                },
                io_timeout,
                status_changed: Some(status_changed_tx),
            },
            &std::sync::Mutex::new(RelayStats::default()),
        )
        .await
    });
    Harness {
        browser,
        daemon_output,
        daemon_input,
        rendered,
        status_changes,
        task,
    }
}

async fn send(browser: &mpsc::Sender<Result<Message, ()>>, value: Value) {
    browser
        .send(Ok(Message::Text(value.to_string().into())))
        .await
        .unwrap();
}

async fn rendered(harness: &mut Harness) -> Value {
    let message = timeout(Duration::from_secs(1), harness.rendered.recv())
        .await
        .unwrap()
        .unwrap();
    let Message::Text(text) = message else {
        panic!("expected text frame")
    };
    serde_json::from_str(&text).unwrap()
}

#[tokio::test(start_paused = true)]
async fn a_terminal_with_no_output_is_pinged_every_30_seconds() {
    let mut h = harness(false, Duration::from_secs(1));
    let started = Instant::now();
    for n in 1..=2 {
        let message = timeout(
            crate::api::socket_keepalive::PING_EVERY + Duration::from_secs(1),
            h.rendered.recv(),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(matches!(message, Message::Ping(_)), "{message:?}");
        assert_eq!(
            started.elapsed(),
            n * crate::api::socket_keepalive::PING_EVERY
        );
    }
}

#[tokio::test]
async fn full_output_window_still_services_input_resize_and_render_acks() {
    let mut h = harness(false, Duration::from_secs(1));
    for offset in 0..=WINDOW_FRAMES as u64 {
        h.daemon_output
            .send(Ok(output(offset, b"x")))
            .await
            .unwrap();
    }
    for offset in 0..WINDOW_FRAMES {
        assert_eq!(rendered(&mut h).await["offset"], offset.to_string());
    }
    assert!(h.rendered.try_recv().is_err());
    send(&h.browser, json!({"type":"input","data":"\u{3}"})).await;
    let input = timeout(Duration::from_secs(1), h.daemon_input.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(
        matches!(input.payload, Some(v1::session_attach_message::Payload::Input(v1::SessionInput { data, .. })) if data == [3])
    );
    send(&h.browser, json!({"type":"resize","columns":120,"rows":40})).await;
    let resize = timeout(Duration::from_secs(1), h.daemon_input.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        resize.payload,
        Some(v1::session_attach_message::Payload::Resize(
            v1::ResizeRequest {
                width: 120,
                height: 40
            }
        ))
    ));
    send(&h.browser, json!({"type":"ack","offset":"64"})).await;
    assert_eq!(rendered(&mut h).await["offset"], "64");
    h.browser.send(Ok(Message::Close(None))).await.unwrap();
    assert_eq!(h.task.await.unwrap(), End::PeerClosed);
    assert_eq!(h.daemon_input.recv().await, None);
    assert!(h.daemon_output.is_closed());
}

/// Daemon output keeps being read while the browser has not acknowledged
/// its window, so a keystroke's small output frames never wait unread in
/// HTTP/2, whose flood guard would end the daemon connection and every
/// attachment on it (#2822). Acknowledgements then release it in order.
#[tokio::test]
async fn daemon_output_is_read_while_the_browser_window_is_full() {
    const OUTPUTS: u64 = 1000;
    let mut h = harness(false, Duration::from_secs(1));
    for offset in 0..OUTPUTS {
        timeout(
            Duration::from_secs(1),
            h.daemon_output.send(Ok(output(offset, b"x"))),
        )
        .await
        .expect("the relay stopped reading daemon output")
        .unwrap();
    }
    let mut next = 0;
    while next < OUTPUTS {
        let upto = (next + WINDOW_FRAMES as u64).min(OUTPUTS);
        for offset in next..upto {
            assert_eq!(rendered(&mut h).await["offset"], offset.to_string());
        }
        assert!(h.rendered.try_recv().is_err());
        next = upto;
        send(&h.browser, json!({"type":"ack","offset": next.to_string()})).await;
    }
    h.browser.send(Ok(Message::Close(None))).await.unwrap();
    assert_eq!(h.task.await.unwrap(), End::PeerClosed);
}

/// What the relay reads ahead of the browser window is bounded: at the bound
/// it stops reading, and flow control pauses the daemon.
#[tokio::test]
async fn daemon_output_read_ahead_is_bounded() {
    let h = harness(false, Duration::from_secs(1));
    let data = vec![b'x'; CHUNK_BYTES];
    let mut sent = 0u64;
    while timeout(
        Duration::from_millis(200),
        h.daemon_output
            .send(Ok(output(sent * CHUNK_BYTES as u64, &data))),
    )
    .await
    .is_ok()
    {
        sent += 1;
        assert!(sent < 1000, "the relay read daemon output without bound");
    }
    // The harness channel holds 128 messages the relay has not read.
    let read = sent - 128;
    let window = (WINDOW_BYTES as usize / CHUNK_BYTES) as u64;
    let read_ahead = (DAEMON_BACKLOG_BYTES / CHUNK_BYTES) as u64;
    assert!(read > window, "nothing was read ahead of the window");
    assert!(read <= window + read_ahead + 1, "{read} messages read");
    h.browser.send(Ok(Message::Close(None))).await.unwrap();
    assert_eq!(h.task.await.unwrap(), End::PeerClosed);
}

#[tokio::test]
async fn stalled_browser_write_does_not_duplicate_output_or_starve_control_c() {
    let mut h = harness(true, Duration::from_millis(100));
    h.daemon_output.send(Ok(output(0, b"x"))).await.unwrap();
    assert_eq!(rendered(&mut h).await["offset"], "0");
    for _ in 0..10 {
        send(&h.browser, json!({"type":"ack","offset":"0"})).await;
    }
    send(&h.browser, json!({"type":"input","data":"\u{3}"})).await;
    assert!(
        timeout(Duration::from_secs(1), h.daemon_input.recv())
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(
        timeout(Duration::from_secs(1), h.task)
            .await
            .unwrap()
            .unwrap(),
        End::BrowserStalled
    );
    assert!(h.rendered.try_recv().is_err());
    assert!(h.daemon_output.is_closed());
}

// The Dev terminal stalls of 2026-10-07 closed a live socket after the I/O
// deadline with no trace of which side stopped. A stalled daemon attachment
// must be named, with the input it still held and the browser's last frame.
#[tokio::test]
async fn blocked_daemon_input_reports_the_stalled_side() {
    let (browser, browser_rx) = mpsc::channel(128);
    let (_daemon_output, output_rx) =
        mpsc::channel::<Result<v1::SessionAttachMessage, tonic::Status>>(128);
    let (input_tx, _daemon_input) = mpsc::channel(1);
    let (sent, _rendered) = mpsc::unbounded_channel();
    let stats = std::sync::Arc::new(std::sync::Mutex::new(RelayStats::default()));
    let relay_stats = stats.clone();
    let task = tokio::spawn(async move {
        relay(
            &mut TestSink {
                sent,
                block_flush: false,
            },
            &mut ReceiverStream::new(browser_rx),
            input_tx,
            ReceiverStream::new(output_rx),
            RelayOptions {
                coordinates: Coordinates {
                    account_id: "synthetic-account".into(),
                    session_id: SESSION.into(),
                    output_offset: 7,
                },
                io_timeout: Duration::from_millis(30),
                status_changed: None,
            },
            &relay_stats,
        )
        .await
    });
    send(&browser, json!({"type":"input","data":"a"})).await;
    send(&browser, json!({"type":"input","data":"b"})).await;
    let end = timeout(Duration::from_secs(1), task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(end, End::DaemonInputStalled);
    assert_eq!(end.as_str(), "daemon_input_stalled");
    let stats = stats.lock().unwrap();
    assert_eq!((stats.issued, stats.acknowledged), (7, 7));
    assert_eq!(stats.pending_input, 1);
    assert!(stats.last_input_delivered.is_some());
    assert!(stats.last_browser_frame.is_some());
    assert!(stats.last_output_sent.is_none());
}

#[tokio::test]
async fn blocked_daemon_input_has_a_fixed_deadline_and_detaches() {
    let mut h = harness(false, Duration::from_millis(30));
    send(&h.browser, json!({"type":"input","data":"a"})).await;
    send(&h.browser, json!({"type":"input","data":"b"})).await;
    for _ in 0..20 {
        send(&h.browser, json!({"type":"ack","offset":"0"})).await;
    }
    assert_eq!(
        timeout(Duration::from_secs(1), h.task)
            .await
            .unwrap()
            .unwrap(),
        End::DaemonInputStalled
    );
    assert!(h.daemon_output.is_closed());
    let first = h.daemon_input.recv().await.unwrap();
    assert!(
        matches!(first.payload, Some(v1::session_attach_message::Payload::Input(v1::SessionInput { data, .. })) if data == b"a")
    );
    assert_eq!(h.daemon_input.recv().await, None);
}

#[tokio::test]
async fn queued_input_is_bounded_by_bytes_and_frame_count() {
    for data in ["x".to_owned(), "x".repeat(INPUT_BYTES)] {
        let mut h = harness(false, Duration::from_secs(1));
        // No daemon consumer: one message may enter its bounded channel, but
        // the browser-side queue must reject either kind of subsequent flood.
        for _ in 0..80 {
            h.browser
                .try_send(Ok(Message::Text(
                    json!({"type":"input", "data":data}).to_string().into(),
                )))
                .unwrap();
        }
        assert_eq!(
            timeout(Duration::from_secs(1), h.task)
                .await
                .unwrap()
                .unwrap(),
            End::Invalid
        );
        assert!(h.daemon_output.is_closed());
        assert!(h.daemon_input.len() <= 1);
        while let Some(message) = h.daemon_input.recv().await {
            assert!(matches!(
                message.payload,
                Some(v1::session_attach_message::Payload::Input(_))
            ));
        }
    }
}

#[tokio::test]
async fn terminal_status_flushes_after_output_without_private_diagnostics() {
    let mut h = harness(false, Duration::from_secs(1));
    h.daemon_output
        .send(Ok(status(v1::SessionLifecycleState::Running, 6)))
        .await
        .unwrap();
    h.daemon_output
        .send(Ok(output(0, b"hello\n")))
        .await
        .unwrap();
    h.daemon_output
        .send(Ok(status(v1::SessionLifecycleState::Exited, 6)))
        .await
        .unwrap();
    assert_eq!(
        rendered(&mut h).await,
        json!({"type":"status","state":"running"})
    );
    assert_eq!(
        rendered(&mut h).await,
        json!({"type":"output","offset":"0","nextOffset":"6","data":"aGVsbG8K"})
    );
    assert_eq!(
        rendered(&mut h).await,
        json!({"type":"status","state":"exited","exitCode":0})
    );
    drop(h.daemon_output);
    assert_eq!(h.task.await.unwrap(), End::Complete);
    assert_eq!(h.daemon_input.recv().await, None);
}

#[tokio::test]
async fn malformed_input_or_upstream_eof_detaches_without_stop() {
    for frame in [
        Message::Binary(vec![0, 1].into()),
        Message::Text("{".into()),
        Message::Text(json!({"type":"input","data":""}).to_string().into()),
        Message::Text(
            json!({"type":"input","data":"x".repeat(INPUT_BYTES+1)})
                .to_string()
                .into(),
        ),
        Message::Text(
            json!({"type":"resize","columns":0,"rows":24})
                .to_string()
                .into(),
        ),
        Message::Text(json!({"type":"ack","offset":"1"}).to_string().into()),
    ] {
        let mut h = harness(false, Duration::from_secs(1));
        h.browser.send(Ok(frame)).await.unwrap();
        assert_eq!(h.task.await.unwrap(), End::Invalid);
        assert_eq!(h.daemon_input.recv().await, None);
        assert!(h.daemon_output.is_closed());
    }
    let mut h = harness(false, Duration::from_secs(1));
    drop(h.daemon_output);
    assert_eq!(h.task.await.unwrap(), End::DaemonClosed);
    assert_eq!(h.daemon_input.recv().await, None);
}

#[tokio::test]
async fn upstream_status_must_match_session_and_replayed_output() {
    for mut message in [
        status(v1::SessionLifecycleState::Running, 0),
        status(v1::SessionLifecycleState::Exited, 1),
        status(v1::SessionLifecycleState::Unspecified, 0),
    ] {
        if let Some(v1::session_attach_message::Payload::Status(status)) = &mut message.payload
            && status.state == i32::from(v1::SessionLifecycleState::Running)
        {
            status.session_id = "another-session".into();
        }
        let h = harness(false, Duration::from_secs(1));
        h.daemon_output.send(Ok(message)).await.unwrap();
        assert_eq!(h.task.await.unwrap(), End::Invalid);
    }
}

#[test]
fn declared_orchestration_origins_match_dashboard_without_overriding_kind() {
    // The hosted Dev and Production origins are deployment configuration:
    // codewire/deploy's hosted guard "orchestration-origin" binds each
    // overlay's FRONTEND_URL to its dashboard's public origin. This repository
    // owns the reusable base and the Kind origins.
    //
    // The two local process defaults must use the same origin spelling, too;
    // hostname aliases are not equivalent under browser Origin checks.
    let main = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/src/main.rs"));
    let dashboard_config = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../codewire-dashboard-core/src/config.rs"
    ));
    assert!(main.contains(".unwrap_or_else(|_| \"http://127.0.0.1:5173\".into())"));
    assert!(dashboard_config.contains(".unwrap_or_else(|_| \"http://127.0.0.1:5173\".to_owned())"));
    fn yaml(text: &str) -> serde_json::Value {
        // The first document: a Kind dashboard manifest also holds its Service.
        serde_saphyr::from_str(text.split("\n---\n").next().unwrap()).unwrap()
    }
    fn env(document: &serde_json::Value, name: &str) -> String {
        document["spec"]["template"]["spec"]["containers"][0]["env"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["name"].as_str() == Some(name))
            .unwrap()["value"]
            .as_str()
            .unwrap()
            .into()
    }
    // The reusable base leaves the origin unset, so each placement sets its own.
    let base = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../deployments/k8s/orchestration/deployment.yaml"
    ));
    assert!(!base.contains("FRONTEND_URL"));
    // Kind takes the origin from its shared configuration, equal to its
    // dashboard's, and never registers a hosted origin patch over it.
    for (config, dashboard, kustomization) in [
        (
            include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../deployments/k8s/overlays/local-kind/configmap-patch.yaml"
            )),
            include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../deployments/k8s/overlays/local-kind/dashboard.yaml"
            )),
            include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../deployments/k8s/overlays/local-kind/kustomization.yaml"
            )),
        ),
        (
            include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../deployments/k8s/overlays/local-kind-static/configmap-patch.yaml"
            )),
            include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../deployments/k8s/overlays/local-kind-static/dashboard.yaml"
            )),
            include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../deployments/k8s/overlays/local-kind-static/kustomization.yaml"
            )),
        ),
    ] {
        assert_eq!(
            yaml(config)["data"]["FRONTEND_URL"].as_str(),
            Some("http://127.0.0.1:8080")
        );
        assert_eq!(
            env(&yaml(dashboard), "CODEWIRE_PUBLIC_ORIGIN"),
            "http://127.0.0.1:8080"
        );
        assert!(!kustomization.contains("orchestration-origin-patch.yaml"));
    }
    let managed = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tests/e2e/kind/support.yaml"
    ));
    assert!(managed.contains("FRONTEND_URL: http://127.0.0.1:8090"));
}

#[test]
fn retention_gaps_do_not_count_skipped_bytes_or_forgive_outstanding_output() {
    let mut window = Window::new(0);
    window.output(chunk(0, b"old")).unwrap();
    window
        .history_gap(v1::SessionOutputGap {
            requested_offset: 3,
            retained_start_offset: 1_000_000,
        })
        .unwrap();
    assert_eq!(window.pending_bytes, 3);
    assert_eq!(window.acknowledged, 0);
    assert_eq!(window.ends.len(), 2);
    window.output(chunk(1_000_000, b"new")).unwrap();
    assert_eq!(window.pending_bytes, 6);
    assert_eq!(window.acknowledge("999999"), Err(End::Invalid));
    window.acknowledge("3").unwrap();
    assert_eq!(window.pending_bytes, 3);
    window.acknowledge("1000000").unwrap();
    assert_eq!(window.pending_bytes, 3);
    window.acknowledge("1000003").unwrap();
    assert_eq!(window.pending_bytes, 0);
    assert!(window.ends.is_empty());
    for gap in [
        v1::SessionOutputGap {
            requested_offset: 3,
            retained_start_offset: 4,
        },
        v1::SessionOutputGap {
            requested_offset: 1_000_003,
            retained_start_offset: 1_000_003,
        },
        v1::SessionOutputGap {
            requested_offset: 1_000_003,
            retained_start_offset: 1_000_002,
        },
    ] {
        assert_eq!(window.history_gap(gap), Err(End::Invalid));
    }
    let mut sparse = Window::new(0);
    for offset in 0..WINDOW_FRAMES as u64 {
        sparse
            .history_gap(v1::SessionOutputGap {
                requested_offset: offset,
                retained_start_offset: offset + 1,
            })
            .unwrap();
    }
    assert_eq!(sparse.pending_bytes, 0);
    assert!(!sparse.has_capacity());
    sparse.acknowledge(&WINDOW_FRAMES.to_string()).unwrap();
    assert!(sparse.has_capacity());
}

#[tokio::test]
async fn gap_relay_orders_old_output_notice_new_output_and_terminal_status() {
    let mut h = harness(false, Duration::from_secs(1));
    h.daemon_output.send(Ok(output(0, b"old"))).await.unwrap();
    h.daemon_output
        .send(Ok(v1::SessionAttachMessage {
            payload: Some(v1::session_attach_message::Payload::HistoryGap(
                v1::SessionOutputGap {
                    requested_offset: 3,
                    retained_start_offset: 1_000_000,
                },
            )),
        }))
        .await
        .unwrap();
    h.daemon_output
        .send(Ok(output(1_000_000, b"new")))
        .await
        .unwrap();
    h.daemon_output
        .send(Ok(status(v1::SessionLifecycleState::Exited, 1_000_003)))
        .await
        .unwrap();
    assert_eq!(rendered(&mut h).await["offset"], "0");
    assert_eq!(
        rendered(&mut h).await,
        json!({"type":"historyGap","requestedOffset":"3","retainedStartOffset":"1000000"})
    );
    assert_eq!(rendered(&mut h).await["offset"], "1000000");
    assert_eq!(
        rendered(&mut h).await,
        json!({"type":"status","state":"exited","exitCode":0})
    );
    drop(h.daemon_output);
    assert_eq!(h.task.await.unwrap(), End::Complete);
    assert_eq!(h.daemon_input.recv().await, None);
}

/// #3586: a revoked credential closes the viewer with 1008 "access
/// revoked", a lost membership with 1008 "membership ended" (#6407), apart
/// from the 1008 "terminal detached" of an abnormal end.
#[test]
fn a_revocation_closes_the_viewer_saying_what_was_lost() {
    let frame = |end| match close_for(end) {
        Message::Close(Some(frame)) => (frame.code, frame.reason.to_string()),
        other => panic!("expected a close, got {other:?}"),
    };
    assert_eq!(
        frame(End::Revoked(Revocation::Session)),
        (1008, "access revoked".to_owned())
    );
    assert_eq!(
        frame(End::Revoked(Revocation::Membership)),
        (1008, "membership ended".to_owned())
    );
    assert_eq!(
        frame(End::Revoked(Revocation::Organization)),
        (1008, "organization is being deleted".to_owned())
    );
    assert_eq!(
        frame(End::DaemonClosed),
        (1008, "terminal detached".to_owned())
    );
    assert_eq!(frame(End::Complete), (1000, "terminal detached".to_owned()));
}

fn status_with_program(
    session_id: &str,
    state: v1::SessionLifecycleState,
    offset: u64,
    program_status: Option<v1::SessionProgramStatus>,
) -> v1::SessionAttachMessage {
    v1::SessionAttachMessage {
        payload: Some(v1::session_attach_message::Payload::Status(
            v1::SessionStatus {
                session_id: session_id.into(),
                state: state.into(),
                exit_code: (state == v1::SessionLifecycleState::Exited).then_some(0),
                output_end_offset: offset,
                output_start_offset: 0,
                message: String::new(),
                input_end_offset: None,
                program_status,
            },
        )),
    }
}

/// #7039: Browser durable PTY terminal attachments must publish live
/// `SessionChanged` notices on OSC 7501 `program_status` transitions and exit
/// without leaking daemon program_status metadata into the WebSocket frame.
#[tokio::test]
async fn osc7501_program_status_transitions_trigger_live_session_change_notices() {
    let mut h = harness(false, Duration::from_secs(30));
    let program = |state: v1::ProgramStatusState, kind: &str, msg: &str, with_ts: bool| {
        v1::SessionProgramStatus {
            state: state as i32,
            app: "claude".into(),
            kind: kind.into(),
            title: "Walk7039".into(),
            message: msg.into(),
            updated_at: with_ts.then(Default::default),
        }
    };

    // Initial status establishes baseline without firing a redundant notice.
    h.daemon_output
        .send(Ok(status_with_program(
            SESSION,
            v1::SessionLifecycleState::Running,
            0,
            None,
        )))
        .await
        .unwrap();
    assert_eq!(
        rendered(&mut h).await,
        json!({"type":"status","state":"running"})
    );
    assert!(h.status_changes.try_recv().is_err());

    // Transition None -> Working triggers live SessionChanged notice.
    h.daemon_output
        .send(Ok(status_with_program(
            SESSION,
            v1::SessionLifecycleState::Running,
            0,
            Some(program(
                v1::ProgramStatusState::Working,
                "",
                "Running tests",
                false,
            )),
        )))
        .await
        .unwrap();
    assert_eq!(
        rendered(&mut h).await,
        json!({"type":"status","state":"running"})
    );
    timeout(Duration::from_secs(30), h.status_changes.recv())
        .await
        .expect("working transition notifies")
        .expect("notifier open");

    // Repeated heartbeat with changed updated_at only must not re-notify.
    h.daemon_output
        .send(Ok(status_with_program(
            SESSION,
            v1::SessionLifecycleState::Running,
            0,
            Some(program(
                v1::ProgramStatusState::Working,
                "",
                "Running tests",
                true,
            )),
        )))
        .await
        .unwrap();
    assert_eq!(
        rendered(&mut h).await,
        json!({"type":"status","state":"running"})
    );
    assert!(h.status_changes.try_recv().is_err());

    // Transition Working -> Blocked triggers live notice.
    h.daemon_output
        .send(Ok(status_with_program(
            SESSION,
            v1::SessionLifecycleState::Running,
            0,
            Some(program(
                v1::ProgramStatusState::Blocked,
                "permission",
                "Approve migration?",
                true,
            )),
        )))
        .await
        .unwrap();
    assert_eq!(
        rendered(&mut h).await,
        json!({"type":"status","state":"running"})
    );
    timeout(Duration::from_secs(30), h.status_changes.recv())
        .await
        .expect("blocked transition notifies")
        .expect("notifier open");

    // Clearing program_status triggers live notice.
    h.daemon_output
        .send(Ok(status_with_program(
            SESSION,
            v1::SessionLifecycleState::Running,
            0,
            None,
        )))
        .await
        .unwrap();
    assert_eq!(
        rendered(&mut h).await,
        json!({"type":"status","state":"running"})
    );
    timeout(Duration::from_secs(30), h.status_changes.recv())
        .await
        .expect("clear transition notifies")
        .expect("notifier open");

    // Terminal exit triggers live notice too.
    h.daemon_output
        .send(Ok(status_with_program(
            SESSION,
            v1::SessionLifecycleState::Exited,
            0,
            None,
        )))
        .await
        .unwrap();
    assert_eq!(
        rendered(&mut h).await,
        json!({"type":"status","state":"exited","exitCode":0})
    );
    timeout(Duration::from_secs(30), h.status_changes.recv())
        .await
        .expect("exit transition notifies")
        .expect("notifier open");

    drop(h.daemon_output);
    assert_eq!(h.task.await.unwrap(), End::Complete);
}

#[tokio::test]
async fn invalid_status_frame_never_triggers_live_session_change_notice() {
    let mut h = harness(false, Duration::from_secs(30));
    h.daemon_output
        .send(Ok(status_with_program(
            SESSION,
            v1::SessionLifecycleState::Running,
            0,
            None,
        )))
        .await
        .unwrap();
    assert_eq!(
        rendered(&mut h).await,
        json!({"type":"status","state":"running"})
    );

    // Mismatched session_id must fail the relay without notifying LiveService.
    h.daemon_output
        .send(Ok(status_with_program(
            "session-other",
            v1::SessionLifecycleState::Running,
            0,
            Some(v1::SessionProgramStatus {
                state: v1::ProgramStatusState::Working as i32,
                app: "claude".into(),
                kind: String::new(),
                title: "Forged".into(),
                message: "Should not notify".into(),
                updated_at: None,
            }),
        )))
        .await
        .unwrap();
    assert_eq!(
        timeout(Duration::from_secs(30), h.task)
            .await
            .unwrap()
            .unwrap(),
        End::Invalid
    );
    assert!(h.status_changes.try_recv().is_err());
}

/// #7039: End-to-end proof from a real daemon PTY emitting OSC 7501 sequences
/// through `AttachSession` gRPC into `durable::relay` -> live `SessionChanged`
/// notification channel without reload or polling.
#[cfg(unix)]
#[tokio::test]
async fn live_daemon_pty_osc7501_emits_status_and_triggers_browser_relay_notification() {
    use codewire_daemon::Config;
    use codewire_daemon::service::DaemonServiceImpl;
    use codewire_daemon_proto::daemon::v1::daemon_service_client::DaemonServiceClient;
    use codewire_daemon_proto::daemon::v1::daemon_service_server::DaemonServiceServer;
    use codewire_daemon_proto::{DAEMON_AUTH_TOKEN_HEADER, DaemonAuthToken};
    use tokio::net::TcpListener;
    use tokio_stream::wrappers::TcpListenerStream;
    use tonic::metadata::MetadataValue;
    use tonic::transport::Endpoint;

    const TOKEN: &str = "synthetic-osc7501-durable-relay-token";
    fn auth<T>(mut req: tonic::Request<T>) -> tonic::Request<T> {
        req.metadata_mut()
            .insert(DAEMON_AUTH_TOKEN_HEADER, MetadataValue::from_static(TOKEN));
        req
    }

    let temp = tempfile::tempdir().expect("tempdir");
    let config = Config {
        interception: None,
        listen_addr: "unused:0".into(),
        workspace_root: temp.path().to_path_buf(),
        home_root: temp.path().to_path_buf(),
        mount_roots: Vec::new(),
        file_roots: Vec::new(),
        auth_token: DaemonAuthToken::new(TOKEN).unwrap(),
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
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(
        tonic::transport::Server::builder()
            .add_service(DaemonServiceServer::new(daemon))
            .serve_with_incoming(TcpListenerStream::new(listener)),
    );

    let channel = Endpoint::from_shared(format!("http://{addr}"))
        .unwrap()
        .connect()
        .await
        .unwrap();
    let mut client = DaemonServiceClient::new(channel);
    let launched = client
        .launch_session(auth(tonic::Request::new(v1::LaunchSessionRequest {
            command: vec![
                "/bin/sh".into(),
                "-c".into(),
                "stty -echo 2>/dev/null || true; while IFS= read -r cmd; do \
                 case \"$cmd\" in \
                   work) printf '\\033]7501;id=a:state=working:app=claude:title=V2FsazcwMzk=:msg=UnVubmluZyB0ZXN0cw==\\033\\\\' ;; \
                   block) printf '\\033]7501;id=a:state=blocked:kind=permission:msg=QXBwcm92ZT8=\\033\\\\' ;; \
                   clear) printf '\\033]7501;id=a:state=clear\\033\\\\' ;; \
                   quit) exit 0 ;; \
                 esac; done"
                    .into(),
            ],
            pty: true,
            width: 80,
            height: 24,
            ..Default::default()
        })))
        .await
        .expect("launch PTY")
        .into_inner()
        .session
        .expect("session record");
    let session_id = launched.session_id;

    let (daemon_in_tx, daemon_in_rx) = mpsc::channel(32);
    daemon_in_tx
        .send(v1::SessionAttachMessage {
            payload: Some(v1::session_attach_message::Payload::Attach(
                v1::AttachSessionRequest {
                    session_id: session_id.clone(),
                    output_offset: 0,
                    ..Default::default()
                },
            )),
        })
        .await
        .unwrap();
    let daemon_out = client
        .attach_session(auth(tonic::Request::new(ReceiverStream::new(daemon_in_rx))))
        .await
        .expect("attach session")
        .into_inner();

    let (browser, browser_rx) = mpsc::channel(128);
    let (sent, mut rendered_rx) = mpsc::unbounded_channel();
    let (status_changed_tx, mut status_changes) = mpsc::channel(16);
    let relay_session_id = session_id.clone();
    let relay_task = tokio::spawn(async move {
        relay(
            &mut TestSink {
                sent,
                block_flush: false,
            },
            &mut ReceiverStream::new(browser_rx),
            daemon_in_tx,
            daemon_out,
            RelayOptions {
                coordinates: Coordinates {
                    account_id: "synthetic-account".into(),
                    session_id: relay_session_id,
                    output_offset: 0,
                },
                io_timeout: Duration::from_secs(30),
                status_changed: Some(status_changed_tx),
            },
            &std::sync::Mutex::new(RelayStats::default()),
        )
        .await
    });

    // Wait for initial Status frame from daemon before driving transitions.
    timeout(Duration::from_secs(30), async {
        while let Some(msg) = rendered_rx.recv().await {
            if let Message::Text(text) = msg {
                let frame: Value = serde_json::from_str(&text).unwrap();
                if frame["type"] == "output" {
                    send(
                        &browser,
                        json!({"type":"ack","offset": frame["nextOffset"]}),
                    )
                    .await;
                } else if frame["type"] == "status" {
                    assert_eq!(frame["state"], "running");
                    return;
                }
            }
        }
        panic!("relay closed before initial status");
    })
    .await
    .expect("initial status arrived");
    assert!(status_changes.try_recv().is_err());

    // Drive working -> blocked -> clear -> quit through browser input frames
    // and assert live notification fires on every transition.
    for (cmd, expected_state) in [
        ("work\n", Some(v1::ProgramStatusState::Working as i32)),
        ("block\n", Some(v1::ProgramStatusState::Blocked as i32)),
        ("clear\n", None),
    ] {
        send(&browser, json!({"type":"input","data": cmd})).await;
        timeout(Duration::from_secs(30), status_changes.recv())
            .await
            .expect("live status_changed notification arrived")
            .expect("notifier open");
        let record = client
            .get_session(auth(tonic::Request::new(v1::GetSessionRequest {
                session_id: session_id.clone(),
            })))
            .await
            .expect("get session")
            .into_inner()
            .session
            .expect("record");
        assert_eq!(
            record.program_status.map(|ps| ps.state),
            expected_state,
            "after command {cmd:?}"
        );
    }

    send(&browser, json!({"type":"input","data": "quit\n"})).await;
    timeout(Duration::from_secs(30), status_changes.recv())
        .await
        .expect("exit notification arrived")
        .expect("notifier open");
    assert_eq!(
        timeout(Duration::from_secs(30), relay_task)
            .await
            .unwrap()
            .unwrap(),
        End::Complete
    );
    server.abort();
}

#[tokio::test]
async fn ping_frame_receives_pong_without_forwarding_to_daemon() {
    let (browser_tx, browser_rx) = mpsc::channel::<Result<Message, Infallible>>(8);
    let (daemon_in_tx, mut daemon_in_rx) = mpsc::channel(8);
    let (_daemon_out_tx, daemon_out_rx) =
        mpsc::channel::<Result<v1::SessionAttachMessage, tonic::Status>>(8);
    let (sent_tx, mut sent_rx) = mpsc::unbounded_channel();
    let relay_task = tokio::spawn(async move {
        relay(
            &mut TestSink {
                sent: sent_tx,
                block_flush: false,
            },
            &mut ReceiverStream::new(browser_rx),
            daemon_in_tx,
            ReceiverStream::new(daemon_out_rx),
            RelayOptions {
                coordinates: Coordinates {
                    account_id: "synthetic-account".into(),
                    session_id: SESSION.into(),
                    output_offset: 0,
                },
                io_timeout: Duration::from_secs(5),
                status_changed: None,
            },
            &std::sync::Mutex::new(RelayStats::default()),
        )
        .await
    });

    browser_tx
        .send(Ok(Message::Text(r#"{"type":"ping","id":42}"#.into())))
        .await
        .unwrap();
    let Some(Message::Text(reply)) = timeout(Duration::from_secs(5), sent_rx.recv())
        .await
        .expect("pong arrived")
    else {
        panic!("expected text pong frame");
    };
    let parsed: Value = serde_json::from_str(&reply).unwrap();
    assert_eq!(parsed, json!({"type": "pong", "id": 42}));
    assert!(daemon_in_rx.try_recv().is_err());

    drop(browser_tx);
    assert_eq!(
        timeout(Duration::from_secs(5), relay_task)
            .await
            .unwrap()
            .unwrap(),
        End::PeerClosed
    );
}
