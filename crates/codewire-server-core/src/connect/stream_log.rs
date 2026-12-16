//! Streaming RPC log observation for Connect and native gRPC mounts.
//!
//! Streaming responses carry HTTP 200 on the wire and report their outcome in a
//! trailing Connect `EndStreamResponse` envelope or gRPC `grpc-status` trailer.
//! Wrapping the response body lets `log_rpc` observe that terminal status (or
//! an interrupted / incomplete stream) without buffering message payloads.

use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Instant;

use axum::body::{Body, Bytes};
use hyper::body::{Frame, SizeHint};

use super::{
    MAX_ERROR_SNIFF_BYTES, extract_error_info_reason, grpc_code_from_status_header,
    http_status_for_connect_code,
};

const ENVELOPE_HEADER_LEN: usize = 5;
const ENVELOPE_FLAG_COMPRESSED: u8 = 0x01;
const ENVELOPE_FLAG_END_STREAM: u8 = 0x02;

/// Request and response metadata carried until a single `connect_rpc` event is
/// emitted.
pub(super) struct RpcLogMeta {
    pub(super) service: String,
    pub(super) method: String,
    pub(super) protocol: &'static str,
    pub(super) credential: &'static str,
    pub(super) principal_fingerprint: String,
    pub(super) synthetic: bool,
    pub(super) user_agent: String,
    pub(super) start: Instant,
    pub(super) wire_http_status: u16,
}

impl RpcLogMeta {
    pub(super) fn emit(self, code: &str, error_reason: Option<&str>) {
        let duration_ms = (self.start.elapsed().as_secs_f64() * 1_000_000.0).round() / 1000.0;
        let http_status = effective_http_status(self.wire_http_status, code);
        tracing::info!(
            target: "connect_rpc",
            service = %self.service,
            method = %self.method,
            protocol = %self.protocol,
            code = %code,
            error_reason = error_reason.map(tracing::field::display),
            http_status,
            duration_ms,
            credential = %self.credential,
            principal_fingerprint = %self.principal_fingerprint,
            synthetic = self.synthetic,
            user_agent = %self.user_agent,
            "connect rpc"
        );
    }
}

/// Maps a non-OK RPC whose wire HTTP status was 200 (streaming envelopes, gRPC
/// trailers) to its canonical non-200 HTTP status for `connect_rpc` logs.
pub(super) fn effective_http_status(wire_http_status: u16, code: &str) -> u16 {
    if code != "ok" && wire_http_status == 200 {
        http_status_for_connect_code(code)
    } else {
        wire_http_status
    }
}

/// Logs `code=canceled` (`http_status=499`) if the request future is dropped
/// before `next.run(req).await` returns (for example, when an HTTP/2 client or
/// edge resets the stream mid-upload).
pub(super) struct PreResponseGuard {
    pending: Option<PreResponseContext>,
}

pub(super) struct PreResponseContext {
    pub(super) service: String,
    pub(super) method: String,
    pub(super) user_agent: String,
    pub(super) start: Instant,
}

impl PreResponseGuard {
    pub(super) fn new(ctx: PreResponseContext) -> Self {
        Self { pending: Some(ctx) }
    }

    pub(super) fn disarm(&mut self) -> PreResponseContext {
        self.pending
            .take()
            .expect("PreResponseGuard is disarmed at most once")
    }
}

impl Drop for PreResponseGuard {
    fn drop(&mut self) {
        if let Some(ctx) = self.pending.take() {
            RpcLogMeta {
                service: ctx.service,
                method: ctx.method,
                protocol: "unknown",
                credential: "none",
                principal_fingerprint: "unknown".to_owned(),
                synthetic: false,
                user_agent: ctx.user_agent,
                start: ctx.start,
                wire_http_status: 200,
            }
            .emit("canceled", None);
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum ObservedOutcome {
    Ok,
    Error {
        code: String,
        error_reason: Option<String>,
    },
    Unreadable,
}

pub(super) enum StreamSniffer {
    Connect(ConnectStreamSniffer),
    Grpc(GrpcStreamSniffer),
}

impl StreamSniffer {
    pub(super) fn connect() -> Self {
        Self::Connect(ConnectStreamSniffer::default())
    }

    pub(super) fn grpc() -> Self {
        Self::Grpc(GrpcStreamSniffer::default())
    }

    fn push_data(&mut self, chunk: &[u8]) {
        if let Self::Connect(sniffer) = self {
            sniffer.push(chunk);
        }
    }

    fn push_trailers(&mut self, trailers: &http::HeaderMap) {
        if let Self::Grpc(sniffer) = self {
            sniffer.push_trailers(trailers);
        }
    }

    fn outcome(&self) -> Option<&ObservedOutcome> {
        match self {
            Self::Connect(sniffer) => sniffer.outcome.as_ref(),
            Self::Grpc(sniffer) => sniffer.outcome.as_ref(),
        }
    }
}

#[derive(Default)]
pub(super) struct GrpcStreamSniffer {
    outcome: Option<ObservedOutcome>,
}

impl GrpcStreamSniffer {
    fn push_trailers(&mut self, trailers: &http::HeaderMap) {
        if let Some(code) = grpc_code_from_status_header(trailers) {
            self.outcome = Some(if code == "ok" {
                ObservedOutcome::Ok
            } else {
                ObservedOutcome::Error {
                    code: code.to_owned(),
                    error_reason: None,
                }
            });
        }
    }
}

#[derive(Default)]
enum ConnectSniffState {
    #[default]
    ReadingHeader,
    SkippingPayload {
        remaining: usize,
    },
    ReadingEndStream {
        remaining: usize,
        compressed: bool,
        buf: Vec<u8>,
        overflowed: bool,
    },
    Done,
}

#[derive(Default)]
pub(super) struct ConnectStreamSniffer {
    header_buf: [u8; ENVELOPE_HEADER_LEN],
    header_len: usize,
    state: ConnectSniffState,
    outcome: Option<ObservedOutcome>,
}

impl ConnectStreamSniffer {
    pub(super) fn push(&mut self, mut chunk: &[u8]) {
        while !chunk.is_empty() {
            match &mut self.state {
                ConnectSniffState::ReadingHeader => {
                    let need = ENVELOPE_HEADER_LEN - self.header_len;
                    let take = need.min(chunk.len());
                    self.header_buf[self.header_len..self.header_len + take]
                        .copy_from_slice(&chunk[..take]);
                    self.header_len += take;
                    chunk = &chunk[take..];

                    if self.header_len == ENVELOPE_HEADER_LEN {
                        let flags = self.header_buf[0];
                        let len = u32::from_be_bytes([
                            self.header_buf[1],
                            self.header_buf[2],
                            self.header_buf[3],
                            self.header_buf[4],
                        ]) as usize;
                        self.header_len = 0;

                        if flags & ENVELOPE_FLAG_END_STREAM != 0 {
                            if len == 0 {
                                self.outcome = Some(ObservedOutcome::Unreadable);
                                self.state = ConnectSniffState::Done;
                            } else {
                                let overflowed = len > MAX_ERROR_SNIFF_BYTES as usize;
                                let compressed = flags & ENVELOPE_FLAG_COMPRESSED != 0;
                                let buf = if overflowed || compressed {
                                    Vec::new()
                                } else {
                                    Vec::with_capacity(len.min(4096))
                                };
                                self.state = ConnectSniffState::ReadingEndStream {
                                    remaining: len,
                                    compressed,
                                    buf,
                                    overflowed,
                                };
                            }
                        } else if len > 0 {
                            self.state = ConnectSniffState::SkippingPayload { remaining: len };
                        }
                    }
                }
                ConnectSniffState::SkippingPayload { remaining } => {
                    let take = (*remaining).min(chunk.len());
                    chunk = &chunk[take..];
                    *remaining -= take;
                    if *remaining == 0 {
                        self.state = ConnectSniffState::ReadingHeader;
                    }
                }
                ConnectSniffState::ReadingEndStream {
                    remaining,
                    compressed,
                    buf,
                    overflowed,
                } => {
                    let take = (*remaining).min(chunk.len());
                    if !*overflowed && !*compressed {
                        buf.extend_from_slice(&chunk[..take]);
                    }
                    chunk = &chunk[take..];
                    *remaining -= take;
                    if *remaining == 0 {
                        let outcome = if *overflowed || *compressed {
                            ObservedOutcome::Unreadable
                        } else {
                            parse_end_stream_json(buf)
                        };
                        self.outcome = Some(outcome);
                        self.state = ConnectSniffState::Done;
                    }
                }
                ConnectSniffState::Done => break,
            }
        }
    }
}

fn parse_end_stream_json(bytes: &[u8]) -> ObservedOutcome {
    let Ok(doc) = serde_json::from_slice::<serde_json::Value>(bytes) else {
        return ObservedOutcome::Unreadable;
    };
    let Some(obj) = doc.as_object() else {
        return ObservedOutcome::Unreadable;
    };
    match obj.get("error") {
        None | Some(serde_json::Value::Null) => ObservedOutcome::Ok,
        Some(error_val) => {
            let code = error_val
                .get("code")
                .and_then(serde_json::Value::as_str)
                .filter(|c| !c.is_empty())
                .unwrap_or("unknown")
                .to_owned();
            let error_reason = extract_error_info_reason(error_val);
            ObservedOutcome::Error { code, error_reason }
        }
    }
}

/// Wraps a streaming response body so `connect_rpc` logs the real terminal
/// status once the stream finishes, errors, or is dropped before completing.
pub(super) struct ObservedStreamingBody {
    inner: Body,
    sniffer: StreamSniffer,
    log: Option<RpcLogMeta>,
    stream_errored: bool,
    stream_ended: bool,
}

impl ObservedStreamingBody {
    pub(super) fn new(inner: Body, sniffer: StreamSniffer, log: RpcLogMeta) -> Self {
        Self {
            inner,
            sniffer,
            log: Some(log),
            stream_errored: false,
            stream_ended: false,
        }
    }

    fn finish_log(&mut self) {
        let Some(meta) = self.log.take() else {
            return;
        };
        let (code, error_reason) = match self.sniffer.outcome() {
            Some(ObservedOutcome::Ok) => ("ok", None),
            Some(ObservedOutcome::Error { code, error_reason }) => {
                (code.as_str(), error_reason.as_deref())
            }
            Some(ObservedOutcome::Unreadable) => ("unknown", None),
            None if self.stream_errored || self.stream_ended => ("internal", None),
            None => ("canceled", None),
        };
        meta.emit(code, error_reason);
    }
}

impl Drop for ObservedStreamingBody {
    fn drop(&mut self) {
        self.finish_log();
    }
}

impl hyper::body::Body for ObservedStreamingBody {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match Pin::new(&mut self.inner).poll_frame(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    self.sniffer.push_data(data);
                }
                if let Some(trailers) = frame.trailers_ref() {
                    self.sniffer.push_trailers(trailers);
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(err))) => {
                self.stream_errored = true;
                self.finish_log();
                Poll::Ready(Some(Err(err)))
            }
            Poll::Ready(None) => {
                self.stream_ended = true;
                self.finish_log();
                Poll::Ready(None)
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use http::HeaderValue;
    use http_body_util::{BodyExt as _, StreamBody};
    use std::sync::{Arc, Mutex};
    use tracing::dispatcher::Dispatch;
    use tracing_subscriber::fmt::MakeWriter;

    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Vec<u8>>>);

    struct Guard(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Guard {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for Capture {
        type Writer = Guard;
        fn make_writer(&'a self) -> Self::Writer {
            Guard(Arc::clone(&self.0))
        }
    }

    fn capture_dispatch() -> (Capture, Dispatch) {
        let capture = Capture::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(capture.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::INFO)
            .finish();
        (capture, Dispatch::new(subscriber))
    }

    fn envelope(flags: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(ENVELOPE_HEADER_LEN + payload.len());
        out.push(flags);
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    fn test_meta(method: &str, protocol: &'static str) -> RpcLogMeta {
        RpcLogMeta {
            service: "codewire.v1.EnvironmentCwRuntimeService".to_owned(),
            method: method.to_owned(),
            protocol,
            credential: "session",
            principal_fingerprint: "fp".to_owned(),
            synthetic: false,
            user_agent: "cw/test".to_owned(),
            start: Instant::now(),
            wire_http_status: 200,
        }
    }

    #[test]
    fn connect_sniffer_parses_split_data_and_error_end_stream() {
        let info = codewire_proto::google::rpc::ErrorInfo {
            reason: "UPLOAD_LIMIT_EXCEEDED".to_owned(),
            domain: "codewire.sh".to_owned(),
            ..Default::default()
        };
        let err = connectrpc::ConnectError::invalid_argument("truncated").with_detail(
            connectrpc::ErrorDetail::from_message("google.rpc.ErrorInfo", &info),
        );
        let end_json = serde_json::json!({
            "error": serde_json::from_slice::<serde_json::Value>(&err.to_json()).unwrap()
        });
        let mut wire = envelope(0x00, b"data-frame-bytes");
        wire.extend_from_slice(&envelope(
            ENVELOPE_FLAG_END_STREAM,
            &serde_json::to_vec(&end_json).unwrap(),
        ));

        let mut sniffer = ConnectStreamSniffer::default();
        // Feed 3 bytes at a time to exercise header and payload splits.
        for chunk in wire.chunks(3) {
            sniffer.push(chunk);
        }
        assert_eq!(
            sniffer.outcome,
            Some(ObservedOutcome::Error {
                code: "invalid_argument".to_owned(),
                error_reason: Some("UPLOAD_LIMIT_EXCEEDED".to_owned()),
            })
        );
    }

    #[tokio::test]
    async fn streaming_body_without_end_message_logs_internal_500() {
        let (capture, dispatch) = capture_dispatch();
        let data_only = envelope(0x00, b"partial-data");
        let observed = ObservedStreamingBody::new(
            Body::from(data_only),
            StreamSniffer::connect(),
            test_meta("TruncatedStream", "connect"),
        );

        let _guard = tracing::dispatcher::set_default(&dispatch);
        let _ = Body::new(observed).collect().await.unwrap();

        let logs = String::from_utf8_lossy(&capture.0.lock().unwrap()).into_owned();
        assert!(
            logs.contains("method=TruncatedStream")
                && logs.contains("code=internal")
                && logs.contains("http_status=500"),
            "unexpected log:\n{logs}"
        );
    }

    #[tokio::test]
    async fn streaming_body_dropped_before_end_logs_canceled_499() {
        let (capture, dispatch) = capture_dispatch();
        let pending = StreamBody::new(futures::stream::pending::<
            Result<Frame<Bytes>, std::io::Error>,
        >());
        let observed = ObservedStreamingBody::new(
            Body::new(pending),
            StreamSniffer::connect(),
            test_meta("ResetStream", "connect"),
        );

        let _guard = tracing::dispatcher::set_default(&dispatch);
        drop(observed);

        let logs = String::from_utf8_lossy(&capture.0.lock().unwrap()).into_owned();
        assert!(
            logs.contains("method=ResetStream")
                && logs.contains("code=canceled")
                && logs.contains("http_status=499"),
            "unexpected log:\n{logs}"
        );
    }

    #[tokio::test]
    async fn grpc_streaming_trailer_error_logs_failing_code_and_non_200() {
        let (capture, dispatch) = capture_dispatch();
        let mut trailers = http::HeaderMap::new();
        trailers.insert("grpc-status", HeaderValue::from_static("3"));
        let frames: Vec<Result<Frame<Bytes>, std::io::Error>> = vec![
            Ok(Frame::data(Bytes::from_static(b"\x00\x00\x00\x00\x00"))),
            Ok(Frame::trailers(trailers)),
        ];
        let body = Body::new(StreamBody::new(futures::stream::iter(frames)));
        let observed = ObservedStreamingBody::new(
            body,
            StreamSniffer::grpc(),
            test_meta("GrpcUpload", "grpc"),
        );

        let _guard = tracing::dispatcher::set_default(&dispatch);
        let _ = Body::new(observed).collect().await.unwrap();

        let logs = String::from_utf8_lossy(&capture.0.lock().unwrap()).into_owned();
        assert!(
            logs.contains("method=GrpcUpload")
                && logs.contains("code=invalid_argument")
                && logs.contains("http_status=400"),
            "unexpected log:\n{logs}"
        );
    }

    #[test]
    fn pre_response_guard_logs_canceled_499_on_drop() {
        let (capture, dispatch) = capture_dispatch();
        let _guard = tracing::dispatcher::set_default(&dispatch);
        {
            let _rpc = PreResponseGuard::new(PreResponseContext {
                service: "codewire.v1.EnvironmentCwRuntimeService".to_owned(),
                method: "UpdateEnvironmentCwRuntime".to_owned(),
                user_agent: "cw/test".to_owned(),
                start: Instant::now(),
            });
        }
        let logs = String::from_utf8_lossy(&capture.0.lock().unwrap()).into_owned();
        assert!(
            logs.contains("method=UpdateEnvironmentCwRuntime")
                && logs.contains("code=canceled")
                && logs.contains("http_status=499"),
            "unexpected log:\n{logs}"
        );
    }
}
