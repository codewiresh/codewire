//! The TLS front door sits directly on an environment's egress TCP streams for
//! bound hosts (`codewire-egress-front-door/src/lib.rs`). Before TLS handshake
//! completes, `read_client_hello` parses raw untrusted guest bytes to extract
//! the TLS record framing and RFC 6066 `server_name` extension; after TLS
//! terminates, `route` validates HTTP/1.1 and HTTP/2 host-binding, URI
//! origin-form normalization, and WebSocket upgrade admission before requests
//! reach the credential backend.
//!
//! This target asserts the front door's security invariants as non-panicking
//! total functions:
//!
//! - `read_client_hello`:
//!   - never panics on any byte stream or TCP chunking;
//!   - never reads more than `MAX_CLIENT_HELLO_BYTES`;
//!   - `read` always equals the exact prefix consumed from the stream (so
//!     replaying `read` into rustls never drops or duplicates bytes);
//!   - chunking invariance: splitting the same wire bytes into arbitrary read
//!     chunks yields the exact same `Result<Hello, HelloError>` and exact same
//!     consumed prefix as reading them all at once;
//!   - an extracted `server_name` is never empty.
//! - `route`:
//!   - never panics on any HTTP/1.1, HTTP/1.0, or HTTP/2 request;
//!   - `CONNECT` is always refused with `FrontDoorRefusal::Forbidden`;
//!   - HTTP/2 with a non-`https` scheme and HTTP/1.x with a scheme or authority
//!     in the URI are always refused with `FrontDoorRefusal::Malformed`;
//!   - duplicate `Host` headers are always refused;
//!   - every accepted request has its URI rewritten to origin-form (no scheme,
//!     no authority, path starting with `/`);
//!   - `Route::Ordinary` is never returned when an `Upgrade` header is present;
//!   - `Route::WebSocket` is only returned for HTTP/1.1 `GET` requests without
//!     `Transfer-Encoding`, with all `Content-Length` values equal to `"0"`, a
//!     single `Upgrade: websocket` header, and a `Connection` header containing
//!     the `upgrade` token.
//!
//! The first byte selects the sub-parser (`& 1 == 0` for `read_client_hello`,
//! `& 1 == 1` for `route`).
#![no_main]

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use bytes::BytesMut;
use codewire_egress_front_door::fuzzing::{Hello, HelloError, Route, read_client_hello, route};
use codewire_egress_front_door::{FrontDoorRefusal, MAX_CLIENT_HELLO_BYTES};
use http::header::{
    CONNECTION, CONTENT_LENGTH, HOST, HeaderName, HeaderValue, TRANSFER_ENCODING, UPGRADE,
};
use http::{Method, Request, Uri, Version};
use libfuzzer_sys::fuzz_target;
use tokio::io::{AsyncRead, ReadBuf};

/// Synchronous in-memory `AsyncRead` that serves at most `chunk_size` bytes per
/// poll, recording the exact number of bytes consumed.
struct ChunkedCursor<'a> {
    data: &'a [u8],
    pos: usize,
    chunk_size: usize,
}

impl<'a> ChunkedCursor<'a> {
    fn new(data: &'a [u8], chunk_size: usize) -> Self {
        Self {
            data,
            pos: 0,
            chunk_size: chunk_size.max(1),
        }
    }
}

impl AsyncRead for ChunkedCursor<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let remaining = &self.data[self.pos..];
        let count = remaining.len().min(buf.remaining()).min(self.chunk_size);
        buf.put_slice(&remaining[..count]);
        self.pos += count;
        Poll::Ready(Ok(()))
    }
}

/// Polls an immediately-ready future backed by `ChunkedCursor` without
/// spinning up a Tokio runtime.
fn poll_sync<F: Future>(future: F) -> F::Output {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut future = std::pin::pin!(future);
    match future.as_mut().poll(&mut cx) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("in-memory ChunkedCursor returned Pending"),
    }
}

fn fuzz_client_hello(rest: &[u8]) {
    let Some((&chunk_byte, wire)) = rest.split_first() else {
        return;
    };
    let chunk_size = usize::from(chunk_byte % 64) + 1;

    let mut chunked_stream = ChunkedCursor::new(wire, chunk_size);
    let mut chunked_read = BytesMut::new();
    let chunked_outcome = poll_sync(read_client_hello(&mut chunked_stream, &mut chunked_read));

    assert!(
        chunked_read.len() <= MAX_CLIENT_HELLO_BYTES,
        "read_client_hello exceeded MAX_CLIENT_HELLO_BYTES: {}",
        chunked_read.len()
    );
    assert_eq!(
        chunked_read.as_ref(),
        &wire[..chunked_stream.pos],
        "read buffer diverged from bytes consumed from stream"
    );
    assert!(
        !matches!(chunked_outcome, Err(HelloError::Io)),
        "in-memory cursor produced HelloError::Io"
    );
    if let Ok(Hello::ClientHello {
        server_name: Some(ref name),
    }) = chunked_outcome
    {
        assert!(!name.is_empty(), "accepted an empty SNI host_name");
    }

    let mut whole_stream = ChunkedCursor::new(wire, wire.len().max(1));
    let mut whole_read = BytesMut::new();
    let whole_outcome = poll_sync(read_client_hello(&mut whole_stream, &mut whole_read));

    assert_eq!(
        chunked_outcome, whole_outcome,
        "read_client_hello outcome depended on TCP chunking (chunk_size={chunk_size})"
    );
    assert_eq!(
        chunked_read.as_ref(),
        whole_read.as_ref(),
        "read_client_hello consumed prefix depended on TCP chunking (chunk_size={chunk_size})"
    );
}

fn pick_method(selector: u8, extra: &[u8]) -> Method {
    match selector % 10 {
        0 => Method::GET,
        1 => Method::POST,
        2 => Method::PUT,
        3 => Method::DELETE,
        4 => Method::PATCH,
        5 => Method::HEAD,
        6 => Method::OPTIONS,
        7 => Method::CONNECT,
        8 => Method::TRACE,
        _ => Method::from_bytes(extra).unwrap_or(Method::GET),
    }
}

fn pick_header_name(selector: u8, raw: &[u8]) -> Option<HeaderName> {
    match selector % 8 {
        0 => Some(HOST),
        1 => Some(UPGRADE),
        2 => Some(CONNECTION),
        3 => Some(TRANSFER_ENCODING),
        4 => Some(CONTENT_LENGTH),
        5 => Some(HeaderName::from_static("sec-websocket-key")),
        6 => Some(HeaderName::from_static("sec-websocket-version")),
        _ => HeaderName::from_bytes(raw).ok(),
    }
}

fn fuzz_http_route(rest: &[u8]) {
    if rest.len() < 4 {
        return;
    }
    let version = match rest[0] % 3 {
        0 => Version::HTTP_11,
        1 => Version::HTTP_2,
        _ => Version::HTTP_10,
    };
    let method_sel = rest[1];
    let port = if rest[2] & 1 == 0 {
        443
    } else {
        u16::from(rest[2]).max(1)
    };
    let bound_host = "api.example.com";
    let mut parts = rest[3..].split(|&b| b == 0);

    let uri_bytes = parts.next().unwrap_or(b"/");
    let Ok(uri) = Uri::try_from(uri_bytes) else {
        return;
    };
    let method_extra = parts.next().unwrap_or(b"");
    let method = pick_method(method_sel, method_extra);

    let mut builder = Request::builder()
        .method(method.clone())
        .uri(uri.clone())
        .version(version);
    for _ in 0..16 {
        let Some(name_bytes) = parts.next() else {
            break;
        };
        let Some(val_bytes) = parts.next() else {
            break;
        };
        let Some((&sel, raw_name)) = name_bytes.split_first() else {
            continue;
        };
        if let (Some(name), Ok(value)) = (
            pick_header_name(sel, raw_name),
            HeaderValue::from_bytes(val_bytes),
        ) {
            builder = builder.header(name, value);
        }
    }
    let Ok(mut request) = builder.body(()) else {
        return;
    };

    let host_count = request.headers().get_all(HOST).iter().count();
    let orig_scheme = uri.scheme_str().map(str::to_owned);
    let orig_has_authority = uri.authority().is_some();

    let result = route(&mut request, bound_host, port);

    if method == Method::CONNECT {
        assert_eq!(
            result,
            Err(FrontDoorRefusal::Forbidden),
            "CONNECT must always be refused with Forbidden"
        );
        return;
    }

    match result {
        Ok(routed) => {
            assert!(
                host_count <= 1,
                "accepted request with {host_count} Host headers"
            );
            if version == Version::HTTP_2 {
                assert!(
                    orig_scheme.as_deref().is_none_or(|s| s == "https"),
                    "accepted HTTP/2 request with non-https scheme {orig_scheme:?}"
                );
            } else {
                assert!(
                    orig_scheme.is_none() && !orig_has_authority,
                    "accepted HTTP/1.x request with scheme or authority"
                );
            }
            assert!(
                request.uri().scheme().is_none() && request.uri().authority().is_none(),
                "accepted request URI was not normalized to origin-form: {}",
                request.uri()
            );
            assert!(
                request.uri().path().starts_with('/'),
                "accepted request path does not start with '/': {}",
                request.uri()
            );

            match routed {
                Route::Ordinary => {
                    assert!(
                        !request.headers().contains_key(UPGRADE),
                        "Route::Ordinary accepted a request with an Upgrade header"
                    );
                }
                Route::WebSocket => {
                    assert_eq!(request.version(), Version::HTTP_11);
                    assert_eq!(request.method(), Method::GET);
                    assert!(
                        !request.headers().contains_key(TRANSFER_ENCODING),
                        "WebSocket upgrade accepted with Transfer-Encoding"
                    );
                    assert!(
                        request
                            .headers()
                            .get_all(CONTENT_LENGTH)
                            .iter()
                            .all(|v| v.as_bytes() == b"0"),
                        "WebSocket upgrade accepted with non-zero Content-Length"
                    );
                    let upgrades: Vec<_> = request.headers().get_all(UPGRADE).iter().collect();
                    assert_eq!(upgrades.len(), 1);
                    assert!(
                        upgrades[0]
                            .to_str()
                            .is_ok_and(|s| s.trim().eq_ignore_ascii_case("websocket")),
                        "WebSocket upgrade accepted with non-websocket Upgrade header"
                    );
                    let has_conn_upgrade = request
                        .headers()
                        .get_all(CONNECTION)
                        .iter()
                        .filter_map(|v| v.to_str().ok())
                        .flat_map(|v| v.split(','))
                        .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"));
                    assert!(
                        has_conn_upgrade,
                        "WebSocket upgrade accepted without Connection: upgrade"
                    );
                }
            }
        }
        Err(_) => {
            if version == Version::HTTP_2
                && orig_scheme.as_deref().is_some_and(|s| s != "https")
                && uri
                    .path_and_query()
                    .is_some_and(|pq| pq.as_str().starts_with('/'))
            {
                assert_eq!(result, Err(FrontDoorRefusal::Malformed));
            }
        }
    }
}

fuzz_target!(|input: &[u8]| {
    let Some((&selector, rest)) = input.split_first() else {
        return;
    };
    if selector & 1 == 0 {
        fuzz_client_hello(rest);
    } else {
        fuzz_http_route(rest);
    }
});
