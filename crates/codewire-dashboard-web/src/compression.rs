//! Origin gzip compression for embedded static assets and dynamic HTML/HTMX
//! responses (#7903). Embedded text assets are precompressed once at startup
//! in [`crate::assets`]; dynamic `text/html` responses above the minimum size
//! threshold are compressed on the fly while SSE streams (`text/event-stream`)
//! and already-encoded bodies pass through untouched.

use std::io::Write as _;

use axum::{
    body::{Body, Bytes},
    extract::Request,
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::Next,
    response::Response,
};
use flate2::{Compression, write::GzEncoder};
use http_body_util::BodyExt as _;

/// Skip compressing tiny HTML fragments where gzip framing overhead saves
/// little or nothing.
const MIN_HTML_GZIP_BYTES: usize = 1024;
/// Upper bound when collecting a dynamic HTML response for compression.
const MAX_HTML_GZIP_BYTES: usize = 8 * 1024 * 1024;

/// Returns `true` when the client advertises `gzip` with a non-zero q-value in
/// `Accept-Encoding`.
pub(crate) fn accepts_gzip(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::ACCEPT_ENCODING)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|header| header.split(','))
        .any(|item| {
            let mut parts = item.split(';');
            let Some(encoding) = parts.next() else {
                return false;
            };
            if !encoding.trim().eq_ignore_ascii_case("gzip") {
                return false;
            }
            for param in parts {
                if let Some(q) = param.trim().strip_prefix("q=")
                    && let Ok(weight) = q.trim().parse::<f32>()
                {
                    return weight > 0.0;
                }
            }
            true
        })
}

/// Compress `input` with gzip at `level`, returning `None` if compression does
/// not shrink the payload.
pub(crate) fn gzip_bytes(input: &[u8], level: Compression) -> Option<Bytes> {
    let mut encoder = GzEncoder::new(Vec::with_capacity(input.len() / 3), level);
    encoder.write_all(input).ok()?;
    let compressed = encoder.finish().ok()?;
    (compressed.len() < input.len()).then(|| Bytes::from(compressed))
}

/// Append `Accept-Encoding` to the response `Vary` header without clobbering
/// existing `Vary` entries.
pub(crate) fn ensure_vary_accept_encoding(headers: &mut HeaderMap) {
    let already = headers
        .get_all(header::VARY)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|token| token.trim().eq_ignore_ascii_case("accept-encoding"));
    if !already {
        headers.append(header::VARY, HeaderValue::from_static("Accept-Encoding"));
    }
}

/// Middleware that gzips dynamic `text/html` responses for clients advertising
/// `Accept-Encoding: gzip`. SSE streams, pre-encoded static assets, redirects,
/// and non-HTML bodies pass through unchanged.
pub(crate) async fn gzip_html(request: Request, next: Next) -> Response {
    let client_accepts_gzip = accepts_gzip(request.headers());
    let response = next.run(request).await;
    if !is_compressible_html(&response) {
        return response;
    }
    let (mut parts, body) = response.into_parts();
    ensure_vary_accept_encoding(&mut parts.headers);
    if !client_accepts_gzip {
        return Response::from_parts(parts, body);
    }
    let Ok(collected) = body.collect().await else {
        return Response::from_parts(parts, Body::empty());
    };
    let raw = collected.to_bytes();
    if raw.len() < MIN_HTML_GZIP_BYTES || raw.len() > MAX_HTML_GZIP_BYTES {
        return Response::from_parts(parts, Body::from(raw));
    }
    let Some(compressed) = gzip_bytes(&raw, Compression::fast()) else {
        return Response::from_parts(parts, Body::from(raw));
    };
    parts
        .headers
        .insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
    parts.headers.remove(header::CONTENT_LENGTH);
    if let Ok(len) = HeaderValue::from_str(&compressed.len().to_string()) {
        parts.headers.insert(header::CONTENT_LENGTH, len);
    }
    Response::from_parts(parts, Body::from(compressed))
}

fn is_compressible_html(response: &Response) -> bool {
    if response.status() == StatusCode::NO_CONTENT
        || response.status() == StatusCode::NOT_MODIFIED
        || response.status().is_redirection()
    {
        return false;
    }
    if response.headers().contains_key(header::CONTENT_ENCODING) {
        return false;
    }
    response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|ct| ct.to_ascii_lowercase().starts_with("text/html"))
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;

    use axum::{Router, routing::get};
    use flate2::read::GzDecoder;

    use super::*;

    #[test]
    fn accepts_gzip_respects_q_values() {
        let mut h = HeaderMap::new();
        assert!(!accepts_gzip(&h));
        h.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("br, gzip"),
        );
        assert!(accepts_gzip(&h));
        h.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("gzip;q=0, br"),
        );
        assert!(!accepts_gzip(&h));
        h.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("deflate, gzip;q=0.5"),
        );
        assert!(accepts_gzip(&h));
    }

    #[tokio::test]
    async fn middleware_gzips_html_and_skips_sse() {
        let big_html = format!(
            "<!doctype html><html><body>{}</body></html>",
            "hello ".repeat(400)
        );
        let expected = big_html.clone();
        let app = Router::new()
            .route(
                "/page",
                get(move || {
                    let body = big_html.clone();
                    async move { ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], body) }
                }),
            )
            .route(
                "/events",
                get(|| async {
                    (
                        [(header::CONTENT_TYPE, "text/event-stream")],
                        "event: resync\ndata: {}\n\n".repeat(100),
                    )
                }),
            )
            .layer(axum::middleware::from_fn(gzip_html));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let client = reqwest::Client::builder()
            .no_gzip()
            .no_brotli()
            .no_deflate()
            .build()
            .unwrap();

        let res = client
            .get(format!("http://{addr}/page"))
            .header(header::ACCEPT_ENCODING, "gzip, br")
            .send()
            .await
            .unwrap();
        assert_eq!(res.headers().get(header::CONTENT_ENCODING).unwrap(), "gzip");
        assert!(
            res.headers()
                .get(header::VARY)
                .unwrap()
                .to_str()
                .unwrap()
                .contains("Accept-Encoding")
        );
        let compressed = res.bytes().await.unwrap();
        assert!(compressed.len() < expected.len() / 5);
        let mut decoded = String::new();
        GzDecoder::new(&compressed[..])
            .read_to_string(&mut decoded)
            .unwrap();
        assert_eq!(decoded, expected);

        let sse = client
            .get(format!("http://{addr}/events"))
            .header(header::ACCEPT_ENCODING, "gzip")
            .send()
            .await
            .unwrap();
        assert!(sse.headers().get(header::CONTENT_ENCODING).is_none());
        task.abort();
    }
}
