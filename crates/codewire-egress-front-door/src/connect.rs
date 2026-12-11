//! Explicit HTTP `CONNECT` proxy frontend for [`FrontDoor`].
//!
//! Accepts standard `HTTPS_PROXY` / `HTTP_PROXY` connections from host
//! processes or containers:
//!
//! - `CONNECT host:443` for a host the front door's [`LeafSource`] signs for
//!   answers `200 Connection Established` and hands the stream to
//!   [`FrontDoor::accept_named`].
//! - `CONNECT host:port` for any other host connects directly upstream and
//!   splices raw TCP bytes without inspecting or decrypting traffic.
//! - Plain HTTP proxy requests (`GET http://host/path HTTP/1.1`) strip
//!   `Proxy-Authorization` / `Proxy-Connection` and forward untouched without
//!   credential swapping.
//!
//! Optional per-session `Proxy-Authorization: Basic` enforcement gates every
//! connection in constant time so unrelated local processes or sibling
//! containers cannot reuse the listener.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Buf, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::{Accepted, Backend, FrontDoor, FrontDoorError, LeafSource};

/// Default timeout for reading a client's proxy request head.
pub const DEFAULT_REQUEST_HEAD_TIMEOUT: Duration = Duration::from_secs(10);
/// Default timeout for dialing an unbound upstream host.
pub const DEFAULT_UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// Default maximum bytes read for a proxy request head.
pub const DEFAULT_MAX_REQUEST_HEAD_BYTES: usize = 16 * 1024;
/// Default maximum concurrent passthrough tunnels.
pub const DEFAULT_MAX_PASSTHROUGH_CONNECTIONS: usize = 128;

const RESPONSE_200_ESTABLISHED: &[u8] = b"HTTP/1.1 200 Connection Established\r\n\r\n";
const RESPONSE_400_BAD_REQUEST: &[u8] =
    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const RESPONSE_407_PROXY_AUTH: &[u8] = b"HTTP/1.1 407 Proxy Authentication Required\r\n\
Proxy-Authenticate: Basic realm=\"cw-proxy\"\r\n\
Content-Length: 0\r\n\
Connection: close\r\n\r\n";
const RESPONSE_502_BAD_GATEWAY: &[u8] =
    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const RESPONSE_503_BUSY: &[u8] =
    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

/// Non-secret metadata event emitted by the CONNECT proxy for tracing and
/// diagnostics. Never carries headers, bodies, or credentials.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ConnectEvent {
    /// A bound host was served through the front door.
    Intercepted {
        host: String,
        requests: u64,
        upgraded: u64,
    },
    /// The client aborted or failed the TLS handshake with the front door on a
    /// bound host (for example, because the runtime ignored `SSL_CERT_FILE`).
    TlsHandshakeFailed { host: String },
    /// An unbound host was spliced directly without TLS interception.
    Passthrough { host: String, port: u16 },
    /// A connection failed `Proxy-Authorization` validation.
    AuthRejected,
}

/// Callback invoked for each [`ConnectEvent`].
pub type ConnectEventSink = Arc<dyn Fn(ConnectEvent) + Send + Sync>;

/// Configuration for [`serve_connect_listener`].
#[derive(Clone)]
pub struct ConnectProxyConfig {
    /// Expected full `Proxy-Authorization` header value (for example,
    /// `"Basic <base64(cw:nonce)>"`). When `None`, no proxy auth is required.
    pub proxy_authorization: Option<String>,
    pub request_head_timeout: Duration,
    pub upstream_connect_timeout: Duration,
    pub max_request_head_bytes: usize,
    pub max_passthrough_connections: usize,
    pub on_event: Option<ConnectEventSink>,
}

impl Default for ConnectProxyConfig {
    fn default() -> Self {
        Self {
            proxy_authorization: None,
            request_head_timeout: DEFAULT_REQUEST_HEAD_TIMEOUT,
            upstream_connect_timeout: DEFAULT_UPSTREAM_CONNECT_TIMEOUT,
            max_request_head_bytes: DEFAULT_MAX_REQUEST_HEAD_BYTES,
            max_passthrough_connections: DEFAULT_MAX_PASSTHROUGH_CONNECTIONS,
            on_event: None,
        }
    }
}

impl ConnectProxyConfig {
    fn emit(&self, event: ConnectEvent) {
        if let Some(sink) = &self.on_event {
            sink(event);
        }
    }
}

/// Serve HTTP `CONNECT` and plain-HTTP passthrough connections on `listener`
/// until `stop` is cancelled.
pub async fn serve_connect_listener<B, L>(
    listener: TcpListener,
    door: Arc<FrontDoor<B, L>>,
    config: ConnectProxyConfig,
    stop: CancellationToken,
) -> io::Result<()>
where
    B: Backend,
    L: LeafSource,
{
    let passthrough_permits = Arc::new(Semaphore::new(config.max_passthrough_connections));
    let mut tasks = JoinSet::new();

    loop {
        tokio::select! {
            biased;
            () = stop.cancelled() => break,
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            accepted = listener.accept() => {
                let (stream, _peer) = match accepted {
                    Ok(pair) => pair,
                    Err(error) if is_transient_accept_error(&error) => continue,
                    Err(error) => return Err(error),
                };
                let _ = stream.set_nodelay(true);
                let door = Arc::clone(&door);
                let config = config.clone();
                let passthrough_permits = Arc::clone(&passthrough_permits);
                tasks.spawn(async move {
                    handle_connection(stream, door, config, passthrough_permits).await;
                });
            }
        }
    }

    door.close();
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    Ok(())
}

fn is_transient_accept_error(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::Interrupted
    )
}

async fn handle_connection<B, L>(
    mut stream: TcpStream,
    door: Arc<FrontDoor<B, L>>,
    config: ConnectProxyConfig,
    passthrough_permits: Arc<Semaphore>,
) where
    B: Backend,
    L: LeafSource,
{
    let Some((head_bytes, trailing)) = read_request_head(
        &mut stream,
        config.max_request_head_bytes,
        config.request_head_timeout,
    )
    .await
    else {
        return;
    };

    let Ok(head_text) = std::str::from_utf8(&head_bytes) else {
        let _ = stream.write_all(RESPONSE_400_BAD_REQUEST).await;
        return;
    };

    let mut lines = head_text.split("\r\n");
    let Some(request_line) = lines.next() else {
        let _ = stream.write_all(RESPONSE_400_BAD_REQUEST).await;
        return;
    };

    let mut parts = request_line.split_whitespace();
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        let _ = stream.write_all(RESPONSE_400_BAD_REQUEST).await;
        return;
    };

    if !version.starts_with("HTTP/1.") {
        let _ = stream.write_all(RESPONSE_400_BAD_REQUEST).await;
        return;
    }

    let headers: Vec<&str> = lines.take_while(|line| !line.is_empty()).collect();

    if let Some(expected_auth) = config.proxy_authorization.as_deref() {
        let provided = headers.iter().find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.trim()
                .eq_ignore_ascii_case("proxy-authorization")
                .then(|| value.trim())
        });
        if !provided
            .is_some_and(|value| constant_time_eq(value.as_bytes(), expected_auth.as_bytes()))
        {
            config.emit(ConnectEvent::AuthRejected);
            let _ = stream.write_all(RESPONSE_407_PROXY_AUTH).await;
            return;
        }
    }

    if method.eq_ignore_ascii_case("CONNECT") {
        let Some((host, port)) = parse_authority(target, None) else {
            let _ = stream.write_all(RESPONSE_400_BAD_REQUEST).await;
            return;
        };

        if port == door.config.port && door.ca().signs(&host) {
            if stream.write_all(RESPONSE_200_ESTABLISHED).await.is_err()
                || stream.flush().await.is_err()
            {
                return;
            }
            let destination = resolve_public_ip(&host, port, config.upstream_connect_timeout).await;
            let wrapped = PrefixedStream::new(trailing, stream);
            match door.accept_to(wrapped, &[host.as_str()], destination).await {
                Ok(Accepted::Served(served)) => {
                    config.emit(ConnectEvent::Intercepted {
                        host,
                        requests: served.requests,
                        upgraded: served.upgraded,
                    });
                }
                Ok(Accepted::HandBack { .. }) => {
                    // Fail closed for a bound host on the intercepted port:
                    // never bypass the front door with raw bytes.
                    tracing::debug!(host = %host, "bound host handed back; closing");
                }
                Err(FrontDoorError::Handshake) => {
                    config.emit(ConnectEvent::TlsHandshakeFailed { host });
                }
                Err(error) => {
                    tracing::debug!(host = %host, error = %error, "front door connection ended");
                }
            }
            return;
        }

        let Ok(_permit) = passthrough_permits.try_acquire_owned() else {
            let _ = stream.write_all(RESPONSE_503_BUSY).await;
            return;
        };
        let Ok(Ok(mut upstream)) = tokio::time::timeout(
            config.upstream_connect_timeout,
            TcpStream::connect((host.as_str(), port)),
        )
        .await
        else {
            let _ = stream.write_all(RESPONSE_502_BAD_GATEWAY).await;
            return;
        };
        let _ = upstream.set_nodelay(true);
        if stream.write_all(RESPONSE_200_ESTABLISHED).await.is_err()
            || stream.flush().await.is_err()
        {
            return;
        }
        config.emit(ConnectEvent::Passthrough { host, port });
        if !trailing.is_empty() && upstream.write_all(&trailing).await.is_err() {
            return;
        }
        let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
        return;
    }

    // Plain HTTP proxy request (absolute-form target: http://host[:port]/path).
    // Forward untouched without credential swapping.
    let Some((host, port, origin_target)) = parse_http_absolute_target(target) else {
        let _ = stream.write_all(RESPONSE_400_BAD_REQUEST).await;
        return;
    };
    let Ok(_permit) = passthrough_permits.try_acquire_owned() else {
        let _ = stream.write_all(RESPONSE_503_BUSY).await;
        return;
    };
    let Ok(Ok(mut upstream)) = tokio::time::timeout(
        config.upstream_connect_timeout,
        TcpStream::connect((host.as_str(), port)),
    )
    .await
    else {
        let _ = stream.write_all(RESPONSE_502_BAD_GATEWAY).await;
        return;
    };
    let _ = upstream.set_nodelay(true);

    let mut rewritten = String::with_capacity(head_text.len());
    rewritten.push_str(method);
    rewritten.push(' ');
    rewritten.push_str(&origin_target);
    rewritten.push(' ');
    rewritten.push_str(version);
    rewritten.push_str("\r\n");
    for line in headers {
        if let Some((name, _)) = line.split_once(':') {
            let trimmed = name.trim();
            if trimmed.eq_ignore_ascii_case("proxy-authorization")
                || trimmed.eq_ignore_ascii_case("proxy-connection")
            {
                continue;
            }
        }
        rewritten.push_str(line);
        rewritten.push_str("\r\n");
    }
    rewritten.push_str("\r\n");

    if upstream.write_all(rewritten.as_bytes()).await.is_err() {
        return;
    }
    if !trailing.is_empty() && upstream.write_all(&trailing).await.is_err() {
        return;
    }
    config.emit(ConnectEvent::Passthrough { host, port });
    let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
}

async fn read_request_head(
    stream: &mut TcpStream,
    max_bytes: usize,
    timeout: Duration,
) -> Option<(Bytes, Bytes)> {
    let mut buf = BytesMut::with_capacity(1024);
    let result = tokio::time::timeout(timeout, async {
        loop {
            if let Some(pos) = find_header_end(&buf) {
                let head = buf.split_to(pos + 4).freeze();
                let trailing = buf.freeze();
                return Some((head, trailing));
            }
            if buf.len() >= max_bytes {
                return None;
            }
            let remaining = max_bytes - buf.len();
            let mut chunk = [0u8; 1024];
            let read_len = chunk.len().min(remaining);
            let n = stream.read(&mut chunk[..read_len]).await.ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&chunk[..n]);
        }
    })
    .await;
    result.ok().flatten()
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|window| window == b"\r\n\r\n")
}

fn parse_authority(authority: &str, default_port: Option<u16>) -> Option<(String, u16)> {
    if authority.is_empty() || authority.contains('/') || authority.contains('@') {
        return None;
    }
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (addr, after) = rest.split_once(']')?;
        let port = if let Some(port_str) = after.strip_prefix(':') {
            port_str.parse::<u16>().ok()?
        } else if after.is_empty() {
            default_port?
        } else {
            return None;
        };
        (addr, port)
    } else if let Some((host, port_str)) = authority.rsplit_once(':') {
        let port = port_str.parse::<u16>().ok()?;
        (host, port)
    } else {
        (authority, default_port?)
    };
    if host.is_empty() || port == 0 {
        return None;
    }
    Some((host.to_ascii_lowercase(), port))
}

fn parse_http_absolute_target(target: &str) -> Option<(String, u16, String)> {
    let rest = target.strip_prefix("http://")?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let (host, port) = parse_authority(authority, Some(80))?;
    Some((host, port, path.to_owned()))
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

async fn resolve_public_ip(host: &str, port: u16, timeout: Duration) -> Option<std::net::IpAddr> {
    let addrs = tokio::time::timeout(timeout, tokio::net::lookup_host((host, port)))
        .await
        .ok()?
        .ok()?;
    let mut fallback_v6 = None;
    for addr in addrs {
        let ip = addr.ip();
        if !is_public_ip(ip) {
            continue;
        }
        if ip.is_ipv4() {
            return Some(ip);
        }
        if fallback_v6.is_none() {
            fallback_v6 = Some(ip);
        }
    }
    fallback_v6
}

fn is_public_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            !v4.is_private()
                && !v4.is_loopback()
                && !v4.is_link_local()
                && !v4.is_broadcast()
                && !v4.is_documentation()
                && !v4.is_unspecified()
                && !v4.is_multicast()
                // CGNAT 100.64.0.0/10
                && !(v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64)
        }
        std::net::IpAddr::V6(v6) => {
            !v6.is_loopback()
                && !v6.is_unspecified()
                && !v6.is_multicast()
                && !v6.is_unique_local()
                && !v6.is_unicast_link_local()
        }
    }
}

struct PrefixedStream<S> {
    prefix: Bytes,
    inner: S,
}

impl<S> PrefixedStream<S> {
    fn new(prefix: Bytes, inner: S) -> Self {
        Self { prefix, inner }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.prefix.is_empty() {
            let take = self.prefix.len().min(buf.remaining());
            buf.put_slice(&self.prefix[..take]);
            self.prefix.advance(take);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use http::{Request, Response, StatusCode};
    use http_body_util::{BodyExt as _, Full};
    use rustls::pki_types::ServerName;
    use tokio_rustls::TlsConnector;

    use super::*;
    use crate::{EnvironmentCa, FrontDoorConfig, Incoming, ResponseBody, UpgradeOutcome};

    struct EchoBackend;

    impl Backend for EchoBackend {
        async fn respond(&self, host: &str, request: Request<Incoming>) -> Response<ResponseBody> {
            let auth = request
                .headers()
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("none");
            let body = format!("intercepted:{host}:{}:{auth}", request.uri());
            Response::builder()
                .status(StatusCode::OK)
                .body(
                    Full::new(Bytes::from(body))
                        .map_err(|never| match never {})
                        .boxed(),
                )
                .unwrap()
        }

        async fn upgrade(&self, _host: &str, _request: Request<()>) -> UpgradeOutcome {
            Err(Response::builder()
                .status(StatusCode::FORBIDDEN)
                .body(
                    Full::new(Bytes::new())
                        .map_err(|never| match never {})
                        .boxed(),
                )
                .unwrap())
        }
    }

    #[tokio::test]
    async fn connect_requires_proxy_auth_when_configured() {
        let ca = EnvironmentCa::generate(["api.example.test"]).unwrap();
        let door = Arc::new(FrontDoor::new(ca, EchoBackend, FrontDoorConfig::default()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let events = Arc::new(Mutex::new(Vec::new()));
        let events_sink = Arc::clone(&events);
        let stop = CancellationToken::new();

        let server = tokio::spawn(serve_connect_listener(
            listener,
            door,
            ConnectProxyConfig {
                proxy_authorization: Some("Basic Y3c6c2VjcmV0".to_owned()),
                on_event: Some(Arc::new(move |e| events_sink.lock().unwrap().push(e))),
                ..Default::default()
            },
            stop.clone(),
        ));

        let mut client = TcpStream::connect(addr).await.unwrap();
        client
            .write_all(
                b"CONNECT api.example.test:443 HTTP/1.1\r\nHost: api.example.test:443\r\n\r\n",
            )
            .await
            .unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).await.unwrap();
        assert!(response.starts_with("HTTP/1.1 407 Proxy Authentication Required"));
        assert!(events.lock().unwrap().contains(&ConnectEvent::AuthRejected));

        stop.cancel();
        let _ = server.await;
    }

    #[tokio::test]
    async fn connect_intercepts_bound_host_with_front_door_ca() {
        let ca = EnvironmentCa::generate(["api.example.test"]).unwrap();
        let ca_der = ca.certificate_der().clone();
        let door = Arc::new(FrontDoor::new(ca, EchoBackend, FrontDoorConfig::default()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = CancellationToken::new();

        let server = tokio::spawn(serve_connect_listener(
            listener,
            door,
            ConnectProxyConfig {
                proxy_authorization: Some("Basic Y3c6c2VjcmV0".to_owned()),
                ..Default::default()
            },
            stop.clone(),
        ));

        let mut tcp = TcpStream::connect(addr).await.unwrap();
        tcp.write_all(
            b"CONNECT api.example.test:443 HTTP/1.1\r\n\
              Host: api.example.test:443\r\n\
              Proxy-Authorization: Basic Y3c6c2VjcmV0\r\n\r\n",
        )
        .await
        .unwrap();
        let mut head = [0u8; 64];
        let n = tcp.read(&mut head).await.unwrap();
        assert!(
            std::str::from_utf8(&head[..n])
                .unwrap()
                .starts_with("HTTP/1.1 200")
        );

        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca_der).unwrap();
        let tls_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(tls_cfg));
        let mut tls = connector
            .connect(ServerName::try_from("api.example.test").unwrap(), tcp)
            .await
            .unwrap();
        tls.write_all(
            b"GET /v1/check HTTP/1.1\r\n\
              Host: api.example.test\r\n\
              Authorization: Bearer cwp1_test\r\n\
              Connection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut body = String::new();
        tls.read_to_string(&mut body).await.unwrap();
        assert!(
            body.contains("intercepted:api.example.test:/v1/check:Bearer cwp1_test"),
            "unexpected response: {body}"
        );

        stop.cancel();
        let _ = server.await;
    }

    #[tokio::test]
    async fn connect_passes_through_unbound_host_untouched() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let (mut sock, _) = upstream.accept().await.unwrap();
            let mut buf = [0u8; 5];
            sock.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"hello");
            sock.write_all(b"world").await.unwrap();
        });

        let ca = EnvironmentCa::generate(["api.example.test"]).unwrap();
        let door = Arc::new(FrontDoor::new(ca, EchoBackend, FrontDoorConfig::default()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = CancellationToken::new();

        let server = tokio::spawn(serve_connect_listener(
            listener,
            door,
            ConnectProxyConfig::default(),
            stop.clone(),
        ));

        let mut tcp = TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            upstream_addr.port(),
            upstream_addr.port()
        );
        tcp.write_all(req.as_bytes()).await.unwrap();
        let mut head = [0u8; 64];
        let n = tcp.read(&mut head).await.unwrap();
        assert!(
            std::str::from_utf8(&head[..n])
                .unwrap()
                .starts_with("HTTP/1.1 200")
        );
        tcp.write_all(b"hello").await.unwrap();
        let mut reply = [0u8; 5];
        tcp.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"world");

        upstream_task.await.unwrap();
        stop.cancel();
        let _ = server.await;
    }

    #[tokio::test]
    async fn plain_http_proxy_strips_proxy_auth_and_forwards() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let (mut sock, _) = upstream.accept().await.unwrap();
            let mut buf = vec![0u8; 512];
            let n = sock.read(&mut buf).await.unwrap();
            let req = std::str::from_utf8(&buf[..n]).unwrap();
            assert!(req.starts_with("GET /ping HTTP/1.1\r\n"), "got: {req}");
            assert!(
                !req.to_ascii_lowercase().contains("proxy-authorization"),
                "leaked proxy-authorization: {req}"
            );
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
        });

        let ca = EnvironmentCa::generate(["api.example.test"]).unwrap();
        let door = Arc::new(FrontDoor::new(ca, EchoBackend, FrontDoorConfig::default()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = CancellationToken::new();

        let server = tokio::spawn(serve_connect_listener(
            listener,
            door,
            ConnectProxyConfig {
                proxy_authorization: Some("Basic Y3c6c2VjcmV0".to_owned()),
                ..Default::default()
            },
            stop.clone(),
        ));

        let mut tcp = TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "GET http://127.0.0.1:{}/ping HTTP/1.1\r\n\
             Host: 127.0.0.1:{}\r\n\
             Proxy-Authorization: Basic Y3c6c2VjcmV0\r\n\
             Connection: close\r\n\r\n",
            upstream_addr.port(),
            upstream_addr.port()
        );
        tcp.write_all(req.as_bytes()).await.unwrap();
        let mut resp = String::new();
        tcp.read_to_string(&mut resp).await.unwrap();
        assert!(resp.ends_with("ok"), "got: {resp}");

        upstream_task.await.unwrap();
        stop.cancel();
        let _ = server.await;
    }
}
