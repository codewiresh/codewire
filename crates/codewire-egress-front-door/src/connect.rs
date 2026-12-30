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
const RESPONSE_403_FORBIDDEN: &[u8] =
    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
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
    /// Whether unbound passthrough dials may connect to non-public IPs or
    /// protected hostnames (loopback, RFC1918, link-local, metadata, etc.).
    /// Defaults to `false` (fail-closed).
    pub allow_private_passthrough: bool,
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
            allow_private_passthrough: false,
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

    let Some(raw_head) = head_text.strip_suffix("\r\n\r\n") else {
        let _ = stream.write_all(RESPONSE_400_BAD_REQUEST).await;
        return;
    };

    let mut lines = raw_head.split("\r\n");
    let Some(request_line) = lines.next() else {
        let _ = stream.write_all(RESPONSE_400_BAD_REQUEST).await;
        return;
    };
    if contains_bare_line_break_or_nul(request_line) {
        let _ = stream.write_all(RESPONSE_400_BAD_REQUEST).await;
        return;
    }

    let mut parts = request_line.split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        let _ = stream.write_all(RESPONSE_400_BAD_REQUEST).await;
        return;
    };

    if method.is_empty() || target.is_empty() || !matches!(version, "HTTP/1.0" | "HTTP/1.1") {
        let _ = stream.write_all(RESPONSE_400_BAD_REQUEST).await;
        return;
    }

    let mut headers: Vec<(&str, &str)> = Vec::new();
    for line in lines {
        if contains_bare_line_break_or_nul(line) {
            let _ = stream.write_all(RESPONSE_400_BAD_REQUEST).await;
            return;
        }
        let Some((name, value)) = line.split_once(':') else {
            let _ = stream.write_all(RESPONSE_400_BAD_REQUEST).await;
            return;
        };
        if !is_valid_header_name(name) || !is_valid_header_value(value) {
            let _ = stream.write_all(RESPONSE_400_BAD_REQUEST).await;
            return;
        }
        headers.push((name, value));
    }

    if let Some(expected_auth) = config.proxy_authorization.as_deref() {
        let mut auth_values = headers
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case("proxy-authorization"))
            .map(|(_, value)| value.trim());
        let provided = match (auth_values.next(), auth_values.next()) {
            (Some(value), None) => Some(value),
            _ => None,
        };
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
        let mut upstream = match dial_passthrough(
            &host,
            port,
            config.allow_private_passthrough,
            config.upstream_connect_timeout,
        )
        .await
        {
            Ok(upstream) => upstream,
            Err(PassthroughDialError::Denied) => {
                let _ = stream.write_all(RESPONSE_403_FORBIDDEN).await;
                return;
            }
            Err(PassthroughDialError::ConnectFailed) => {
                let _ = stream.write_all(RESPONSE_502_BAD_GATEWAY).await;
                return;
            }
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
    // Forward a single framed request with proxy/hop-by-hop headers stripped
    // and Connection: close so keep-alive or pipelined requests cannot leak
    // Proxy-Authorization to upstream.
    let Some((host, port, origin_target)) = parse_http_absolute_target(target) else {
        let _ = stream.write_all(RESPONSE_400_BAD_REQUEST).await;
        return;
    };
    let Some(body_framing) = parse_http_body_framing(&headers) else {
        let _ = stream.write_all(RESPONSE_400_BAD_REQUEST).await;
        return;
    };
    let Ok(_permit) = passthrough_permits.try_acquire_owned() else {
        let _ = stream.write_all(RESPONSE_503_BUSY).await;
        return;
    };
    let upstream = match dial_passthrough(
        &host,
        port,
        config.allow_private_passthrough,
        config.upstream_connect_timeout,
    )
    .await
    {
        Ok(upstream) => upstream,
        Err(PassthroughDialError::Denied) => {
            let _ = stream.write_all(RESPONSE_403_FORBIDDEN).await;
            return;
        }
        Err(PassthroughDialError::ConnectFailed) => {
            let _ = stream.write_all(RESPONSE_502_BAD_GATEWAY).await;
            return;
        }
    };
    let _ = upstream.set_nodelay(true);

    let connection_nominated = collect_connection_tokens(&headers);
    let mut rewritten = String::with_capacity(head_text.len() + 32);
    rewritten.push_str(method);
    rewritten.push(' ');
    rewritten.push_str(&origin_target);
    rewritten.push(' ');
    rewritten.push_str(version);
    rewritten.push_str("\r\n");
    for (name, value) in &headers {
        if is_hop_by_hop_header(name, &connection_nominated) {
            continue;
        }
        rewritten.push_str(name);
        rewritten.push(':');
        rewritten.push_str(value);
        rewritten.push_str("\r\n");
    }
    rewritten.push_str("Connection: close\r\n\r\n");

    config.emit(ConnectEvent::Passthrough { host, port });

    let (mut client_read, mut client_write) = stream.into_split();
    let (mut up_read, mut up_write) = upstream.into_split();
    let send_req = async {
        up_write.write_all(rewritten.as_bytes()).await?;
        let mut body_reader = PrefixedStream::new(trailing, &mut client_read);
        forward_http_body(&mut body_reader, &mut up_write, body_framing).await?;
        up_write.shutdown().await
    };
    let recv_resp = async {
        tokio::io::copy(&mut up_read, &mut client_write).await?;
        client_write.shutdown().await
    };
    let _ = tokio::join!(send_req, recv_resp);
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

fn contains_bare_line_break_or_nul(line: &str) -> bool {
    line.bytes().any(|b| matches!(b, b'\r' | b'\n' | b'\0'))
}

fn is_valid_header_name(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|b| b.is_ascii_graphic() && b != b':')
}

fn is_valid_header_value(value: &str) -> bool {
    value
        .bytes()
        .all(|b| b == b'\t' || (0x20..=0x7e).contains(&b))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum HttpBodyFraming {
    None,
    ContentLength(u64),
    Chunked,
}

fn parse_http_body_framing(headers: &[(&str, &str)]) -> Option<HttpBodyFraming> {
    let mut transfer_encodings = headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("transfer-encoding"))
        .map(|(_, value)| value.trim());
    let mut content_lengths = headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .map(|(_, value)| value.trim());

    if let Some(te) = transfer_encodings.next() {
        if transfer_encodings.next().is_some() || content_lengths.next().is_some() {
            return None;
        }
        return te
            .eq_ignore_ascii_case("chunked")
            .then_some(HttpBodyFraming::Chunked);
    }

    let mut expected_len: Option<u64> = None;
    for cl in content_lengths {
        if cl.is_empty() || !cl.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let parsed = cl.parse::<u64>().ok()?;
        if let Some(prev) = expected_len
            && prev != parsed
        {
            return None;
        }
        expected_len = Some(parsed);
    }

    Some(match expected_len {
        Some(0) | None => HttpBodyFraming::None,
        Some(len) => HttpBodyFraming::ContentLength(len),
    })
}

fn collect_connection_tokens(headers: &[(&str, &str)]) -> Vec<String> {
    let mut tokens = Vec::new();
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("connection") {
            for token in value.split(',') {
                let trimmed = token.trim();
                if !trimmed.is_empty() {
                    tokens.push(trimmed.to_ascii_lowercase());
                }
            }
        }
    }
    tokens
}

fn is_hop_by_hop_header(name: &str, connection_nominated: &[String]) -> bool {
    const HOP_BY_HOP: [&str; 7] = [
        "proxy-authorization",
        "proxy-connection",
        "connection",
        "keep-alive",
        "upgrade",
        "te",
        "trailer",
    ];
    HOP_BY_HOP.iter().any(|h| name.eq_ignore_ascii_case(h))
        || connection_nominated
            .iter()
            .any(|token| name.eq_ignore_ascii_case(token))
}

async fn forward_http_body<R, W>(
    reader: &mut R,
    writer: &mut W,
    framing: HttpBodyFraming,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    match framing {
        HttpBodyFraming::None => Ok(()),
        HttpBodyFraming::ContentLength(len) => {
            let mut limited = reader.take(len);
            let copied = tokio::io::copy(&mut limited, writer).await?;
            if copied != len {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated request body",
                ));
            }
            Ok(())
        }
        HttpBodyFraming::Chunked => forward_chunked_body(reader, writer).await,
    }
}

async fn forward_chunked_body<R, W>(reader: &mut R, writer: &mut W) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf_reader = tokio::io::BufReader::new(reader);
    let mut line = Vec::new();
    loop {
        line.clear();
        read_crlf_line(&mut buf_reader, &mut line, 8192).await?;
        writer.write_all(&line).await?;
        let line_str = std::str::from_utf8(&line[..line.len() - 2])
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk header"))?;
        let size_hex = line_str.split(';').next().unwrap_or("").trim();
        let chunk_size = u64::from_str_radix(size_hex, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk size"))?;
        if chunk_size == 0 {
            loop {
                line.clear();
                read_crlf_line(&mut buf_reader, &mut line, 8192).await?;
                writer.write_all(&line).await?;
                if line == b"\r\n" {
                    return Ok(());
                }
            }
        }
        let mut limited = (&mut buf_reader).take(chunk_size);
        let copied = tokio::io::copy(&mut limited, writer).await?;
        if copied != chunk_size {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated chunk body",
            ));
        }
        let mut crlf = [0u8; 2];
        buf_reader.read_exact(&mut crlf).await?;
        if &crlf != b"\r\n" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "missing CRLF after chunk",
            ));
        }
        writer.write_all(&crlf).await?;
    }
}

async fn read_crlf_line<R>(reader: &mut R, out: &mut Vec<u8>, max_len: usize) -> io::Result<()>
where
    R: AsyncRead + Unpin,
{
    let mut byte = [0u8; 1];
    while out.len() < max_len {
        let n = reader.read(&mut byte).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF in chunked body",
            ));
        }
        let b = byte[0];
        out.push(b);
        if b == b'\n' {
            if out.len() >= 2 && out[out.len() - 2] == b'\r' {
                return Ok(());
            }
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "bare LF in chunked body",
            ));
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "chunk line too long",
    ))
}

enum PassthroughDialError {
    Denied,
    ConnectFailed,
}

async fn dial_passthrough(
    host: &str,
    port: u16,
    allow_private: bool,
    timeout: Duration,
) -> Result<TcpStream, PassthroughDialError> {
    if allow_private {
        let fut = async {
            match host.parse::<std::net::IpAddr>() {
                Ok(ip) => TcpStream::connect(std::net::SocketAddr::new(ip, port)).await,
                Err(_) => TcpStream::connect((host, port)).await,
            }
        };
        return tokio::time::timeout(timeout, fut)
            .await
            .ok()
            .and_then(Result::ok)
            .ok_or(PassthroughDialError::ConnectFailed);
    }

    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        if !is_public_ip(ip) {
            return Err(PassthroughDialError::Denied);
        }
        return tokio::time::timeout(
            timeout,
            TcpStream::connect(std::net::SocketAddr::new(ip, port)),
        )
        .await
        .ok()
        .and_then(Result::ok)
        .ok_or(PassthroughDialError::ConnectFailed);
    }

    if codewire_egress_policy::classify_protected_name(host).is_some() {
        return Err(PassthroughDialError::Denied);
    }

    let addrs: Vec<std::net::SocketAddr> =
        tokio::time::timeout(timeout, tokio::net::lookup_host((host, port)))
            .await
            .ok()
            .and_then(Result::ok)
            .map(Iterator::collect)
            .unwrap_or_default();

    if addrs.is_empty() {
        return Err(PassthroughDialError::ConnectFailed);
    }

    let mut chosen = None;
    for addr in addrs {
        let ip = addr.ip();
        if !is_public_ip(ip) {
            continue;
        }
        if ip.is_ipv4() {
            chosen = Some(ip);
            break;
        }
        if chosen.is_none() {
            chosen = Some(ip);
        }
    }
    let Some(pinned_ip) = chosen else {
        return Err(PassthroughDialError::Denied);
    };

    tokio::time::timeout(
        timeout,
        TcpStream::connect(std::net::SocketAddr::new(pinned_ip, port)),
    )
    .await
    .ok()
    .and_then(Result::ok)
    .ok_or(PassthroughDialError::ConnectFailed)
}

fn parse_authority(authority: &str, default_port: Option<u16>) -> Option<(String, u16)> {
    if authority.is_empty() || authority.contains('/') || authority.contains('@') {
        return None;
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let (addr, after) = rest.split_once(']')?;
        let ip: std::net::Ipv6Addr = addr.parse().ok()?;
        let port = if let Some(port_str) = after.strip_prefix(':') {
            port_str.parse::<u16>().ok()?
        } else if after.is_empty() {
            default_port?
        } else {
            return None;
        };
        if port == 0 {
            return None;
        }
        return Some((ip.to_string(), port));
    }

    let (host, port) = if let Some((host, port_str)) = authority.rsplit_once(':') {
        let port = port_str.parse::<u16>().ok()?;
        (host, port)
    } else {
        (authority, default_port?)
    };
    if host.is_empty() || port == 0 {
        return None;
    }
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return Some((ip.to_string(), port));
    }
    let canonical = codewire_egress_policy::canonicalize_hostname(host).ok()?;
    Some((canonical, port))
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
    codewire_egress_policy::classify_address(ip).is_none()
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
            ConnectProxyConfig {
                allow_private_passthrough: true,
                ..Default::default()
            },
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
                allow_private_passthrough: true,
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

    #[tokio::test]
    async fn connect_trailing_dot_canonicalizes_and_intercepts_bound_host() {
        let ca = EnvironmentCa::generate(["api.example.test"]).unwrap();
        let ca_der = ca.certificate_der().clone();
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
                on_event: Some(Arc::new(move |e| events_sink.lock().unwrap().push(e))),
                ..Default::default()
            },
            stop.clone(),
        ));

        let mut tcp = TcpStream::connect(addr).await.unwrap();
        tcp.write_all(
            b"CONNECT API.Example.Test.:443 HTTP/1.1\r\n\
              Host: API.Example.Test.:443\r\n\r\n",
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
            b"GET /v1/trailing-dot HTTP/1.1\r\n\
              Host: api.example.test\r\n\
              Connection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut body = String::new();
        tls.read_to_string(&mut body).await.unwrap();
        assert!(
            body.contains("intercepted:api.example.test:/v1/trailing-dot:none"),
            "unexpected response: {body}"
        );

        stop.cancel();
        let _ = server.await;
        let recorded = events.lock().unwrap();
        assert!(
            !recorded
                .iter()
                .any(|e| matches!(e, ConnectEvent::Passthrough { .. })),
            "trailing-dot host must never bypass FrontDoor: {recorded:?}"
        );
    }

    #[tokio::test]
    async fn passthrough_blocks_loopback_private_metadata_and_ipv4_mapped_by_default() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = upstream.local_addr().unwrap().port();
        let dialed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let dialed_flag = Arc::clone(&dialed);
        let upstream_task = tokio::spawn(async move {
            if upstream.accept().await.is_ok() {
                dialed_flag.store(true, std::sync::atomic::Ordering::SeqCst);
            }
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

        let blocked_requests = [
            format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
            format!("CONNECT [::1]:{port} HTTP/1.1\r\nHost: [::1]:{port}\r\n\r\n"),
            format!(
                "CONNECT [::ffff:127.0.0.1]:{port} HTTP/1.1\r\nHost: [::ffff:127.0.0.1]:{port}\r\n\r\n"
            ),
            "CONNECT 169.254.169.254:80 HTTP/1.1\r\nHost: 169.254.169.254:80\r\n\r\n".to_owned(),
            format!("CONNECT localhost:{port} HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n"),
            "CONNECT metadata.google.internal:80 HTTP/1.1\r\nHost: metadata.google.internal:80\r\n\r\n"
                .to_owned(),
            format!("GET http://127.0.0.1:{port}/secret HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
            format!(
                "GET http://[::ffff:127.0.0.1]:{port}/secret HTTP/1.1\r\nHost: [::ffff:127.0.0.1]:{port}\r\n\r\n"
            ),
            "GET http://169.254.169.254/latest/meta-data/ HTTP/1.1\r\nHost: 169.254.169.254\r\n\r\n"
                .to_owned(),
        ];

        for req in &blocked_requests {
            let mut tcp = TcpStream::connect(addr).await.unwrap();
            tcp.write_all(req.as_bytes()).await.unwrap();
            let mut resp = String::new();
            tcp.read_to_string(&mut resp).await.unwrap();
            assert!(
                resp.starts_with("HTTP/1.1 403 Forbidden"),
                "expected 403 for {req:?}, got {resp:?}"
            );
        }

        assert!(
            !dialed.load(std::sync::atomic::Ordering::SeqCst),
            "blocked passthrough request must never dial upstream"
        );

        upstream_task.abort();
        stop.cancel();
        let _ = server.await;
    }

    #[test]
    fn is_public_ip_rejects_non_public_ipv6_and_ipv4_ranges() {
        let blocked = [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "169.254.169.254",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:10.0.0.1",
            "::127.0.0.1",
            "64:ff9b::7f00:1",
            "64:ff9b::1.1.1.1",
            "2002:7f00:1::",
            "2001::1",
            "2001:db8::1",
            "fec0::1",
            "fc00::1",
            "fe80::1",
            "3fff::1",
            "5f00::1",
        ];
        for raw in blocked {
            let ip: std::net::IpAddr = raw.parse().unwrap();
            assert!(
                !is_public_ip(ip),
                "expected non-public IP to be blocked: {raw}"
            );
        }

        assert!(
            !is_public_ip(std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                168, 63, 129, 16
            ))),
            "expected reserved cloud metadata /32 to be blocked"
        );

        for allowed in ["1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"] {
            let ip: std::net::IpAddr = allowed.parse().unwrap();
            assert!(
                is_public_ip(ip),
                "expected public IP to be allowed: {allowed}"
            );
        }
    }

    #[tokio::test]
    async fn plain_http_proxy_blocks_keepalive_and_pipelined_proxy_authorization_leak() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let (mut sock, _) = upstream.accept().await.unwrap();
            let mut received = Vec::new();
            let mut buf = [0u8; 1024];
            loop {
                let n = sock.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                received.extend_from_slice(&buf[..n]);
                if received.windows(4).any(|w| w == b"\r\n\r\n") {
                    // Drain briefly to confirm no pipelined second request arrives.
                    let _ =
                        tokio::time::timeout(Duration::from_millis(50), sock.read(&mut buf)).await;
                    break;
                }
            }
            let req = String::from_utf8(received).unwrap();
            assert!(req.starts_with("GET /first HTTP/1.1\r\n"), "got: {req}");
            assert!(
                !req.to_ascii_lowercase().contains("proxy-authorization"),
                "leaked proxy-authorization: {req}"
            );
            assert!(
                !req.to_ascii_lowercase().contains("y3c6c2vjcmv0"),
                "leaked proxy credential value: {req}"
            );
            assert!(
                !req.to_ascii_lowercase().contains("x-secret-hop"),
                "failed to strip Connection-nominated header: {req}"
            );
            assert!(
                !req.contains("/second"),
                "pipelined second request must never reach upstream: {req}"
            );
            assert!(
                req.to_ascii_lowercase().contains("connection: close\r\n"),
                "expected Connection: close on upstream request: {req}"
            );
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfirst")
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
                allow_private_passthrough: true,
                ..Default::default()
            },
            stop.clone(),
        ));

        let mut tcp = TcpStream::connect(addr).await.unwrap();
        let pipelined = format!(
            "GET http://127.0.0.1:{0}/first HTTP/1.1\r\n\
             Host: 127.0.0.1:{0}\r\n\
             Proxy-Authorization: Basic Y3c6c2VjcmV0\r\n\
             Connection: keep-alive, x-secret-hop\r\n\
             X-Secret-Hop: do-not-forward\r\n\r\n\
             GET http://127.0.0.1:{0}/second HTTP/1.1\r\n\
             Host: 127.0.0.1:{0}\r\n\
             Proxy-Authorization: Basic Y3c6c2VjcmV0\r\n\r\n",
            upstream_addr.port()
        );
        tcp.write_all(pipelined.as_bytes()).await.unwrap();
        let mut resp = String::new();
        tcp.read_to_string(&mut resp).await.unwrap();
        assert!(resp.ends_with("first"), "got: {resp}");

        upstream_task.await.unwrap();
        stop.cancel();
        let _ = server.await;
    }

    #[tokio::test]
    async fn proxy_rejects_bare_lf_bare_cr_and_cl_te_smuggling() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = upstream.local_addr().unwrap().port();
        let dialed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let dialed_flag = Arc::clone(&dialed);
        let upstream_task = tokio::spawn(async move {
            if upstream.accept().await.is_ok() {
                dialed_flag.store(true, std::sync::atomic::Ordering::SeqCst);
            }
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
                allow_private_passthrough: true,
                ..Default::default()
            },
            stop.clone(),
        ));

        let smuggled_requests = [
            // Bare LF in CONNECT header
            format!(
                "CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\nX-Smuggled: 1\r\n\r\n"
            ),
            // Bare LF in plain-HTTP header
            format!(
                "GET http://127.0.0.1:{port}/a HTTP/1.1\r\nHost: 127.0.0.1:{port}\nX-Smuggled: 1\r\n\r\n"
            ),
            // Bare CR in plain-HTTP header
            format!(
                "GET http://127.0.0.1:{port}/a HTTP/1.1\r\nHost: 127.0.0.1:{port}\rX-Smuggled: 1\r\n\r\n"
            ),
            // Conflicting Content-Length and Transfer-Encoding
            format!(
                "POST http://127.0.0.1:{port}/a HTTP/1.1\r\n\
                 Host: 127.0.0.1:{port}\r\n\
                 Content-Length: 5\r\n\
                 Transfer-Encoding: chunked\r\n\r\n"
            ),
            // Duplicate differing Content-Length
            format!(
                "POST http://127.0.0.1:{port}/a HTTP/1.1\r\n\
                 Host: 127.0.0.1:{port}\r\n\
                 Content-Length: 5\r\n\
                 Content-Length: 10\r\n\r\n"
            ),
        ];

        for req in &smuggled_requests {
            let mut tcp = TcpStream::connect(addr).await.unwrap();
            tcp.write_all(req.as_bytes()).await.unwrap();
            let mut resp = String::new();
            tcp.read_to_string(&mut resp).await.unwrap();
            assert!(
                resp.starts_with("HTTP/1.1 400 Bad Request"),
                "expected 400 for {req:?}, got {resp:?}"
            );
        }

        assert!(
            !dialed.load(std::sync::atomic::Ordering::SeqCst),
            "smuggled request must never dial upstream"
        );

        upstream_task.abort();
        stop.cancel();
        let _ = server.await;
    }
}
