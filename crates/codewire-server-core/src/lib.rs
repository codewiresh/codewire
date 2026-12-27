//! # codewire-server-core
//!
//! Shared platform for Codewire backend services written in Rust. Provides
//! the pieces every Phase 2+ service would otherwise re-implement: an
//! `axum` app builder with a standard middleware stack, a bearer-token auth
//! extractor compatible with the existing `cw_`-prefixed API keys, a typed
//! error envelope matching the Go SDKs' wire shape, structured tracing with
//! optional OpenTelemetry export, and connection helpers for Postgres and
//! NATS.
//!
//! ## Quick start
//!
//! ```no_run
//! use codewire_server_core::{AppBuilder, ServiceConfig};
//!
//! #[tokio::main]
//! async fn main() -> anyhow::Result<()> {
//!     let cfg = ServiceConfig::from_env("billing")?;
//!     codewire_server_core::obs::init(&cfg)?;
//!
//!     let app = AppBuilder::new("codewire-billing")
//!         .with_health()
//!         .into_router();
//!
//!     codewire_server_core::serve(app, cfg.bind_addr).await
//! }
//! ```
//!
//! Each module is documented at its own level; this crate root just
//! re-exports the most common entry points.

pub mod account_deletion;
pub mod ad_click;
pub mod auth;
pub mod bounded_http1;
pub mod browser_cdp_token;
pub mod client_address;
pub mod config;
pub mod connect;
mod connect_cache_policy;
pub mod connect_error;
pub mod connect_testing;
pub mod credit_enforcement;
pub mod db;
pub mod environment_wake;
pub mod error;
pub mod health;
pub mod hot_cache;
pub mod http;
pub mod internal_hmac;
pub mod kek;
#[cfg(feature = "kubernetes-identity")]
pub mod kube_api_dial;
pub mod lease_owner;
pub mod metrics;
pub mod migrate;
pub mod nats;
pub mod obs;
pub mod org;
pub mod org_deletion;
pub mod organization_slug;
pub mod peer_token;
#[cfg(feature = "kubernetes-identity")]
pub mod pod_identity;
pub mod rate_limit;
pub mod revocation;
pub mod sandbox_api_token;
pub mod span_free;
pub mod usage_discount;
pub mod validation;

pub use config::ServiceConfig;
pub use connect_error::{ConnectCode, ConnectError};
pub use error::{AppError, AppResult, ErrorEnvelope, ValidationIssue};
pub use http::AppBuilder;
pub use validation::ValidatedJson;

use std::net::SocketAddr;
use std::time::Duration;

use anyhow::Context;
use axum::Router;

/// Bind to `addr` and serve `app` until the process receives SIGTERM/SIGINT.
///
/// This is the canonical service entry point — each `cmd/` binary calls
/// `serve(...)` once and returns. Graceful shutdown is built in; in-flight
/// requests finish before the listener returns.
pub async fn serve(app: Router, addr: SocketAddr) -> anyhow::Result<()> {
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .with_context(|| format!("bind {addr}"))?;
    tracing::info!(%addr, "server listening");
    serve_with_listener(app, listener).await
}

/// Default HTTP/2 per-stream receive window (16 MiB) for all servers built
/// through [`serve`] / [`serve_with_listener`] / [`serve_with_axum_listener`] /
/// [`serve_with_listener_h2_keepalive`]. Hyper's default 64 KiB stream window
/// caps high-BDP client-streaming RPCs (e.g. `FileService/UploadFile`) to
/// ~0.46 MiB/s over trans-Atlantic RTTs (#8068, #8109). Matches the 16 MiB
/// window configured on `codewire-daemon` and `codewire-daemon-bridge`.
pub const DEFAULT_HTTP2_INITIAL_STREAM_WINDOW_SIZE: u32 = 16 * 1024 * 1024;

/// Default HTTP/2 connection-level receive window (32 MiB), allowing multiple
/// concurrent client-streaming uploads over a shared ingress-to-service HTTP/2
/// connection without connection-level flow-control stalls (#8068, #8109).
pub const DEFAULT_HTTP2_INITIAL_CONNECTION_WINDOW_SIZE: u32 = 32 * 1024 * 1024;

/// Default HTTP/2 maximum frame size (256 KiB), matching `cw-metal-worker`,
/// `codewire-daemon`, and `@codewire/sdk` to avoid 16 KiB frame churn on
/// bulk `FileService` transfers.
pub const DEFAULT_HTTP2_MAX_FRAME_SIZE: u32 = 256 * 1024;

/// Default HTTP/2 per-stream send buffer ceiling (4 MiB), up from hyper's
/// ~400 KiB default so high-BDP server-streaming downloads
/// (`FileService/DownloadFile`) keep multiple megabytes in flight without
/// stalling between poll turns.
pub const DEFAULT_HTTP2_MAX_SEND_BUF_SIZE: usize = 4 * 1024 * 1024;

fn default_auto_builder() -> hyper_util::server::conn::auto::Builder<hyper_util::rt::TokioExecutor>
{
    let mut builder =
        hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new());
    builder
        .http2()
        .initial_stream_window_size(DEFAULT_HTTP2_INITIAL_STREAM_WINDOW_SIZE)
        .initial_connection_window_size(DEFAULT_HTTP2_INITIAL_CONNECTION_WINDOW_SIZE)
        .max_frame_size(DEFAULT_HTTP2_MAX_FRAME_SIZE)
        .max_send_buf_size(DEFAULT_HTTP2_MAX_SEND_BUF_SIZE);
    builder
}

/// Thin [`axum::serve::Listener`] wrapper around [`tokio::net::TcpListener`]
/// that enables `TCP_NODELAY` on every accepted connection so server-streaming
/// HTTP/2 frames are never delayed by Nagle + delayed ACK.
struct NoDelayTcpListener(tokio::net::TcpListener);

impl axum::serve::Listener for NoDelayTcpListener {
    type Io = tokio::net::TcpStream;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        let (stream, addr) =
            <tokio::net::TcpListener as axum::serve::Listener>::accept(&mut self.0).await;
        // Best-effort latency optimization; failure only keeps kernel default pacing.
        let _ = stream.set_nodelay(true);
        (stream, addr)
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.0.local_addr()
    }
}

/// [`serve`] on an already-bound listener (tests bind port 0 and read the
/// local address back).
///
/// The listener is h2c-capable (`docs/dev/CONNECT-SERVER.md`, D2):
/// hyper-util's auto connection builder sniffs the HTTP/2 prior-knowledge
/// preface on plaintext connections, so HTTP/1.1 and cleartext HTTP/2 share
/// every service port with [`DEFAULT_HTTP2_INITIAL_STREAM_WINDOW_SIZE`] and
/// [`DEFAULT_HTTP2_INITIAL_CONNECTION_WINDOW_SIZE`].
pub async fn serve_with_listener(
    app: Router,
    listener: tokio::net::TcpListener,
) -> anyhow::Result<()> {
    serve_auto_listener(app, NoDelayTcpListener(listener), default_auto_builder()).await
}

/// [`serve_with_listener`] on any axum listener, such as one that completes a
/// TLS handshake before HTTP, with the same graceful shutdown and HTTP/2
/// receive window sizing.
pub async fn serve_with_axum_listener<L>(app: Router, listener: L) -> anyhow::Result<()>
where
    L: axum::serve::Listener,
    L::Addr: std::fmt::Debug,
{
    serve_auto_listener(app, listener, default_auto_builder()).await
}

/// HTTP/2 keepalive settings for the narrowly opt-in auto-protocol server.
///
/// The canonical [`serve`] / [`serve_with_listener`] path intentionally does
/// not use this configuration. It exists for long-lived bidi services that
/// need hop-local HTTP/2 PINGs while retaining HTTP/1.1 upgrades on the same
/// listener; the coordinator is the first and only caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Http2KeepaliveConfig {
    /// Interval between HTTP/2 keepalive PING frames.
    pub interval: Duration,
    /// Maximum wait for a keepalive acknowledgement before closing.
    pub timeout: Duration,
}

impl Http2KeepaliveConfig {
    /// Construct explicit HTTP/2 keepalive settings.
    pub const fn new(interval: Duration, timeout: Duration) -> Self {
        Self { interval, timeout }
    }

    fn auto_builder(
        self,
    ) -> hyper_util::server::conn::auto::Builder<hyper_util::rt::TokioExecutor> {
        let mut builder = default_auto_builder();
        builder
            .http2()
            .timer(hyper_util::rt::TokioTimer::new())
            .keep_alive_interval(self.interval)
            .keep_alive_timeout(self.timeout);
        builder
    }
}

/// Bind and serve with HTTP/1.1 + prior-knowledge HTTP/2 auto selection and
/// configured HTTP/2 keepalive. This is an opt-in sibling of [`serve`]; it
/// does not alter the shared default path used by other services.
pub async fn serve_with_h2_keepalive(
    app: Router,
    addr: SocketAddr,
    keepalive: Http2KeepaliveConfig,
) -> anyhow::Result<()> {
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .with_context(|| format!("bind {addr}"))?;
    tracing::info!(%addr, "server listening");
    serve_with_listener_h2_keepalive(app, listener, keepalive).await
}

/// [`serve_with_h2_keepalive`] on an already-bound listener.
pub async fn serve_with_listener_h2_keepalive(
    app: Router,
    listener: tokio::net::TcpListener,
    keepalive: Http2KeepaliveConfig,
) -> anyhow::Result<()> {
    serve_auto_listener(app, NoDelayTcpListener(listener), keepalive.auto_builder()).await
}

async fn serve_auto_listener<L>(
    app: Router,
    mut listener: L,
    builder: hyper_util::server::conn::auto::Builder<hyper_util::rt::TokioExecutor>,
) -> anyhow::Result<()>
where
    L: axum::serve::Listener,
    L::Addr: std::fmt::Debug,
{
    use hyper_util::rt::TokioIo;
    use hyper_util::server::graceful::GracefulShutdown;

    let graceful = GracefulShutdown::new();
    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            (stream, peer_addr) = listener.accept() => {
                let app = app.clone();
                let service = hyper::service::service_fn(move |request: hyper::Request<hyper::body::Incoming>| {
                    let app = app.clone();
                    async move {
                        use tower::ServiceExt;
                        app.oneshot(request.map(axum::body::Body::new)).await
                    }
                });
                let connection = builder
                    .serve_connection_with_upgrades(TokioIo::new(stream), service)
                    .into_owned();
                let watched = graceful.watcher().watch(connection);
                tokio::spawn(async move {
                    if let Err(err) = watched.await {
                        tracing::debug!(error = ?err, ?peer_addr, "server connection ended");
                    }
                });
            }
            _ = &mut shutdown => break,
        }
    }

    drop(listener);
    graceful.shutdown().await;
    Ok(())
}

/// Completes on SIGTERM or SIGINT: the signal every listener here drains on.
/// Each call listens on its own, so a binary can start other shutdown work
/// from the same signal.
pub async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    tracing::info!("shutdown signal received");
}

#[cfg(test)]
mod keepalive_tests {
    use super::*;

    #[tokio::test]
    async fn nodelay_tcp_listener_enables_tcp_nodelay_on_accepted_streams() {
        use axum::serve::Listener as _;

        let raw = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = raw.local_addr().unwrap();
        let mut listener = NoDelayTcpListener(raw);
        let client =
            tokio::spawn(async move { tokio::net::TcpStream::connect(addr).await.unwrap() });
        let (accepted, _) = listener.accept().await;
        assert!(
            accepted.nodelay().unwrap(),
            "accepted server TCP stream must set TCP_NODELAY"
        );
        let _ = client.await.unwrap();
    }

    #[test]
    fn opt_in_builder_keeps_auto_protocol_selection_with_configured_keepalive() {
        let config = Http2KeepaliveConfig::new(Duration::from_secs(15), Duration::from_secs(20));
        let builder = config.auto_builder();

        assert_eq!(config.interval, Duration::from_secs(15));
        assert_eq!(config.timeout, Duration::from_secs(20));
        assert!(builder.is_http1_available());
        assert!(builder.is_http2_available());
    }

    /// Regression test (#8068): `serve_with_listener` must advertise the
    /// configured 4 MiB HTTP/2 initial stream window and 16 MiB connection
    /// window on the wire (never hyper's 64 KiB default) so high-BDP
    /// client-streaming uploads (`FileService/UploadFile`) are not capped to
    /// ~0.46 MiB/s.
    #[tokio::test]
    async fn serve_with_listener_advertises_large_http2_receive_windows() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(serve_with_listener(Router::new(), listener));

        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        // Send HTTP/2 client preface + empty client SETTINGS frame (type=0x04).
        stream
            .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00")
            .await
            .unwrap();

        let mut initial_stream_window: Option<u32> = None;
        let mut max_frame_size: Option<u32> = None;
        let mut conn_window: u32 = 65_535;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while initial_stream_window.is_none()
            || max_frame_size.is_none()
            || conn_window < DEFAULT_HTTP2_INITIAL_CONNECTION_WINDOW_SIZE
        {
            let mut hdr = [0u8; 9];
            tokio::time::timeout_at(deadline, stream.read_exact(&mut hdr))
                .await
                .expect("timed out reading HTTP/2 frame header")
                .unwrap();
            let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
            let frame_type = hdr[3];
            let flags = hdr[4];
            let stream_id = u32::from_be_bytes([hdr[5] & 0x7f, hdr[6], hdr[7], hdr[8]]);
            let mut payload = vec![0u8; len];
            if len > 0 {
                tokio::time::timeout_at(deadline, stream.read_exact(&mut payload))
                    .await
                    .expect("timed out reading HTTP/2 frame payload")
                    .unwrap();
            }
            // SETTINGS frame (type=0x04, not ACK)
            if frame_type == 0x04 && (flags & 0x01) == 0 {
                for chunk in payload.as_chunks::<6>().0 {
                    let id = u16::from_be_bytes([chunk[0], chunk[1]]);
                    let val = u32::from_be_bytes([chunk[2], chunk[3], chunk[4], chunk[5]]);
                    if id == 0x04 {
                        // SETTINGS_INITIAL_WINDOW_SIZE
                        initial_stream_window = Some(val);
                    } else if id == 0x05 {
                        // SETTINGS_MAX_FRAME_SIZE
                        max_frame_size = Some(val);
                    }
                }
            }
            // Connection-level WINDOW_UPDATE (type=0x08, stream_id=0)
            if frame_type == 0x08 && stream_id == 0 && payload.len() == 4 {
                let inc =
                    u32::from_be_bytes([payload[0] & 0x7f, payload[1], payload[2], payload[3]]);
                conn_window = conn_window.saturating_add(inc);
            }
        }

        assert_eq!(
            initial_stream_window,
            Some(DEFAULT_HTTP2_INITIAL_STREAM_WINDOW_SIZE),
            "server must advertise 16 MiB SETTINGS_INITIAL_WINDOW_SIZE"
        );
        assert_eq!(
            max_frame_size,
            Some(DEFAULT_HTTP2_MAX_FRAME_SIZE),
            "server must advertise 256 KiB SETTINGS_MAX_FRAME_SIZE"
        );
        assert_eq!(
            conn_window, DEFAULT_HTTP2_INITIAL_CONNECTION_WINDOW_SIZE,
            "server must open a 32 MiB connection receive window"
        );
        drop(stream);
        server.abort();
    }
}
