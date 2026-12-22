//! Application WebSocket proxying for hosted preview URLs.
//!
//! Each upgraded connection passes the same host, target, authentication,
//! authorization, and reserved-port checks as an HTTP preview request, carries
//! only sanitized WebSocket upgrade headers, and stays bound to the originating
//! session and preview policy: logout, session expiry, credential revocation,
//! policy or port changes, sandbox stop, replica drain, or sustained idleness
//! tear the tunnel down fail-closed.

use std::pin::Pin;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use axum::http::{
    HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode, Uri, Version, header,
};
use axum::response::Response;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use http_body_util::{BodyExt as _, Empty};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::broadcast::error::RecvError;

use crate::api::ApiState;
use crate::api::live::LiveSignal;
use crate::api::terminal::authenticate_socket_request;
use codewire_daemon_bridge::drain::Restart;

use super::error_page::PreviewFailure;
use super::guard::PreviewSlotGuard;
use super::upstream::UpstreamError;
use super::{
    PREVIEW_SERVICE_HEADER, PREVIEW_SERVICE_NAME, PREVIEW_UPSTREAM_CONNECT_TIMEOUT,
    PreviewHostMatch, PreviewTarget, authorization, browser, headers, preview_failure,
    preview_response_builder, private_response, reserved_port_refusal, resolve_preview_target,
    stream_preview_response,
};

const WEBSOCKET_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const WEBSOCKET_UPGRADE_TIMEOUT: Duration = Duration::from_secs(10);
const REVALIDATE_TIMEOUT: Duration = Duration::from_secs(5);
/// Matches `codewire_server_core::revocation::BACKSTOP` so session expiry or
/// missed notifications cannot outlive the platform revocation window.
const DEFAULT_REVALIDATE_INTERVAL: Duration = Duration::from_secs(30);
/// Bounds abandoned silent WebSockets without interrupting active dev servers.
const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(30 * 60);

const SEC_WEBSOCKET_KEY: HeaderName = HeaderName::from_static("sec-websocket-key");
const SEC_WEBSOCKET_VERSION: HeaderName = HeaderName::from_static("sec-websocket-version");
const SEC_WEBSOCKET_ACCEPT: HeaderName = HeaderName::from_static("sec-websocket-accept");

pub(super) enum UpgradeRequest {
    None,
    WebSocket {
        key: HeaderValue,
        on_upgrade: hyper::upgrade::OnUpgrade,
    },
    Invalid(&'static str),
}

/// Credential snapshot retained only for revalidating an open preview WebSocket.
#[derive(Clone)]
pub(super) enum RevalidationAuth {
    Public,
    Grant { token_hash: String },
    Bearer { authorization: HeaderValue },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TeardownReason {
    ServerDrain,
    IdleTimeout,
    TargetChanged,
    PolicyChanged,
    SessionRevoked,
}

impl TeardownReason {
    fn as_str(self) -> &'static str {
        match self {
            Self::ServerDrain => "server_drain",
            Self::IdleTimeout => "idle_timeout",
            Self::TargetChanged => "target_changed",
            Self::PolicyChanged => "policy_changed",
            Self::SessionRevoked => "session_revoked",
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct MonitorConfig {
    pub(super) revalidate_interval: Duration,
    pub(super) idle_timeout: Duration,
}

impl Default for MonitorConfig {
    fn default() -> Self {
        Self {
            revalidate_interval: DEFAULT_REVALIDATE_INTERVAL,
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
        }
    }
}

/// True when the request advertises a WebSocket protocol upgrade.
pub(super) fn is_websocket_upgrade_header(headers: &HeaderMap) -> bool {
    header_has_token(headers, &header::UPGRADE, "websocket")
}

/// Inspects a preview request before its body is consumed so an HTTP/1.1
/// upgrade handle is preserved when valid.
pub(super) fn inspect_upgrade(request: &mut Request<Body>) -> UpgradeRequest {
    if !is_websocket_upgrade_header(request.headers()) {
        return UpgradeRequest::None;
    }
    if request.method() != Method::GET {
        return UpgradeRequest::Invalid("websocket upgrade requires GET");
    }
    if !header_has_token(request.headers(), &header::CONNECTION, "upgrade") {
        return UpgradeRequest::Invalid("websocket upgrade requires Connection: Upgrade");
    }
    if single_header_str(request.headers(), &SEC_WEBSOCKET_VERSION) != Some("13") {
        return UpgradeRequest::Invalid("unsupported Sec-WebSocket-Version");
    }
    if connection_names_header(request.headers(), &SEC_WEBSOCKET_KEY)
        || connection_names_header(request.headers(), &SEC_WEBSOCKET_VERSION)
    {
        return UpgradeRequest::Invalid("invalid Connection header for websocket upgrade");
    }
    let Some(key) = single_valid_websocket_key(request.headers()) else {
        return UpgradeRequest::Invalid("invalid Sec-WebSocket-Key");
    };
    let on_upgrade = hyper::upgrade::on(request);
    UpgradeRequest::WebSocket { key, on_upgrade }
}

/// Builds the revalidation credential for an already-authorized preview request.
pub(super) fn revalidation_auth(
    headers: &HeaderMap,
    target: &PreviewTarget,
    platform_bearer: bool,
) -> Option<RevalidationAuth> {
    if target.access == "public" && target.isolation_tier != "confidential" {
        return Some(RevalidationAuth::Public);
    }
    if platform_bearer {
        let authorization = headers.get(header::AUTHORIZATION)?.clone();
        return Some(RevalidationAuth::Bearer { authorization });
    }
    let token = browser::unique_cookie(headers, browser::GRANT_COOKIE)
        .ok()
        .flatten()?;
    Some(RevalidationAuth::Grant {
        token_hash: browser::token_hash(token),
    })
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn proxy_websocket(
    state: &ApiState,
    uri: &Uri,
    headers: &HeaderMap,
    platform_bearer: bool,
    original_host: &str,
    host_match: PreviewHostMatch,
    target: PreviewTarget,
    key: HeaderValue,
    on_upgrade: hyper::upgrade::OnUpgrade,
    preview_slot: PreviewSlotGuard,
    revalidation_auth: RevalidationAuth,
) -> Response {
    proxy_websocket_with_config(
        state,
        uri,
        headers,
        platform_bearer,
        original_host,
        host_match,
        target,
        key,
        on_upgrade,
        preview_slot,
        revalidation_auth,
        MonitorConfig::default(),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn proxy_websocket_with_config(
    state: &ApiState,
    uri: &Uri,
    headers: &HeaderMap,
    platform_bearer: bool,
    original_host: &str,
    host_match: PreviewHostMatch,
    target: PreviewTarget,
    key: HeaderValue,
    on_upgrade: hyper::upgrade::OnUpgrade,
    preview_slot: PreviewSlotGuard,
    revalidation_auth: RevalidationAuth,
    monitor_config: MonitorConfig,
) -> Response {
    if let Some(refusal) = reserved_port_refusal(target.port) {
        return refusal;
    }
    let Ok(port) = u16::try_from(target.port) else {
        return preview_failure(state, false, PreviewFailure::BackendUnreachable);
    };
    let path_and_query = uri.path_and_query().map(|v| v.as_str()).unwrap_or("/");
    crate::worker::idle_stop::note_activity(&state.pool, &target.env_id);
    let upstream_headers = headers::workload_websocket_request_headers(headers, platform_bearer);

    let response = if !target.namespace.is_empty()
        && state
            .preview_upstream
            .forwards(&target.namespace, &target.env_id)
            .await
    {
        let stream = match tokio::time::timeout(
            PREVIEW_UPSTREAM_CONNECT_TIMEOUT,
            state
                .preview_upstream
                .open_stream(&target.namespace, &target.env_id, port),
        )
        .await
        {
            Ok(Ok(stream)) => stream,
            Ok(Err(UpstreamError::NothingListens(_))) => {
                return preview_failure(state, false, PreviewFailure::NothingListens { port });
            }
            Ok(Err(error)) => {
                tracing::warn!(env = %target.env_id, error = %error, "preview websocket upstream error");
                return preview_failure(state, false, PreviewFailure::BackendUnreachable);
            }
            Err(_) => {
                tracing::warn!(env = %target.env_id, "preview websocket upstream connect timed out");
                return preview_failure(state, false, PreviewFailure::BackendUnreachable);
            }
        };
        handshake_and_splice(
            state,
            stream,
            path_and_query,
            &upstream_headers,
            original_host,
            host_match,
            target.clone(),
            key,
            on_upgrade,
            preview_slot,
            revalidation_auth,
            monitor_config,
        )
        .await
    } else {
        let addr = format!("{}:{port}", target.pod_ip);
        let stream = match tokio::time::timeout(
            PREVIEW_UPSTREAM_CONNECT_TIMEOUT,
            tokio::net::TcpStream::connect(&addr),
        )
        .await
        {
            Ok(Ok(stream)) => stream,
            Ok(Err(error)) => {
                tracing::warn!(env = %target.env_id, error = %error, "preview websocket pod connect error");
                return preview_failure(state, false, PreviewFailure::BackendUnreachable);
            }
            Err(_) => {
                tracing::warn!(env = %target.env_id, "preview websocket pod connect timed out");
                return preview_failure(state, false, PreviewFailure::BackendUnreachable);
            }
        };
        handshake_and_splice(
            state,
            stream,
            path_and_query,
            &upstream_headers,
            original_host,
            host_match,
            target.clone(),
            key,
            on_upgrade,
            preview_slot,
            revalidation_auth,
            monitor_config,
        )
        .await
    };

    if target.access != "public" || target.isolation_tier == "confidential" {
        private_response(response)
    } else {
        response
    }
}

#[allow(clippy::too_many_arguments)]
async fn handshake_and_splice<S>(
    state: &ApiState,
    stream: S,
    path_and_query: &str,
    upstream_headers: &HeaderMap,
    original_host: &str,
    host_match: PreviewHostMatch,
    target: PreviewTarget,
    key: HeaderValue,
    client_on_upgrade: hyper::upgrade::OnUpgrade,
    preview_slot: PreviewSlotGuard,
    revalidation_auth: RevalidationAuth,
    monitor_config: MonitorConfig,
) -> Response
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let Ok(Ok((mut sender, connection))) = tokio::time::timeout(
        WEBSOCKET_HANDSHAKE_TIMEOUT,
        hyper::client::conn::http1::handshake(TokioIo::new(stream)),
    )
    .await
    else {
        return preview_failure(state, false, PreviewFailure::BackendUnreachable);
    };
    tokio::spawn(async move {
        if let Err(error) = connection.with_upgrades().await {
            tracing::debug!(error = %error, "preview websocket upstream connection ended");
        }
    });

    let mut request = Request::builder()
        .method(Method::GET)
        .version(Version::HTTP_11)
        .uri(path_and_query);
    for (name, value) in upstream_headers {
        request = request.header(name, value);
    }
    let Ok(request) = request
        .header(header::HOST, original_host)
        .header("x-forwarded-host", original_host)
        .header("x-forwarded-proto", "https")
        .body(Empty::<Bytes>::new())
    else {
        return preview_failure(state, false, PreviewFailure::BackendUnreachable);
    };

    let mut upstream_response = match tokio::time::timeout(
        WEBSOCKET_HANDSHAKE_TIMEOUT,
        sender.send_request(request),
    )
    .await
    {
        Ok(Ok(response)) => response,
        Ok(Err(error)) => {
            tracing::warn!(env = %target.env_id, error = %error, "preview websocket handshake failed");
            return preview_failure(state, false, PreviewFailure::BackendUnreachable);
        }
        Err(_) => {
            tracing::warn!(env = %target.env_id, "preview websocket handshake timed out");
            return preview_failure(state, false, PreviewFailure::BackendUnreachable);
        }
    };

    if upstream_response.status() != StatusCode::SWITCHING_PROTOCOLS {
        let (parts, body) = upstream_response.into_parts();
        return preview_response_builder(parts.status, &parts.headers, original_host)
            .body(stream_preview_response(
                body.into_data_stream(),
                target.env_id.clone(),
            ))
            .unwrap_or_else(|_| preview_failure(state, false, PreviewFailure::BackendUnreachable));
    }

    if !valid_upstream_accept(upstream_response.headers(), &key) {
        tracing::warn!(env = %target.env_id, "preview websocket upstream returned invalid 101 response");
        return preview_failure(state, false, PreviewFailure::BackendUnreachable);
    }

    let response_headers =
        headers::browser_websocket_response_headers(upstream_response.headers(), original_host);
    let upstream_on_upgrade = hyper::upgrade::on(&mut upstream_response);

    let mut builder = Response::builder().status(StatusCode::SWITCHING_PROTOCOLS);
    for (name, value) in &response_headers {
        builder = builder.header(name, value);
    }
    let Ok(client_response) = builder
        .header(PREVIEW_SERVICE_HEADER, PREVIEW_SERVICE_NAME)
        .body(Body::empty())
    else {
        return preview_failure(state, false, PreviewFailure::BackendUnreachable);
    };

    let task_state = state.clone();
    let task_host = original_host.to_owned();
    tokio::spawn(async move {
        let _slot = preview_slot;
        run_upgraded_tunnel(
            task_state,
            host_match,
            target,
            task_host,
            revalidation_auth,
            client_on_upgrade,
            upstream_on_upgrade,
            monitor_config,
        )
        .await;
    });

    client_response
}

#[allow(clippy::too_many_arguments)]
async fn run_upgraded_tunnel(
    state: ApiState,
    host_match: PreviewHostMatch,
    target: PreviewTarget,
    original_host: String,
    revalidation_auth: RevalidationAuth,
    client_on_upgrade: hyper::upgrade::OnUpgrade,
    upstream_on_upgrade: hyper::upgrade::OnUpgrade,
    monitor_config: MonitorConfig,
) {
    let (client_io, upstream_io) = match tokio::try_join!(
        async {
            tokio::time::timeout(WEBSOCKET_UPGRADE_TIMEOUT, client_on_upgrade)
                .await
                .map_err(|_| "client upgrade timed out")?
                .map_err(|_| "client upgrade failed")
        },
        async {
            tokio::time::timeout(WEBSOCKET_UPGRADE_TIMEOUT, upstream_on_upgrade)
                .await
                .map_err(|_| "upstream upgrade timed out")?
                .map_err(|_| "upstream upgrade failed")
        }
    ) {
        Ok((client, upstream)) => (TokioIo::new(client), TokioIo::new(upstream)),
        Err(reason) => {
            tracing::debug!(env = %target.env_id, reason, "preview websocket upgrade did not complete");
            return;
        }
    };

    let started = Instant::now();
    let last_activity_ms = Arc::new(AtomicU64::new(0));
    let mut client_io = ActivityIo::new(client_io, started, Arc::clone(&last_activity_ms));
    let mut upstream_io = upstream_io;

    tokio::select! {
        result = tokio::io::copy_bidirectional(&mut client_io, &mut upstream_io) => {
            if let Err(error) = result {
                tracing::debug!(env = %target.env_id, error = %error, "preview websocket closed");
            }
        }
        reason = monitor_session(
            &state,
            &host_match,
            &target,
            &original_host,
            &revalidation_auth,
            started,
            last_activity_ms,
            monitor_config,
        ) => {
            tracing::info!(
                env = %target.env_id,
                port = target.port,
                reason = reason.as_str(),
                "preview websocket torn down"
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn monitor_session(
    state: &ApiState,
    host_match: &PreviewHostMatch,
    target: &PreviewTarget,
    original_host: &str,
    auth: &RevalidationAuth,
    started: Instant,
    last_activity_ms: Arc<AtomicU64>,
    config: MonitorConfig,
) -> TeardownReason {
    let mut drain = Box::pin(state.drain.signal(Restart::Deadline));
    let mut live_rx = state.live.subscribe_signals();
    let mut revocation_rx = state.revocation.subscribe_updates();
    let mut tick = tokio::time::interval(config.revalidate_interval);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Skip the immediate first tick; the handshake just authorized this session.
    tick.tick().await;
    let mut last_noted_ms = 0u64;

    loop {
        tokio::select! {
            _ = &mut drain => return TeardownReason::ServerDrain,
            signal = live_rx.recv() => {
                if !signal_affects_target(&signal, &host_match.org_id, &target.env_id) {
                    continue;
                }
                if let Err(reason) = revalidate_session(state, host_match, target, original_host, auth).await {
                    return reason;
                }
            }
            changed = revocation_rx.changed() => {
                if changed.is_err() {
                    // Sender dropped only during shutdown; fail closed.
                    return TeardownReason::ServerDrain;
                }
                if let Err(reason) = revalidate_session(state, host_match, target, original_host, auth).await {
                    return reason;
                }
            }
            _ = tick.tick() => {
                let now_ms = elapsed_millis(started);
                let active_ms = last_activity_ms.load(Ordering::Relaxed);
                if Duration::from_millis(now_ms.saturating_sub(active_ms)) >= config.idle_timeout {
                    return TeardownReason::IdleTimeout;
                }
                if active_ms > last_noted_ms {
                    last_noted_ms = active_ms;
                    crate::worker::idle_stop::note_activity(&state.pool, &target.env_id);
                }
                if let Err(reason) = revalidate_session(state, host_match, target, original_host, auth).await {
                    return reason;
                }
            }
        }
    }
}

fn signal_affects_target(
    signal: &Result<LiveSignal, RecvError>,
    org_id: &str,
    env_id: &str,
) -> bool {
    match signal {
        Ok(LiveSignal::Sandbox { org, environment })
        | Ok(LiveSignal::PreviewTarget {
            org: Some(org),
            environment: Some(environment),
        }) => org.as_ref() == org_id && environment.as_ref() == env_id,
        Ok(LiveSignal::PreviewTarget {
            org: Some(org),
            environment: None,
        }) => org.as_ref() == org_id,
        Ok(LiveSignal::PreviewTarget { org: None, .. })
        | Ok(LiveSignal::Resync)
        | Err(RecvError::Lagged(_)) => true,
        Ok(_) | Err(RecvError::Closed) => false,
    }
}

/// Re-checks target existence, Sandbox state, port identity, and caller
/// authorization against the database. Any failure tears the WebSocket down.
pub(super) async fn revalidate_session(
    state: &ApiState,
    host_match: &PreviewHostMatch,
    initial: &PreviewTarget,
    original_host: &str,
    auth: &RevalidationAuth,
) -> Result<(), TeardownReason> {
    let fresh = tokio::time::timeout(
        REVALIDATE_TIMEOUT,
        resolve_preview_target(&state.pool, host_match),
    )
    .await
    .map_err(|_| TeardownReason::TargetChanged)?
    .map_err(|_| TeardownReason::TargetChanged)?;

    if fresh.port_id != initial.port_id
        || fresh.env_id != initial.env_id
        || fresh.port != initial.port
        || fresh.state != "running"
    {
        return Err(TeardownReason::TargetChanged);
    }

    if reserved_port_refusal(fresh.port).is_some() {
        return Err(TeardownReason::PolicyChanged);
    }

    if fresh.isolation_tier == "confidential" && !state.confidential_storage_flags.enabled {
        return Err(TeardownReason::PolicyChanged);
    }

    if fresh.access == "public" && fresh.isolation_tier != "confidential" {
        if !fresh.org_admits_streams {
            return Err(TeardownReason::PolicyChanged);
        }
        return Ok(());
    }

    let context = authorization::PreviewContext::from(state);
    let user = match auth {
        RevalidationAuth::Public => return Err(TeardownReason::PolicyChanged),
        RevalidationAuth::Grant { token_hash } => authorization::grant_user_by_hash(
            &context,
            token_hash,
            original_host,
            host_match,
            &fresh,
        )
        .await
        .map_err(|_| TeardownReason::SessionRevoked)?
        .ok_or(TeardownReason::SessionRevoked)?,
        RevalidationAuth::Bearer { authorization } => {
            let mut bearer_headers = HeaderMap::new();
            bearer_headers.insert(header::AUTHORIZATION, authorization.clone());
            authenticate_socket_request(state, &bearer_headers, "")
                .await
                .map_err(|_| TeardownReason::SessionRevoked)?
        }
    };

    let empty_headers = HeaderMap::new();
    authorization::authorize_proxy_user(
        &context,
        &Method::GET,
        &empty_headers,
        &user,
        host_match,
        &fresh,
    )
    .await
    .map_err(|_| TeardownReason::PolicyChanged)?;

    Ok(())
}

fn header_has_token(headers: &HeaderMap, name: &HeaderName, token: &str) -> bool {
    headers.get_all(name).iter().any(|value| {
        value.to_str().is_ok_and(|value| {
            value
                .split(',')
                .any(|part| part.trim().eq_ignore_ascii_case(token))
        })
    })
}

fn connection_names_header(headers: &HeaderMap, target: &HeaderName) -> bool {
    header_has_token(headers, &header::CONNECTION, target.as_str())
}

fn single_header_str<'a>(headers: &'a HeaderMap, name: &HeaderName) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let first = values.next()?.to_str().ok()?.trim();
    if values.next().is_some() {
        return None;
    }
    Some(first)
}

fn single_valid_websocket_key(headers: &HeaderMap) -> Option<HeaderValue> {
    let mut values = headers.get_all(&SEC_WEBSOCKET_KEY).iter();
    let first = values.next()?;
    if values.next().is_some() {
        return None;
    }
    let key = first.to_str().ok()?.trim();
    let decoded = STANDARD.decode(key.as_bytes()).ok()?;
    if decoded.len() != 16 {
        return None;
    }
    HeaderValue::from_str(key).ok()
}

fn valid_upstream_accept(headers: &HeaderMap, client_key: &HeaderValue) -> bool {
    if !header_has_token(headers, &header::UPGRADE, "websocket")
        || !header_has_token(headers, &header::CONNECTION, "upgrade")
    {
        return false;
    }
    let Some(actual) = single_header_str(headers, &SEC_WEBSOCKET_ACCEPT) else {
        return false;
    };
    let expected =
        tokio_tungstenite::tungstenite::handshake::derive_accept_key(client_key.as_bytes());
    actual == expected
}

fn elapsed_millis(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

struct ActivityIo<T> {
    inner: T,
    started: Instant,
    last_activity_ms: Arc<AtomicU64>,
}

impl<T> ActivityIo<T> {
    fn new(inner: T, started: Instant, last_activity_ms: Arc<AtomicU64>) -> Self {
        Self {
            inner,
            started,
            last_activity_ms,
        }
    }

    fn record(&self) {
        self.last_activity_ms
            .store(elapsed_millis(self.started), Ordering::Relaxed);
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for ActivityIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let poll = Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(poll, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            self.record();
        }
        poll
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for ActivityIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let poll = Pin::new(&mut self.inner).poll_write(cx, buf);
        if matches!(poll, Poll::Ready(Ok(n)) if n > 0) {
            self.record();
        }
        poll
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests;
