//! Authenticated CDP WebSocket gateway into a running Sandbox's managed
//! Chromium (`docs/dev/SANDBOX-BROWSER.md`, #7566).
//!
//! `GET /api/v1/organizations/{org_id}/environments/{env_id}/cdp`
//!
//! Security boundary:
//! - Refuses any `Origin` or `Cookie` header (`403`) so browsers cannot open
//!   cross-site or ambient-cookie CDP sockets.
//! - Accepts a short-lived `cwb_` connect ticket in either
//!   `Authorization: Bearer <token>` or `?token=<token>` (never both, no
//!   extra query parameters).
//! - Validates the ticket's HMAC, expiry, Pod incarnation, operation
//!   generation, live parent credential, operator access, and revocation
//!   fence before upgrading.
//! - Connects to the guest exclusively through the bound Pod's daemon
//!   `ForwardTcp` to `127.0.0.1:9222`, validating the `/json/version`
//!   debugger path strictly against `extract_cdp_browser_ws_path`.
//! - Never echoes guest bytes, error messages, or tokens to callers or logs.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{LazyLock, Mutex, PoisonError};
use std::time::Duration;

use axum::body::Body;
use axum::extract::ws::{CloseFrame, Message as AxumMessage, WebSocketUpgrade};
use axum::extract::{FromRequestParts, Path, State};
use axum::http::{HeaderMap, Request, StatusCode, header};
use axum::response::{IntoResponse, Response};
use codewire_daemon::client::SessionClientError;
use codewire_daemon_bridge::drain::Restart;
use codewire_daemon_proto::{BROWSER_DEBUG_PORT, extract_cdp_browser_ws_path};
use codewire_server_core::auth::{AuthUser, CredentialContext};
use codewire_server_core::browser_cdp_token::{BrowserCdpTokenClaims, verify_browser_cdp_token};
use codewire_server_core::revocation::{Refused, Revocation};
use futures_util::{Sink, SinkExt, Stream, StreamExt};
use serde::Deserialize;
use sqlx::PgPool;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::Message as GuestMessage;
use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tonic::Code;

use crate::api::ApiState;
use crate::api::environment_daemon::streaming_daemon_client;
use crate::api::prepare::plain_error;
use crate::api::proxy::{SandboxTarget, resolve_running_sandbox_target};
use crate::api::socket_fence::{
    SocketAdmission, SocketRevoked, resolve_browser_ticket_credential, revoked_close, site,
};
use crate::api::socket_keepalive::{ping, pings};
use crate::api::terminal::require_sandbox_claim_ready;
use crate::runtime::Placement;

const ADMISSION_TIMEOUT: Duration = Duration::from_secs(15);
const GUEST_DISCOVERY_TIMEOUT: Duration = Duration::from_secs(5);
const GUEST_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const STALL: Duration = Duration::from_secs(15);
const MAX_QUERY_BYTES: usize = 2048;
const MAX_JSON_VERSION_BYTES: usize = 16 * 1024;
/// Largest CDP WebSocket message (32 MiB) so full-page screenshots and PDF
/// captures fit while still bounding per-client memory.
const CDP_MAX_MESSAGE_BYTES: usize = 32 * 1024 * 1024;
const CDP_MAX_WRITE_BUFFER_BYTES: usize = 40 * 1024 * 1024;
/// Maximum concurrent CDP WebSocket clients per environment on this replica.
const CDP_CLIENTS_PER_ENVIRONMENT: usize = 4;
/// Maximum cached `(env_id, pod_uid) -> ws_path` entries per orchestration replica.
const CDP_WS_PATH_CACHE_MAX_ENTRIES: usize = 4096;
const GUEST_CLOSE_TIMEOUT: Duration = Duration::from_secs(1);

struct AdmittedCdp {
    target: SandboxTarget,
    pod_uid: String,
    revoked: SocketRevoked,
    user: AuthUser,
    credential: CredentialContext,
}

/// `GET /api/v1/organizations/{org_id}/environments/{env_id}/cdp`
pub(crate) async fn browser_cdp_websocket(
    State(state): State<ApiState>,
    Path((org_id, env_id)): Path<(String, String)>,
    request: Request<Body>,
) -> Response {
    let token = match extract_cdp_token(request.headers(), request.uri().query()) {
        Ok(token) => token,
        Err((status, message)) => return plain_error(status, message),
    };
    let audit_headers = sanitize_headers_for_audit(request.headers());
    let (mut parts, _) = request.into_parts();
    let ws = match WebSocketUpgrade::from_request_parts(&mut parts, &state).await {
        Ok(ws) => ws,
        Err(error) => return error.into_response(),
    };
    let admitted = match timeout(
        ADMISSION_TIMEOUT,
        admit_cdp_connection(&state, &org_id, &env_id, &token),
    )
    .await
    {
        Ok(Ok(admitted)) => admitted,
        Ok(Err((status, message))) => return plain_error(status, message),
        Err(_) => return plain_error(StatusCode::SERVICE_UNAVAILABLE, "browser is unavailable"),
    };

    let drain = state.drain.clone();
    ws.max_frame_size(CDP_MAX_MESSAGE_BYTES)
        .max_message_size(CDP_MAX_MESSAGE_BYTES)
        .write_buffer_size(0)
        .max_write_buffer_size(CDP_MAX_WRITE_BUFFER_BYTES)
        .on_upgrade(move |socket| async move {
            run_cdp_session(state, drain, admitted, audit_headers, socket).await;
        })
}

async fn run_cdp_session(
    state: ApiState,
    drain: crate::drain::Drain,
    admitted: AdmittedCdp,
    audit_headers: HeaderMap,
    socket: axum::extract::ws::WebSocket,
) {
    let restart = drain.signal(Restart::Deadline);
    let (mut client_tx, mut client_rx) = socket.split();
    let env_id = admitted.target.environment_id.clone();

    let end = match CdpClientGuard::admit(&env_id) {
        None => End::TooManyClients,
        Some(_guard) => {
            let connect_and_relay = async {
                let guest = match open_guest_cdp_socket(&state, &admitted.target, &admitted.pod_uid)
                    .await
                {
                    Ok(guest) => guest,
                    Err(end) => return end,
                };
                let _audit = crate::connect::audit::open_access(
                    &state,
                    Some(&admitted.credential),
                    &admitted.user,
                    &audit_headers,
                    &env_id,
                    crate::audit::Surface::Browser,
                )
                .await;
                let (mut guest_tx, mut guest_rx) = guest.split();
                let pool = state.pool.clone();
                let activity_env_id = env_id.clone();
                let end = relay_cdp(
                    &mut client_tx,
                    &mut client_rx,
                    &mut guest_tx,
                    &mut guest_rx,
                    STALL,
                    move || {
                        crate::worker::idle_stop::note_activity(&pool, &activity_env_id);
                    },
                )
                .await;
                if matches!(end, End::ClientLeft | End::MessageTooLarge | End::Stalled) {
                    let _ = timeout(GUEST_CLOSE_TIMEOUT, guest_tx.close()).await;
                }
                end
            };
            tokio::select! {
                end = connect_and_relay => end,
                () = restart => End::Restarting,
                revocation = admitted.revoked.into_future() => End::Revoked(revocation),
            }
        }
    };

    if matches!(
        end,
        End::BrowserEnded | End::NotRunning | End::DiscoveryFailed
    ) {
        CdpWsPathCache::invalidate(&env_id, &admitted.pod_uid);
    }

    if !matches!(end, End::ClientLeft | End::Restarting | End::Revoked(_)) {
        tracing::info!(
            environment_id = %env_id,
            reason = end.as_str(),
            "browser CDP stream ended"
        );
    }
    close_client_websocket(&mut client_tx, end, STALL).await;
}

/// Completes the RFC 6455 close handshake on the client WebSocket.
///
/// When `end` is `End::ClientLeft`, `tungstenite` has already transitioned to
/// `ClosedByPeer` and queued the close reply frame; calling `send(Close)` would
/// fail with `SendAfterClosing` without flushing that reply, leaving clients to
/// time out with `1006`. Calling `close()` flushes any queued close reply (or
/// sends a close frame if the stream was still active).
async fn close_client_websocket<S>(client_tx: &mut S, end: End, stall: Duration)
where
    S: Sink<AxumMessage> + Unpin,
{
    if !matches!(end, End::ClientLeft) {
        let _ = timeout(stall, client_tx.send(close_for(end))).await;
    }
    // The client may already be disconnected; ignore close errors on teardown.
    let _ = timeout(stall, client_tx.close()).await;
}

/// Validates request hygiene (`Origin`/`Cookie` refusal) and extracts the
/// `cwb_` connect ticket from either `Authorization: Bearer` or `?token=`.
pub(crate) fn extract_cdp_token(
    headers: &HeaderMap,
    query: Option<&str>,
) -> Result<String, (StatusCode, &'static str)> {
    if headers.contains_key(header::ORIGIN) {
        return Err((
            StatusCode::FORBIDDEN,
            "browser CDP endpoint does not accept browser origins",
        ));
    }
    if headers.contains_key(header::COOKIE) {
        return Err((
            StatusCode::FORBIDDEN,
            "browser CDP endpoint does not accept cookie authentication",
        ));
    }

    let query = query.unwrap_or_default();
    if query.len() > MAX_QUERY_BYTES {
        return Err((StatusCode::BAD_REQUEST, "browser CDP request is invalid"));
    }
    let mut query_token: Option<String> = None;
    for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
        if key.as_ref() != "token" || query_token.is_some() || value.is_empty() {
            return Err((StatusCode::BAD_REQUEST, "browser CDP request is invalid"));
        }
        query_token = Some(value.into_owned());
    }

    let mut auth_headers = headers.get_all(header::AUTHORIZATION).iter();
    let bearer_token = match auth_headers.next() {
        None => None,
        Some(value) => {
            if auth_headers.next().is_some() {
                return Err((StatusCode::BAD_REQUEST, "browser CDP request is invalid"));
            }
            let raw = value
                .to_str()
                .map_err(|_| (StatusCode::BAD_REQUEST, "browser CDP request is invalid"))?;
            let token = raw
                .strip_prefix("Bearer ")
                .or_else(|| raw.strip_prefix("bearer "))
                .filter(|token| !token.is_empty())
                .ok_or((StatusCode::BAD_REQUEST, "browser CDP request is invalid"))?;
            Some(token.to_owned())
        }
    };

    match (bearer_token, query_token) {
        (Some(_), Some(_)) => Err((
            StatusCode::BAD_REQUEST,
            "provide browser connect token in either Authorization or query, not both",
        )),
        (Some(token), None) | (None, Some(token)) => Ok(token),
        (None, None) => Err((StatusCode::UNAUTHORIZED, "browser connect token required")),
    }
}

fn sanitize_headers_for_audit(headers: &HeaderMap) -> HeaderMap {
    let mut cleaned = headers.clone();
    cleaned.remove(header::AUTHORIZATION);
    cleaned.remove(header::COOKIE);
    cleaned
}

async fn admit_cdp_connection(
    state: &ApiState,
    org_id: &str,
    env_id: &str,
    token: &str,
) -> Result<AdmittedCdp, (StatusCode, &'static str)> {
    let claims = verify_browser_cdp_token(&state.session_secret, token)
        .map_err(|_| (StatusCode::UNAUTHORIZED, "invalid or expired browser token"))?;
    if claims.org != org_id || claims.env != env_id {
        return Err((StatusCode::UNAUTHORIZED, "browser token scope mismatch"));
    }

    let runtime = state
        .runtime
        .as_deref()
        .ok_or((StatusCode::SERVICE_UNAVAILABLE, "browser is unavailable"))?;

    let ((user, credential), bound_namespace) = tokio::try_join!(
        async {
            resolve_browser_ticket_credential(&state.pool, &claims)
                .await
                .map_err(|refused| match refused {
                    Refused::Unavailable => {
                        (StatusCode::SERVICE_UNAVAILABLE, "browser is unavailable")
                    }
                    _ => (StatusCode::UNAUTHORIZED, "browser authorization revoked"),
                })
        },
        verify_live_environment_incarnation(&state.pool, &claims),
    )?;

    let admission = SocketAdmission::browser_ticket(user.clone(), credential.clone(), &claims);
    let (target, (user, revoked), ()) = tokio::try_join!(
        resolve_running_sandbox_target(state, &user, org_id, env_id),
        async {
            admission
                .fence(
                    &state.auth,
                    &state.pool,
                    &state.revocation,
                    org_id,
                    site("browser", env_id),
                )
                .await
                .map_err(|status| (status, "browser authorization revoked"))
        },
        async {
            require_sandbox_claim_ready(runtime, &Placement::new(&bound_namespace), env_id)
                .await
                .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "browser is unavailable"))
        },
    )?;

    if target.namespace != bound_namespace {
        require_sandbox_claim_ready(
            runtime,
            &Placement::new(&target.namespace),
            &target.environment_id,
        )
        .await
        .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "browser is unavailable"))?;
    }

    Ok(AdmittedCdp {
        target,
        pod_uid: claims.pod,
        revoked,
        user,
        credential,
    })
}

async fn verify_live_environment_incarnation(
    pool: &PgPool,
    claims: &BrowserCdpTokenClaims,
) -> Result<String, (StatusCode, &'static str)> {
    let namespace: Option<String> = sqlx::query_scalar(
        r#"
        SELECT b.namespace
          FROM environments e
          JOIN sandbox_workspace_bindings b
            ON b.environment_id = e.id
           AND b.pod_uid = $3
           AND b.released_at IS NULL
          JOIN organizations o ON o.id = e.org_id
         WHERE e.id = $1
           AND e.org_id = $2
           AND e.state = 'running'
           AND e.desired_state = 'started'
           AND e.environment_operation_generation = $4
           AND o.deletion_state = 'active'
           AND o.suspended_at IS NULL
        "#,
    )
    .bind(&claims.env)
    .bind(&claims.org)
    .bind(&claims.pod)
    .bind(claims.generation)
    .fetch_optional(pool)
    .await
    .map_err(|_| (StatusCode::SERVICE_UNAVAILABLE, "browser is unavailable"))?;

    namespace.ok_or((
        StatusCode::UNAUTHORIZED,
        "browser token is no longer current for this environment",
    ))
}

/// Best-effort background probe to populate [`CdpWsPathCache`] right after
/// minting a `cwb_` connect URL, so the client's first `connectOverCDP` skips
/// the extra `/json/version` TCP forward round-trip (#7566).
pub(crate) fn spawn_ws_path_warm_seed(
    state: ApiState,
    namespace: String,
    env_id: String,
    pod_uid: String,
) {
    if CdpWsPathCache::get(&env_id, &pod_uid).is_some() {
        return;
    }
    tokio::spawn(async move {
        let Ok(client) = streaming_daemon_client(
            &state.pool,
            state.runtime.as_deref(),
            &state.session_secret,
            &state.environment_daemon_endpoints,
            &namespace,
            &env_id,
        )
        .await
        else {
            return;
        };
        let Ok(Ok(probe_stream)) = timeout(
            GUEST_DISCOVERY_TIMEOUT,
            client.forward_tcp(cdp_loopback_address()),
        )
        .await
        else {
            return;
        };
        if let Ok(Ok(ws_path)) =
            timeout(GUEST_DISCOVERY_TIMEOUT, discover_cdp_ws_path(probe_stream)).await
        {
            CdpWsPathCache::insert(&env_id, &pod_uid, ws_path);
        }
    });
}

async fn open_guest_cdp_socket(
    state: &ApiState,
    target: &SandboxTarget,
    pod_uid: &str,
) -> Result<tokio_tungstenite::WebSocketStream<codewire_daemon::client::ForwardStream>, End> {
    let client = streaming_daemon_client(
        &state.pool,
        state.runtime.as_deref(),
        &state.session_secret,
        &state.environment_daemon_endpoints,
        &target.namespace,
        &target.environment_id,
    )
    .await
    .map_err(|_| End::DaemonUnreachable)?;

    let addr = cdp_loopback_address();
    if let Some(cached_path) = CdpWsPathCache::get(&target.environment_id, pod_uid) {
        let ws_stream = timeout(GUEST_HANDSHAKE_TIMEOUT, client.forward_tcp(addr))
            .await
            .map_err(|_| End::NotRunning)?
            .map_err(|error| map_forward_error(&error))?;
        match upgrade_guest_cdp_websocket(ws_stream, &cached_path).await {
            Ok(ws) => return Ok(ws),
            Err(End::DiscoveryFailed) => {
                // Chromium may have restarted inside the same Pod with a new
                // devtools UUID; evict and fall through to fresh discovery.
                CdpWsPathCache::invalidate(&target.environment_id, pod_uid);
            }
            Err(end) => return Err(end),
        }
    }

    let probe_stream = timeout(GUEST_DISCOVERY_TIMEOUT, client.forward_tcp(addr))
        .await
        .map_err(|_| End::NotRunning)?
        .map_err(|error| map_forward_error(&error))?;
    let ws_path = timeout(GUEST_DISCOVERY_TIMEOUT, discover_cdp_ws_path(probe_stream))
        .await
        .map_err(|_| End::DiscoveryFailed)??;

    let ws_stream = timeout(GUEST_HANDSHAKE_TIMEOUT, client.forward_tcp(addr))
        .await
        .map_err(|_| End::NotRunning)?
        .map_err(|error| map_forward_error(&error))?;
    let ws = upgrade_guest_cdp_websocket(ws_stream, &ws_path).await?;
    CdpWsPathCache::insert(&target.environment_id, pod_uid, ws_path);
    Ok(ws)
}

async fn upgrade_guest_cdp_websocket<S>(
    stream: S,
    ws_path: &str,
) -> Result<tokio_tungstenite::WebSocketStream<S>, End>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let uri = format!("ws://127.0.0.1:{BROWSER_DEBUG_PORT}{ws_path}");
    let mut req = uri
        .into_client_request()
        .map_err(|_| End::DiscoveryFailed)?;
    req.headers_mut().remove(header::ORIGIN);
    req.headers_mut().insert(
        header::HOST,
        format!("127.0.0.1:{BROWSER_DEBUG_PORT}")
            .parse()
            .map_err(|_| End::DiscoveryFailed)?,
    );
    let mut config = WebSocketConfig::default();
    config.max_message_size = Some(CDP_MAX_MESSAGE_BYTES);
    config.max_frame_size = Some(CDP_MAX_MESSAGE_BYTES);
    let (ws, _) = timeout(
        GUEST_HANDSHAKE_TIMEOUT,
        tokio_tungstenite::client_async_with_config(req, stream, Some(config)),
    )
    .await
    .map_err(|_| End::DiscoveryFailed)?
    .map_err(|_| End::DiscoveryFailed)?;
    Ok(ws)
}

#[derive(Deserialize)]
struct CdpVersionResponse {
    #[serde(rename = "webSocketDebuggerUrl")]
    web_socket_debugger_url: String,
}

/// Issues a bounded `GET /json/version` request over `stream` and strictly
/// validates the returned Chromium `webSocketDebuggerUrl` path.
async fn discover_cdp_ws_path<S>(mut stream: S) -> Result<String, End>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let request = format!(
        "GET /json/version HTTP/1.1\r\nHost: 127.0.0.1:{BROWSER_DEBUG_PORT}\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|_| End::NotRunning)?;
    stream.flush().await.map_err(|_| End::NotRunning)?;

    let mut raw = Vec::with_capacity(1024);
    let mut buf = [0u8; 2048];
    loop {
        let n = stream
            .read(&mut buf)
            .await
            .map_err(|_| End::DiscoveryFailed)?;
        if n == 0 {
            return parse_cdp_version_http_response(&raw, true)
                .and_then(|opt| opt.ok_or(End::DiscoveryFailed));
        }
        if raw.len().saturating_add(n) > MAX_JSON_VERSION_BYTES {
            return Err(End::DiscoveryFailed);
        }
        raw.extend_from_slice(&buf[..n]);
        // Chromium's CDP HTTP server ignores `Connection: close` on HTTP/1.1
        // and keeps the socket open after sending `Content-Length` bytes, so
        // stop reading as soon as a framed response is complete.
        if let Some(ws_path) = parse_cdp_version_http_response(&raw, false)? {
            return Ok(ws_path);
        }
    }
}

fn parse_cdp_version_http_response(raw: &[u8], eof: bool) -> Result<Option<String>, End> {
    let Some(header_end) = raw.windows(4).position(|window| window == b"\r\n\r\n") else {
        return if eof {
            Err(End::DiscoveryFailed)
        } else {
            Ok(None)
        };
    };
    let headers_str = std::str::from_utf8(&raw[..header_end]).map_err(|_| End::DiscoveryFailed)?;
    let mut lines = headers_str.split("\r\n");
    let status_line = lines.next().ok_or(End::DiscoveryFailed)?;
    let status_ok =
        status_line.starts_with("HTTP/1.1 200") || status_line.starts_with("HTTP/1.0 200");
    if !status_ok {
        return Err(End::DiscoveryFailed);
    }
    let mut chunked = false;
    let mut content_length: Option<usize> = None;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        let value = value.trim();
        if name.eq_ignore_ascii_case("transfer-encoding")
            && value.to_ascii_lowercase().contains("chunked")
        {
            chunked = true;
        } else if name.eq_ignore_ascii_case("content-length") {
            let parsed = value.parse::<usize>().map_err(|_| End::DiscoveryFailed)?;
            if parsed > MAX_JSON_VERSION_BYTES {
                return Err(End::DiscoveryFailed);
            }
            if let Some(existing) = content_length
                && existing != parsed
            {
                return Err(End::DiscoveryFailed);
            }
            content_length = Some(parsed);
        }
    }
    let body_slice = &raw[header_end + 4..];
    let decoded;
    let body = if chunked {
        match decode_chunked_body(body_slice) {
            Some(bytes) => {
                decoded = bytes;
                decoded.as_slice()
            }
            None if eof => return Err(End::DiscoveryFailed),
            None => return Ok(None),
        }
    } else if let Some(expected) = content_length {
        if body_slice.len() >= expected {
            &body_slice[..expected]
        } else if eof {
            return Err(End::DiscoveryFailed);
        } else {
            return Ok(None);
        }
    } else if eof {
        body_slice
    } else {
        return Ok(None);
    };
    let parsed: CdpVersionResponse =
        serde_json::from_slice(body).map_err(|_| End::DiscoveryFailed)?;
    extract_cdp_browser_ws_path(&parsed.web_socket_debugger_url, BROWSER_DEBUG_PORT)
        .map(|path| Some(path.to_owned()))
        .ok_or(End::DiscoveryFailed)
}

fn decode_chunked_body(mut input: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let line_end = input.windows(2).position(|w| w == b"\r\n")?;
        let size_str = std::str::from_utf8(&input[..line_end]).ok()?;
        let size_hex = size_str.split(';').next()?.trim();
        let size = usize::from_str_radix(size_hex, 16).ok()?;
        input = &input[line_end + 2..];
        if size == 0 {
            return Some(out);
        }
        if input.len() < size + 2 || &input[size..size + 2] != b"\r\n" {
            return None;
        }
        if out.len().saturating_add(size) > MAX_JSON_VERSION_BYTES {
            return None;
        }
        out.extend_from_slice(&input[..size]);
        input = &input[size + 2..];
    }
}

fn cdp_loopback_address() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, BROWSER_DEBUG_PORT))
}

fn map_forward_error(error: &SessionClientError) -> End {
    match error {
        SessionClientError::Status(status) if status.code() == Code::Unimplemented => {
            End::DaemonTooOld
        }
        SessionClientError::Status(status) if status.code() == Code::Unavailable => End::NotRunning,
        _ => End::DaemonUnreachable,
    }
}

/// Bidirectionally relays CDP WebSocket frames between the external client
/// and guest Chromium, preserving Text and Binary frame types.
async fn relay_cdp<ClientTx, ClientRx, ClientErr, GuestTx, GuestRx, GuestErr, F>(
    client_tx: &mut ClientTx,
    client_rx: &mut ClientRx,
    guest_tx: &mut GuestTx,
    guest_rx: &mut GuestRx,
    stall: Duration,
    on_activity: F,
) -> End
where
    ClientTx: Sink<AxumMessage> + Unpin,
    ClientRx: Stream<Item = Result<AxumMessage, ClientErr>> + Unpin,
    GuestTx: Sink<GuestMessage> + Unpin,
    GuestRx: Stream<Item = Result<GuestMessage, GuestErr>> + Unpin,
    F: Fn() + Send + Sync,
{
    let client_to_guest = async {
        loop {
            let msg = match client_rx.next().await {
                Some(Ok(AxumMessage::Text(text))) => {
                    if text.len() > CDP_MAX_MESSAGE_BYTES {
                        return End::MessageTooLarge;
                    }
                    on_activity();
                    GuestMessage::Text(text.as_str().into())
                }
                Some(Ok(AxumMessage::Binary(bytes))) => {
                    if bytes.len() > CDP_MAX_MESSAGE_BYTES {
                        return End::MessageTooLarge;
                    }
                    on_activity();
                    GuestMessage::Binary(bytes)
                }
                Some(Ok(AxumMessage::Ping(_) | AxumMessage::Pong(_))) => continue,
                Some(Ok(AxumMessage::Close(_)) | Err(_)) | None => return End::ClientLeft,
            };
            match timeout(stall, guest_tx.send(msg)).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) => return End::BrowserEnded,
                Err(_) => return End::Stalled,
            }
        }
    };

    let guest_to_client = async {
        let mut keepalive = pings();
        loop {
            tokio::select! {
                biased;
                frame = guest_rx.next() => {
                    let msg = match frame {
                        Some(Ok(GuestMessage::Text(text))) => {
                            if text.len() > CDP_MAX_MESSAGE_BYTES {
                                return End::MessageTooLarge;
                            }
                            on_activity();
                            AxumMessage::Text(text.as_str().into())
                        }
                        Some(Ok(GuestMessage::Binary(bytes))) => {
                            if bytes.len() > CDP_MAX_MESSAGE_BYTES {
                                return End::MessageTooLarge;
                            }
                            on_activity();
                            AxumMessage::Binary(bytes)
                        }
                        Some(Ok(GuestMessage::Ping(_) | GuestMessage::Pong(_) | GuestMessage::Frame(_))) => continue,
                        Some(Ok(GuestMessage::Close(_)) | Err(_)) | None => return End::BrowserEnded,
                    };
                    match timeout(stall, client_tx.send(msg)).await {
                        Ok(Ok(())) => {}
                        Ok(Err(_)) => return End::ClientLeft,
                        Err(_) => return End::Stalled,
                    }
                }
                _ = keepalive.tick() => {
                    match timeout(stall, client_tx.send(ping())).await {
                        Ok(Ok(())) => {}
                        Ok(Err(_)) => return End::ClientLeft,
                        Err(_) => return End::Stalled,
                    }
                }
            }
        }
    };

    tokio::select! {
        end = client_to_guest => end,
        end = guest_to_client => end,
    }
}

/// Bounded per-replica cache of validated Chromium `/devtools/browser/<id>`
/// paths keyed by `(environment_id, pod_uid)` so subsequent CDP connects to the
/// same live browser skip the extra `/json/version` `ForwardTcp` round-trip.
struct CdpWsPathCache;

static CDP_WS_PATHS: LazyLock<Mutex<HashMap<(String, String), String>>> =
    LazyLock::new(Mutex::default);

impl CdpWsPathCache {
    fn get(environment_id: &str, pod_uid: &str) -> Option<String> {
        let cache = CDP_WS_PATHS.lock().unwrap_or_else(PoisonError::into_inner);
        cache
            .get(&(environment_id.to_owned(), pod_uid.to_owned()))
            .cloned()
    }

    fn insert(environment_id: &str, pod_uid: &str, ws_path: String) {
        let mut cache = CDP_WS_PATHS.lock().unwrap_or_else(PoisonError::into_inner);
        if cache.len() >= CDP_WS_PATH_CACHE_MAX_ENTRIES {
            cache.clear();
        }
        cache.insert((environment_id.to_owned(), pod_uid.to_owned()), ws_path);
    }

    fn invalidate(environment_id: &str, pod_uid: &str) {
        let mut cache = CDP_WS_PATHS.lock().unwrap_or_else(PoisonError::into_inner);
        cache.remove(&(environment_id.to_owned(), pod_uid.to_owned()));
    }
}

/// Guards the per-environment concurrent CDP client cap on this replica.
struct CdpClientGuard(String);

static CDP_CLIENTS: LazyLock<Mutex<HashMap<String, usize>>> = LazyLock::new(Mutex::default);

impl CdpClientGuard {
    fn admit(environment_id: &str) -> Option<Self> {
        let mut clients = CDP_CLIENTS.lock().unwrap_or_else(PoisonError::into_inner);
        let count = clients.entry(environment_id.to_owned()).or_default();
        if *count >= CDP_CLIENTS_PER_ENVIRONMENT {
            return None;
        }
        *count += 1;
        Some(Self(environment_id.to_owned()))
    }
}

impl Drop for CdpClientGuard {
    fn drop(&mut self) {
        let mut clients = CDP_CLIENTS.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = clients.get_mut(&self.0) {
            *count -= 1;
            if *count == 0 {
                clients.remove(&self.0);
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    ClientLeft,
    MessageTooLarge,
    Stalled,
    BrowserEnded,
    NotRunning,
    DiscoveryFailed,
    DaemonTooOld,
    DaemonUnreachable,
    TooManyClients,
    Restarting,
    Revoked(Revocation),
}

impl End {
    fn as_str(self) -> &'static str {
        match self {
            Self::ClientLeft => "client_left",
            Self::MessageTooLarge => "message_too_large",
            Self::Stalled => "stalled",
            Self::BrowserEnded => "browser_ended",
            Self::NotRunning => "not_running",
            Self::DiscoveryFailed => "discovery_failed",
            Self::DaemonTooOld => "daemon_too_old",
            Self::DaemonUnreachable => "daemon_unreachable",
            Self::TooManyClients => "too_many_clients",
            Self::Restarting => "restarting",
            Self::Revoked(_) => "revoked",
        }
    }
}

fn close_for(end: End) -> AxumMessage {
    let (code, reason) = match end {
        End::ClientLeft => (1000, "client left"),
        End::Restarting => (1012, "server restarting; connect again"),
        End::Revoked(revocation) => return revoked_close(revocation),
        End::MessageTooLarge => (1009, "CDP message exceeded 32 MiB limit"),
        End::Stalled => (1008, "the CDP connection stalled"),
        End::BrowserEnded => (1008, "the browser ended"),
        End::NotRunning => (1008, "the browser is not running"),
        End::DiscoveryFailed => (1008, "the browser CDP endpoint is not ready"),
        End::DaemonTooOld => (1008, "this Sandbox predates the browser CDP gateway"),
        End::DaemonUnreachable => (1008, "the Sandbox could not be reached"),
        End::TooManyClients => (1008, "4 CDP clients already connected to this browser"),
    };
    AxumMessage::Close(Some(CloseFrame {
        code,
        reason: reason.into(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_origin_and_cookie_headers() {
        let mut with_origin = HeaderMap::new();
        with_origin.insert(header::ORIGIN, "https://evil.example".parse().unwrap());
        let err = extract_cdp_token(&with_origin, Some("token=cwb_abc")).unwrap_err();
        assert_eq!(err.0, StatusCode::FORBIDDEN);

        let mut with_cookie = HeaderMap::new();
        with_cookie.insert(
            header::COOKIE,
            "codewire.session_token=secret".parse().unwrap(),
        );
        let err = extract_cdp_token(&with_cookie, Some("token=cwb_abc")).unwrap_err();
        assert_eq!(err.0, StatusCode::FORBIDDEN);
    }

    #[test]
    fn extracts_single_token_from_query_or_bearer_only() {
        let empty = HeaderMap::new();
        assert_eq!(
            extract_cdp_token(&empty, Some("token=cwb_abc.def")).unwrap(),
            "cwb_abc.def"
        );

        let mut bearer = HeaderMap::new();
        bearer.insert(header::AUTHORIZATION, "Bearer cwb_abc.def".parse().unwrap());
        assert_eq!(extract_cdp_token(&bearer, None).unwrap(), "cwb_abc.def");

        // Reject both simultaneously.
        assert_eq!(
            extract_cdp_token(&bearer, Some("token=cwb_abc.def"))
                .unwrap_err()
                .0,
            StatusCode::BAD_REQUEST
        );
        // Reject extra query params.
        assert_eq!(
            extract_cdp_token(&empty, Some("token=cwb_abc&foo=bar"))
                .unwrap_err()
                .0,
            StatusCode::BAD_REQUEST
        );
        // Reject duplicate token query param.
        assert_eq!(
            extract_cdp_token(&empty, Some("token=a&token=b"))
                .unwrap_err()
                .0,
            StatusCode::BAD_REQUEST
        );
        // Reject missing token.
        assert_eq!(
            extract_cdp_token(&empty, None).unwrap_err().0,
            StatusCode::UNAUTHORIZED
        );
    }

    #[test]
    fn parses_valid_json_version_and_rejects_ssrf_urls() {
        let valid = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n\
            {\"webSocketDebuggerUrl\":\"ws://127.0.0.1:9222/devtools/browser/550e8400-e29b-41d4-a716-446655440000\"}";
        assert_eq!(
            parse_cdp_version_http_response(valid, true)
                .unwrap()
                .unwrap(),
            "/devtools/browser/550e8400-e29b-41d4-a716-446655440000"
        );

        // Chunked encoding support (completes even before EOF).
        let body = "{\"webSocketDebuggerUrl\":\"ws://127.0.0.1:9222/devtools/browser/abc-123\"}";
        let chunked = format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{body}\r\n0\r\n\r\n",
            body.len()
        );
        assert_eq!(
            parse_cdp_version_http_response(chunked.as_bytes(), false)
                .unwrap()
                .unwrap(),
            "/devtools/browser/abc-123"
        );

        // SSRF host redirect refused.
        let ssrf_host = b"HTTP/1.1 200 OK\r\n\r\n\
            {\"webSocketDebuggerUrl\":\"ws://169.254.169.254:9222/devtools/browser/abc\"}";
        assert_eq!(
            parse_cdp_version_http_response(ssrf_host, true).unwrap_err(),
            End::DiscoveryFailed
        );

        // SSRF port redirect refused.
        let ssrf_port = b"HTTP/1.1 200 OK\r\n\r\n\
            {\"webSocketDebuggerUrl\":\"ws://127.0.0.1:5901/devtools/browser/abc\"}";
        assert_eq!(
            parse_cdp_version_http_response(ssrf_port, true).unwrap_err(),
            End::DiscoveryFailed
        );

        // Path traversal refused.
        let traversal = b"HTTP/1.1 200 OK\r\n\r\n\
            {\"webSocketDebuggerUrl\":\"ws://127.0.0.1:9222/devtools/browser/../page/1\"}";
        assert_eq!(
            parse_cdp_version_http_response(traversal, true).unwrap_err(),
            End::DiscoveryFailed
        );
    }

    #[test]
    fn client_guard_enforces_per_environment_cap() {
        let env = format!("env-cdp-cap-test-{}", uuid::Uuid::new_v4());
        let g1 = CdpClientGuard::admit(&env).unwrap();
        let g2 = CdpClientGuard::admit(&env).unwrap();
        let g3 = CdpClientGuard::admit(&env).unwrap();
        let g4 = CdpClientGuard::admit(&env).unwrap();
        assert!(CdpClientGuard::admit(&env).is_none());
        drop(g1);
        let g5 = CdpClientGuard::admit(&env).unwrap();
        drop((g2, g3, g4, g5));
    }

    #[tokio::test]
    async fn discover_and_relay_cdp_frames_end_to_end() {
        // 1. Verify HTTP /json/version discovery over an in-memory duplex stream.
        let (client_io, mut server_io) = tokio::io::duplex(4096);
        let server_task = tokio::spawn(async move {
            let mut req_buf = [0u8; 512];
            let n = server_io.read(&mut req_buf).await.unwrap();
            let req_text = std::str::from_utf8(&req_buf[..n]).unwrap();
            assert!(req_text.starts_with("GET /json/version HTTP/1.1\r\n"));
            assert!(req_text.contains("Host: 127.0.0.1:9222\r\n"));
            server_io
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n\
                      {\"webSocketDebuggerUrl\":\"ws://127.0.0.1:9222/devtools/browser/test-id\"}",
                )
                .await
                .unwrap();
            server_io.shutdown().await.unwrap();
        });
        let path = discover_cdp_ws_path(client_io).await.unwrap();
        assert_eq!(path, "/devtools/browser/test-id");
        server_task.await.unwrap();

        // 2. Verify WS handshake + bidirectional text/binary CDP relay.
        let (ws_client_io, ws_server_io) = tokio::io::duplex(64 * 1024);
        let guest_server = tokio::spawn(async move {
            let mut ws = tokio_tungstenite::accept_async(ws_server_io).await.unwrap();
            let first = ws.next().await.unwrap().unwrap();
            assert_eq!(
                first,
                GuestMessage::Text("{\"id\":1,\"method\":\"Browser.getVersion\"}".into())
            );
            ws.send(GuestMessage::Text(
                "{\"id\":1,\"result\":{\"product\":\"Chrome\"}}".into(),
            ))
            .await
            .unwrap();
            let second = ws.next().await.unwrap().unwrap();
            assert_eq!(second, GuestMessage::Binary(vec![1u8, 2, 3].into()));
            ws.send(GuestMessage::Binary(vec![4u8, 5, 6].into()))
                .await
                .unwrap();
            ws.close(None).await.unwrap();
        });

        let guest_ws = upgrade_guest_cdp_websocket(ws_client_io, &path)
            .await
            .unwrap();
        let (mut guest_tx, mut guest_rx) = guest_ws.split();

        let (mut client_in_tx, mut client_rx) =
            futures::channel::mpsc::channel::<Result<AxumMessage, ()>>(8);
        let (mut client_tx, mut client_out_rx) = futures::channel::mpsc::channel::<AxumMessage>(8);

        let activity_count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let activity_counter = activity_count.clone();

        let relay_task = tokio::spawn(async move {
            relay_cdp(
                &mut client_tx,
                &mut client_rx,
                &mut guest_tx,
                &mut guest_rx,
                Duration::from_secs(5),
                move || {
                    activity_counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                },
            )
            .await
        });

        client_in_tx
            .send(Ok(AxumMessage::Text(
                "{\"id\":1,\"method\":\"Browser.getVersion\"}".into(),
            )))
            .await
            .unwrap();
        let reply1 = client_out_rx.next().await.unwrap();
        assert_eq!(
            reply1,
            AxumMessage::Text("{\"id\":1,\"result\":{\"product\":\"Chrome\"}}".into())
        );

        client_in_tx
            .send(Ok(AxumMessage::Binary(vec![1u8, 2, 3].into())))
            .await
            .unwrap();
        let reply2 = client_out_rx.next().await.unwrap();
        assert_eq!(reply2, AxumMessage::Binary(vec![4u8, 5, 6].into()));

        let end = relay_task.await.unwrap();
        assert_eq!(end, End::BrowserEnded);
        assert!(activity_count.load(std::sync::atomic::Ordering::Relaxed) >= 4);
        guest_server.await.unwrap();
    }

    #[tokio::test]
    async fn discover_cdp_ws_path_completes_without_eof_on_keep_alive_stream() {
        let (client_io, mut server_io) = tokio::io::duplex(4096);
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
        let server_task = tokio::spawn(async move {
            let mut req_buf = [0u8; 512];
            let _ = server_io.read(&mut req_buf).await.unwrap();
            let body =
                r#"{"webSocketDebuggerUrl":"ws://127.0.0.1:9222/devtools/browser/keepalive-id"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length:{}\r\nContent-Type:application/json; charset=UTF-8\r\n\r\n{}",
                body.len(),
                body
            );
            server_io.write_all(resp.as_bytes()).await.unwrap();
            server_io.flush().await.unwrap();
            // Intentionally hold socket open (like Chromium 156 ignoring Connection: close)
            let _ = done_rx.await;
        });

        let path = tokio::time::timeout(Duration::from_secs(2), discover_cdp_ws_path(client_io))
            .await
            .expect("discovery must not wait for TCP EOF when Content-Length is satisfied")
            .unwrap();
        assert_eq!(path, "/devtools/browser/keepalive-id");
        let _ = done_tx.send(());
        server_task.await.unwrap();
    }

    #[test]
    fn ws_path_cache_scopes_by_env_and_pod_uid_and_invalidates() {
        let env = format!("env-cdp-cache-{}", uuid::Uuid::new_v4());
        assert!(CdpWsPathCache::get(&env, "pod-a").is_none());
        CdpWsPathCache::insert(&env, "pod-a", "/devtools/browser/id-1".into());
        assert_eq!(
            CdpWsPathCache::get(&env, "pod-a").as_deref(),
            Some("/devtools/browser/id-1")
        );
        // Different Pod incarnation must not collide.
        assert!(CdpWsPathCache::get(&env, "pod-b").is_none());
        CdpWsPathCache::invalidate(&env, "pod-a");
        assert!(CdpWsPathCache::get(&env, "pod-a").is_none());
    }

    #[tokio::test]
    async fn client_close_receives_immediate_clean_close_reply_over_axum_ws() {
        let guest_listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let guest_addr = guest_listener.local_addr().unwrap();
        let guest_task = tokio::spawn(async move {
            let (tcp, _) = guest_listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            let req = ws.next().await.unwrap().unwrap();
            assert_eq!(req, GuestMessage::Text("{\"id\":1}".into()));
            ws.send(GuestMessage::Text("{\"id\":1,\"result\":{}}".into()))
                .await
                .unwrap();
            // Expect clean close propagated from gateway.
            let closing = tokio::time::timeout(Duration::from_secs(1), ws.next())
                .await
                .expect("guest should observe clean close")
                .transpose()
                .unwrap();
            assert!(matches!(closing, Some(GuestMessage::Close(_)) | None));
        });

        let app = axum::Router::new().route(
            "/cdp",
            axum::routing::get(move |ws: WebSocketUpgrade| async move {
                ws.on_upgrade(move |socket| async move {
                    let (mut client_tx, mut client_rx) = socket.split();
                    let tcp = tokio::net::TcpStream::connect(guest_addr).await.unwrap();
                    let guest = upgrade_guest_cdp_websocket(tcp, "/devtools/browser/test")
                        .await
                        .unwrap();
                    let (mut guest_tx, mut guest_rx) = guest.split();
                    let end = relay_cdp(
                        &mut client_tx,
                        &mut client_rx,
                        &mut guest_tx,
                        &mut guest_rx,
                        Duration::from_secs(5),
                        || {},
                    )
                    .await;
                    assert_eq!(end, End::ClientLeft);
                    let _ = timeout(GUEST_CLOSE_TIMEOUT, guest_tx.close()).await;
                    close_client_websocket(&mut client_tx, end, Duration::from_secs(5)).await;
                })
            }),
        );

        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let (mut client_ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/cdp"))
            .await
            .unwrap();
        client_ws
            .send(GuestMessage::Text("{\"id\":1}".into()))
            .await
            .unwrap();
        let reply = client_ws.next().await.unwrap().unwrap();
        assert_eq!(reply, GuestMessage::Text("{\"id\":1,\"result\":{}}".into()));

        let close_started = tokio::time::Instant::now();
        client_ws
            .close(Some(tokio_tungstenite::tungstenite::protocol::CloseFrame {
                code: tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode::Normal,
                reason: "done".into(),
            }))
            .await
            .unwrap();
        let close_reply = tokio::time::timeout(Duration::from_millis(500), client_ws.next())
            .await
            .expect("server must flush RFC 6455 close reply promptly")
            .expect("server must send close frame before TCP EOF")
            .expect("client must not receive ConnectionReset on clean close");
        assert!(
            matches!(
                close_reply,
                GuestMessage::Close(Some(ref frame))
                    if frame.code
                        == tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode::Normal
            ),
            "expected normal close frame reply, got {close_reply:?}"
        );
        assert!(
            close_started.elapsed() < Duration::from_millis(500),
            "close handshake stalled for {:?}",
            close_started.elapsed()
        );

        guest_task.await.unwrap();
        server.abort();
    }

    #[tokio::test]
    async fn server_initiated_end_sends_explicit_close_frame_over_axum_ws() {
        let app = axum::Router::new().route(
            "/cdp",
            axum::routing::get(move |ws: WebSocketUpgrade| async move {
                ws.on_upgrade(move |socket| async move {
                    let (mut client_tx, _client_rx) = socket.split();
                    close_client_websocket(
                        &mut client_tx,
                        End::BrowserEnded,
                        Duration::from_secs(5),
                    )
                    .await;
                })
            }),
        );

        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let (mut client_ws, _) = tokio_tungstenite::connect_async(format!("ws://{addr}/cdp"))
            .await
            .unwrap();
        let close_msg = tokio::time::timeout(Duration::from_millis(500), client_ws.next())
            .await
            .expect("server must send close frame promptly")
            .expect("stream must yield close frame")
            .expect("close frame must not error");
        match close_msg {
            GuestMessage::Close(Some(frame)) => {
                assert_eq!(u16::from(frame.code), 1008);
                assert_eq!(frame.reason.as_str(), "the browser ended");
            }
            other => panic!("expected 1008 close frame, got {other:?}"),
        }

        server.abort();
    }
}
