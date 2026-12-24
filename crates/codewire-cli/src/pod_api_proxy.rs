//! Host-side L7 HTTP/2 sandbox API proxy in `cw __pod-runtime` (#6978,
//! `docs/dev/SANDBOX-API-AUTH.md`).
//!
//! Listens on Cloud Hypervisor's host-side hybrid-vsock socket
//! (`<vsock_socket>_7785`), terminates HTTP/1.1 + HTTP/2 (`h2c`) from the
//! guest's `/codewire/run/cw-api.sock`, strips guest authentication/forwarding
//! headers, allowlists only `/codewire.v1.*` Connect/gRPC paths plus the local
//! read-only `/_codewire/sandbox/self` endpoint, injects the short-lived
//! `cwsb_` bearer token cached strictly in host RAM, and forwards upstream to
//! `CODEWIRE_API_ADDR` (Envoy public gateway).

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result};
use async_trait::async_trait;
use bytes::Bytes;
use codewire_daemon_proto::SANDBOX_API_SELF_PATH;
use codewire_vmm_guest_probe::hosted_control::HOSTED_API_PROXY_MAX_CONNS;
use codewire_vmm_guest_probe::vsock_auth::{VsockRelayPreface, verify_stream_preface};
use http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, HeaderName, HeaderValue};
use http::{HeaderMap, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt as _, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use serde::Serialize;
use tokio::net::UnixListener;
use tokio::sync::{Mutex, Semaphore, watch};
use url::Url;

use crate::hosted_binding::{BindingClient, IssuedSandboxApiToken, SandboxApiMintError};

/// Maximum buffered request body size accepted per RPC (16 MiB).
const MAX_REQUEST_BODY_BYTES: usize = 16 * 1024 * 1024;
/// Maximum allowed RPC path length.
const MAX_PATH_BYTES: usize = 256;
/// Brief negative cache when `CODEWIRE_SANDBOX_API_AUTH_ENABLED=false` so
/// repeated calls don't spam port 8087.
const DISABLED_BACKOFF: Duration = Duration::from_secs(5);
/// Upstream HTTP request timeout for unary/short Connect calls (matches
/// Envoy's 15s `requestTimeout` so 10s `GetMeshMessage` long-polls never race).
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// Maximum time allowed for guest PID 1's API relay to write its 40-byte
/// capability preface before closing an unauthenticated stream (#8584).
const PREFACE_VERIFY_TIMEOUT: Duration = Duration::from_secs(5);

type ProxyBody = Full<Bytes>;

/// Abstraction over `WorkspaceBindingService.IssueSandboxApiToken` for unit
/// testing without a live Kubernetes cluster.
#[async_trait]
pub(crate) trait SandboxApiTokenSource: Send + Sync + 'static {
    async fn issue(&self) -> Result<IssuedSandboxApiToken, SandboxApiMintError>;
}

#[async_trait]
impl SandboxApiTokenSource for BindingClient {
    async fn issue(&self) -> Result<IssuedSandboxApiToken, SandboxApiMintError> {
        self.issue_sandbox_api_token().await
    }
}

/// JSON response returned on `GET /_codewire/sandbox/self`.
#[derive(Clone, Debug, Serialize)]
struct SelfContextPayload {
    environment_id: String,
    org_id: String,
    server_url: String,
    capabilities: Vec<String>,
}

struct CachedGrant {
    grant: Option<IssuedSandboxApiToken>,
    disabled_until: Option<Instant>,
}

struct TokenCache {
    source: Arc<dyn SandboxApiTokenSource>,
    state: Mutex<CachedGrant>,
}

impl TokenCache {
    fn new(source: Arc<dyn SandboxApiTokenSource>) -> Self {
        Self {
            source,
            state: Mutex::new(CachedGrant {
                grant: None,
                disabled_until: None,
            }),
        }
    }

    async fn get(&self, force_refresh: bool) -> Result<IssuedSandboxApiToken, SandboxApiMintError> {
        let mut guard = self.state.lock().await;
        let now_unix = now_unix_secs();
        if !force_refresh {
            if let Some(until) = guard.disabled_until
                && Instant::now() < until
            {
                return Err(SandboxApiMintError::Disabled);
            }
            if let Some(grant) = guard.grant.as_ref()
                && !is_stale(grant, now_unix)
            {
                return Ok(grant.clone());
            }
        }
        match self.source.issue().await {
            Ok(fresh) => {
                guard.disabled_until = None;
                guard.grant = Some(fresh.clone());
                Ok(fresh)
            }
            Err(SandboxApiMintError::Disabled) => {
                guard.grant = None;
                guard.disabled_until = Some(Instant::now() + DISABLED_BACKOFF);
                Err(SandboxApiMintError::Disabled)
            }
            Err(SandboxApiMintError::Unavailable) => {
                // Keep a still-unexpired grant on transient 8087 errors unless
                // the upstream explicitly refused it.
                if !force_refresh
                    && let Some(grant) = guard.grant.as_ref()
                    && grant.expires_at > now_unix + 5
                {
                    return Ok(grant.clone());
                }
                guard.grant = None;
                Err(SandboxApiMintError::Unavailable)
            }
        }
    }

    async fn invalidate(&self) {
        let mut guard = self.state.lock().await;
        guard.grant = None;
    }
}

fn is_stale(grant: &IssuedSandboxApiToken, now_unix: i64) -> bool {
    let lifetime = grant.expires_at.saturating_sub(grant.issued_at).max(1);
    let stale_at = grant.issued_at.saturating_add(lifetime / 2);
    now_unix >= stale_at || grant.expires_at <= now_unix + 5
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(0)
}

#[derive(Clone)]
struct ProxyState {
    tokens: Arc<TokenCache>,
    api_addr: Option<SocketAddr>,
    extra_roots_pem: Option<Vec<u8>>,
    /// Cached upstream `reqwest::Client` keyed by canonical `(scheme, host, port)`
    /// so we reuse HTTP/2 connections to Envoy without rebuilding TLS config on
    /// every RPC.
    upstream_client: Arc<Mutex<Option<(String, reqwest::Client)>>>,
}

impl ProxyState {
    fn new(
        source: Arc<dyn SandboxApiTokenSource>,
        api_addr: Option<SocketAddr>,
        extra_roots_pem: Option<Vec<u8>>,
    ) -> Self {
        Self {
            tokens: Arc::new(TokenCache::new(source)),
            api_addr,
            extra_roots_pem,
            upstream_client: Arc::new(Mutex::new(None)),
        }
    }

    async fn client_for(&self, base_url: &Url) -> Result<(reqwest::Client, String), String> {
        let scheme = base_url.scheme();
        let host = base_url
            .host_str()
            .filter(|h| !h.is_empty())
            .ok_or_else(|| "sandbox server URL has no host".to_owned())?;
        let (target_origin, resolve_override) = match self.api_addr {
            Some(addr) => {
                let effective_scheme = if addr.port() == 443 { "https" } else { scheme };
                let origin = match (effective_scheme, addr.port()) {
                    ("https", 443) | ("http", 80) => format!("{effective_scheme}://{host}"),
                    (_, port) => format!("{effective_scheme}://{host}:{port}"),
                };
                (origin, Some((host.to_owned(), addr)))
            }
            None => (base_url.origin().ascii_serialization(), None),
        };

        let mut guard = self.upstream_client.lock().await;
        if let Some((cached_origin, client)) = guard.as_ref()
            && cached_origin == &target_origin
        {
            return Ok((client.clone(), target_origin));
        }

        let mut builder = codewire_client::ClientConfig::new(&target_origin)
            .map_err(|e| format!("invalid upstream origin {target_origin}: {e}"))?
            .http_client_builder()
            .map_err(|e| format!("build upstream HTTP client builder: {e}"))?
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(UPSTREAM_CONNECT_TIMEOUT);
        if target_origin.starts_with("http://") {
            builder = builder.http2_prior_knowledge();
        }
        if let Some(pem) = self.extra_roots_pem.as_deref() {
            for cert in reqwest::Certificate::from_pem_bundle(pem)
                .map_err(|e| format!("parse deployment extra roots: {e}"))?
            {
                builder = builder.add_root_certificate(cert);
            }
        }
        if let Some((resolve_host, addr)) = resolve_override {
            builder = builder.resolve(&resolve_host, addr);
        }
        let client = builder
            .build()
            .map_err(|e| format!("build upstream HTTP client: {e}"))?;
        *guard = Some((target_origin.clone(), client.clone()));
        Ok((client, target_origin))
    }
}

/// Runs the host-side sandbox API proxy inside `cw __pod-runtime` until
/// `shutdown` becomes `true`.
///
/// Every accepted hybrid-vsock connection must begin with `expected_preface`
/// (#8584) so unprivileged guest processes dialing `VMADDR_CID_HOST:7785`
/// directly are rejected before HTTP parsing or token minting.
pub(crate) async fn run_host_api_proxy(
    client: Arc<BindingClient>,
    vsock_socket: PathBuf,
    api_addr: Option<SocketAddr>,
    extra_roots_path: PathBuf,
    expected_preface: VsockRelayPreface,
    shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let listener = codewire_local_vmm::pod_runtime::bind_host_api_proxy_listener(&vsock_socket)
        .context("bind pod-runtime sandbox API proxy vsock listener")?;
    let extra_roots_pem = read_optional_roots(&extra_roots_path)?;
    serve_listener(
        listener,
        client,
        api_addr,
        extra_roots_pem,
        Some(expected_preface),
        shutdown,
    )
    .await;
    Ok(())
}

pub(crate) fn read_optional_roots(path: &Path) -> Result<Option<Vec<u8>>> {
    match std::fs::read(path) {
        Ok(bytes) if !bytes.is_empty() => Ok(Some(bytes)),
        Ok(_) => Ok(None),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("read extra roots {}", path.display())),
    }
}

pub(crate) async fn serve_listener(
    listener: UnixListener,
    source: Arc<dyn SandboxApiTokenSource>,
    api_addr: Option<SocketAddr>,
    extra_roots_pem: Option<Vec<u8>>,
    expected_preface: Option<VsockRelayPreface>,
    mut shutdown: watch::Receiver<bool>,
) {
    let state = Arc::new(ProxyState::new(source, api_addr, extra_roots_pem));
    let permits = Arc::new(Semaphore::new(HOSTED_API_PROXY_MAX_CONNS));
    let expected_preface = expected_preface.map(Arc::new);

    loop {
        let accepted = tokio::select! {
            _ = shutdown.wait_for(|stopped| *stopped) => break,
            res = listener.accept() => res,
        };
        let Ok((mut stream, _)) = accepted else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let state = Arc::clone(&state);
        let expected_preface = expected_preface.clone();
        let mut conn_shutdown = shutdown.clone();
        tokio::spawn(async move {
            let _permit = permit;
            if let Some(expected) = expected_preface.as_deref()
                && !verify_stream_preface(&mut stream, expected, PREFACE_VERIFY_TIMEOUT).await
            {
                return;
            }
            let io = TokioIo::new(stream);
            let builder = auto::Builder::new(TokioExecutor::new());
            let service = service_fn(move |req: Request<Incoming>| {
                let state = Arc::clone(&state);
                async move { Ok::<_, std::convert::Infallible>(handle_request(state, req).await) }
            });
            let conn = builder.serve_connection(io, service);
            tokio::pin!(conn);
            tokio::select! {
                _ = conn_shutdown.wait_for(|stopped| *stopped) => {
                    conn.as_mut().graceful_shutdown();
                }
                _ = &mut conn => {}
            }
        });
    }
}

async fn handle_request(state: Arc<ProxyState>, req: Request<Incoming>) -> Response<ProxyBody> {
    let method = req.method().clone();
    let uri = req.uri().clone();
    let path = uri.path();

    if method == Method::GET && path == SANDBOX_API_SELF_PATH && uri.query().is_none() {
        return handle_self_context(&state).await;
    }

    if method != Method::POST || uri.query().is_some() || !is_allowed_rpc_path(path) {
        return json_error(
            StatusCode::FORBIDDEN,
            "permission_denied",
            "path not allowed on sandbox API socket",
        );
    }

    let guest_headers = req.headers().clone();
    let limited = http_body_util::Limited::new(req.into_body(), MAX_REQUEST_BODY_BYTES);
    let body_bytes = match limited.collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(_) => {
            return json_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "resource_exhausted",
                "sandbox API request body exceeds limit",
            );
        }
    };

    forward_with_retry(&state, path, &guest_headers, body_bytes).await
}

async fn handle_self_context(state: &ProxyState) -> Response<ProxyBody> {
    let grant = match state.tokens.get(false).await {
        Ok(grant) => grant,
        Err(SandboxApiMintError::Disabled) => {
            return json_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "failed_precondition",
                "in-sandbox API authentication is not enabled for this sandbox",
            );
        }
        Err(SandboxApiMintError::Unavailable) => {
            return json_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "unavailable",
                "sandbox API authentication is temporarily unavailable",
            );
        }
    };
    let payload = SelfContextPayload {
        environment_id: grant.environment_id,
        org_id: grant.org_id,
        server_url: grant.server_url,
        capabilities: grant.capabilities,
    };
    let bytes = match serde_json::to_vec(&payload) {
        Ok(bytes) => Bytes::from(bytes),
        Err(_) => {
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "encode sandbox self context",
            );
        }
    };
    let mut response = Response::new(Full::new(bytes));
    *response.status_mut() = StatusCode::OK;
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn forward_with_retry(
    state: &ProxyState,
    path: &str,
    guest_headers: &HeaderMap,
    body_bytes: Bytes,
) -> Response<ProxyBody> {
    for attempt in 0..2 {
        let force_refresh = attempt > 0;
        let grant = match state.tokens.get(force_refresh).await {
            Ok(grant) => grant,
            Err(SandboxApiMintError::Disabled) => {
                return json_error(
                    StatusCode::FORBIDDEN,
                    "failed_precondition",
                    "in-sandbox API authentication is not enabled for this sandbox",
                );
            }
            Err(SandboxApiMintError::Unavailable) => {
                return json_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "unavailable",
                    "sandbox API authentication is temporarily unavailable",
                );
            }
        };

        let Ok(base_url) = Url::parse(&grant.server_url) else {
            return json_error(
                StatusCode::BAD_GATEWAY,
                "unavailable",
                "sandbox server URL is invalid",
            );
        };
        let (client, target_origin) = match state.client_for(&base_url).await {
            Ok(pair) => pair,
            Err(message) => {
                tracing::warn!(error = %message, "pod-runtime API proxy upstream client failed");
                return json_error(StatusCode::BAD_GATEWAY, "unavailable", &message);
            }
        };
        let upstream_url = format!("{target_origin}{path}");
        let mut headers = sanitized_request_headers(guest_headers);
        let Ok(bearer) = HeaderValue::from_str(&format!("Bearer {}", grant.token.as_str())) else {
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "invalid sandbox token header",
            );
        };
        headers.insert(AUTHORIZATION, bearer);

        let upstream = match client
            .post(&upstream_url)
            .headers(headers)
            .body(body_bytes.clone())
            .send()
            .await
        {
            Ok(response) => response,
            Err(error) => {
                tracing::warn!(
                    error = %error,
                    path,
                    "pod-runtime sandbox API proxy upstream request failed"
                );
                return json_error(
                    StatusCode::BAD_GATEWAY,
                    "unavailable",
                    "could not reach the Codewire API",
                );
            }
        };

        let status = upstream.status();
        if status == StatusCode::UNAUTHORIZED && attempt == 0 {
            state.tokens.invalidate().await;
            continue;
        }
        let upstream_headers = upstream.headers().clone();
        let resp_bytes = match upstream.bytes().await {
            Ok(bytes) => bytes,
            Err(error) => {
                tracing::warn!(
                    error = %error,
                    path,
                    "pod-runtime sandbox API proxy failed reading upstream body"
                );
                return json_error(
                    StatusCode::BAD_GATEWAY,
                    "unavailable",
                    "failed reading response from Codewire API",
                );
            }
        };

        let mut response = Response::new(Full::new(resp_bytes));
        *response.status_mut() = status;
        for (name, value) in &upstream_headers {
            if !is_hop_by_hop(name) {
                response.headers_mut().append(name.clone(), value.clone());
            }
        }
        response
            .headers_mut()
            .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        return response;
    }

    json_error(
        StatusCode::UNAUTHORIZED,
        "unauthenticated",
        "sandbox API token was refused",
    )
}

/// Strict allowlist for Connect/gRPC RPC paths forwarded from the guest.
pub(crate) fn is_allowed_rpc_path(path: &str) -> bool {
    if path.len() > MAX_PATH_BYTES || !path.starts_with("/codewire.v1.") {
        return false;
    }
    if path.contains("..") || path.contains("//") || path.contains('%') || path.contains('\\') {
        return false;
    }
    if !path
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-'))
    {
        return false;
    }
    // Expect exact `/{package}.{Service}/{Method}` shape (two slashes total).
    path.bytes().filter(|&b| b == b'/').count() == 2 && !path.ends_with('/')
}

/// Strips guest-controlled auth, cookie, host, forwarding, hop-by-hop, and
/// internal `x-codewire-*` headers before forwarding upstream.
pub(crate) fn sanitized_request_headers(guest: &HeaderMap) -> HeaderMap {
    let mut out = HeaderMap::new();
    for (name, value) in guest {
        let lower = name.as_str();
        if is_hop_by_hop(name)
            || lower == "authorization"
            || lower == "proxy-authorization"
            || lower == "cookie"
            || lower == "host"
            || lower == "forwarded"
            || lower.starts_with("x-forwarded-")
            || lower.starts_with("x-codewire-")
            || lower == "x-real-ip"
        {
            continue;
        }
        out.append(name.clone(), value.clone());
    }
    out
}

fn is_hop_by_hop(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    )
}

fn json_error(status: StatusCode, code: &str, message: &str) -> Response<ProxyBody> {
    let body = serde_json::json!({
        "code": code,
        "message": message,
    })
    .to_string();
    let mut response = Response::new(Full::new(Bytes::from(body)));
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::Router;
    use axum::routing::post;
    use zeroize::Zeroizing;

    use super::*;

    struct CountingSource {
        server_url: String,
        calls: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl SandboxApiTokenSource for CountingSource {
        async fn issue(&self) -> Result<IssuedSandboxApiToken, SandboxApiMintError> {
            let n = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
            let now = now_unix_secs();
            Ok(IssuedSandboxApiToken {
                token: Zeroizing::new(format!("cwsb_token_{n}")),
                issued_at: now,
                expires_at: now + 300,
                environment_id: "env-self-1".into(),
                org_id: "org-1".into(),
                server_url: self.server_url.clone(),
                capabilities: vec!["self-read".into()],
            })
        }
    }

    #[test]
    fn rpc_path_allowlist_rejects_traversal_and_non_v1_paths() {
        assert!(is_allowed_rpc_path(
            "/codewire.v1.EnvironmentService/GetEnvironment"
        ));
        assert!(is_allowed_rpc_path("/codewire.v1.PortService/ListPorts"));

        for rejected in [
            "/",
            "/oauth/token",
            "/codewire.admin.v1.AdminService/GetOverview",
            "/codewire.v1.EnvironmentService/GetEnvironment/extra",
            "/codewire.v1.EnvironmentService/..%2fadmin",
            "/codewire.v1.EnvironmentService/",
            "/codewire.v1.EnvironmentService",
        ] {
            assert!(!is_allowed_rpc_path(rejected), "should reject {rejected}");
        }
    }

    #[test]
    fn sanitized_headers_strip_guest_auth_cookies_and_forwarding() {
        let mut guest = HeaderMap::new();
        guest.insert("authorization", HeaderValue::from_static("Bearer forged"));
        guest.insert(
            "cookie",
            HeaderValue::from_static("codewire.session_token=x"),
        );
        guest.insert("x-forwarded-for", HeaderValue::from_static("1.2.3.4"));
        guest.insert("x-codewire-internal", HeaderValue::from_static("1"));
        guest.insert(
            "content-type",
            HeaderValue::from_static("application/proto"),
        );
        guest.insert("connect-protocol-version", HeaderValue::from_static("1"));

        let cleaned = sanitized_request_headers(&guest);
        assert!(!cleaned.contains_key("authorization"));
        assert!(!cleaned.contains_key("cookie"));
        assert!(!cleaned.contains_key("x-forwarded-for"));
        assert!(!cleaned.contains_key("x-codewire-internal"));
        assert_eq!(
            cleaned.get("content-type").and_then(|v| v.to_str().ok()),
            Some("application/proto")
        );
        assert_eq!(
            cleaned
                .get("connect-protocol-version")
                .and_then(|v| v.to_str().ok()),
            Some("1")
        );
    }

    #[tokio::test]
    async fn proxy_serves_self_strips_headers_rejects_bad_paths_and_refreshes_on_401() {
        let upstream_calls = Arc::new(AtomicUsize::new(0));
        let seen_auth = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_cookie = Arc::new(Mutex::new(Vec::<bool>::new()));

        let uc = Arc::clone(&upstream_calls);
        let sa = Arc::clone(&seen_auth);
        let sc = Arc::clone(&seen_cookie);
        let app = Router::new().route(
            "/codewire.v1.EnvironmentService/GetEnvironment",
            post(move |headers: HeaderMap| {
                let uc = Arc::clone(&uc);
                let sa = Arc::clone(&sa);
                let sc = Arc::clone(&sc);
                async move {
                    let call = uc.fetch_add(1, Ordering::SeqCst);
                    let auth = headers
                        .get(AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or_default()
                        .to_owned();
                    sa.lock().await.push(auth);
                    sc.lock().await.push(headers.contains_key("cookie"));
                    if call == 0 {
                        (StatusCode::UNAUTHORIZED, r#"{"code":"unauthenticated"}"#)
                    } else {
                        (StatusCode::OK, r#"{"ok":true}"#)
                    }
                }
            }),
        );

        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock upstream");
        let addr = tcp.local_addr().expect("local addr");
        let server_task = tokio::spawn(async move {
            axum::serve(tcp, app).await.expect("serve mock upstream");
        });

        let dir = tempfile::tempdir().expect("tempdir");
        let sock_path = dir.path().join("cw-api.sock");
        let uds = UnixListener::bind(&sock_path).expect("bind uds");
        let mint_calls = Arc::new(AtomicUsize::new(0));
        let source = Arc::new(CountingSource {
            server_url: format!("http://127.0.0.1:{}", addr.port()),
            calls: Arc::clone(&mint_calls),
        });
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let proxy_task = tokio::spawn(serve_listener(uds, source, None, None, None, shutdown_rx));

        let client = reqwest::Client::builder()
            .unix_socket(sock_path)
            .no_proxy()
            .build()
            .expect("unix client");

        // 1. Self context endpoint returns live metadata from mint grant.
        let self_resp = client
            .get(format!("http://localhost{SANDBOX_API_SELF_PATH}"))
            .send()
            .await
            .expect("self context");
        assert_eq!(self_resp.status(), StatusCode::OK);
        let self_json: serde_json::Value = self_resp.json().await.expect("parse self json");
        assert_eq!(self_json["environment_id"], "env-self-1");
        assert_eq!(self_json["org_id"], "org-1");
        assert_eq!(self_json["capabilities"], serde_json::json!(["self-read"]));

        // 2. Non-v1 path is rejected locally with 403 without calling upstream.
        let denied = client
            .post("http://localhost/codewire.admin.v1.AdminService/GetOverview")
            .body("{}")
            .send()
            .await
            .expect("denied admin call");
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);
        assert_eq!(upstream_calls.load(Ordering::SeqCst), 0);

        // 3. Allowed v1 call strips forged auth/cookie, gets 401 on first token,
        // refreshes once via source, and succeeds with the refreshed token.
        let rpc_resp = client
            .post("http://localhost/codewire.v1.EnvironmentService/GetEnvironment")
            .header("authorization", "Bearer guest-forged")
            .header("cookie", "codewire.session_token=stolen")
            .header("content-type", "application/json")
            .body("{}")
            .send()
            .await
            .expect("rpc call");
        assert_eq!(rpc_resp.status(), StatusCode::OK);
        assert_eq!(mint_calls.load(Ordering::SeqCst), 2);
        assert_eq!(
            *seen_auth.lock().await,
            vec!["Bearer cwsb_token_1", "Bearer cwsb_token_2"]
        );
        assert_eq!(*seen_cookie.lock().await, vec![false, false]);

        let _ = shutdown_tx.send(true);
        proxy_task.await.expect("proxy shutdown");
        server_task.abort();
    }

    #[tokio::test]
    async fn proxy_rejects_unauthorized_direct_vsock_7785_and_accepts_authenticated_relay() {
        use codewire_vmm_guest_probe::hosted_control::{
            HOSTED_API_PROXY_VSOCK_PORT, HOSTED_SUSPEND_VSOCK_PORT,
        };
        use codewire_vmm_guest_probe::vsock_auth::write_preface;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::net::UnixStream;
        use uuid::Uuid;

        let expected = VsockRelayPreface::derive(
            &"p".repeat(64),
            Uuid::from_u128(7785),
            1,
            HOSTED_API_PROXY_VSOCK_PORT,
        )
        .expect("derive expected preface");
        let wrong_token = VsockRelayPreface::derive(
            &"q".repeat(64),
            Uuid::from_u128(7785),
            1,
            HOSTED_API_PROXY_VSOCK_PORT,
        )
        .expect("derive wrong token preface");
        let wrong_port = VsockRelayPreface::derive(
            &"p".repeat(64),
            Uuid::from_u128(7785),
            1,
            HOSTED_SUSPEND_VSOCK_PORT,
        )
        .expect("derive wrong port preface");

        let dir = tempfile::tempdir().expect("tempdir");
        let host_sock = dir.path().join("vsock.sock_7785");
        let uds = UnixListener::bind(&host_sock).expect("bind host 7785");
        let mint_calls = Arc::new(AtomicUsize::new(0));
        let source = Arc::new(CountingSource {
            server_url: "http://127.0.0.1:9".into(),
            calls: Arc::clone(&mint_calls),
        });
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let proxy_task = tokio::spawn(serve_listener(
            uds,
            source,
            None,
            None,
            Some(expected.clone()),
            shutdown_rx,
        ));

        let raw_http = format!(
            "GET {SANDBOX_API_SELF_PATH} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
        );

        // 1. Unauthenticated direct HTTP request without capability preface is
        //    closed with zero response bytes and zero token mints.
        {
            let mut stream = UnixStream::connect(&host_sock).await.expect("connect raw");
            let _ = stream.write_all(raw_http.as_bytes()).await;
            let _ = stream.shutdown().await;
            let mut resp = Vec::new();
            match stream.read_to_end(&mut resp).await {
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {}
                Err(error) => panic!("unexpected read error on unauthenticated dial: {error}"),
            }
            assert!(
                resp.is_empty(),
                "unauthenticated direct dial must be closed unanswered"
            );
        }

        // 2. Direct connections with wrong token or wrong port (7784) preface
        //    are closed with zero response bytes and zero token mints.
        for bad in [&wrong_token, &wrong_port] {
            let mut stream = UnixStream::connect(&host_sock).await.expect("connect bad");
            let _ = write_preface(&mut stream, bad).await;
            let _ = stream.write_all(raw_http.as_bytes()).await;
            let _ = stream.shutdown().await;
            let mut resp = Vec::new();
            match stream.read_to_end(&mut resp).await {
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {}
                Err(error) => panic!("unexpected read error on bad preface: {error}"),
            }
            assert!(
                resp.is_empty(),
                "wrong capability preface must be closed unanswered"
            );
        }
        assert_eq!(mint_calls.load(Ordering::SeqCst), 0);

        // 3. Authorized relay connection prepending the valid per-boot preface
        //    succeeds and serves `/_codewire/sandbox/self`.
        {
            let mut stream = UnixStream::connect(&host_sock).await.expect("connect ok");
            write_preface(&mut stream, &expected)
                .await
                .expect("write valid preface");
            stream
                .write_all(raw_http.as_bytes())
                .await
                .expect("write http");
            let mut resp = Vec::new();
            stream.read_to_end(&mut resp).await.expect("read ok");
            let text = String::from_utf8_lossy(&resp);
            assert!(
                text.starts_with("HTTP/1.1 200 OK\r\n"),
                "expected 200 OK, got: {text}"
            );
            assert!(text.contains("\"environment_id\":\"env-self-1\""));
        }
        assert_eq!(mint_calls.load(Ordering::SeqCst), 1);

        let _ = shutdown_tx.send(true);
        proxy_task.await.expect("proxy shutdown");
    }
}
