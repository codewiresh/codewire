//! Lightweight `127.0.0.1` loopback HTTP proxy for Codewire Cache
//! (`docs/dev/BUILD-CACHE.md`, #5935).
//!
//! Runs inside `codewire-daemon` for both Cloud Sandboxes and Local VMs
//! (`#6755`). Mints short-lived Sandbox OIDC tokens via [`IdentityTokens`],
//! exchanges them at `POST /v1/auth/oidc/exchange` for a scoped Cache Token,
//! refreshes transparently before expiry, and forwards `/v1/webdav/*` and
//! `/v1/cas/*` requests upstream with `Authorization: Bearer <cache_token>`.
//!
//! No bucket credentials or Cache Tokens are ever placed in guest environment
//! variables or on disk, solving `sccache`'s static-token limitation while
//! keeping `cw-egress` out of HTTP interception.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq as _;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use zeroize::Zeroizing;

use crate::identity_socket::{IdentityTokenSource, IdentityTokens};

const REFRESH_MARGIN_SECS: i64 = 60;
const MAX_PROXY_BODY_BYTES: usize = 256 * 1024 * 1024;

#[derive(Clone, Debug)]
pub struct CacheProxyConfig {
    /// Canonical cache origin used for the OIDC JWT `aud` (`{cache_origin}/orgs/{org_id}`).
    pub cache_origin: String,
    /// Optional internal/node-local HTTP base URL (e.g., node-local NVMe cache
    /// over L4 `platform_peers`). Defaults to `cache_origin` when `None`.
    pub cache_endpoint: Option<String>,
    pub org_id: String,
    /// Under a `locked` egress policy, `read_only` refuses write requests and
    /// narrows the OIDC exchange to `write_scope: ""`.
    pub read_only: bool,
    pub read_scopes: Option<Vec<String>>,
    /// Resolved active write scope for session environment inspection
    /// (`CODEWIRE_CACHE_WRITE_SCOPE`), omitted when `read_only` is true.
    pub active_write_scope: Option<String>,
    /// Ordered active read scopes for session environment inspection
    /// (`CODEWIRE_CACHE_READ_SCOPES`).
    pub active_read_scopes: Vec<String>,
    /// Optional Linux peer UID permitted to connect to the loopback socket
    /// (verified via `NETLINK_SOCK_DIAG`). When `Some`, unauthorized local UIDs
    /// are rejected at TCP accept in addition to the per-instance URL token.
    pub allowed_uid: Option<u32>,
}

impl CacheProxyConfig {
    fn upstream_base(&self) -> &str {
        self.cache_endpoint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.cache_origin)
            .trim_end_matches('/')
    }
}

struct CachedBearer {
    token: Zeroizing<String>,
    expires_at: i64,
}

struct ProxyState<S> {
    config: CacheProxyConfig,
    auth_token: Zeroizing<String>,
    identity: Arc<IdentityTokens<S>>,
    http: reqwest::Client,
    bearer: Mutex<Option<CachedBearer>>,
}

struct CachePeerListener {
    inner: TcpListener,
    allowed_uid: Option<u32>,
}

impl axum::serve::Listener for CachePeerListener {
    type Io = TcpStream;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            match self.inner.accept().await {
                Ok((stream, address)) => {
                    let authorized = match self.allowed_uid {
                        Some(uid) => {
                            crate::loopback_peer::is_authorized_tcp_peer(&stream, address, uid)
                        }
                        None => address.ip().is_loopback(),
                    };
                    if authorized {
                        return (stream, address);
                    }
                }
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.inner.local_addr()
    }
}

#[derive(Serialize)]
struct ExchangePayload<'a> {
    org_id: &'a str,
    jwt: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    write_scope: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    read_scopes: Option<&'a [String]>,
}

#[derive(Deserialize)]
struct ExchangeReply {
    token: String,
    expires_at: i64,
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

impl<S: IdentityTokenSource> ProxyState<S> {
    async fn current_bearer(&self, force_refresh: bool) -> Result<Zeroizing<String>, StatusCode> {
        let now = unix_now();
        let mut guard = self.bearer.lock().await;
        if !force_refresh
            && let Some(ref cached) = *guard
            && cached.expires_at.saturating_sub(REFRESH_MARGIN_SECS) > now
        {
            return Ok(cached.token.clone());
        }

        let audience = format!(
            "{}/orgs/{}",
            self.config.cache_origin.trim_end_matches('/'),
            self.config.org_id
        );
        let oidc = self
            .identity
            .token(&audience)
            .await
            .map_err(|_| StatusCode::UNAUTHORIZED)?;

        let exchange_url = format!("{}/v1/auth/oidc/exchange", self.config.upstream_base());
        let payload = ExchangePayload {
            org_id: &self.config.org_id,
            jwt: oidc.token.as_str(),
            write_scope: self.config.read_only.then_some(""),
            read_scopes: self.config.read_scopes.as_deref(),
        };

        let resp = self
            .http
            .post(&exchange_url)
            .json(&payload)
            .send()
            .await
            .map_err(|_| StatusCode::BAD_GATEWAY)?;

        if resp.status() == reqwest::StatusCode::FORBIDDEN {
            return Err(StatusCode::FORBIDDEN);
        }
        if !resp.status().is_success() {
            return Err(StatusCode::UNAUTHORIZED);
        }

        let reply: ExchangeReply = resp.json().await.map_err(|_| StatusCode::BAD_GATEWAY)?;
        let token = Zeroizing::new(reply.token);
        *guard = Some(CachedBearer {
            token: token.clone(),
            expires_at: reply.expires_at,
        });
        Ok(token)
    }

    async fn invalidate_bearer(&self) {
        let mut guard = self.bearer.lock().await;
        *guard = None;
    }
}

/// Running loopback cache proxy bound to `127.0.0.1:<ephemeral>`.
pub struct CacheLoopbackProxy {
    local_addr: SocketAddr,
    auth_token: Zeroizing<String>,
    active_write_scope: Option<String>,
    active_read_scopes: Vec<String>,
    task: tokio::task::JoinHandle<()>,
}

impl CacheLoopbackProxy {
    pub async fn spawn<S: IdentityTokenSource>(
        config: CacheProxyConfig,
        identity: Arc<IdentityTokens<S>>,
    ) -> io::Result<Self> {
        let tls = codewire_tls::pq_client_config(true).map_err(io::Error::other)?;
        let http = reqwest::Client::builder()
            .use_preconfigured_tls(tls)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(120))
            .build()
            .map_err(io::Error::other)?;

        let active_write_scope = (!config.read_only)
            .then(|| {
                config
                    .active_write_scope
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
            })
            .flatten();
        let active_read_scopes: Vec<String> = config
            .active_read_scopes
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();

        let auth_token = Zeroizing::new(uuid::Uuid::new_v4().simple().to_string());
        let allowed_uid = config.allowed_uid;
        let state = Arc::new(ProxyState {
            config,
            auth_token: auth_token.clone(),
            identity,
            http,
            bearer: Mutex::new(None),
        });

        let app = Router::new()
            .route("/_cw/{token}/v1/webdav", any(forward_request::<S>))
            .route("/_cw/{token}/v1/webdav/", any(forward_request::<S>))
            .route("/_cw/{token}/v1/webdav/{*path}", any(forward_request::<S>))
            .route("/_cw/{token}/v1/cas/{sha256}", any(forward_request::<S>))
            .fallback(|| async { StatusCode::UNAUTHORIZED })
            .with_state(state);

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let local_addr = listener.local_addr()?;
        let peer_listener = CachePeerListener {
            inner: listener,
            allowed_uid,
        };
        let task = tokio::spawn(async move {
            let _ = axum::serve(peer_listener, app).await;
        });

        Ok(Self {
            local_addr,
            auth_token,
            active_write_scope,
            active_read_scopes,
            task,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn cache_url(&self) -> String {
        format!(
            "http://{}/_cw/{}",
            self.local_addr,
            self.auth_token.as_str()
        )
    }

    pub fn webdav_endpoint(&self) -> String {
        format!(
            "http://{}/_cw/{}/v1/webdav",
            self.local_addr,
            self.auth_token.as_str()
        )
    }

    /// Environment variables injected into sandbox sessions when cache is attached.
    pub fn session_env_vars(&self) -> Vec<(String, String)> {
        let mut vars = vec![
            ("CODEWIRE_CACHE_URL".to_owned(), self.cache_url()),
            ("SCCACHE_WEBDAV_ENDPOINT".to_owned(), self.webdav_endpoint()),
            (
                "SCCACHE_WEBDAV_DISABLE_CREATE_DIR".to_owned(),
                "true".to_owned(),
            ),
            ("RUSTC_WRAPPER".to_owned(), "sccache".to_owned()),
            ("CARGO_INCREMENTAL".to_owned(), "0".to_owned()),
        ];
        if let Some(ref write_scope) = self.active_write_scope {
            vars.push(("CODEWIRE_CACHE_WRITE_SCOPE".to_owned(), write_scope.clone()));
        }
        if !self.active_read_scopes.is_empty() {
            vars.push((
                "CODEWIRE_CACHE_READ_SCOPES".to_owned(),
                self.active_read_scopes.join(","),
            ));
        }
        vars
    }
}

impl Drop for CacheLoopbackProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn forward_request<S: IdentityTokenSource>(
    State(state): State<Arc<ProxyState<S>>>,
    req: Request,
) -> Response {
    let method = req.method().clone();
    if state.config.read_only {
        if !matches!(method, Method::GET | Method::HEAD) && method.as_str() != "PROPFIND" {
            return StatusCode::FORBIDDEN.into_response();
        }
    } else if !matches!(method, Method::GET | Method::HEAD | Method::PUT)
        && !matches!(method.as_str(), "MKCOL" | "PROPFIND")
    {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }

    let path_and_query = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    let Some(rest) = path_and_query.strip_prefix("/_cw/") else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let Some((presented_token, tail)) = rest.split_once('/') else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    if !bool::from(
        presented_token
            .as_bytes()
            .ct_eq(state.auth_token.as_bytes()),
    ) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let upstream_url = format!("{}/{}", state.config.upstream_base(), tail);

    let body_bytes = match axum::body::to_bytes(req.into_body(), MAX_PROXY_BODY_BYTES).await {
        Ok(b) => b,
        Err(_) => return StatusCode::PAYLOAD_TOO_LARGE.into_response(),
    };

    let Ok(reqwest_method) = reqwest::Method::from_bytes(method.as_str().as_bytes()) else {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    };

    for attempt in 0..2 {
        let token = match state.current_bearer(attempt > 0).await {
            Ok(token) => token,
            Err(status) => return status.into_response(),
        };

        let upstream = state
            .http
            .request(reqwest_method.clone(), &upstream_url)
            .header(header::AUTHORIZATION, format!("Bearer {}", token.as_str()))
            .body(body_bytes.clone())
            .send()
            .await;

        let resp = match upstream {
            Ok(resp) => resp,
            Err(_) => return StatusCode::BAD_GATEWAY.into_response(),
        };

        if resp.status() == reqwest::StatusCode::UNAUTHORIZED && attempt == 0 {
            state.invalidate_bearer().await;
            continue;
        }

        let status =
            StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
        let content_type = resp.headers().get(header::CONTENT_TYPE).cloned();
        let content_length = resp.headers().get(header::CONTENT_LENGTH).cloned();
        let bytes = match resp.bytes().await {
            Ok(b) => b,
            Err(_) => return StatusCode::BAD_GATEWAY.into_response(),
        };

        let mut builder = Response::builder().status(status);
        if let Some(ct) = content_type {
            builder = builder.header(header::CONTENT_TYPE, ct);
        }
        if let Some(cl) = content_length {
            builder = builder.header(header::CONTENT_LENGTH, cl);
        }
        return builder
            .body(Body::from(bytes))
            .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
    }

    StatusCode::UNAUTHORIZED.into_response()
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::Json;
    use axum::routing::{get, post};
    use serde_json::json;

    use super::*;
    use crate::identity_socket::{IdentityRefusal, IdentityTokenSource, IssuedIdentityToken};

    struct FakeSource {
        calls: AtomicUsize,
    }

    impl IdentityTokenSource for FakeSource {
        async fn issue(&self, resource: &str) -> Result<IssuedIdentityToken, IdentityRefusal> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(IssuedIdentityToken {
                token: Zeroizing::new(format!("oidc-jwt-for-{resource}")),
                expires_at: unix_now() + 600,
            })
        }
    }

    #[derive(Deserialize)]
    struct MockExchangeReq {
        org_id: String,
    }

    #[tokio::test]
    async fn loopback_proxy_exchanges_token_forwards_webdav_and_enforces_read_only() {
        let exchange_count = Arc::new(AtomicUsize::new(0));
        let exchange_count_c = exchange_count.clone();

        let upstream = Router::new()
            .route(
                "/v1/auth/oidc/exchange",
                post(move |Json(body): Json<MockExchangeReq>| {
                    let c = exchange_count_c.clone();
                    async move {
                        c.fetch_add(1, Ordering::SeqCst);
                        assert_eq!(body.org_id, "org-1");
                        Json(json!({
                            "token": "cache-bearer-v1",
                            "expires_at": unix_now() + 1800
                        }))
                    }
                }),
            )
            .route(
                "/v1/webdav/{*path}",
                get(|headers: axum::http::HeaderMap| async move {
                    if headers
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        == Some("Bearer cache-bearer-v1")
                    {
                        (StatusCode::OK, "cached-bytes")
                    } else {
                        (StatusCode::UNAUTHORIZED, "unauthorized")
                    }
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = listener.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let _ = axum::serve(listener, upstream).await;
        });

        let source = FakeSource {
            calls: AtomicUsize::new(0),
        };
        let identity = Arc::new(IdentityTokens::new(source));

        let proxy = CacheLoopbackProxy::spawn(
            CacheProxyConfig {
                cache_origin: format!("http://{upstream_addr}"),
                cache_endpoint: None,
                org_id: "org-1".to_owned(),
                read_only: true,
                read_scopes: Some(vec!["main".to_owned()]),
                active_write_scope: None,
                active_read_scopes: vec!["main".to_owned()],
                allowed_uid: Some(crate::loopback_peer::current_euid()),
            },
            identity,
        )
        .await
        .unwrap();

        let client = reqwest::Client::new();
        // GET succeeds with transparently exchanged Bearer token.
        let resp = client
            .get(format!("{}/obj1", proxy.webdav_endpoint()))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        assert_eq!(resp.text().await.unwrap(), "cached-bytes");
        assert_eq!(exchange_count.load(Ordering::SeqCst), 1);

        // Second GET reuses cached bearer token.
        let resp2 = client
            .get(format!("{}/obj1", proxy.webdav_endpoint()))
            .send()
            .await
            .unwrap();
        assert_eq!(resp2.status(), reqwest::StatusCode::OK);
        assert_eq!(exchange_count.load(Ordering::SeqCst), 1);

        // PUT is refused locally under read_only (`locked` policy).
        let put_resp = client
            .put(format!("{}/obj1", proxy.webdav_endpoint()))
            .body("attempt")
            .send()
            .await
            .unwrap();
        assert_eq!(put_resp.status(), reqwest::StatusCode::FORBIDDEN);

        // MKCOL on WebDAV root is also refused locally under read_only.
        let mkcol = reqwest::Method::from_bytes(b"MKCOL").unwrap();
        let mkcol_resp = client
            .request(mkcol.clone(), format!("{}/", proxy.webdav_endpoint()))
            .send()
            .await
            .unwrap();
        assert_eq!(mkcol_resp.status(), reqwest::StatusCode::FORBIDDEN);

        upstream_task.abort();
    }

    #[tokio::test]
    async fn proxy_forwards_webdav_root_mkcol_when_writable() {
        let upstream = Router::new()
            .route(
                "/v1/auth/oidc/exchange",
                post(|body: axum::body::Bytes| async move {
                    let parsed: serde_json::Value =
                        serde_json::from_slice(&body).expect("valid exchange json");
                    assert_eq!(
                        parsed["jwt"].as_str(),
                        Some("oidc-jwt-for-https://cache.codewire.sh/orgs/org-1")
                    );
                    Json(serde_json::json!({
                        "token": "cache-bearer-rw",
                        "expires_at": unix_now() + 1800,
                    }))
                }),
            )
            .route(
                "/v1/webdav/",
                any(|req: Request| async move {
                    if req.method().as_str() == "MKCOL"
                        && req
                            .headers()
                            .get(header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            == Some("Bearer cache-bearer-rw")
                    {
                        StatusCode::CREATED
                    } else {
                        StatusCode::BAD_REQUEST
                    }
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = listener.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let _ = axum::serve(listener, upstream).await;
        });

        let source = FakeSource {
            calls: AtomicUsize::new(0),
        };
        let identity = Arc::new(IdentityTokens::new(source));

        let proxy = CacheLoopbackProxy::spawn(
            CacheProxyConfig {
                cache_origin: "https://cache.codewire.sh".to_owned(),
                cache_endpoint: Some(format!("http://{upstream_addr}")),
                org_id: "org-1".to_owned(),
                read_only: false,
                read_scopes: None,
                active_write_scope: Some("shared/rust".to_owned()),
                active_read_scopes: vec!["shared/rust".to_owned(), "main".to_owned()],
                allowed_uid: Some(crate::loopback_peer::current_euid()),
            },
            identity,
        )
        .await
        .unwrap();

        let client = reqwest::Client::new();
        let mkcol = reqwest::Method::from_bytes(b"MKCOL").unwrap();
        let resp = client
            .request(mkcol, format!("{}/", proxy.webdav_endpoint()))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::CREATED);

        upstream_task.abort();
    }

    #[test]
    fn proxy_tls_prefers_post_quantum_x25519mlkem768() {
        let provider = codewire_tls::pq_crypto_provider();
        assert_eq!(
            provider
                .kx_groups
                .first()
                .map(|g| format!("{:?}", g.name())),
            Some("X25519MLKEM768".to_owned()),
            "CacheLoopbackProxy must prefer X25519MLKEM768 first"
        );
        assert!(codewire_tls::pq_client_config(true).is_ok());
    }

    #[tokio::test]
    async fn loopback_proxy_rejects_unauthenticated_and_wrong_token_requests() {
        let exchange_count = Arc::new(AtomicUsize::new(0));
        let exchange_count_c = exchange_count.clone();

        let upstream = Router::new()
            .route(
                "/v1/auth/oidc/exchange",
                post(move || {
                    let c = exchange_count_c.clone();
                    async move {
                        c.fetch_add(1, Ordering::SeqCst);
                        Json(json!({
                            "token": "cache-bearer-v1",
                            "expires_at": unix_now() + 1800
                        }))
                    }
                }),
            )
            .route("/v1/webdav/{*path}", get(|| async { StatusCode::OK }));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = listener.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let _ = axum::serve(listener, upstream).await;
        });

        let identity = Arc::new(IdentityTokens::new(FakeSource {
            calls: AtomicUsize::new(0),
        }));
        let proxy = CacheLoopbackProxy::spawn(
            CacheProxyConfig {
                cache_origin: format!("http://{upstream_addr}"),
                cache_endpoint: None,
                org_id: "org-1".to_owned(),
                read_only: true,
                read_scopes: None,
                active_write_scope: None,
                active_read_scopes: vec!["main".to_owned()],
                allowed_uid: Some(crate::loopback_peer::current_euid()),
            },
            identity,
        )
        .await
        .unwrap();

        let client = reqwest::Client::new();
        let no_token = client
            .get(format!("http://{}/v1/webdav/obj1", proxy.local_addr()))
            .send()
            .await
            .unwrap();
        assert_eq!(no_token.status(), reqwest::StatusCode::UNAUTHORIZED);

        let wrong_token = client
            .get(format!(
                "http://{}/_cw/00000000000000000000000000000000/v1/webdav/obj1",
                proxy.local_addr()
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(wrong_token.status(), reqwest::StatusCode::UNAUTHORIZED);
        assert_eq!(exchange_count.load(Ordering::SeqCst), 0);

        let valid = client
            .get(format!("{}/obj1", proxy.webdav_endpoint()))
            .send()
            .await
            .unwrap();
        assert_eq!(valid.status(), reqwest::StatusCode::OK);
        assert_eq!(exchange_count.load(Ordering::SeqCst), 1);

        upstream_task.abort();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn loopback_proxy_rejects_unauthorized_peer_uid() {
        let exchange_count = Arc::new(AtomicUsize::new(0));
        let exchange_count_c = exchange_count.clone();
        let upstream = Router::new().route(
            "/v1/auth/oidc/exchange",
            post(move || {
                let c = exchange_count_c.clone();
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    Json(json!({
                        "token": "cache-bearer-v1",
                        "expires_at": unix_now() + 1800
                    }))
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = listener.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let _ = axum::serve(listener, upstream).await;
        });

        let identity = Arc::new(IdentityTokens::new(FakeSource {
            calls: AtomicUsize::new(0),
        }));
        let proxy = CacheLoopbackProxy::spawn(
            CacheProxyConfig {
                cache_origin: format!("http://{upstream_addr}"),
                cache_endpoint: None,
                org_id: "org-1".to_owned(),
                read_only: true,
                read_scopes: None,
                active_write_scope: None,
                active_read_scopes: vec!["main".to_owned()],
                allowed_uid: Some(crate::loopback_peer::current_euid().wrapping_add(1)),
            },
            identity,
        )
        .await
        .unwrap();

        let client = reqwest::Client::new();
        let result = client
            .get(format!("{}/obj1", proxy.webdav_endpoint()))
            .send()
            .await;
        assert!(
            result.is_err(),
            "unauthorized peer UID must be rejected at TCP accept even with valid URL token"
        );
        assert_eq!(exchange_count.load(Ordering::SeqCst), 0);

        upstream_task.abort();
    }
}
