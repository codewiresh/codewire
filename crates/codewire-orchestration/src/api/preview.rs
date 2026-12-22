//! Host-based app preview proxy, ported from `environment_preview.go`.

use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Request, StatusCode, header};
use axum::middleware::Next;
use axum::response::Response;
use futures_util::{TryStream, TryStreamExt};
use sqlx::Row;

use std::sync::Arc;

use super::ApiState;
use super::environments::require_environment_access;
use super::prepare::plain_error;
use super::terminal::authenticate_socket_request;
use crate::sandbox::template::{WORKSPACE_DAEMON_PORT, workspace_daemon_service_name};

const PREVIEW_SERVICE_HEADER: &str = "x-codewire-service";
const PREVIEW_SERVICE_NAME: &str = "codewire-orchestration";
const SUSPEND_WAKE_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
const PREVIEW_UPSTREAM_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
const PREVIEW_UPSTREAM_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

pub(crate) mod authorization;
mod browser;
mod error_page;
mod guard;
mod headers;
mod upstream;
mod websocket;

use error_page::PreviewFailure;

pub use upstream::PreviewUpstream;

/// Authorize one target, then return its response to the browser. A workload
/// redirect must never cause the service to fetch another internal origin.
pub fn http_client() -> Result<reqwest::Client, reqwest::Error> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(PREVIEW_UPSTREAM_CONNECT_TIMEOUT)
        .read_timeout(PREVIEW_UPSTREAM_READ_TIMEOUT)
        .build()
}

#[derive(Debug, Clone)]
struct PreviewTarget {
    port_id: String,
    port: i32,
    env_id: String,
    access: String,
    created_by: String,
    state: String,
    suspended: bool,
    hibernated: bool,
    pod_ip: String,
    /// The Pod's namespace, which names its daemon's Service.
    namespace: String,
    isolation_tier: String,
    /// Whether the organization admits streams: not once its deletion has
    /// started or failed (#3586).
    org_admits_streams: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PreviewHostMatch {
    org_id: String,
    label: String,
    env_prefix: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PreviewHostError {
    Invalid,
    Internal,
    NotFound,
}

/// `app`, the public router with its standard middleware, behind the preview
/// proxy. A request on a preview host is answered before `app`'s request span
/// exists, so no visitor's trace context reaches it (docs/CONFIGURATION.md,
/// "Tracing"). `main` and the trace test both mount the proxy through this, so
/// the test holds the order `main` serves.
pub fn mount_outside(app: axum::Router, state: ApiState) -> axum::Router {
    app.layer(axum::middleware::from_fn_with_state(
        state,
        preview_proxy_middleware,
    ))
}

/// Intercepts `*.PREVIEW_BASE_DOMAIN` requests before normal API routing.
/// Non-preview hosts pass through to the orchestration router unchanged.
async fn preview_proxy_middleware(
    State(state): State<ApiState>,
    mut request: Request<Body>,
    next: Next,
) -> Response {
    let Some(host) = request_host(request.headers(), request.uri()).map(str::to_string) else {
        return next.run(request).await;
    };
    if !is_preview_host(&host, &state.preview_base_domain) {
        return next.run(request).await;
    }
    if request.uri().path() == browser::CALLBACK_PATH {
        let context = authorization::PreviewContext::from(&state);
        return match authorization::callback(&context, request, &host).await {
            Ok(response) => authorization::no_store(response),
            Err(response) if response.status() == StatusCode::FORBIDDEN => {
                authorization::denied_page(&context)
            }
            Err(response) => authorization::no_store(response),
        };
    }
    if request.uri().path().starts_with("/.codewire/") {
        return preview_error(StatusCode::NOT_FOUND, "preview endpoint not found");
    }

    let Some(preview_slot) = state.preview_upstream.try_acquire_preview_slot(&host) else {
        let mut response = preview_error(
            StatusCode::TOO_MANY_REQUESTS,
            "preview concurrency limit exceeded; retry shortly",
        );
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
        return response;
    };

    let upgrade = websocket::inspect_upgrade(&mut request);
    let method = request.method().clone();
    let uri = request.uri().clone();
    let headers = request.headers().clone();
    let body = request.into_body();
    let is_browser = browser::top_level_navigation(&method, &headers);

    let host_match = match resolve_preview_host_with(
        &state.pool,
        &state.org_slugs,
        &state.preview_base_domain,
        &host,
    )
    .await
    {
        Ok(Some(m)) => m,
        Ok(None) => return next.run(passed_on_without_headers(method, uri, body)).await,
        Err(PreviewHostError::Invalid) => {
            return preview_error(StatusCode::BAD_REQUEST, "invalid preview hostname");
        }
        Err(PreviewHostError::Internal) => {
            return preview_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        }
        Err(PreviewHostError::NotFound) => {
            return preview_error(StatusCode::NOT_FOUND, "preview hostname not found");
        }
    };

    let target_result = match state.preview_upstream.cached_target(&host_match) {
        Some(cached) => cached,
        None => {
            let fresh = resolve_preview_target(&state.pool, &host_match).await;
            state.preview_upstream.cache_target(&host_match, &fresh);
            fresh
        }
    };
    let target = match target_result {
        Ok(target) => target,
        Err(err) => return err.into_response(&state, is_browser),
    };

    if target.isolation_tier == "confidential" && !state.confidential_storage_flags.enabled {
        return preview_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "confidential persistent storage is disabled",
        );
    }

    let (platform_bearer, authenticated_user) =
        match authorize_request(&state, &method, &uri, &headers, &host, &host_match, &target).await
        {
            Ok(result) => result,
            Err(response) => return response,
        };

    // Signed-in preview visits wake a hibernated Sandbox on access (#6647,
    // `docs/dev/SANDBOX-SLEEP.md`, "Restoring a hibernated Sandbox"). Public
    // unauthenticated visits never start a hibernated Sandbox.
    let target = if target.state != "running" {
        match wake_hibernated_preview_target(
            &state,
            &host_match,
            &target,
            authenticated_user.as_ref(),
            is_browser,
        )
        .await
        {
            Ok(ready) => ready,
            Err(response) => return response,
        }
    } else {
        // Wake a suspended Sandbox before forwarding through PreviewUpstream's
        // pooled ForwardTcp connections, which otherwise reuse an already-open
        // TCP stream without triggering Pod port 7777 accept().
        if target.suspended {
            wake_suspended_preview_target(&target).await;
        }
        target
    };

    match upgrade {
        websocket::UpgradeRequest::Invalid(message) => {
            preview_error(StatusCode::BAD_REQUEST, message)
        }
        websocket::UpgradeRequest::WebSocket { key, on_upgrade } => {
            let Some(revalidation_auth) =
                websocket::revalidation_auth(&headers, &target, platform_bearer)
            else {
                return preview_sign_in_required();
            };
            websocket::proxy_websocket(
                &state,
                &uri,
                &headers,
                platform_bearer,
                &host,
                host_match,
                target,
                key,
                on_upgrade,
                preview_slot,
                revalidation_auth,
            )
            .await
        }
        websocket::UpgradeRequest::None => {
            proxy_to_preview_target(
                &state,
                method,
                uri,
                headers,
                platform_bearer,
                is_browser,
                body,
                &host,
                &target,
            )
            .await
        }
    }
}

/// Wakes a suspended `standard` Sandbox by opening a fresh TCP connection to
/// its daemon Service on port 7777 so `pod-runtime`'s `accept()` resumes the VM
/// even when `PreviewUpstream` reuses an existing pooled connection.
async fn wake_suspended_preview_target(target: &PreviewTarget) {
    let namespace = target.namespace.trim();
    if namespace.is_empty() {
        return;
    }
    let address = format!(
        "{}.{namespace}.svc.cluster.local:{WORKSPACE_DAEMON_PORT}",
        workspace_daemon_service_name(&target.env_id)
    );
    wake_suspended_daemon_address(&target.env_id, &address).await;
}

async fn wake_suspended_daemon_address(env_id: &str, address: &str) -> bool {
    match tokio::time::timeout(
        SUSPEND_WAKE_CONNECT_TIMEOUT,
        tokio::net::TcpStream::connect(address),
    )
    .await
    {
        Ok(Ok(_stream)) => true,
        Ok(Err(error)) => {
            tracing::warn!(
                environment_id = %env_id,
                error = %error,
                "preview wake dial to suspended sandbox daemon failed"
            );
            false
        }
        Err(_) => {
            tracing::warn!(
                environment_id = %env_id,
                "preview wake dial to suspended sandbox daemon timed out"
            );
            false
        }
    }
}

/// Starts a hibernated Sandbox for a signed-in authorized preview visitor and
/// waits briefly for its Pod to become reachable. Refuses unauthenticated
/// visitors so public URLs cannot wake hibernated compute without a session.
#[expect(clippy::result_large_err, reason = "the error is the HTTP response")]
async fn wake_hibernated_preview_target(
    state: &ApiState,
    host_match: &PreviewHostMatch,
    target: &PreviewTarget,
    authenticated_user: Option<&codewire_server_core::auth::AuthUser>,
    is_browser: bool,
) -> Result<PreviewTarget, Response> {
    if !target.hibernated {
        return Err(preview_failure(
            state,
            is_browser,
            PreviewFailure::SandboxNotRunning,
        ));
    }
    let Some(user) = authenticated_user else {
        return Err(preview_failure(
            state,
            is_browser,
            PreviewFailure::SandboxHibernated,
        ));
    };
    if let Err(err) =
        super::environments::start_environment_core(state, user, &host_match.org_id, &target.env_id)
            .await
    {
        // Another concurrent request may already have transitioned the
        // environment out of `stopped`; only treat genuine refusals as errors.
        let already_starting = matches!(
            &err,
            codewire_server_core::AppError::Coded { code, .. } if *code == "invalid_state"
        );
        if !already_starting {
            return Err(preview_failure(
                state,
                is_browser,
                PreviewFailure::SandboxRestoreFailed,
            ));
        }
    }
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(25);
    loop {
        if let Ok(refreshed) = resolve_preview_target(&state.pool, host_match).await
            && refreshed.state == "running"
            && !refreshed.pod_ip.trim().is_empty()
        {
            return Ok(refreshed);
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(preview_failure(
                state,
                is_browser,
                PreviewFailure::SandboxRestoring,
            ));
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
}

/// The proxy's decision on who may make this request, before it reaches the
/// workload. A private or confidential preview authenticates and authorizes
/// its caller; a public one has no caller to check. Returns `(platform_bearer,
/// authenticated_user)` where `platform_bearer` is true when the proxy
/// authenticated with the request's Bearer credential, which then stops here
/// instead of reaching the workload; `Err` is the refusal.
#[expect(clippy::result_large_err, reason = "the error is the HTTP response")]
async fn authorize_request(
    state: &ApiState,
    method: &axum::http::Method,
    uri: &axum::http::Uri,
    headers: &HeaderMap,
    host: &str,
    host_match: &PreviewHostMatch,
    target: &PreviewTarget,
) -> Result<(bool, Option<codewire_server_core::auth::AuthUser>), Response> {
    if target.access == "public" && target.isolation_tier != "confidential" {
        // A public preview has no caller to check, so once its organization's
        // deletion starts every request to it is refused (#3586).
        if !target.org_admits_streams {
            return Err(authorization::organization_deleting(
                &authorization::PreviewContext::from(state),
                method,
                headers,
            ));
        }
        return Ok((false, None));
    }
    let mut platform_bearer = false;
    if browser::service_worker_script(headers) {
        return Err(preview_error(
            StatusCode::FORBIDDEN,
            "service workers are not available on private previews",
        ));
    }
    let grant = match authorization::grant_user(
        &authorization::PreviewContext::from(state),
        headers,
        host,
        host_match,
        target,
    )
    .await
    {
        Ok(user) => user,
        Err(response) => return Err(response),
    };
    let preview_origin = format!("https://{host}");
    if grant.is_some()
        && (!browser::safe_cookie_request(method, headers, &preview_origin)
            || (websocket::is_websocket_upgrade_header(headers)
                && !browser::exact_origin(headers, &preview_origin)))
    {
        return Err(preview_error(
            StatusCode::FORBIDDEN,
            "preview request origin denied",
        ));
    }
    // The account session cookie is host-only on the dashboard origin, so
    // one sent to a preview host was planted by another preview. Only the
    // preview grant or a Bearer credential authenticates here.
    let authenticated = match grant {
        Some(user) => Ok(user),
        None => {
            let mut bearer_only = headers.clone();
            bearer_only.remove(header::COOKIE);
            platform_bearer = bearer_only.contains_key(header::AUTHORIZATION);
            authenticate_socket_request(state, &bearer_only, "").await
        }
    };
    let user = match authenticated {
        Ok(user) => user,
        Err(response) if response.status() == StatusCode::UNAUTHORIZED => {
            // Only an actual top-level browser navigation starts sign-in.
            // API requests, POST bodies and upgrade handshakes fail closed.
            if !browser::top_level_navigation(method, headers) {
                return Err(preview_sign_in_required());
            }
            return Err(
                match authorization::start(
                    &authorization::PreviewContext::from(state),
                    host_match,
                    target,
                    host,
                    uri.path_and_query()
                        .map(|value| value.as_str())
                        .unwrap_or("/"),
                )
                .await
                {
                    Ok(response) | Err(response) => response,
                },
            );
        }
        Err(response) => return Err(response),
    };

    authorization::authorize_proxy_user(
        &authorization::PreviewContext::from(state),
        method,
        headers,
        &user,
        host_match,
        target,
    )
    .await?;
    Ok((platform_bearer, Some(user)))
}

/// A request on a preview host that names no preview, as the API router gets
/// it: with no header. Its headers are a preview visitor's, so none reaches
/// the router's request span, which would continue the trace in a
/// `traceparent` (docs/CONFIGURATION.md, "Tracing").
fn passed_on_without_headers(
    method: axum::http::Method,
    uri: axum::http::Uri,
    body: Body,
) -> Request<Body> {
    Request::builder()
        .method(method)
        .uri(uri)
        .body(body)
        .expect("request rebuild")
}

fn request_host<'a>(headers: &'a HeaderMap, uri: &'a axum::http::Uri) -> Option<&'a str> {
    headers
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .or_else(|| uri.authority().map(|a| a.as_str()))
}

fn is_preview_host(host: &str, base_domain: &str) -> bool {
    preview_subdomain(host, base_domain).is_some()
}

fn preview_subdomain(host: &str, base_domain: &str) -> Option<String> {
    let base = normalize_dns_name(base_domain);
    if base.is_empty() {
        return None;
    }
    let host = normalize_dns_name(strip_port(host));
    let suffix = format!(".{base}");
    host.strip_suffix(&suffix).map(str::to_string)
}

fn strip_port(host: &str) -> &str {
    host.rsplit_once(':').map(|(h, _)| h).unwrap_or(host)
}

fn normalize_dns_name(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// A longest-slug-first `(org id, slug)` snapshot exactly as the SQL
/// produces it; see [`match_preview_host`] for why the order is load-bearing.
type OrgSlugSnapshot = Arc<[(String, String)]>;

/// Short-TTL snapshot cache of the `(org id, slug)` list used for preview
/// host resolution (#2505 L5).
///
/// The list is queried on a pre-auth public path for every request to a
/// preview host; before this cache that was one full-table organizations
/// scan per request. Snapshots keep the SQL's longest-slug-first order, the
/// order [`match_preview_host`] iterates, so matching cannot drift with the
/// cache.
///
/// Staleness is bounded by `ttl` (5s in production). A just-created org's
/// preview hosts may not resolve for one TTL window, and a just-renamed one
/// may still match its previous slug for one window. Neither crosses orgs:
/// the target lookup that follows is keyed by org id in the database.
#[derive(Debug)]
pub struct OrgSlugCache {
    ttl: std::time::Duration,
    inner: tokio::sync::RwLock<Option<(std::time::Instant, OrgSlugSnapshot)>>,
}

impl OrgSlugCache {
    pub fn new(ttl: std::time::Duration) -> Self {
        Self {
            ttl,
            inner: tokio::sync::RwLock::new(None),
        }
    }

    /// The cached org list, refreshing from `pool` when absent or stale.
    /// Concurrent misses share one refresh via the write lock; a failed
    /// refresh propagates the error without caching anything.
    pub(crate) async fn get(
        &self,
        pool: &sqlx::PgPool,
    ) -> Result<OrgSlugSnapshot, PreviewHostError> {
        {
            let read = self.inner.read().await;
            if let Some((at, snapshot)) = read.as_ref()
                && at.elapsed() < self.ttl
            {
                return Ok(snapshot.clone());
            }
        }
        let mut write = self.inner.write().await;
        // Double-checked: another waiter may have refreshed while we queued.
        if let Some((at, snapshot)) = write.as_ref()
            && at.elapsed() < self.ttl
        {
            return Ok(snapshot.clone());
        }
        let rows = sqlx::query("SELECT id, slug FROM organizations ORDER BY length(slug) DESC")
            .fetch_all(pool)
            .await
            .map_err(|_| PreviewHostError::Internal)?;
        let snapshot: OrgSlugSnapshot = rows
            .iter()
            .filter_map(|row| {
                let id: String = row.try_get("id").ok()?;
                let slug: String = row.try_get("slug").ok()?;
                Some((id, slug))
            })
            .collect::<Vec<_>>()
            .into();
        *write = Some((std::time::Instant::now(), snapshot.clone()));
        Ok(snapshot)
    }
}

/// Uncached resolution (one organizations query per call). Production paths
/// go through [`resolve_preview_host_with`]; this remains for tests that
/// must observe database writes immediately.
#[cfg(test)]
async fn resolve_preview_host(
    pool: &sqlx::PgPool,
    base_domain: &str,
    host: &str,
) -> Result<Option<PreviewHostMatch>, PreviewHostError> {
    let rows = sqlx::query("SELECT id, slug FROM organizations ORDER BY length(slug) DESC")
        .fetch_all(pool)
        .await
        .map_err(|_| PreviewHostError::Internal)?;
    let orgs = rows.iter().filter_map(|row| {
        let id: String = row.try_get("id").ok()?;
        let slug: String = row.try_get("slug").ok()?;
        Some((id, slug))
    });
    match_preview_host(host, base_domain, orgs)
}

async fn resolve_preview_host_with(
    pool: &sqlx::PgPool,
    cache: &OrgSlugCache,
    base_domain: &str,
    host: &str,
) -> Result<Option<PreviewHostMatch>, PreviewHostError> {
    let orgs = cache.get(pool).await?;
    match_preview_host(host, base_domain, orgs.iter().cloned())
}

fn match_preview_host<I>(
    host: &str,
    base_domain: &str,
    orgs: I,
) -> Result<Option<PreviewHostMatch>, PreviewHostError>
where
    I: IntoIterator<Item = (String, String)>,
{
    let Some(subdomain) = preview_subdomain(host, base_domain) else {
        return Ok(None);
    };
    if !subdomain.contains('-') {
        return Err(PreviewHostError::Invalid);
    }

    for (org_id, org_slug) in orgs {
        let suffix = format!("-{}", normalize_dns_name(&org_slug));
        let Some(remainder) = subdomain.strip_suffix(&suffix) else {
            continue;
        };
        let Some((label, env_prefix)) = remainder.rsplit_once('-') else {
            continue;
        };
        if !label.is_empty() && env_prefix.len() == 5 {
            return Ok(Some(PreviewHostMatch {
                org_id,
                label: label.to_string(),
                env_prefix: env_prefix.to_string(),
            }));
        }
    }

    Err(PreviewHostError::NotFound)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PreviewTargetError {
    NotFound,
    Internal,
    Failure(PreviewFailure),
}

impl PreviewTargetError {
    fn into_response(self, state: &ApiState, is_browser: bool) -> Response {
        match self {
            Self::NotFound => preview_error(StatusCode::NOT_FOUND, "port mapping not found"),
            Self::Internal => preview_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error"),
            Self::Failure(failure) => preview_failure(state, is_browser, failure),
        }
    }
}

impl From<PreviewTargetError> for Response {
    fn from(err: PreviewTargetError) -> Self {
        match err {
            PreviewTargetError::NotFound => {
                preview_error(StatusCode::NOT_FOUND, "port mapping not found")
            }
            PreviewTargetError::Internal => {
                preview_error(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
            }
            PreviewTargetError::Failure(failure) => {
                preview_error(failure.status(), failure.plain_message())
            }
        }
    }
}

async fn resolve_preview_target(
    pool: &sqlx::PgPool,
    host_match: &PreviewHostMatch,
) -> Result<PreviewTarget, PreviewTargetError> {
    let rows = sqlx::query(
        r#"SELECT ep.id AS port_id, ep.port, e.id,
                  ep.access, e.created_by, e.state, e.isolation_tier,
                  e.suspended_at IS NOT NULL AS suspended,
                  e.hibernated_at IS NOT NULL AS hibernated,
                  COALESCE(b.pod_ip, '') AS pod_ip,
                  COALESCE(b.namespace, '') AS namespace,
                  o.deletion_state = 'active' AS org_admits_streams
             FROM environment_ports ep
             JOIN environments e ON e.id = ep.environment_id
             JOIN organizations o ON o.id = e.org_id
             LEFT JOIN sandbox_environment_backend b ON b.environment_id = e.id
            WHERE ep.label = $1
              AND starts_with(e.id, $2)
              AND e.org_id = $3
              AND ep.deletion_requested_at IS NULL
            LIMIT 2"#,
    )
    .bind(&host_match.label)
    .bind(&host_match.env_prefix)
    .bind(&host_match.org_id)
    .fetch_all(pool)
    .await
    .map_err(|_| PreviewTargetError::Internal)?;

    let [row] = rows.as_slice() else {
        return Err(PreviewTargetError::NotFound);
    };

    let state_text: String = row
        .try_get("state")
        .map_err(|_| PreviewTargetError::Internal)?;
    let suspended: bool = row
        .try_get("suspended")
        .map_err(|_| PreviewTargetError::Internal)?;
    let hibernated: bool = row
        .try_get("hibernated")
        .map_err(|_| PreviewTargetError::Internal)?;
    if state_text != "running" && !(state_text == "stopped" && hibernated) {
        return Err(PreviewTargetError::Failure(
            PreviewFailure::SandboxNotRunning,
        ));
    }

    let pod_ip: String = row
        .try_get("pod_ip")
        .map_err(|_| PreviewTargetError::Internal)?;
    if state_text == "running" && pod_ip.trim().is_empty() {
        return Err(PreviewTargetError::Failure(
            PreviewFailure::BackendUnavailable,
        ));
    }

    Ok(PreviewTarget {
        port_id: row
            .try_get("port_id")
            .map_err(|_| PreviewTargetError::Internal)?,
        port: row
            .try_get("port")
            .map_err(|_| PreviewTargetError::Internal)?,
        env_id: row
            .try_get("id")
            .map_err(|_| PreviewTargetError::Internal)?,
        access: row
            .try_get("access")
            .map_err(|_| PreviewTargetError::Internal)?,
        created_by: row
            .try_get("created_by")
            .map_err(|_| PreviewTargetError::Internal)?,
        state: state_text,
        suspended,
        hibernated,
        pod_ip,
        namespace: row
            .try_get("namespace")
            .map_err(|_| PreviewTargetError::Internal)?,
        isolation_tier: row
            .try_get("isolation_tier")
            .map_err(|_| PreviewTargetError::Internal)?,
        org_admits_streams: row
            .try_get("org_admits_streams")
            .map_err(|_| PreviewTargetError::Internal)?,
    })
}

#[allow(clippy::too_many_arguments)]
async fn proxy_to_preview_target(
    state: &ApiState,
    method: axum::http::Method,
    uri: axum::http::Uri,
    headers: HeaderMap,
    platform_bearer: bool,
    is_browser: bool,
    body: Body,
    original_host: &str,
    target: &PreviewTarget,
) -> Response {
    let path_and_query = uri.path_and_query().map(|v| v.as_str()).unwrap_or("/");
    // A request from anyone is use, for idle stop (#3384).
    crate::worker::idle_stop::note_activity(&state.pool, &target.env_id);
    let request_headers = headers::workload_request_headers(&headers, platform_bearer);
    // Through the daemon to the workload's loopback when it can (#4357), so
    // a server bound only to 127.0.0.1 answers; otherwise the Pod's address.
    let response = if let Some(refusal) = reserved_port_refusal(target.port) {
        refusal
    } else if !target.namespace.is_empty()
        && state
            .preview_upstream
            .forwards(&target.namespace, &target.env_id)
            .await
    {
        proxy_forwarded(
            state,
            method,
            path_and_query,
            &request_headers,
            is_browser,
            body,
            original_host,
            target,
        )
        .await
    } else {
        proxy_by_pod_address(
            state,
            method,
            path_and_query,
            &request_headers,
            is_browser,
            body,
            original_host,
            target,
        )
        .await
    };
    if target.access != "public" || target.isolation_tier == "confidential" {
        private_response(response)
    } else {
        response
    }
}

/// Send the request through the environment's daemon, over a pooled
/// connection to the port on the workload's loopback.
#[allow(clippy::too_many_arguments)]
async fn proxy_forwarded(
    state: &ApiState,
    method: axum::http::Method,
    path_and_query: &str,
    request_headers: &HeaderMap,
    is_browser: bool,
    body: Body,
    original_host: &str,
    target: &PreviewTarget,
) -> Response {
    let Ok(port) = u16::try_from(target.port) else {
        return preview_failure(state, is_browser, PreviewFailure::BackendUnreachable);
    };
    let Ok(upstream_uri) =
        PreviewUpstream::uri(&target.namespace, &target.env_id, port, path_and_query)
    else {
        return preview_failure(state, is_browser, PreviewFailure::BackendUnreachable);
    };
    let mut request = Request::builder().method(method).uri(upstream_uri);
    for (name, value) in request_headers.iter() {
        request = request.header(name, value);
    }
    let Ok(request) = request
        .header(header::HOST, original_host)
        .header("x-forwarded-host", original_host)
        .header("x-forwarded-proto", "https")
        .body(body)
    else {
        return preview_failure(state, is_browser, PreviewFailure::BackendUnreachable);
    };
    match state.preview_upstream.send(request).await {
        Ok(response) => {
            let (parts, body) = response.into_parts();
            preview_response_builder(parts.status, &parts.headers, original_host)
                .body(stream_preview_response(
                    http_body_util::BodyExt::into_data_stream(body),
                    target.env_id.clone(),
                ))
                .unwrap_or_else(|_| {
                    preview_failure(state, is_browser, PreviewFailure::BackendUnreachable)
                })
        }
        Err(upstream::UpstreamError::NothingListens(_)) => {
            preview_failure(state, is_browser, PreviewFailure::NothingListens { port })
        }
        Err(error) => {
            tracing::warn!(env = %target.env_id, error = %error, "preview proxy error");
            preview_failure(state, is_browser, PreviewFailure::BackendUnreachable)
        }
    }
}

/// Send the request to the Pod's own address, for a daemon that doesn't
/// forward. A server bound only to loopback doesn't answer this way.
#[allow(clippy::too_many_arguments)]
async fn proxy_by_pod_address(
    state: &ApiState,
    method: axum::http::Method,
    path_and_query: &str,
    request_headers: &HeaderMap,
    is_browser: bool,
    body: Body,
    original_host: &str,
    target: &PreviewTarget,
) -> Response {
    let target_url = format!("http://{}:{}{}", target.pod_ip, target.port, path_and_query);

    let Ok(method) = method.as_str().parse::<reqwest::Method>() else {
        return preview_failure(state, is_browser, PreviewFailure::BackendUnreachable);
    };
    let mut req = state.http_client.request(method, target_url);
    for (name, value) in request_headers.iter() {
        req = req.header(name.as_str(), value.as_bytes());
    }
    req = req
        .header(header::HOST.as_str(), original_host)
        .header("x-forwarded-host", original_host)
        .header("x-forwarded-proto", "https")
        .body(stream_preview_request(body));

    let resp = match req.send().await {
        Ok(resp) => resp,
        Err(err) => {
            tracing::warn!(env = %target.env_id, error = %err, "preview proxy error");
            return preview_failure(state, is_browser, PreviewFailure::BackendUnreachable);
        }
    };

    let status = StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let builder = preview_response_builder(status, resp.headers(), original_host);
    let body = stream_preview_response(resp.bytes_stream(), target.env_id.clone());
    builder
        .body(body)
        .unwrap_or_else(|_| preview_failure(state, is_browser, PreviewFailure::BackendUnreachable))
}

fn private_response(mut response: Response) -> Response {
    // An application cannot opt authenticated content into a shared cache.
    // Apply equally to conditional/304 responses so cached metadata is replaced.
    let headers = response.headers_mut();
    for name in [
        "cache-control",
        "surrogate-control",
        "cdn-cache-control",
        "cloudflare-cdn-cache-control",
    ] {
        headers.insert(
            HeaderName::from_static(name),
            HeaderValue::from_static("private, no-store"),
        );
    }
    headers.insert(header::EXPIRES, HeaderValue::from_static("0"));
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    response
}

fn stream_preview_request(body: Body) -> reqwest::Body {
    reqwest::Body::wrap_stream(body.into_data_stream())
}

fn stream_preview_response<S, E>(stream: S, env_id: String) -> Body
where
    S: TryStream<Ok = Bytes, Error = E> + Send + 'static,
    E: Into<axum::BoxError> + std::fmt::Display + Send + Sync + 'static,
{
    Body::from_stream(stream.map_err(move |error| {
        tracing::warn!(env = %env_id, error = %error, "preview proxy response stream failed");
        error
    }))
}

fn preview_response_builder(
    status: StatusCode,
    headers: &HeaderMap,
    preview_host: &str,
) -> axum::http::response::Builder {
    let mut builder = Response::builder().status(status);
    for (name, value) in headers::browser_response_headers(headers, preview_host).iter() {
        let Ok(name) = HeaderName::from_bytes(name.as_str().as_bytes()) else {
            continue;
        };
        let Ok(value) = HeaderValue::from_bytes(value.as_bytes()) else {
            continue;
        };
        builder = builder.header(name, value);
    }
    builder.header(PREVIEW_SERVICE_HEADER, PREVIEW_SERVICE_NAME)
}

/// What a request for the desktop's port, or the browser's debugging port,
/// gets in place of a connection. They are refused at use as well as at
/// publication, so a row published before they were reserved is not served.
fn reserved_port_refusal(port: i32) -> Option<Response> {
    super::ports::unpublished_port_refusal(port)
        .map(|refusal| preview_error(StatusCode::FORBIDDEN, refusal))
}

fn preview_failure(state: &ApiState, is_browser: bool, failure: PreviewFailure) -> Response {
    error_page::response(
        &state.frontend_url,
        &state.preview_base_domain,
        is_browser,
        failure,
    )
}

fn preview_error(status: StatusCode, message: &'static str) -> Response {
    let mut response = plain_error(status, message);
    response.headers_mut().insert(
        HeaderName::from_static(PREVIEW_SERVICE_HEADER),
        HeaderValue::from_static(PREVIEW_SERVICE_NAME),
    );
    response
}

/// A signed-out request that isn't a browser navigation: it says how to
/// authenticate, with the challenge a 401 carries (RFC 9110 §11.6.1).
fn preview_sign_in_required() -> Response {
    let mut response = preview_error(
        StatusCode::UNAUTHORIZED,
        "sign-in required: open this preview in a browser, or send a Codewire API key as Authorization: Bearer cw_...",
    );
    response.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        HeaderValue::from_static(r#"Bearer realm="Codewire preview""#),
    );
    authorization::no_store(response)
}

fn preview_forbidden(
    context: &authorization::PreviewContext<'_>,
    method: &axum::http::Method,
    headers: &HeaderMap,
    message: &'static str,
) -> Response {
    if browser::top_level_navigation(method, headers) {
        authorization::denied_page(context)
    } else {
        preview_error(StatusCode::FORBIDDEN, message)
    }
}

fn is_hop_by_hop(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    )
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::time::Duration;

    use super::*;
    use futures_util::StreamExt;
    use tokio_stream::wrappers::ReceiverStream;

    #[test]
    fn a_preview_host_request_passed_to_the_api_router_carries_no_header() {
        let request = passed_on_without_headers(
            axum::http::Method::POST,
            "/codewire.v1.EnvironmentService/ListEnvironments"
                .parse()
                .unwrap(),
            Body::empty(),
        );
        assert_eq!(request.method(), axum::http::Method::POST);
        assert_eq!(
            request.uri().path(),
            "/codewire.v1.EnvironmentService/ListEnvironments"
        );
        assert!(request.headers().is_empty());
    }

    #[tokio::test]
    async fn a_published_desktop_port_is_refused_at_use_and_its_neighbours_are_not() {
        let response = reserved_port_refusal(5901).expect("the desktop's port is refused");
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            response.headers()[PREVIEW_SERVICE_HEADER],
            PREVIEW_SERVICE_NAME
        );
        let body = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .unwrap();
        let body = std::str::from_utf8(&body).unwrap();
        assert!(body.contains("SSH local forward"), "{body}");
        let debugging = reserved_port_refusal(9222).expect("the debugging port is refused");
        assert_eq!(debugging.status(), StatusCode::FORBIDDEN);
        for port in [5900, 5902, 9221, 9223, 3000, 2222, -1, 70_000] {
            assert!(reserved_port_refusal(port).is_none(), "{port}");
        }
    }

    #[tokio::test]
    async fn a_signed_out_request_is_told_how_to_sign_in() {
        let response = preview_sign_in_required();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            response.headers()[header::WWW_AUTHENTICATE],
            r#"Bearer realm="Codewire preview""#
        );
        assert_eq!(
            response.headers()[PREVIEW_SERVICE_HEADER],
            PREVIEW_SERVICE_NAME
        );
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let body = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .unwrap();
        let body = std::str::from_utf8(&body).unwrap();
        assert!(body.contains("open this preview in a browser"), "{body}");
        assert!(body.contains("Authorization: Bearer"), "{body}");
    }

    #[tokio::test]
    async fn workload_redirect_is_returned_not_followed_and_stays_private() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        let requests = Arc::new(AtomicUsize::new(0));
        let count = requests.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let destination = format!("http://{address}/must-not-fetch");
        let location = destination.clone();
        let router = axum::Router::new()
            .route(
                "/",
                axum::routing::get(move || async move {
                    (
                        StatusCode::FOUND,
                        [
                            (header::LOCATION, location),
                            (header::CACHE_CONTROL, "public, max-age=86400".into()),
                        ],
                    )
                }),
            )
            .route(
                "/must-not-fetch",
                axum::routing::get(move || async move {
                    count.fetch_add(1, Ordering::SeqCst);
                    "redirect target must not be requested"
                }),
            );
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let result = http_client()
            .unwrap()
            .get(format!("http://{address}/"))
            .timeout(Duration::from_secs(5))
            .send()
            .await;
        server.abort();
        let _ = server.await;
        let upstream = result.expect("synthetic redirect request");
        assert_eq!(upstream.status(), StatusCode::FOUND);
        assert_eq!(requests.load(Ordering::SeqCst), 0);
        let response = private_response(
            preview_response_builder(
                upstream.status(),
                upstream.headers(),
                "web-abcde-org.preview.test",
            )
            .body(Body::empty())
            .unwrap(),
        );
        assert_eq!(response.status(), StatusCode::FOUND);
        assert_eq!(response.headers()[header::LOCATION], destination);
        assert_eq!(
            response.headers()[header::CACHE_CONTROL],
            "private, no-store"
        );
        assert!(
            include_str!("../main.rs")
                .contains("http_client: codewire_orchestration::api::preview::http_client()?")
        );
    }

    #[test]
    fn non_preview_hosts_pass_through() {
        assert_eq!(
            match_preview_host(
                "codewire.localhost",
                "codewire-dev.local",
                [("org1".to_string(), "kind-e2e".to_string())]
            ),
            Ok(None)
        );
    }

    /// #2505 L5 regression: the org-slug snapshot cache must preserve the
    /// longest-slug-first order the SQL produced. Slugs `12345-acme` and
    /// `acme` both suffix-match `web-99999-12345-acme` (`12345-acme` strips
    /// to env prefix `99999`, `acme` to `12345`) and resolve to DIFFERENT
    /// orgs; first match wins, so only the ordering decides which org the
    /// preview host belongs to. A cache that drops or shuffles the order
    /// would silently resolve preview hosts to the wrong organization.
    #[test]
    fn preview_host_matching_depends_on_longest_slug_first_order() {
        let orgs = [
            ("org-long".to_string(), "12345-acme".to_string()),
            ("org-short".to_string(), "acme".to_string()),
        ];
        let host = "web-99999-12345-acme.preview.test";
        let matched = match_preview_host(host, "preview.test", orgs.clone())
            .expect("longest-suffix-first must match")
            .expect("a match must exist");
        assert_eq!(matched.org_id, "org-long");

        // Control: the same set in short-first order resolves to the other
        // org — proving the ordering (not the data) carries the security
        // property.
        let reversed: Vec<(String, String)> = orgs.iter().rev().cloned().collect();
        let matched = match_preview_host(host, "preview.test", reversed)
            .expect("short-first still matches")
            .expect("a match must exist");
        assert_eq!(matched.org_id, "org-short");
    }

    #[test]
    fn invalid_preview_host_without_dash_is_rejected() {
        assert_eq!(
            match_preview_host(
                "web.codewire-dev.local",
                "codewire-dev.local",
                [("org1".to_string(), "kind-e2e".to_string())]
            ),
            Err(PreviewHostError::Invalid)
        );
    }

    #[test]
    fn preview_host_matches_longest_org_slug_and_dashy_label() {
        assert_eq!(
            match_preview_host(
                "api-server-env_1-kind-e2e.codewire-dev.local:8080",
                "codewire-dev.local",
                [
                    ("short".to_string(), "e2e".to_string()),
                    ("long".to_string(), "kind-e2e".to_string())
                ]
            ),
            Ok(Some(PreviewHostMatch {
                org_id: "long".to_string(),
                label: "api-server".to_string(),
                env_prefix: "env_1".to_string()
            }))
        );
    }

    #[tokio::test]
    async fn preview_body_bridges_forward_each_chunk_before_end_of_stream() {
        let (request_tx, request_rx) = tokio::sync::mpsc::channel(1);
        let request = Body::from_stream(ReceiverStream::new(request_rx));
        let mut forwarded_request = Body::new(stream_preview_request(request)).into_data_stream();

        request_tx
            .send(Ok::<_, io::Error>(Bytes::from_static(b"request-one")))
            .await
            .unwrap();
        assert_eq!(
            next_chunk(&mut forwarded_request).await,
            Bytes::from_static(b"request-one")
        );
        request_tx
            .send(Ok::<_, io::Error>(Bytes::from_static(b"request-two")))
            .await
            .unwrap();
        assert_eq!(
            next_chunk(&mut forwarded_request).await,
            Bytes::from_static(b"request-two")
        );

        let (response_tx, response_rx) = tokio::sync::mpsc::channel(1);
        let mut forwarded_response =
            stream_preview_response(ReceiverStream::new(response_rx), "env_test".to_string())
                .into_data_stream();

        response_tx
            .send(Ok::<_, io::Error>(Bytes::from_static(b"response-one")))
            .await
            .unwrap();
        assert_eq!(
            next_chunk(&mut forwarded_response).await,
            Bytes::from_static(b"response-one")
        );
        response_tx
            .send(Ok::<_, io::Error>(Bytes::from_static(b"response-two")))
            .await
            .unwrap();
        assert_eq!(
            next_chunk(&mut forwarded_response).await,
            Bytes::from_static(b"response-two")
        );
    }

    #[test]
    fn private_preview_overrides_hostile_cache_headers_including_not_modified() {
        for status in [StatusCode::OK, StatusCode::NOT_MODIFIED] {
            let mut response = Response::builder()
                .status(status)
                .body(Body::empty())
                .unwrap();
            for name in [
                "cache-control",
                "surrogate-control",
                "cdn-cache-control",
                "cloudflare-cdn-cache-control",
            ] {
                response.headers_mut().append(
                    HeaderName::from_static(name),
                    HeaderValue::from_static("public, max-age=86400"),
                );
                response.headers_mut().append(
                    HeaderName::from_static(name),
                    HeaderValue::from_static("s-maxage=86400"),
                );
            }
            let response = private_response(response);
            assert_eq!(response.status(), status);
            for name in [
                "cache-control",
                "surrogate-control",
                "cdn-cache-control",
                "cloudflare-cdn-cache-control",
            ] {
                assert_eq!(response.headers()[name], "private, no-store");
                assert_eq!(response.headers().get_all(name).iter().count(), 1);
            }
            assert_eq!(response.headers()[header::EXPIRES], "0");
        }
    }

    #[test]
    fn preview_response_preserves_end_to_end_headers_and_filters_hop_by_hop_headers() {
        let headers = HeaderMap::from_iter([
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/event-stream"),
            ),
            (header::CONNECTION, HeaderValue::from_static("keep-alive")),
            (
                HeaderName::from_static("x-upstream"),
                HeaderValue::from_static("preserved"),
            ),
        ]);

        let response = preview_response_builder(
            StatusCode::PARTIAL_CONTENT,
            &headers,
            "web-abcde-org.preview.test",
        )
        .body(Body::empty())
        .unwrap();

        assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            response.headers().get(header::CONTENT_TYPE),
            Some(&HeaderValue::from_static("text/event-stream"))
        );
        assert_eq!(
            response.headers().get("x-upstream"),
            Some(&HeaderValue::from_static("preserved"))
        );
        assert_eq!(
            response.headers().get(PREVIEW_SERVICE_HEADER),
            Some(&HeaderValue::from_static(PREVIEW_SERVICE_NAME))
        );
        assert!(!response.headers().contains_key(header::CONNECTION));
    }

    #[tokio::test]
    async fn wake_suspended_daemon_address_accepts_a_connection_and_handles_unreachable() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = tokio::spawn(async move { listener.accept().await.is_ok() });

        assert!(wake_suspended_daemon_address("env-1", &addr.to_string()).await);
        assert!(
            tokio::time::timeout(Duration::from_secs(2), accepted)
                .await
                .unwrap()
                .unwrap()
        );

        // Once the listener is closed, the wake dial returns false without panicking.
        assert!(!wake_suspended_daemon_address("env-1", &addr.to_string()).await);
    }

    async fn next_chunk<S>(stream: &mut S) -> Bytes
    where
        S: futures_util::Stream<Item = Result<Bytes, axum::Error>> + Unpin,
    {
        tokio::time::timeout(Duration::from_secs(1), stream.next())
            .await
            .expect("body bridge waited for end-of-stream")
            .expect("body bridge ended before the next chunk")
            .expect("body bridge returned an error")
    }
}
