//! HTTP routes for `codewire-cache`: health probes, OIDC exchange, WebDAV
//! (`sccache`), and content-addressed CAS (docs/dev/BUILD-CACHE.md).

use std::sync::Arc;

use axum::body::Body;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post, put};
use axum::{Json, Router};
use bytes::Bytes;
use serde_json::json;
use sha2::{Digest, Sha256};
use time::{Duration, OffsetDateTime};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tower_http::set_header::SetResponseHeaderLayer;

use crate::index::{CacheIndexStore, DEFAULT_OBJECT_TTL_SECS, DeletionReason, PutObjectInput};
use crate::jwks::JwksProvider;
use crate::metrics::CacheMetrics;
use crate::oidc::{ExchangeDeps, ExchangeError, ExchangeRequest, exchange_oidc_token};
use crate::policy::CachedPolicyStore;
use crate::scope::{deterministic_object_key, normalize_webdav_path, validate_sha256_hex};
use crate::storage::{ObjectBody, ObjectStore};
use crate::token::{CacheTokenClaims, SigningKeyRing};
use crate::ulid::immutable_blob_key;

pub struct CacheAppState {
    pub cache_origin: String,
    pub identity_issuer_base: Option<String>,
    pub max_object_bytes: u64,
    pub inflight_body_budget: Arc<Semaphore>,
    pub policy: Arc<CachedPolicyStore>,
    pub index: Option<Arc<dyn CacheIndexStore>>,
    pub jwks: Arc<dyn JwksProvider>,
    pub signer: SigningKeyRing,
    pub storage: Arc<dyn ObjectStore>,
    pub metrics: Arc<CacheMetrics>,
}

/// Build a bounded global byte-budget semaphore for in-flight PUT bodies.
pub fn inflight_body_budget(max_bytes: u64) -> Arc<Semaphore> {
    let permits = usize::try_from(max_bytes)
        .unwrap_or(usize::MAX)
        .min(Semaphore::MAX_PERMITS);
    Arc::new(Semaphore::new(permits))
}

pub fn build_router(state: Arc<CacheAppState>) -> Router {
    let api_routes = Router::new()
        .route("/v1/auth/oidc/exchange", post(handle_oidc_exchange))
        .route("/v1/webdav", any(handle_webdav_root))
        .route("/v1/webdav/", any(handle_webdav_root))
        .route("/v1/webdav/{*path}", any(handle_webdav))
        .route("/v1/cas/{sha256}", any(handle_cas))
        .route(
            "/v1/turbo/v8/artifacts/status",
            get(crate::turbo::handle_turbo_status),
        )
        .route(
            "/v1/turbo/v8/artifacts/events",
            post(crate::turbo::handle_turbo_events),
        )
        .route(
            "/v1/turbo/v8/artifacts/{hash}",
            any(crate::turbo::handle_turbo_artifact),
        )
        .route(
            "/v1/gha/twirp/github.actions.results.api.v1.CacheService/CreateCacheEntry",
            post(crate::gha::handle_create_cache_entry),
        )
        .route(
            "/v1/gha/twirp/github.actions.results.api.v1.CacheService/FinalizeCacheEntryUpload",
            post(crate::gha::handle_finalize_cache_entry),
        )
        .route(
            "/v1/gha/twirp/github.actions.results.api.v1.CacheService/GetCacheEntryDownloadURL",
            post(crate::gha::handle_get_cache_entry_download_url),
        )
        .route(
            "/v1/gha/blobs/upload/{session_id}",
            put(crate::gha::handle_gha_blob_upload),
        )
        .route(
            "/v1/gha/blobs/download",
            any(crate::gha::handle_gha_blob_download),
        )
        .layer(SetResponseHeaderLayer::overriding(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        ));

    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/metrics", get(handle_metrics))
        .merge(api_routes)
        .with_state(state)
}

async fn healthz() -> StatusCode {
    StatusCode::OK
}

async fn readyz(State(state): State<Arc<CacheAppState>>) -> StatusCode {
    if let Err(e) = state.policy.health_check().await {
        tracing::warn!(error = %e, "codewire-cache policy readiness check failed");
        return StatusCode::SERVICE_UNAVAILABLE;
    }
    if let Some(ref index) = state.index
        && let Err(e) = index.health_check().await
    {
        tracing::warn!(error = %e, "codewire-cache index readiness check failed");
        return StatusCode::SERVICE_UNAVAILABLE;
    }
    StatusCode::OK
}

async fn handle_metrics(State(state): State<Arc<CacheAppState>>) -> Response {
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        state.metrics.render_prometheus(),
    )
        .into_response()
}

async fn handle_oidc_exchange(
    State(state): State<Arc<CacheAppState>>,
    payload: Result<Json<ExchangeRequest>, JsonRejection>,
) -> Response {
    let Json(req) = match payload {
        Ok(json_req) => json_req,
        Err(rejection) => {
            CacheMetrics::inc(&state.metrics.oidc_exchange_bad_request);
            return (
                rejection.status(),
                Json(json!({ "error": rejection.body_text() })),
            )
                .into_response();
        }
    };
    let deps = ExchangeDeps {
        cache_origin: &state.cache_origin,
        identity_issuer_base: state.identity_issuer_base.as_deref(),
        policy: &state.policy,
        jwks: state.jwks.as_ref(),
        signer: &state.signer,
    };
    match exchange_oidc_token(&deps, req, OffsetDateTime::now_utc()).await {
        Ok(resp) => {
            CacheMetrics::inc(&state.metrics.oidc_exchange_ok);
            tracing::debug!(
                write_scope = ?resp.write_scope,
                read_scopes = ?resp.read_scopes,
                "oidc exchange succeeded"
            );
            (StatusCode::OK, Json(resp)).into_response()
        }
        Err(ExchangeError::InvalidJwt(msg)) => {
            CacheMetrics::inc(&state.metrics.oidc_exchange_invalid_jwt);
            (StatusCode::UNAUTHORIZED, Json(json!({ "error": msg }))).into_response()
        }
        Err(ExchangeError::Forbidden(msg)) => {
            CacheMetrics::inc(&state.metrics.oidc_exchange_forbidden);
            (StatusCode::FORBIDDEN, Json(json!({ "error": msg }))).into_response()
        }
        Err(ExchangeError::Internal(msg)) => {
            CacheMetrics::inc(&state.metrics.oidc_exchange_internal_error);
            tracing::warn!(error = %msg, "oidc exchange failed");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "internal server error" })),
            )
                .into_response()
        }
    }
}

pub(crate) async fn authenticate_bearer(
    state: &CacheAppState,
    headers: &HeaderMap,
    required_protocol: &str,
) -> Result<CacheTokenClaims, StatusCode> {
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or(StatusCode::UNAUTHORIZED)?;

    let claims = state
        .signer
        .verify(auth.trim(), OffsetDateTime::now_utc())
        .map_err(|_| StatusCode::UNAUTHORIZED)?;

    if !claims.protocols.iter().any(|p| p == required_protocol) {
        return Err(StatusCode::FORBIDDEN);
    }

    // Check active org state and policy_version against <= 5 s cache.
    let org_state = state
        .policy
        .org_state_cached(&claims.org_id)
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let Some(org_state) = org_state else {
        return Err(StatusCode::FORBIDDEN);
    };
    if !org_state.enabled || org_state.policy_version != claims.policy_version {
        return Err(StatusCode::UNAUTHORIZED);
    }

    Ok(claims)
}

pub(crate) struct BoundedBody {
    pub(crate) bytes: Bytes,
    pub(crate) sha256_hex: Option<String>,
    _permit: Option<OwnedSemaphorePermit>,
}

fn acquire_byte_permits(
    budget: &Arc<Semaphore>,
    held: &mut Option<OwnedSemaphorePermit>,
    mut bytes: usize,
) -> Result<(), StatusCode> {
    while bytes > 0 {
        let max_u32 = usize::try_from(u32::MAX).unwrap_or(usize::MAX);
        let take = bytes.min(max_u32);
        let permits = u32::try_from(take).unwrap_or(u32::MAX);
        let permit = Arc::clone(budget)
            .try_acquire_many_owned(permits)
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        match held {
            Some(existing) => existing.merge(permit),
            None => *held = Some(permit),
        }
        bytes -= take;
    }
    Ok(())
}

pub(crate) async fn read_bounded_body(
    headers: &HeaderMap,
    body: Body,
    max_bytes: u64,
    budget: &Arc<Semaphore>,
    compute_sha256: bool,
) -> Result<BoundedBody, StatusCode> {
    if let Some(declared) = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok())
        && declared > max_bytes
    {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }

    let mut stream = body.into_data_stream();
    let mut buf = Vec::new();
    let mut hasher = compute_sha256.then(Sha256::new);
    let mut held_permit = None;

    while let Some(frame_res) = futures::StreamExt::next(&mut stream).await {
        let chunk = frame_res.map_err(|_| StatusCode::BAD_REQUEST)?;
        let next_len = (buf.len() as u64).saturating_add(chunk.len() as u64);
        if next_len > max_bytes {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        acquire_byte_permits(budget, &mut held_permit, chunk.len())?;
        if let Some(ref mut h) = hasher {
            h.update(&chunk);
        }
        buf.extend_from_slice(&chunk);
    }

    let sha256_hex = hasher.map(|h| {
        let digest = h.finalize();
        let mut hex = String::with_capacity(64);
        for byte in digest {
            use std::fmt::Write as _;
            // Writing to a String is infallible.
            let _ = write!(&mut hex, "{byte:02x}");
        }
        hex
    });

    Ok(BoundedBody {
        bytes: Bytes::from(buf),
        sha256_hex,
        _permit: held_permit,
    })
}

pub(crate) fn streamed_object_response(obj: ObjectBody) -> Response {
    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/octet-stream");
    if let Some(len) = obj.content_length {
        builder = builder.header(header::CONTENT_LENGTH, len.to_string());
    }
    builder
        .body(obj.body)
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

fn webdav_propfind_collection_response(href: &str) -> Response {
    let mut escaped = String::with_capacity(href.len());
    for ch in href.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&apos;"),
            _ => escaped.push(ch),
        }
    }
    let body = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
<D:multistatus xmlns:D=\"DAV:\">\
<D:response>\
<D:href>{escaped}</D:href>\
<D:propstat>\
<D:prop>\
<D:resourcetype><D:collection/></D:resourcetype>\
<D:getlastmodified>Thu, 01 Jan 1970 00:00:00 GMT</D:getlastmodified>\
</D:prop>\
<D:status>HTTP/1.1 200 OK</D:status>\
</D:propstat>\
</D:response>\
</D:multistatus>"
    );
    (
        StatusCode::MULTI_STATUS,
        [(header::CONTENT_TYPE, "application/xml; charset=utf-8")],
        body,
    )
        .into_response()
}

async fn handle_webdav_root(
    State(state): State<Arc<CacheAppState>>,
    method: Method,
    headers: HeaderMap,
) -> Response {
    let claims = match authenticate_bearer(&state, &headers, "webdav").await {
        Ok(claims) => claims,
        Err(status) => return status.into_response(),
    };

    if method.as_str() == "PROPFIND" {
        return webdav_propfind_collection_response("/v1/webdav/");
    }

    if method.as_str() == "MKCOL" {
        if claims.write_scope.is_none() {
            return StatusCode::FORBIDDEN.into_response();
        }
        return StatusCode::CREATED.into_response();
    }

    StatusCode::METHOD_NOT_ALLOWED.into_response()
}

async fn handle_webdav(
    State(state): State<Arc<CacheAppState>>,
    method: Method,
    headers: HeaderMap,
    Path(raw_path): Path<String>,
    body: Body,
) -> Response {
    let claims = match authenticate_bearer(&state, &headers, "webdav").await {
        Ok(claims) => claims,
        Err(status) => return status.into_response(),
    };

    if method.as_str() == "MKCOL" {
        if claims.write_scope.is_none() {
            return StatusCode::FORBIDDEN.into_response();
        }
        return StatusCode::CREATED.into_response();
    }

    if method.as_str() == "PROPFIND" {
        let trimmed = raw_path.trim_end_matches('/');
        if trimmed.is_empty() {
            return webdav_propfind_collection_response("/v1/webdav/");
        }
        let Ok(norm_path) = normalize_webdav_path(trimmed) else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        return webdav_propfind_collection_response(&format!("/v1/webdav/{norm_path}/"));
    }

    let Ok(norm_path) = normalize_webdav_path(&raw_path) else {
        return StatusCode::BAD_REQUEST.into_response();
    };

    match method {
        Method::HEAD => {
            let now = OffsetDateTime::now_utc();
            for scope in &claims.read_scopes {
                let blob_key = match resolve_blob_key(
                    state.index.as_deref(),
                    &claims.org_id,
                    scope,
                    "webdav",
                    &norm_path,
                    now,
                )
                .await
                {
                    Ok(Some(key)) => key,
                    Ok(None) => continue,
                    Err(status) => {
                        CacheMetrics::inc(&state.metrics.webdav_error);
                        return status.into_response();
                    }
                };
                match state.storage.head(&blob_key).await {
                    Ok(Some(meta)) => {
                        if let Some(ref index) = state.index {
                            // Best-effort LRU touch; failure must not fail a cache hit.
                            let _ = index
                                .touch_object(&claims.org_id, scope, "webdav", &norm_path, now)
                                .await;
                        }
                        CacheMetrics::inc(&state.metrics.webdav_hit);
                        return (
                            StatusCode::OK,
                            [(header::CONTENT_LENGTH, meta.size_bytes.to_string())],
                        )
                            .into_response();
                    }
                    Ok(None) => continue,
                    Err(e) => {
                        CacheMetrics::inc(&state.metrics.webdav_error);
                        tracing::warn!(error = %e, "webdav head storage error");
                        return StatusCode::BAD_GATEWAY.into_response();
                    }
                }
            }
            CacheMetrics::inc(&state.metrics.webdav_miss);
            StatusCode::NOT_FOUND.into_response()
        }
        Method::GET => {
            let now = OffsetDateTime::now_utc();
            for scope in &claims.read_scopes {
                let blob_key = match resolve_blob_key(
                    state.index.as_deref(),
                    &claims.org_id,
                    scope,
                    "webdav",
                    &norm_path,
                    now,
                )
                .await
                {
                    Ok(Some(key)) => key,
                    Ok(None) => continue,
                    Err(status) => {
                        CacheMetrics::inc(&state.metrics.webdav_error);
                        return status.into_response();
                    }
                };
                match state.storage.get(&blob_key).await {
                    Ok(Some(obj)) => {
                        if let Some(ref index) = state.index {
                            // Best-effort LRU touch; failure must not fail a cache hit.
                            let _ = index
                                .touch_object(&claims.org_id, scope, "webdav", &norm_path, now)
                                .await;
                        }
                        CacheMetrics::inc(&state.metrics.webdav_hit);
                        if let Some(len) = obj.content_length {
                            CacheMetrics::add(&state.metrics.bytes_downloaded, len);
                        }
                        return streamed_object_response(obj);
                    }
                    Ok(None) => continue,
                    Err(e) => {
                        CacheMetrics::inc(&state.metrics.webdav_error);
                        tracing::warn!(error = %e, "webdav get storage error");
                        return StatusCode::BAD_GATEWAY.into_response();
                    }
                }
            }
            CacheMetrics::inc(&state.metrics.webdav_miss);
            StatusCode::NOT_FOUND.into_response()
        }
        Method::PUT => {
            let Some(write_scope) = claims.write_scope.as_deref() else {
                return StatusCode::FORBIDDEN.into_response();
            };
            let bounded = match read_bounded_body(
                &headers,
                body,
                state.max_object_bytes,
                &state.inflight_body_budget,
                false,
            )
            .await
            {
                Ok(bounded) => bounded,
                Err(status) => return status.into_response(),
            };
            let payload_len = bounded.bytes.len() as u64;
            if let Err(status) = store_and_index_object(
                &state,
                &claims.org_id,
                write_scope,
                "webdav",
                &norm_path,
                bounded.bytes,
            )
            .await
            {
                CacheMetrics::inc(&state.metrics.webdav_error);
                return status.into_response();
            }
            CacheMetrics::inc(&state.metrics.webdav_put);
            CacheMetrics::add(&state.metrics.bytes_uploaded, payload_len);
            StatusCode::CREATED.into_response()
        }
        _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
    }
}

async fn resolve_blob_key(
    index: Option<&dyn CacheIndexStore>,
    org_id: &str,
    scope: &str,
    protocol: &str,
    cache_key: &str,
    now: OffsetDateTime,
) -> Result<Option<String>, StatusCode> {
    match index {
        Some(idx) => idx
            .get_object(org_id, scope, protocol, cache_key, now)
            .await
            .map(|opt| opt.map(|rec| rec.blob_key))
            .map_err(|e| {
                tracing::warn!(error = %e, protocol, "cache index lookup error");
                StatusCode::SERVICE_UNAVAILABLE
            }),
        None => Ok(Some(deterministic_object_key(
            org_id, scope, protocol, cache_key,
        ))),
    }
}

async fn store_and_index_object(
    state: &CacheAppState,
    org_id: &str,
    scope: &str,
    protocol: &str,
    cache_key: &str,
    bytes: Bytes,
) -> Result<(), StatusCode> {
    let payload_len = bytes.len() as u64;
    match state.index.as_deref() {
        Some(index) => {
            let blob_key = immutable_blob_key(org_id);
            if let Err(e) = state.storage.put(&blob_key, bytes).await {
                tracing::warn!(error = %e, protocol, "storage put error");
                return Err(StatusCode::BAD_GATEWAY);
            }
            let now = OffsetDateTime::now_utc();
            let expires_at = Some(now + Duration::seconds(DEFAULT_OBJECT_TTL_SECS));
            if let Err(e) = index
                .put_object(PutObjectInput {
                    org_id: org_id.to_owned(),
                    scope: scope.to_owned(),
                    protocol: protocol.to_owned(),
                    cache_key: cache_key.to_owned(),
                    blob_key: blob_key.clone(),
                    size_bytes: payload_len,
                    artifact_tag: None,
                    artifact_duration_ms: None,
                    now,
                    expires_at,
                })
                .await
            {
                tracing::warn!(error = %e, protocol, "index commit failed; cleaning up uploaded blob");
                if state.storage.delete(&blob_key).await.is_err() {
                    let _ = index
                        .enqueue_blob_deletion(
                            org_id,
                            &blob_key,
                            payload_len,
                            DeletionReason::Orphan,
                            now,
                        )
                        .await;
                }
                return Err(StatusCode::SERVICE_UNAVAILABLE);
            }
            Ok(())
        }
        None => {
            let key = deterministic_object_key(org_id, scope, protocol, cache_key);
            state.storage.put(&key, bytes).await.map_err(|e| {
                tracing::warn!(error = %e, protocol, "storage put error");
                StatusCode::BAD_GATEWAY
            })
        }
    }
}

async fn handle_cas(
    State(state): State<Arc<CacheAppState>>,
    method: Method,
    headers: HeaderMap,
    Path(sha256): Path<String>,
    body: Body,
) -> Response {
    let claims = match authenticate_bearer(&state, &headers, "cas").await {
        Ok(claims) => claims,
        Err(status) => return status.into_response(),
    };

    let Ok(digest) = validate_sha256_hex(&sha256) else {
        return StatusCode::BAD_REQUEST.into_response();
    };

    match method {
        Method::HEAD => {
            let now = OffsetDateTime::now_utc();
            for scope in &claims.read_scopes {
                let blob_key = match resolve_blob_key(
                    state.index.as_deref(),
                    &claims.org_id,
                    scope,
                    "cas",
                    digest,
                    now,
                )
                .await
                {
                    Ok(Some(key)) => key,
                    Ok(None) => continue,
                    Err(status) => {
                        CacheMetrics::inc(&state.metrics.cas_error);
                        return status.into_response();
                    }
                };
                match state.storage.head(&blob_key).await {
                    Ok(Some(meta)) => {
                        if let Some(ref index) = state.index {
                            // Best-effort LRU touch; failure must not fail a cache hit.
                            let _ = index
                                .touch_object(&claims.org_id, scope, "cas", digest, now)
                                .await;
                        }
                        CacheMetrics::inc(&state.metrics.cas_hit);
                        return (
                            StatusCode::OK,
                            [(header::CONTENT_LENGTH, meta.size_bytes.to_string())],
                        )
                            .into_response();
                    }
                    Ok(None) => continue,
                    Err(e) => {
                        CacheMetrics::inc(&state.metrics.cas_error);
                        tracing::warn!(error = %e, "cas head storage error");
                        return StatusCode::BAD_GATEWAY.into_response();
                    }
                }
            }
            CacheMetrics::inc(&state.metrics.cas_miss);
            StatusCode::NOT_FOUND.into_response()
        }
        Method::GET => {
            let now = OffsetDateTime::now_utc();
            for scope in &claims.read_scopes {
                let blob_key = match resolve_blob_key(
                    state.index.as_deref(),
                    &claims.org_id,
                    scope,
                    "cas",
                    digest,
                    now,
                )
                .await
                {
                    Ok(Some(key)) => key,
                    Ok(None) => continue,
                    Err(status) => {
                        CacheMetrics::inc(&state.metrics.cas_error);
                        return status.into_response();
                    }
                };
                match state.storage.get(&blob_key).await {
                    Ok(Some(obj)) => {
                        if let Some(ref index) = state.index {
                            // Best-effort LRU touch; failure must not fail a cache hit.
                            let _ = index
                                .touch_object(&claims.org_id, scope, "cas", digest, now)
                                .await;
                        }
                        CacheMetrics::inc(&state.metrics.cas_hit);
                        if let Some(len) = obj.content_length {
                            CacheMetrics::add(&state.metrics.bytes_downloaded, len);
                        }
                        return streamed_object_response(obj);
                    }
                    Ok(None) => continue,
                    Err(e) => {
                        CacheMetrics::inc(&state.metrics.cas_error);
                        tracing::warn!(error = %e, "cas get storage error");
                        return StatusCode::BAD_GATEWAY.into_response();
                    }
                }
            }
            CacheMetrics::inc(&state.metrics.cas_miss);
            StatusCode::NOT_FOUND.into_response()
        }
        Method::PUT => {
            let Some(write_scope) = claims.write_scope.as_deref() else {
                return StatusCode::FORBIDDEN.into_response();
            };
            let bounded = match read_bounded_body(
                &headers,
                body,
                state.max_object_bytes,
                &state.inflight_body_budget,
                true,
            )
            .await
            {
                Ok(bounded) => bounded,
                Err(status) => return status.into_response(),
            };
            if bounded.sha256_hex.as_deref() != Some(digest) {
                CacheMetrics::inc(&state.metrics.cas_digest_mismatch);
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": "sha256 digest mismatch" })),
                )
                    .into_response();
            }

            let now = OffsetDateTime::now_utc();
            // Idempotent CAS: never overwrite an existing verified digest.
            let existing_blob = match resolve_blob_key(
                state.index.as_deref(),
                &claims.org_id,
                write_scope,
                "cas",
                digest,
                now,
            )
            .await
            {
                Ok(existing) => existing,
                Err(status) => {
                    CacheMetrics::inc(&state.metrics.cas_error);
                    return status.into_response();
                }
            };
            if let Some(existing_key) = existing_blob {
                match state.storage.head(&existing_key).await {
                    Ok(Some(_)) => {
                        CacheMetrics::inc(&state.metrics.cas_put_idempotent);
                        return StatusCode::OK.into_response();
                    }
                    Ok(None) => {}
                    Err(e) => {
                        CacheMetrics::inc(&state.metrics.cas_error);
                        tracing::warn!(error = %e, "cas head before put error");
                        return StatusCode::BAD_GATEWAY.into_response();
                    }
                }
            }
            let payload_len = bounded.bytes.len() as u64;
            if let Err(status) = store_and_index_object(
                &state,
                &claims.org_id,
                write_scope,
                "cas",
                digest,
                bounded.bytes,
            )
            .await
            {
                CacheMetrics::inc(&state.metrics.cas_error);
                return status.into_response();
            }
            CacheMetrics::inc(&state.metrics.cas_put_created);
            CacheMetrics::add(&state.metrics.bytes_uploaded, payload_len);
            StatusCode::CREATED.into_response()
        }
        _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
    }
}
