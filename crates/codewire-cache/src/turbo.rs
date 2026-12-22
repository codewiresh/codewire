//! Turborepo Remote Cache v8 protocol handlers (`/v1/turbo/v8/artifacts/...`,
//! codewire#7879).

use std::sync::Arc;

use axum::Json;
use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;
use time::{Duration, OffsetDateTime};

use crate::index::{
    CacheIndexStore, CacheObjectRecord, DEFAULT_OBJECT_TTL_SECS, DeletionReason, PutObjectInput,
};
use crate::metrics::CacheMetrics;
use crate::routes::{CacheAppState, authenticate_bearer, read_bounded_body};
use crate::storage::ObjectBody;
use crate::ulid::immutable_blob_key;

/// Maximum Turborepo artifact hash length.
const MAX_TURBO_HASH_LEN: usize = 128;
/// Maximum `x-artifact-tag` header length.
const MAX_ARTIFACT_TAG_LEN: usize = 256;
/// Maximum accepted payload size for no-op `POST /v8/artifacts/events` (64 KiB).
const MAX_EVENTS_BODY_BYTES: u64 = 64 * 1024;

static HEADER_ARTIFACT_TAG: HeaderName = HeaderName::from_static("x-artifact-tag");
static HEADER_ARTIFACT_DURATION: HeaderName = HeaderName::from_static("x-artifact-duration");

#[derive(Debug, Default, Deserialize)]
pub struct TurboQuery {
    #[serde(rename = "teamId")]
    pub team_id: Option<String>,
    pub slug: Option<String>,
}

fn json_error(status: StatusCode, message: &'static str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

/// Validate optional `?teamId=` and `?slug=` query parameters against the
/// authenticated token's `org_id`.
fn validate_turbo_org(
    query: &TurboQuery,
    token_org_id: &str,
) -> Result<(), (StatusCode, &'static str)> {
    if let Some(ref team_id) = query.team_id {
        if team_id.is_empty() {
            return Err((StatusCode::BAD_REQUEST, "teamId must not be empty"));
        }
        if team_id != token_org_id {
            return Err((
                StatusCode::FORBIDDEN,
                "teamId does not match token organization",
            ));
        }
    }
    if let Some(ref slug) = query.slug {
        if slug.is_empty() {
            return Err((StatusCode::BAD_REQUEST, "slug must not be empty"));
        }
        if slug != token_org_id {
            return Err((
                StatusCode::FORBIDDEN,
                "slug does not match token organization",
            ));
        }
    }
    Ok(())
}

/// Strictly validate a Turborepo artifact hash: 1..=128 ASCII alphanumeric,
/// `-`, or `_` characters (prevents traversal, NULs, and whitespace).
pub fn validate_turbo_hash(hash: &str) -> Result<&str, StatusCode> {
    if hash.is_empty()
        || hash.len() > MAX_TURBO_HASH_LEN
        || !hash
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(hash)
}

fn parse_artifact_tag(headers: &HeaderMap) -> Result<Option<String>, StatusCode> {
    let Some(raw) = headers.get(&HEADER_ARTIFACT_TAG) else {
        return Ok(None);
    };
    let s = raw.to_str().map_err(|_| StatusCode::BAD_REQUEST)?;
    if s.is_empty()
        || s.len() > MAX_ARTIFACT_TAG_LEN
        || !s.bytes().all(|b| (0x20..=0x7e).contains(&b))
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(Some(s.to_owned()))
}

fn parse_artifact_duration(headers: &HeaderMap) -> Result<Option<u64>, StatusCode> {
    let Some(raw) = headers.get(&HEADER_ARTIFACT_DURATION) else {
        return Ok(None);
    };
    let s = raw.to_str().map_err(|_| StatusCode::BAD_REQUEST)?.trim();
    if s.is_empty() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let ms = s.parse::<u64>().map_err(|_| StatusCode::BAD_REQUEST)?;
    if i64::try_from(ms).is_err() {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(Some(ms))
}

fn attach_artifact_headers(
    mut builder: axum::http::response::Builder,
    rec: &CacheObjectRecord,
) -> axum::http::response::Builder {
    if let Some(ref tag) = rec.artifact_tag
        && let Ok(val) = HeaderValue::from_str(tag)
    {
        builder = builder.header(&HEADER_ARTIFACT_TAG, val);
    }
    if let Some(dur) = rec.artifact_duration_ms
        && let Ok(val) = HeaderValue::from_str(&dur.to_string())
    {
        builder = builder.header(&HEADER_ARTIFACT_DURATION, val);
    }
    builder
}

fn turbo_streamed_response(obj: ObjectBody, rec: &CacheObjectRecord) -> Response {
    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/octet-stream");
    if let Some(len) = obj.content_length.or(Some(rec.size_bytes)) {
        builder = builder.header(header::CONTENT_LENGTH, len.to_string());
    }
    builder = attach_artifact_headers(builder, rec);
    builder
        .body(obj.body)
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

fn require_index(
    state: &CacheAppState,
) -> Result<&dyn CacheIndexStore, (StatusCode, &'static str)> {
    state.index.as_deref().ok_or((
        StatusCode::SERVICE_UNAVAILABLE,
        "cache index database is not configured",
    ))
}

/// `GET /v1/turbo/v8/artifacts/status`
///
/// Reports `"enabled"` and sets `"readOnly": true` when the authenticated
/// token has no `write_scope`.
pub(crate) async fn handle_turbo_status(
    State(state): State<Arc<CacheAppState>>,
    headers: HeaderMap,
    Query(query): Query<TurboQuery>,
) -> Response {
    let claims = match authenticate_bearer(&state, &headers, "turbo").await {
        Ok(claims) => claims,
        Err(status) => return status.into_response(),
    };
    if let Err((status, msg)) = validate_turbo_org(&query, &claims.org_id) {
        return json_error(status, msg);
    }

    let read_only = claims.write_scope.is_none();
    (
        StatusCode::OK,
        Json(json!({
            "status": "enabled",
            "readOnly": read_only,
        })),
    )
        .into_response()
}

/// `POST /v1/turbo/v8/artifacts/events`
///
/// No-op telemetry sink returning `204 No Content` after auth and bounded body
/// drain.
pub(crate) async fn handle_turbo_events(
    State(state): State<Arc<CacheAppState>>,
    headers: HeaderMap,
    Query(query): Query<TurboQuery>,
    body: Body,
) -> Response {
    let claims = match authenticate_bearer(&state, &headers, "turbo").await {
        Ok(claims) => claims,
        Err(status) => return status.into_response(),
    };
    if let Err((status, msg)) = validate_turbo_org(&query, &claims.org_id) {
        return json_error(status, msg);
    }

    if let Err(status) = read_bounded_body(
        &headers,
        body,
        MAX_EVENTS_BODY_BYTES,
        &state.inflight_body_budget,
        false,
    )
    .await
    {
        return status.into_response();
    }

    StatusCode::NO_CONTENT.into_response()
}

/// `HEAD` / `GET` / `PUT /v1/turbo/v8/artifacts/{hash}`
pub(crate) async fn handle_turbo_artifact(
    State(state): State<Arc<CacheAppState>>,
    method: Method,
    headers: HeaderMap,
    Path(raw_hash): Path<String>,
    Query(query): Query<TurboQuery>,
    body: Body,
) -> Response {
    let claims = match authenticate_bearer(&state, &headers, "turbo").await {
        Ok(claims) => claims,
        Err(status) => return status.into_response(),
    };
    if let Err((status, msg)) = validate_turbo_org(&query, &claims.org_id) {
        return json_error(status, msg);
    }
    let Ok(hash) = validate_turbo_hash(&raw_hash) else {
        return json_error(StatusCode::BAD_REQUEST, "invalid artifact hash");
    };
    let index = match require_index(&state) {
        Ok(idx) => idx,
        Err((status, msg)) => return json_error(status, msg),
    };

    match method {
        Method::HEAD => {
            handle_turbo_head(&state, index, &claims.org_id, &claims.read_scopes, hash).await
        }
        Method::GET => {
            handle_turbo_get(&state, index, &claims.org_id, &claims.read_scopes, hash).await
        }
        Method::PUT => {
            let Some(write_scope) = claims.write_scope.as_deref() else {
                return StatusCode::FORBIDDEN.into_response();
            };
            handle_turbo_put(
                &state,
                index,
                &claims.org_id,
                write_scope,
                hash,
                &headers,
                body,
            )
            .await
        }
        _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
    }
}

async fn handle_turbo_head(
    state: &CacheAppState,
    index: &dyn CacheIndexStore,
    org_id: &str,
    read_scopes: &[String],
    hash: &str,
) -> Response {
    let now = OffsetDateTime::now_utc();
    for scope in read_scopes {
        let rec = match index.get_object(org_id, scope, "turbo", hash, now).await {
            Ok(Some(rec)) => rec,
            Ok(None) => continue,
            Err(e) => {
                CacheMetrics::inc(&state.metrics.turbo_error);
                tracing::warn!(error = %e, "turbo head index error");
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            }
        };
        match state.storage.head(&rec.blob_key).await {
            Ok(Some(meta)) => {
                // Best-effort LRU touch; failure must not turn a cache hit into an error.
                let _ = index.touch_object(org_id, scope, "turbo", hash, now).await;
                CacheMetrics::inc(&state.metrics.turbo_hit);
                let builder = Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_LENGTH, meta.size_bytes.to_string());
                let builder = attach_artifact_headers(builder, &rec);
                return builder
                    .body(Body::empty())
                    .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
            }
            Ok(None) => continue,
            Err(e) => {
                CacheMetrics::inc(&state.metrics.turbo_error);
                tracing::warn!(error = %e, "turbo head storage error");
                return StatusCode::BAD_GATEWAY.into_response();
            }
        }
    }
    CacheMetrics::inc(&state.metrics.turbo_miss);
    StatusCode::NOT_FOUND.into_response()
}

async fn handle_turbo_get(
    state: &CacheAppState,
    index: &dyn CacheIndexStore,
    org_id: &str,
    read_scopes: &[String],
    hash: &str,
) -> Response {
    let now = OffsetDateTime::now_utc();
    for scope in read_scopes {
        let rec = match index.get_object(org_id, scope, "turbo", hash, now).await {
            Ok(Some(rec)) => rec,
            Ok(None) => continue,
            Err(e) => {
                CacheMetrics::inc(&state.metrics.turbo_error);
                tracing::warn!(error = %e, "turbo get index error");
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            }
        };
        match state.storage.get(&rec.blob_key).await {
            Ok(Some(obj)) => {
                // Best-effort LRU touch; failure must not turn a cache hit into an error.
                let _ = index.touch_object(org_id, scope, "turbo", hash, now).await;
                CacheMetrics::inc(&state.metrics.turbo_hit);
                if let Some(len) = obj.content_length {
                    CacheMetrics::add(&state.metrics.bytes_downloaded, len);
                }
                return turbo_streamed_response(obj, &rec);
            }
            Ok(None) => continue,
            Err(e) => {
                CacheMetrics::inc(&state.metrics.turbo_error);
                tracing::warn!(error = %e, "turbo get storage error");
                return StatusCode::BAD_GATEWAY.into_response();
            }
        }
    }
    CacheMetrics::inc(&state.metrics.turbo_miss);
    StatusCode::NOT_FOUND.into_response()
}

async fn handle_turbo_put(
    state: &CacheAppState,
    index: &dyn CacheIndexStore,
    org_id: &str,
    write_scope: &str,
    hash: &str,
    headers: &HeaderMap,
    body: Body,
) -> Response {
    let artifact_tag = match parse_artifact_tag(headers) {
        Ok(tag) => tag,
        Err(status) => return status.into_response(),
    };
    let artifact_duration_ms = match parse_artifact_duration(headers) {
        Ok(dur) => dur,
        Err(status) => return status.into_response(),
    };
    let bounded = match read_bounded_body(
        headers,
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
    let blob_key = immutable_blob_key(org_id);
    if let Err(e) = state.storage.put(&blob_key, bounded.bytes).await {
        CacheMetrics::inc(&state.metrics.turbo_error);
        tracing::warn!(error = %e, "turbo put storage error");
        return StatusCode::BAD_GATEWAY.into_response();
    }

    let now = OffsetDateTime::now_utc();
    let expires_at = Some(now + Duration::seconds(DEFAULT_OBJECT_TTL_SECS));
    if let Err(e) = index
        .put_object(PutObjectInput {
            org_id: org_id.to_owned(),
            scope: write_scope.to_owned(),
            protocol: "turbo".to_owned(),
            cache_key: hash.to_owned(),
            blob_key: blob_key.clone(),
            size_bytes: payload_len,
            artifact_tag,
            artifact_duration_ms,
            now,
            expires_at,
        })
        .await
    {
        CacheMetrics::inc(&state.metrics.turbo_error);
        tracing::warn!(error = %e, "turbo put index commit failed; cleaning up uploaded blob");
        if state.storage.delete(&blob_key).await.is_err() {
            // Best-effort orphan enqueue if immediate storage delete fails.
            let _ = index
                .enqueue_blob_deletion(org_id, &blob_key, payload_len, DeletionReason::Orphan, now)
                .await;
        }
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }

    CacheMetrics::inc(&state.metrics.turbo_put);
    CacheMetrics::add(&state.metrics.bytes_uploaded, payload_len);
    (StatusCode::OK, Json(json!({ "urls": [] }))).into_response()
}
