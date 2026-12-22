//! GitHub Actions Cache API v2 (`/v1/gha/...`): Twirp
//! `github.actions.results.api.v1.CacheService/{CreateCacheEntry,FinalizeCacheEntryUpload,GetCacheEntryDownloadURL}`
//! plus server-signed Azure BlockBlob upload (`comp=block`, `comp=blocklist`,
//! and single-shot PUT) backed by S3/R2 multipart uploads and server-signed
//! download URLs (codewire#7879).

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use axum::Json;
use axum::body::Body;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::json;
use time::{Duration, OffsetDateTime};

use crate::index::{
    CacheIndexStore, CreateGhaUploadSessionInput, DEFAULT_OBJECT_TTL_SECS, DeletionReason,
    GhaUploadStatus, PutObjectInput,
};
use crate::metrics::CacheMetrics;
use crate::routes::{
    CacheAppState, authenticate_bearer, read_bounded_body, streamed_object_response,
};
use crate::storage::CompletedPart;
use crate::token::{GhaUrlClaims, GhaUrlPurpose};
use crate::ulid::{immutable_blob_key, new_ulid};

const MAX_GHA_KEY_LEN: usize = 512;
const MAX_GHA_VERSION_LEN: usize = 128;
const MAX_GHA_RESTORE_KEYS: usize = 20;
const MAX_BLOCK_ID_LEN: usize = 128;
const MAX_BLOCK_LIST_XML_BYTES: u64 = 1024 * 1024;
const MAX_BLOCK_LIST_ENTRIES: usize = 10_000;
/// Signed upload URL lifetime (1 hour).
const SIGNED_UPLOAD_TTL_SECS: i64 = 3600;
/// Signed download URL lifetime (15 minutes).
const SIGNED_DOWNLOAD_TTL_SECS: i64 = 900;

fn twirp_error(status: StatusCode, code: &'static str, msg: &'static str) -> Response {
    (status, Json(json!({ "code": code, "msg": msg }))).into_response()
}

fn auth_status_to_twirp(status: StatusCode) -> Response {
    match status {
        StatusCode::UNAUTHORIZED => {
            twirp_error(status, "unauthenticated", "invalid or expired cache token")
        }
        StatusCode::FORBIDDEN => twirp_error(
            status,
            "permission_denied",
            "protocol or scope not permitted",
        ),
        StatusCode::SERVICE_UNAVAILABLE => {
            twirp_error(status, "unavailable", "cache policy store unavailable")
        }
        _ => twirp_error(status, "internal", "authentication failed"),
    }
}

fn require_index(
    state: &CacheAppState,
) -> Result<&dyn CacheIndexStore, (StatusCode, &'static str)> {
    state.index.as_deref().ok_or((
        StatusCode::SERVICE_UNAVAILABLE,
        "cache index database is not configured",
    ))
}

fn validate_gha_key(key: &str) -> Result<&str, &'static str> {
    if key.is_empty() || key.len() > MAX_GHA_KEY_LEN {
        return Err("cache key must be 1 to 512 bytes");
    }
    if key.bytes().any(|b| b < 0x20 || b == 0x7f || b == b',') {
        return Err("cache key contains forbidden control characters or commas");
    }
    Ok(key)
}

fn validate_gha_version(version: &str) -> Result<&str, &'static str> {
    if version.is_empty()
        || version.len() > MAX_GHA_VERSION_LEN
        || !version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("cache version must be 1 to 128 ASCII alphanumeric, '-', or '_' characters");
    }
    Ok(version)
}

fn validate_block_id(block_id: &str) -> Result<&str, &'static str> {
    if block_id.is_empty()
        || block_id.len() > MAX_BLOCK_ID_LEN
        || !block_id.bytes().all(|b| (0x21..=0x7e).contains(&b))
    {
        return Err("invalid Azure blockid");
    }
    Ok(block_id)
}

fn composite_gha_key(version: &str, key: &str) -> String {
    format!("{version}/{key}")
}

fn strip_version_prefix<'a>(version: &str, composite: &'a str) -> Option<&'a str> {
    let rest = composite.strip_prefix(version)?;
    rest.strip_prefix('/')
}

fn deserialize_opt_u64_or_string<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum NumOrStr {
        Num(u64),
        Str(String),
    }

    let opt = Option::<NumOrStr>::deserialize(deserializer)?;
    match opt {
        None => Ok(None),
        Some(NumOrStr::Num(n)) => Ok(Some(n)),
        Some(NumOrStr::Str(s)) => s
            .trim()
            .parse::<u64>()
            .map(Some)
            .map_err(serde::de::Error::custom),
    }
}

#[derive(Debug, Deserialize)]
pub struct CreateCacheEntryRequest {
    pub key: String,
    pub version: String,
}

#[derive(Debug, Serialize)]
pub struct CreateCacheEntryResponse {
    pub ok: bool,
    pub signed_upload_url: String,
}

#[derive(Debug, Deserialize)]
pub struct FinalizeCacheEntryUploadRequest {
    pub key: String,
    pub version: String,
    #[serde(default, deserialize_with = "deserialize_opt_u64_or_string")]
    pub size_bytes: Option<u64>,
}

#[derive(Debug, Serialize)]
pub struct FinalizeCacheEntryUploadResponse {
    pub ok: bool,
    pub entry_id: String,
}

#[derive(Debug, Deserialize)]
pub struct GetCacheEntryDownloadUrlRequest {
    pub key: String,
    #[serde(default)]
    pub restore_keys: Vec<String>,
    pub version: String,
}

#[derive(Debug, Serialize)]
pub struct GetCacheEntryDownloadUrlResponse {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signed_download_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched_key: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct BlockBlobUploadQuery {
    pub sig: Option<String>,
    pub comp: Option<String>,
    pub blockid: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct SignedDownloadQuery {
    pub sig: Option<String>,
}

/// `POST /v1/gha/twirp/github.actions.results.api.v1.CacheService/CreateCacheEntry`
pub(crate) async fn handle_create_cache_entry(
    State(state): State<Arc<CacheAppState>>,
    headers: HeaderMap,
    payload: Result<Json<CreateCacheEntryRequest>, JsonRejection>,
) -> Response {
    let claims = match authenticate_bearer(&state, &headers, "gha").await {
        Ok(c) => c,
        Err(status) => return auth_status_to_twirp(status),
    };
    let Some(write_scope) = claims.write_scope.as_deref() else {
        return twirp_error(
            StatusCode::FORBIDDEN,
            "permission_denied",
            "read-only cache token cannot create cache entries",
        );
    };
    let Json(req) = match payload {
        Ok(r) => r,
        Err(_) => {
            return twirp_error(
                StatusCode::BAD_REQUEST,
                "invalid_argument",
                "malformed CreateCacheEntry JSON payload",
            );
        }
    };
    let key = match validate_gha_key(&req.key) {
        Ok(k) => k,
        Err(msg) => return twirp_error(StatusCode::BAD_REQUEST, "invalid_argument", msg),
    };
    let version = match validate_gha_version(&req.version) {
        Ok(v) => v,
        Err(msg) => return twirp_error(StatusCode::BAD_REQUEST, "invalid_argument", msg),
    };
    let index = match require_index(&state) {
        Ok(idx) => idx,
        Err((status, msg)) => return twirp_error(status, "unavailable", msg),
    };

    let session_id = new_ulid();
    let blob_key = immutable_blob_key(&claims.org_id);
    let s3_upload_id = match state.storage.create_multipart_upload(&blob_key).await {
        Ok(id) => id,
        Err(e) => {
            CacheMetrics::inc(&state.metrics.gha_error);
            tracing::warn!(error = %e, "gha create_multipart_upload failed");
            return twirp_error(
                StatusCode::BAD_GATEWAY,
                "unavailable",
                "object storage multipart init failed",
            );
        }
    };

    let now = OffsetDateTime::now_utc();
    let expires_at = now + Duration::seconds(SIGNED_UPLOAD_TTL_SECS);
    if let Err(e) = index
        .create_gha_upload_session(CreateGhaUploadSessionInput {
            session_id: session_id.clone(),
            org_id: claims.org_id.clone(),
            scope: write_scope.to_owned(),
            cache_key: key.to_owned(),
            version: version.to_owned(),
            blob_key: blob_key.clone(),
            s3_upload_id: s3_upload_id.clone(),
            now,
            expires_at,
        })
        .await
    {
        CacheMetrics::inc(&state.metrics.gha_error);
        tracing::warn!(error = %e, "gha create_gha_upload_session failed");
        // Best-effort abort so the S3 multipart upload is not orphaned.
        let _ = state
            .storage
            .abort_multipart_upload(&blob_key, &s3_upload_id)
            .await;
        return twirp_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "unavailable",
            "cache index unavailable",
        );
    }

    let url_claims = GhaUrlClaims {
        purpose: GhaUrlPurpose::Upload,
        org_id: claims.org_id,
        session_id: Some(session_id.clone()),
        blob_key: None,
        iat: now.unix_timestamp(),
        exp: expires_at.unix_timestamp(),
    };
    let sig = match state.signer.mint_gha_url(&url_claims) {
        Ok(sig) => sig,
        Err(e) => {
            CacheMetrics::inc(&state.metrics.gha_error);
            tracing::warn!(error = %e, "gha mint upload url failed");
            return twirp_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "failed to sign upload url",
            );
        }
    };

    let signed_upload_url = format!(
        "{}/v1/gha/blobs/upload/{session_id}?sig={sig}",
        state.cache_origin.trim_end_matches('/')
    );
    (
        StatusCode::OK,
        Json(CreateCacheEntryResponse {
            ok: true,
            signed_upload_url,
        }),
    )
        .into_response()
}

/// `POST /v1/gha/twirp/github.actions.results.api.v1.CacheService/FinalizeCacheEntryUpload`
pub(crate) async fn handle_finalize_cache_entry(
    State(state): State<Arc<CacheAppState>>,
    headers: HeaderMap,
    payload: Result<Json<FinalizeCacheEntryUploadRequest>, JsonRejection>,
) -> Response {
    let claims = match authenticate_bearer(&state, &headers, "gha").await {
        Ok(c) => c,
        Err(status) => return auth_status_to_twirp(status),
    };
    let Some(write_scope) = claims.write_scope.as_deref() else {
        return twirp_error(
            StatusCode::FORBIDDEN,
            "permission_denied",
            "read-only cache token cannot finalize cache entries",
        );
    };
    let Json(req) = match payload {
        Ok(r) => r,
        Err(_) => {
            return twirp_error(
                StatusCode::BAD_REQUEST,
                "invalid_argument",
                "malformed FinalizeCacheEntryUpload JSON payload",
            );
        }
    };
    let key = match validate_gha_key(&req.key) {
        Ok(k) => k,
        Err(msg) => return twirp_error(StatusCode::BAD_REQUEST, "invalid_argument", msg),
    };
    let version = match validate_gha_version(&req.version) {
        Ok(v) => v,
        Err(msg) => return twirp_error(StatusCode::BAD_REQUEST, "invalid_argument", msg),
    };
    let index = match require_index(&state) {
        Ok(idx) => idx,
        Err((status, msg)) => return twirp_error(status, "unavailable", msg),
    };

    let now = OffsetDateTime::now_utc();
    let session = match index
        .finalize_gha_session(&claims.org_id, write_scope, key, version, now)
        .await
    {
        Ok(Some(session)) => session,
        Ok(None) => {
            return twirp_error(
                StatusCode::NOT_FOUND,
                "not_found",
                "no completed upload session found for key and version",
            );
        }
        Err(e) => {
            CacheMetrics::inc(&state.metrics.gha_error);
            tracing::warn!(error = %e, "gha finalize_gha_session failed");
            return twirp_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "unavailable",
                "cache index unavailable",
            );
        }
    };

    if let Some(expected_size) = req.size_bytes
        && expected_size > 0
        && expected_size != session.total_size_bytes
    {
        // Enqueue the mismatched blob for GC rather than committing corrupt accounting.
        let _ = index
            .enqueue_blob_deletion(
                &claims.org_id,
                &session.blob_key,
                session.total_size_bytes,
                DeletionReason::Orphan,
                now,
            )
            .await;
        return twirp_error(
            StatusCode::BAD_REQUEST,
            "invalid_argument",
            "finalized size_bytes does not match uploaded blob size",
        );
    }

    let expires_at = Some(now + Duration::seconds(DEFAULT_OBJECT_TTL_SECS));
    if let Err(e) = index
        .put_object(PutObjectInput {
            org_id: claims.org_id.clone(),
            scope: write_scope.to_owned(),
            protocol: "gha".to_owned(),
            cache_key: composite_gha_key(version, key),
            blob_key: session.blob_key.clone(),
            size_bytes: session.total_size_bytes,
            artifact_tag: Some(version.to_owned()),
            artifact_duration_ms: None,
            now,
            expires_at,
        })
        .await
    {
        CacheMetrics::inc(&state.metrics.gha_error);
        tracing::warn!(error = %e, "gha finalize commit cache_objects failed");
        let _ = index
            .enqueue_blob_deletion(
                &claims.org_id,
                &session.blob_key,
                session.total_size_bytes,
                DeletionReason::Orphan,
                now,
            )
            .await;
        return twirp_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "unavailable",
            "failed to commit cache object pointer",
        );
    }

    CacheMetrics::inc(&state.metrics.gha_put);
    (
        StatusCode::OK,
        Json(FinalizeCacheEntryUploadResponse {
            ok: true,
            entry_id: session.entry_id.to_string(),
        }),
    )
        .into_response()
}

/// `POST /v1/gha/twirp/github.actions.results.api.v1.CacheService/GetCacheEntryDownloadURL`
pub(crate) async fn handle_get_cache_entry_download_url(
    State(state): State<Arc<CacheAppState>>,
    headers: HeaderMap,
    payload: Result<Json<GetCacheEntryDownloadUrlRequest>, JsonRejection>,
) -> Response {
    let claims = match authenticate_bearer(&state, &headers, "gha").await {
        Ok(c) => c,
        Err(status) => return auth_status_to_twirp(status),
    };
    let Json(req) = match payload {
        Ok(r) => r,
        Err(_) => {
            return twirp_error(
                StatusCode::BAD_REQUEST,
                "invalid_argument",
                "malformed GetCacheEntryDownloadURL JSON payload",
            );
        }
    };
    let key = match validate_gha_key(&req.key) {
        Ok(k) => k,
        Err(msg) => return twirp_error(StatusCode::BAD_REQUEST, "invalid_argument", msg),
    };
    let version = match validate_gha_version(&req.version) {
        Ok(v) => v,
        Err(msg) => return twirp_error(StatusCode::BAD_REQUEST, "invalid_argument", msg),
    };
    if req.restore_keys.len() > MAX_GHA_RESTORE_KEYS {
        return twirp_error(
            StatusCode::BAD_REQUEST,
            "invalid_argument",
            "too many restore_keys",
        );
    }
    for prefix in &req.restore_keys {
        if let Err(msg) = validate_gha_key(prefix) {
            return twirp_error(StatusCode::BAD_REQUEST, "invalid_argument", msg);
        }
    }
    let index = match require_index(&state) {
        Ok(idx) => idx,
        Err((status, msg)) => return twirp_error(status, "unavailable", msg),
    };

    let now = OffsetDateTime::now_utc();
    let exact_composite = composite_gha_key(version, key);

    // 1. Exact key match across read_scopes in order.
    let mut found = None;
    for scope in &claims.read_scopes {
        match index
            .get_object(&claims.org_id, scope, "gha", &exact_composite, now)
            .await
        {
            Ok(Some(rec)) => {
                found = Some(rec);
                break;
            }
            Ok(None) => continue,
            Err(e) => {
                CacheMetrics::inc(&state.metrics.gha_error);
                tracing::warn!(error = %e, "gha exact lookup error");
                return twirp_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "unavailable",
                    "cache index unavailable",
                );
            }
        }
    }

    // 2. Prefix restore_keys match (each restore_key checked across read_scopes in order).
    if found.is_none() {
        'prefixes: for prefix in &req.restore_keys {
            let prefix_composite = composite_gha_key(version, prefix);
            for scope in &claims.read_scopes {
                match index
                    .find_object_by_prefix(&claims.org_id, scope, "gha", &prefix_composite, now)
                    .await
                {
                    Ok(Some(rec)) => {
                        found = Some(rec);
                        break 'prefixes;
                    }
                    Ok(None) => continue,
                    Err(e) => {
                        CacheMetrics::inc(&state.metrics.gha_error);
                        tracing::warn!(error = %e, "gha prefix lookup error");
                        return twirp_error(
                            StatusCode::SERVICE_UNAVAILABLE,
                            "unavailable",
                            "cache index unavailable",
                        );
                    }
                }
            }
        }
    }

    let Some(rec) = found else {
        CacheMetrics::inc(&state.metrics.gha_miss);
        return (
            StatusCode::OK,
            Json(GetCacheEntryDownloadUrlResponse {
                ok: false,
                signed_download_url: None,
                matched_key: None,
            }),
        )
            .into_response();
    };

    // Best-effort LRU touch; failure must not fail a cache hit.
    let _ = index
        .touch_object(&claims.org_id, &rec.scope, "gha", &rec.cache_key, now)
        .await;

    let matched_key = strip_version_prefix(version, &rec.cache_key)
        .unwrap_or(key)
        .to_owned();
    let expires_at = now + Duration::seconds(SIGNED_DOWNLOAD_TTL_SECS);
    let url_claims = GhaUrlClaims {
        purpose: GhaUrlPurpose::Download,
        org_id: claims.org_id,
        session_id: None,
        blob_key: Some(rec.blob_key),
        iat: now.unix_timestamp(),
        exp: expires_at.unix_timestamp(),
    };
    let sig = match state.signer.mint_gha_url(&url_claims) {
        Ok(sig) => sig,
        Err(e) => {
            CacheMetrics::inc(&state.metrics.gha_error);
            tracing::warn!(error = %e, "gha mint download url failed");
            return twirp_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "failed to sign download url",
            );
        }
    };

    let signed_download_url = format!(
        "{}/v1/gha/blobs/download?sig={sig}",
        state.cache_origin.trim_end_matches('/')
    );
    CacheMetrics::inc(&state.metrics.gha_hit);
    (
        StatusCode::OK,
        Json(GetCacheEntryDownloadUrlResponse {
            ok: true,
            signed_download_url: Some(signed_download_url),
            matched_key: Some(matched_key),
        }),
    )
        .into_response()
}

/// `PUT /v1/gha/blobs/upload/{session_id}?sig=...&comp=block|blocklist`
///
/// Implements Azure BlockBlob chunking (`comp=block` + `comp=blocklist`) and
/// single-shot `PUT` backed by S3/R2 multipart uploads.
pub(crate) async fn handle_gha_blob_upload(
    State(state): State<Arc<CacheAppState>>,
    headers: HeaderMap,
    Path(session_id): Path<String>,
    Query(query): Query<BlockBlobUploadQuery>,
    body: Body,
) -> Response {
    let Some(sig) = query.sig.as_deref().filter(|s| !s.is_empty()) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let now = OffsetDateTime::now_utc();
    let claims = match state.signer.verify_gha_url(sig, now) {
        Ok(c) => c,
        Err(_) => return StatusCode::UNAUTHORIZED.into_response(),
    };
    if claims.purpose != GhaUrlPurpose::Upload
        || claims.session_id.as_deref() != Some(session_id.as_str())
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let index = match require_index(&state) {
        Ok(idx) => idx,
        Err((status, _)) => return status.into_response(),
    };

    let session = match index
        .get_gha_upload_session(&session_id, &claims.org_id, now)
        .await
    {
        Ok(Some(s)) => s,
        Ok(None) => return StatusCode::NOT_FOUND.into_response(),
        Err(e) => {
            CacheMetrics::inc(&state.metrics.gha_error);
            tracing::warn!(error = %e, "gha lookup upload session failed");
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
    };
    if session.status != GhaUploadStatus::Open {
        return StatusCode::CONFLICT.into_response();
    }

    match query.comp.as_deref() {
        Some("block") => {
            let Some(raw_block_id) = query.blockid.as_deref() else {
                return StatusCode::BAD_REQUEST.into_response();
            };
            let Ok(block_id) = validate_block_id(raw_block_id) else {
                return StatusCode::BAD_REQUEST.into_response();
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
                Ok(b) => b,
                Err(status) => return status.into_response(),
            };
            let chunk_len = bounded.bytes.len() as u64;
            let preferred_part = derive_logical_part_number(block_id);
            let part_number = match index
                .allocate_gha_block_part(&session_id, block_id, preferred_part)
                .await
            {
                Ok(n) => n,
                Err(e) => {
                    CacheMetrics::inc(&state.metrics.gha_error);
                    tracing::warn!(error = %e, "gha allocate block part failed");
                    return StatusCode::BAD_REQUEST.into_response();
                }
            };
            let etag = match state
                .storage
                .upload_part(
                    &session.blob_key,
                    &session.s3_upload_id,
                    part_number,
                    bounded.bytes,
                )
                .await
            {
                Ok(etag) => etag,
                Err(e) => {
                    CacheMetrics::inc(&state.metrics.gha_error);
                    tracing::warn!(error = %e, "gha upload_part failed");
                    return StatusCode::BAD_GATEWAY.into_response();
                }
            };
            if let Err(e) = index
                .record_gha_block(&session_id, block_id, part_number, &etag, chunk_len)
                .await
            {
                CacheMetrics::inc(&state.metrics.gha_error);
                tracing::warn!(error = %e, "gha record_gha_block failed");
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            }
            CacheMetrics::add(&state.metrics.bytes_uploaded, chunk_len);
            Response::builder()
                .status(StatusCode::CREATED)
                .header(header::ETAG, etag)
                .header("x-ms-request-id", session_id)
                .body(Body::empty())
                .unwrap_or_else(|_| StatusCode::CREATED.into_response())
        }
        Some("blocklist") => {
            let bounded = match read_bounded_body(
                &headers,
                body,
                MAX_BLOCK_LIST_XML_BYTES,
                &state.inflight_body_budget,
                false,
            )
            .await
            {
                Ok(b) => b,
                Err(status) => return status.into_response(),
            };
            let Ok(xml_str) = std::str::from_utf8(&bounded.bytes) else {
                return StatusCode::BAD_REQUEST.into_response();
            };
            let Ok(block_ids) = parse_block_list_xml(xml_str) else {
                return StatusCode::BAD_REQUEST.into_response();
            };

            let uploaded_blocks = match index.list_gha_blocks(&session_id).await {
                Ok(b) => b,
                Err(e) => {
                    CacheMetrics::inc(&state.metrics.gha_error);
                    tracing::warn!(error = %e, "gha list_gha_blocks failed");
                    return StatusCode::SERVICE_UNAVAILABLE.into_response();
                }
            };
            let block_map: HashMap<&str, &crate::index::GhaUploadBlock> = uploaded_blocks
                .iter()
                .map(|b| (b.block_id.as_str(), b))
                .collect();

            let mut parts = Vec::with_capacity(block_ids.len());
            let mut total_size: u64 = 0;
            let mut prev_part = 0u32;
            for block_id in &block_ids {
                let Some(block) = block_map.get(block_id.as_str()) else {
                    return StatusCode::BAD_REQUEST.into_response();
                };
                if block.part_number <= prev_part {
                    return StatusCode::BAD_REQUEST.into_response();
                }
                prev_part = block.part_number;
                total_size = total_size.saturating_add(block.size_bytes);
                parts.push(CompletedPart {
                    part_number: block.part_number,
                    etag: block.etag.clone(),
                });
            }

            if let Err(e) = state
                .storage
                .complete_multipart_upload(&session.blob_key, &session.s3_upload_id, &parts)
                .await
            {
                CacheMetrics::inc(&state.metrics.gha_error);
                tracing::warn!(error = %e, "gha complete_multipart_upload failed");
                return StatusCode::BAD_GATEWAY.into_response();
            }

            match index
                .mark_gha_session_uploaded(&session_id, &claims.org_id, total_size)
                .await
            {
                Ok(true) => {}
                Ok(false) => return StatusCode::CONFLICT.into_response(),
                Err(e) => {
                    CacheMetrics::inc(&state.metrics.gha_error);
                    tracing::warn!(error = %e, "gha mark_gha_session_uploaded failed");
                    return StatusCode::SERVICE_UNAVAILABLE.into_response();
                }
            }

            Response::builder()
                .status(StatusCode::CREATED)
                .header("x-ms-request-id", session_id)
                .body(Body::empty())
                .unwrap_or_else(|_| StatusCode::CREATED.into_response())
        }
        None => {
            // Single-shot Azure BlockBlob PUT (used by @actions/cache for small blobs).
            let bounded = match read_bounded_body(
                &headers,
                body,
                state.max_object_bytes,
                &state.inflight_body_budget,
                false,
            )
            .await
            {
                Ok(b) => b,
                Err(status) => return status.into_response(),
            };
            let payload_len = bounded.bytes.len() as u64;
            // Best-effort abort of the pre-allocated multipart upload before single-shot PUT.
            let _ = state
                .storage
                .abort_multipart_upload(&session.blob_key, &session.s3_upload_id)
                .await;
            if let Err(e) = state.storage.put(&session.blob_key, bounded.bytes).await {
                CacheMetrics::inc(&state.metrics.gha_error);
                tracing::warn!(error = %e, "gha single-shot put failed");
                return StatusCode::BAD_GATEWAY.into_response();
            }
            match index
                .mark_gha_session_uploaded(&session_id, &claims.org_id, payload_len)
                .await
            {
                Ok(true) => {}
                Ok(false) => return StatusCode::CONFLICT.into_response(),
                Err(e) => {
                    CacheMetrics::inc(&state.metrics.gha_error);
                    tracing::warn!(error = %e, "gha mark_gha_session_uploaded failed");
                    return StatusCode::SERVICE_UNAVAILABLE.into_response();
                }
            }
            CacheMetrics::add(&state.metrics.bytes_uploaded, payload_len);
            Response::builder()
                .status(StatusCode::CREATED)
                .header("x-ms-request-id", session_id)
                .body(Body::empty())
                .unwrap_or_else(|_| StatusCode::CREATED.into_response())
        }
        Some(_) => StatusCode::BAD_REQUEST.into_response(),
    }
}

/// `GET` / `HEAD /v1/gha/blobs/download?sig=...`
pub(crate) async fn handle_gha_blob_download(
    State(state): State<Arc<CacheAppState>>,
    method: Method,
    Query(query): Query<SignedDownloadQuery>,
) -> Response {
    let Some(sig) = query.sig.as_deref().filter(|s| !s.is_empty()) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let claims = match state.signer.verify_gha_url(sig, OffsetDateTime::now_utc()) {
        Ok(c) => c,
        Err(_) => return StatusCode::UNAUTHORIZED.into_response(),
    };
    if claims.purpose != GhaUrlPurpose::Download {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Some(blob_key) = claims.blob_key.as_deref() else {
        return StatusCode::FORBIDDEN.into_response();
    };
    // Defense-in-depth: signed blob key must remain under the token's org prefix.
    let expected_prefix = format!("orgs/{}/blobs/", claims.org_id);
    if !blob_key.starts_with(&expected_prefix) {
        return StatusCode::FORBIDDEN.into_response();
    }

    match method {
        Method::HEAD => match state.storage.head(blob_key).await {
            Ok(Some(meta)) => (
                StatusCode::OK,
                [(header::CONTENT_LENGTH, meta.size_bytes.to_string())],
            )
                .into_response(),
            Ok(None) => StatusCode::NOT_FOUND.into_response(),
            Err(e) => {
                CacheMetrics::inc(&state.metrics.gha_error);
                tracing::warn!(error = %e, "gha head storage error");
                StatusCode::BAD_GATEWAY.into_response()
            }
        },
        Method::GET => match state.storage.get(blob_key).await {
            Ok(Some(obj)) => {
                if let Some(len) = obj.content_length {
                    CacheMetrics::add(&state.metrics.bytes_downloaded, len);
                }
                streamed_object_response(obj)
            }
            Ok(None) => StatusCode::NOT_FOUND.into_response(),
            Err(e) => {
                CacheMetrics::inc(&state.metrics.gha_error);
                tracing::warn!(error = %e, "gha get storage error");
                StatusCode::BAD_GATEWAY.into_response()
            }
        },
        _ => StatusCode::METHOD_NOT_ALLOWED.into_response(),
    }
}

/// Deterministically derive a 1-based S3 `PartNumber` (`1..=10_000`) from a
/// standard Azure BlockBlob `blockid` so concurrent `comp=block` uploads that
/// arrive out of HTTP order still map to strictly ascending S3 part numbers in
/// logical `<BlockList>` order.
///
/// Supports:
/// - `@actions/cache` / `@azure/storage-blob` UTF-8 block IDs with a trailing
///   decimal sequence index (e.g. `base64("prefix-00000")` -> 1,
///   `base64("block-0002")` -> 3).
/// - `azure-sdk-for-go` / BuildKit binary block IDs (4-byte integer or
///   16-byte UUID + 4-byte integer).
pub fn derive_logical_part_number(block_id: &str) -> Option<u32> {
    let decoded = STANDARD
        .decode(block_id)
        .or_else(|_| STANDARD_NO_PAD.decode(block_id))
        .or_else(|_| URL_SAFE.decode(block_id))
        .or_else(|_| URL_SAFE_NO_PAD.decode(block_id))
        .ok()?;

    if let Ok(text) = std::str::from_utf8(&decoded) {
        let digits_start = text
            .rfind(|c: char| !c.is_ascii_digit())
            .map_or(0, |idx| idx + 1);
        let digits = &text[digits_start..];
        if !digits.is_empty()
            && let Ok(index) = digits.parse::<u32>()
            && index < 10_000
        {
            return Some(index + 1);
        }
    }

    if decoded.len() == 4 || decoded.len() == 20 {
        let tail: [u8; 4] = decoded[decoded.len() - 4..].try_into().ok()?;
        let be = u32::from_be_bytes(tail);
        if be < 10_000 {
            return Some(be + 1);
        }
        let le = u32::from_le_bytes(tail);
        if le < 10_000 {
            return Some(le + 1);
        }
    }

    None
}

/// Parse an Azure BlockBlob `<BlockList>` XML payload into an ordered list of
/// unique block IDs. Accepts `<Latest>`, `<Committed>`, and `<Uncommitted>`
/// elements and rejects duplicates.
pub fn parse_block_list_xml(xml: &str) -> Result<Vec<String>, &'static str> {
    let body = xml.trim();
    let open_idx = body.find("<BlockList").ok_or("missing <BlockList>")?;
    let after_open = &body[open_idx..];
    let gt_idx = after_open.find('>').ok_or("malformed <BlockList>")?;
    let inner_start = &after_open[gt_idx + 1..];
    let close_idx = inner_start
        .find("</BlockList>")
        .ok_or("missing </BlockList>")?;
    let mut cursor = &inner_start[..close_idx];

    let mut ids = Vec::new();
    let mut seen = HashSet::new();
    while !cursor.is_empty() {
        cursor = cursor.trim_start();
        if cursor.is_empty() {
            break;
        }
        let Some(rest) = cursor.strip_prefix('<') else {
            return Err("unexpected text inside <BlockList>");
        };
        let Some(tag_end) = rest.find('>') else {
            return Err("unterminated tag inside <BlockList>");
        };
        let tag_name = rest[..tag_end].trim();
        if !matches!(tag_name, "Latest" | "Committed" | "Uncommitted") {
            return Err("unsupported element inside <BlockList>");
        }
        let after_tag = &rest[tag_end + 1..];
        let closing = format!("</{tag_name}>");
        let Some(val_end) = after_tag.find(&closing) else {
            return Err("missing closing tag inside <BlockList>");
        };
        let id = after_tag[..val_end].trim();
        validate_block_id(id)?;
        if !seen.insert(id) {
            return Err("duplicate blockid in <BlockList>");
        }
        ids.push(id.to_owned());
        if ids.len() > MAX_BLOCK_LIST_ENTRIES {
            return Err("block list exceeds 10000 blocks");
        }
        cursor = &after_tag[val_end + closing.len()..];
    }

    if ids.is_empty() {
        return Err("block list must not be empty");
    }
    Ok(ids)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_block_list_xml_accepts_standard_azure_payload() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<BlockList>
  <Latest>YmxvY2stMDAwMQ==</Latest>
  <Uncommitted>YmxvY2stMDAwMg==</Uncommitted>
  <Committed>YmxvY2stMDAwMw==</Committed>
</BlockList>"#;
        let ids = parse_block_list_xml(xml).expect("parse block list");
        assert_eq!(
            ids,
            vec!["YmxvY2stMDAwMQ==", "YmxvY2stMDAwMg==", "YmxvY2stMDAwMw=="]
        );
    }

    #[test]
    fn parse_block_list_xml_rejects_empty_duplicate_and_malformed_inputs() {
        assert!(parse_block_list_xml("<BlockList></BlockList>").is_err());
        assert!(
            parse_block_list_xml(
                "<BlockList><Latest>YmxvY2stMDAwMQ==</Latest><Latest>YmxvY2stMDAwMQ==</Latest></BlockList>"
            )
            .is_err()
        );
        assert!(parse_block_list_xml("<BlockList><Other>abc</Other></BlockList>").is_err());
        assert!(parse_block_list_xml("<BlockList><Latest>abc</BlockList>").is_err());
        assert!(parse_block_list_xml("not xml").is_err());
    }

    #[test]
    fn derive_logical_part_number_handles_azure_js_and_go_block_ids() {
        // @azure/storage-blob 0-based decimal suffix
        let b0 = STANDARD.encode("f8a1-00000");
        let b1 = STANDARD.encode("f8a1-00001");
        let b2 = STANDARD.encode("f8a1-00002");
        assert_eq!(derive_logical_part_number(&b0), Some(1));
        assert_eq!(derive_logical_part_number(&b1), Some(2));
        assert_eq!(derive_logical_part_number(&b2), Some(3));

        // 4-byte big-endian uint32 (Go SDK / BuildKit)
        let g0 = STANDARD.encode(0u32.to_be_bytes());
        let g5 = STANDARD.encode(5u32.to_be_bytes());
        assert_eq!(derive_logical_part_number(&g0), Some(1));
        assert_eq!(derive_logical_part_number(&g5), Some(6));

        // 16-byte UUID + 4-byte big-endian uint32
        let mut uuid_idx = [0xabu8; 20];
        uuid_idx[16..20].copy_from_slice(&7u32.to_be_bytes());
        assert_eq!(
            derive_logical_part_number(&STANDARD.encode(uuid_idx)),
            Some(8)
        );
    }
}
