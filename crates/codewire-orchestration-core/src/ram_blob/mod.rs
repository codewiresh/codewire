//! Orchestration-side off-disk encrypted Cloudflare R2 RAM blob presigning,
//! OpenBao Transit DEK wrapping, and orphan-blob garbage collection (#8023,
//! Guardrail #4).
//!
//! Security invariants:
//! - Only orchestration holds Cloudflare R2 credentials (`RamBlobR2Config`).
//!   `pod-runtime` never receives broad R2 credentials; it receives only
//!   single-object, time-bounded presigned `PUT`/`GET` URLs.
//! - Each blob gets a fresh per-blob 256-bit DEK wrapped via OpenBao Transit
//!   with context bound to `(org_id, env_id, checkpoint_id, operation_generation)`.
//! - Orphaned/aborted uploads and blobs belonging to deleted Sandboxes or
//!   checkpoints are swept from R2 before their tracking rows are removed.

use std::fmt;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use aws_credential_types::Credentials;
use aws_sigv4::http_request::{
    PayloadChecksumKind, PercentEncodingMode, SignableBody, SignableRequest, SignatureLocation,
    SigningSettings, sign,
};
use aws_sigv4::sign::v4;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgPool};
use tokio::sync::Mutex;
use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;

use codewire_protected_store::openbao_workload_identity::{
    KubernetesOpenBaoWorkloadIdentity, OpenBaoWorkloadIdentity,
};

use crate::openbao::restricted_http_client;

#[cfg(test)]
mod tests;

/// Maximum permitted presigned URL validity (15 minutes).
pub const MAX_PRESIGN_TTL: Duration = Duration::from_secs(15 * 60);
/// Default presigned URL validity (10 minutes).
pub const DEFAULT_PRESIGN_TTL: Duration = Duration::from_secs(10 * 60);
/// Threshold above which orchestration switches from single-part `PutObject`
/// to S3 Multipart Upload (4 GiB, safely below R2's 5 GiB single-part limit).
pub const SINGLE_PART_PUT_THRESHOLD_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// Default S3 Multipart Upload part size (64 MiB).
pub const DEFAULT_MULTIPART_PART_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum part count permitted by S3 / Cloudflare R2 Multipart Upload.
pub const MAX_MULTIPART_PARTS: u32 = 10_000;
/// Grace buffer after `expires_at` before sweeping `'uploading'` rows so
/// in-flight `confirm_hibernate_upload` calls never race with GC.
pub const UPLOAD_EXPIRY_GC_GRACE_SECS: i64 = 300;
/// Initial exponential backoff delay after the first failed R2 delete attempt.
pub const GC_BACKOFF_BASE_SECS: i64 = 30;
/// Maximum exponential backoff delay between retries for a persistently failing blob.
pub const GC_BACKOFF_MAX_SECS: i64 = 3600;
/// Default OpenBao Transit key name for RAM blob DEK wrapping.
pub const DEFAULT_RAM_BLOB_TRANSIT_KEY: &str = "sandbox-ram-blob-kek";
pub const RAM_BLOB_R2_ENDPOINT_ENV: &str = "CODEWIRE_RAM_BLOB_R2_ENDPOINT";
pub const RAM_BLOB_R2_BUCKET_ENV: &str = "CODEWIRE_RAM_BLOB_R2_BUCKET";
pub const RAM_BLOB_R2_REGION_ENV: &str = "CODEWIRE_RAM_BLOB_R2_REGION";
pub const RAM_BLOB_R2_ACCESS_KEY_ID_ENV: &str = "CODEWIRE_RAM_BLOB_R2_ACCESS_KEY_ID";
pub const RAM_BLOB_R2_SECRET_ACCESS_KEY_ENV: &str = "CODEWIRE_RAM_BLOB_R2_SECRET_ACCESS_KEY";
pub const RAM_BLOB_BAO_ADDR_ENV: &str = "CODEWIRE_RAM_BLOB_BAO_ADDR";
pub const RAM_BLOB_BAO_TRANSIT_MOUNT_ENV: &str = "CODEWIRE_RAM_BLOB_BAO_TRANSIT_MOUNT";
pub const RAM_BLOB_BAO_TRANSIT_KEY_ENV: &str = "CODEWIRE_RAM_BLOB_BAO_TRANSIT_KEY";
pub const RAM_BLOB_BAO_AUTH_MOUNT_ENV: &str = "CODEWIRE_RAM_BLOB_BAO_AUTH_MOUNT";
pub const RAM_BLOB_BAO_ROLE_ENV: &str = "CODEWIRE_RAM_BLOB_BAO_ROLE";
pub const RAM_BLOB_BAO_AUDIENCE_ENV: &str = "CODEWIRE_RAM_BLOB_BAO_AUDIENCE";
const AAD_DOMAIN_PREFIX: &[u8] = b"cwram-v1\0";
const DISK_SNAPSHOT_AAD_DOMAIN_PREFIX: &[u8] = b"cwdisksnap-v1\0";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, thiserror::Error)]
pub enum RamBlobStoreError {
    #[error("invalid RAM blob configuration: {0}")]
    InvalidConfig(&'static str),
    #[error("invalid RAM blob object key component: {0}")]
    InvalidKey(&'static str),
    #[error("presigned URL TTL {0:?} is out of bounds (1s..=15m)")]
    InvalidTtl(Duration),
    #[error("SigV4 signing failed: {0}")]
    Signing(String),
    #[error("R2 object storage request failed: {0}")]
    StorageBackend(String),
    #[error("OpenBao Transit key wrap/unwrap failed: {0}")]
    Transit(String),
    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),
}

/// Cloudflare R2 / S3 configuration held exclusively by orchestration.
#[derive(Clone)]
pub struct RamBlobR2Config {
    pub endpoint: String,
    pub bucket: String,
    pub region: String,
    pub access_key_id: String,
    pub secret_access_key: Zeroizing<String>,
}

impl fmt::Debug for RamBlobR2Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RamBlobR2Config")
            .field("endpoint", &self.endpoint)
            .field("bucket", &self.bucket)
            .field("region", &self.region)
            .field("access_key_id", &"<redacted>")
            .field("secret_access_key", &"<redacted>")
            .finish()
    }
}

impl RamBlobR2Config {
    pub fn validate(&self) -> Result<(), RamBlobStoreError> {
        let parsed = Url::parse(self.endpoint.trim())
            .map_err(|_| RamBlobStoreError::InvalidConfig("endpoint must be a valid URL"))?;
        let is_loopback = matches!(parsed.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"));
        if parsed.scheme() != "https" && !(parsed.scheme() == "http" && is_loopback) {
            return Err(RamBlobStoreError::InvalidConfig("endpoint must use https"));
        }
        if self.bucket.trim().is_empty()
            || self.bucket.contains('/')
            || self.bucket.chars().any(char::is_whitespace)
        {
            return Err(RamBlobStoreError::InvalidConfig("invalid bucket name"));
        }
        if self.region.trim().is_empty() {
            return Err(RamBlobStoreError::InvalidConfig("region must be non-empty"));
        }
        if self.access_key_id.trim().is_empty() || self.secret_access_key.trim().is_empty() {
            return Err(RamBlobStoreError::InvalidConfig(
                "R2 credentials must be non-empty",
            ));
        }
        Ok(())
    }

    pub fn from_lookup<F>(mut lookup: F) -> Result<Option<Self>, RamBlobStoreError>
    where
        F: FnMut(&str) -> Option<String>,
    {
        let endpoint = lookup(RAM_BLOB_R2_ENDPOINT_ENV).unwrap_or_default();
        let bucket = lookup(RAM_BLOB_R2_BUCKET_ENV).unwrap_or_default();
        let access_key_id = lookup(RAM_BLOB_R2_ACCESS_KEY_ID_ENV).unwrap_or_default();
        let secret_access_key = lookup(RAM_BLOB_R2_SECRET_ACCESS_KEY_ENV).unwrap_or_default();
        let any_set = !endpoint.trim().is_empty()
            || !bucket.trim().is_empty()
            || !access_key_id.trim().is_empty()
            || !secret_access_key.trim().is_empty();
        if !any_set {
            return Ok(None);
        }
        let region = lookup(RAM_BLOB_R2_REGION_ENV)
            .map(|r| r.trim().to_owned())
            .filter(|r| !r.is_empty())
            .unwrap_or_else(|| "auto".to_owned());
        let cfg = Self {
            endpoint: endpoint.trim().to_owned(),
            bucket: bucket.trim().to_owned(),
            region,
            access_key_id: access_key_id.trim().to_owned(),
            secret_access_key: Zeroizing::new(secret_access_key.trim().to_owned()),
        };
        cfg.validate()?;
        Ok(Some(cfg))
    }
}

/// Deterministic single-object R2 key scoped to `(org_id, env_id,
/// checkpoint_id, operation_generation)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RamBlobObjectKey {
    pub org_id: String,
    pub env_id: String,
    pub checkpoint_id: Uuid,
    pub operation_generation: u64,
    key: String,
}

impl RamBlobObjectKey {
    pub fn new(
        org_id: impl Into<String>,
        env_id: impl Into<String>,
        checkpoint_id: Uuid,
        operation_generation: u64,
    ) -> Result<Self, RamBlobStoreError> {
        let org_id = org_id.into();
        let env_id = env_id.into();
        validate_key_segment(&org_id, "invalid org_id")?;
        validate_key_segment(&env_id, "invalid env_id")?;
        if operation_generation == 0 {
            return Err(RamBlobStoreError::InvalidKey(
                "operation_generation must be >= 1",
            ));
        }
        let key = format!(
            "ram-blobs/orgs/{org_id}/envs/{env_id}/checkpoints/{checkpoint_id}/gen-{operation_generation}.cwram"
        );
        Ok(Self {
            org_id,
            env_id,
            checkpoint_id,
            operation_generation,
            key,
        })
    }

    pub fn as_str(&self) -> &str {
        &self.key
    }

    /// Canonical binary Transit context matching `pod_runtime::ram_blob`.
    pub fn transit_context(&self) -> Vec<u8> {
        let org_bytes = self.org_id.as_bytes();
        let env_bytes = self.env_id.as_bytes();
        let mut out = Vec::with_capacity(
            AAD_DOMAIN_PREFIX.len() + 4 + org_bytes.len() + 4 + env_bytes.len() + 16 + 8,
        );
        out.extend_from_slice(AAD_DOMAIN_PREFIX);
        out.extend_from_slice(
            &u32::try_from(org_bytes.len())
                .unwrap_or(u32::MAX)
                .to_le_bytes(),
        );
        out.extend_from_slice(org_bytes);
        out.extend_from_slice(
            &u32::try_from(env_bytes.len())
                .unwrap_or(u32::MAX)
                .to_le_bytes(),
        );
        out.extend_from_slice(env_bytes);
        out.extend_from_slice(self.checkpoint_id.as_bytes());
        out.extend_from_slice(&self.operation_generation.to_le_bytes());
        out
    }
}

fn validate_key_segment(segment: &str, err: &'static str) -> Result<(), RamBlobStoreError> {
    if segment.is_empty()
        || segment.len() > 128
        || segment == "."
        || segment == ".."
        || segment.contains("..")
        || !segment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(RamBlobStoreError::InvalidKey(err));
    }
    Ok(())
}

/// One time-bounded, single-object presigned URL minted for `pod-runtime`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PresignedRamBlobUrl {
    pub url: Url,
    pub object_key: String,
    pub expires_at: SystemTime,
}

/// Mints SigV4 single-object presigned `PUT`/`GET` URLs and executes
/// authenticated `DELETE` requests for orphan-blob GC against Cloudflare R2.
pub struct RamBlobPresigner {
    config: RamBlobR2Config,
    client: reqwest::Client,
}

impl RamBlobPresigner {
    pub fn new(config: RamBlobR2Config) -> Result<Self, RamBlobStoreError> {
        config.validate()?;
        let tls = codewire_tls::pq_client_config(true)
            .map_err(|e| RamBlobStoreError::StorageBackend(e.to_string()))?;
        let client = reqwest::Client::builder()
            .use_preconfigured_tls(tls)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(REQUEST_TIMEOUT)
            .build()
            .map_err(|e| RamBlobStoreError::StorageBackend(e.to_string()))?;
        Ok(Self { config, client })
    }

    pub fn presign_put(
        &self,
        key: &RamBlobObjectKey,
        ttl: Duration,
    ) -> Result<PresignedRamBlobUrl, RamBlobStoreError> {
        self.presign_at("PUT", key, ttl, SystemTime::now())
    }

    pub fn presign_get(
        &self,
        key: &RamBlobObjectKey,
        ttl: Duration,
    ) -> Result<PresignedRamBlobUrl, RamBlobStoreError> {
        self.presign_at("GET", key, ttl, SystemTime::now())
    }

    pub fn presign_put_key(
        &self,
        object_key: &str,
        ttl: Duration,
    ) -> Result<PresignedRamBlobUrl, RamBlobStoreError> {
        let base_url = self.object_url(object_key);
        self.presign_url_at("PUT", &base_url, object_key, ttl, SystemTime::now())
    }

    pub fn presign_get_key(
        &self,
        object_key: &str,
        ttl: Duration,
    ) -> Result<PresignedRamBlobUrl, RamBlobStoreError> {
        let base_url = self.object_url(object_key);
        self.presign_url_at("GET", &base_url, object_key, ttl, SystemTime::now())
    }

    pub fn presign_at(
        &self,
        method: &str,
        key: &RamBlobObjectKey,
        ttl: Duration,
        now: SystemTime,
    ) -> Result<PresignedRamBlobUrl, RamBlobStoreError> {
        let base_url = self.object_url(key.as_str());
        self.presign_url_at(method, &base_url, key.as_str(), ttl, now)
    }

    pub fn presign_upload_part(
        &self,
        key: &RamBlobObjectKey,
        upload_id: &str,
        part_number: u32,
        ttl: Duration,
    ) -> Result<PresignedRamBlobUrl, RamBlobStoreError> {
        if part_number == 0 || part_number > MAX_MULTIPART_PARTS || upload_id.trim().is_empty() {
            return Err(RamBlobStoreError::InvalidConfig(
                "invalid multipart part_number or upload_id",
            ));
        }
        let mut url = Url::parse(&self.object_url(key.as_str()))
            .map_err(|e| RamBlobStoreError::Signing(e.to_string()))?;
        url.query_pairs_mut()
            .append_pair("partNumber", &part_number.to_string())
            .append_pair("uploadId", upload_id);
        self.presign_url_at("PUT", url.as_str(), key.as_str(), ttl, SystemTime::now())
    }

    pub fn presign_complete_multipart_upload(
        &self,
        key: &RamBlobObjectKey,
        upload_id: &str,
        ttl: Duration,
    ) -> Result<PresignedRamBlobUrl, RamBlobStoreError> {
        if upload_id.trim().is_empty() {
            return Err(RamBlobStoreError::InvalidConfig(
                "empty multipart upload_id",
            ));
        }
        let mut url = Url::parse(&self.object_url(key.as_str()))
            .map_err(|e| RamBlobStoreError::Signing(e.to_string()))?;
        url.query_pairs_mut().append_pair("uploadId", upload_id);
        self.presign_url_at("POST", url.as_str(), key.as_str(), ttl, SystemTime::now())
    }

    pub fn presign_abort_multipart_upload(
        &self,
        key: &RamBlobObjectKey,
        upload_id: &str,
        ttl: Duration,
    ) -> Result<PresignedRamBlobUrl, RamBlobStoreError> {
        if upload_id.trim().is_empty() {
            return Err(RamBlobStoreError::InvalidConfig(
                "empty multipart upload_id",
            ));
        }
        let mut url = Url::parse(&self.object_url(key.as_str()))
            .map_err(|e| RamBlobStoreError::Signing(e.to_string()))?;
        url.query_pairs_mut().append_pair("uploadId", upload_id);
        self.presign_url_at("DELETE", url.as_str(), key.as_str(), ttl, SystemTime::now())
    }

    /// Initiates an S3 Multipart Upload (`POST /{bucket}/{key}?uploads`) and
    /// returns the server-assigned `UploadId`.
    pub async fn create_multipart_upload(
        &self,
        key: &RamBlobObjectKey,
    ) -> Result<String, RamBlobStoreError> {
        let url = format!("{}?uploads=", self.object_url(key.as_str()));
        let headers = self.sign_empty_request_headers("POST", &url)?;
        let resp = self
            .client
            .post(&url)
            .headers(headers)
            .send()
            .await
            .map_err(|e| RamBlobStoreError::StorageBackend(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(RamBlobStoreError::StorageBackend(format!(
                "R2 CreateMultipartUpload failed with HTTP {}",
                resp.status()
            )));
        }
        let body = resp
            .text()
            .await
            .map_err(|e| RamBlobStoreError::StorageBackend(e.to_string()))?;
        parse_xml_upload_id(&body).ok_or_else(|| {
            RamBlobStoreError::StorageBackend(
                "R2 CreateMultipartUpload response missing <UploadId>".to_owned(),
            )
        })
    }

    /// Creates a multipart upload and presigns `part_count` part PUT URLs plus
    /// the Complete and Abort URLs.
    pub async fn prepare_multipart_upload(
        &self,
        key: &RamBlobObjectKey,
        part_count: u32,
        part_size_bytes: u64,
        ttl: Duration,
    ) -> Result<RamBlobMultipartUploadGrant, RamBlobStoreError> {
        if part_count == 0 || part_count > MAX_MULTIPART_PARTS || part_size_bytes == 0 {
            return Err(RamBlobStoreError::InvalidConfig(
                "invalid multipart upload parameters",
            ));
        }
        let upload_id = self.create_multipart_upload(key).await?;
        let mut part_urls = Vec::with_capacity(part_count as usize);
        for part_number in 1..=part_count {
            part_urls.push(
                self.presign_upload_part(key, &upload_id, part_number, ttl)?
                    .url,
            );
        }
        let complete_url = self
            .presign_complete_multipart_upload(key, &upload_id, ttl)?
            .url;
        let abort_url = self
            .presign_abort_multipart_upload(key, &upload_id, ttl)?
            .url;
        Ok(RamBlobMultipartUploadGrant {
            upload_id,
            part_size_bytes,
            part_urls,
            complete_url,
            abort_url: Some(abort_url),
        })
    }

    /// Creates a multipart upload for an arbitrary validated `object_key` and
    /// presigns `part_count` part PUT URLs plus the Complete and Abort URLs.
    pub async fn prepare_multipart_upload_key(
        &self,
        object_key: &str,
        part_count: u32,
        part_size_bytes: u64,
        ttl: Duration,
    ) -> Result<RamBlobMultipartUploadGrant, RamBlobStoreError> {
        if part_count == 0 || part_count > MAX_MULTIPART_PARTS || part_size_bytes == 0 {
            return Err(RamBlobStoreError::InvalidConfig(
                "invalid multipart upload parameters",
            ));
        }
        let url = format!("{}?uploads=", self.object_url(object_key));
        let headers = self.sign_empty_request_headers("POST", &url)?;
        let resp = self
            .client
            .post(&url)
            .headers(headers)
            .send()
            .await
            .map_err(|e| RamBlobStoreError::StorageBackend(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(RamBlobStoreError::StorageBackend(format!(
                "R2 CreateMultipartUpload failed with HTTP {}",
                resp.status()
            )));
        }
        let body = resp
            .text()
            .await
            .map_err(|e| RamBlobStoreError::StorageBackend(e.to_string()))?;
        let upload_id = parse_xml_upload_id(&body).ok_or_else(|| {
            RamBlobStoreError::StorageBackend(
                "R2 CreateMultipartUpload response missing <UploadId>".to_owned(),
            )
        })?;
        let mut part_urls = Vec::with_capacity(part_count as usize);
        for part_number in 1..=part_count {
            let mut part_url = Url::parse(&self.object_url(object_key))
                .map_err(|e| RamBlobStoreError::Signing(e.to_string()))?;
            part_url
                .query_pairs_mut()
                .append_pair("partNumber", &part_number.to_string())
                .append_pair("uploadId", &upload_id);
            part_urls.push(
                self.presign_url_at("PUT", part_url.as_str(), object_key, ttl, SystemTime::now())?
                    .url,
            );
        }
        let mut complete_u = Url::parse(&self.object_url(object_key))
            .map_err(|e| RamBlobStoreError::Signing(e.to_string()))?;
        complete_u
            .query_pairs_mut()
            .append_pair("uploadId", &upload_id);
        let complete_url = self
            .presign_url_at(
                "POST",
                complete_u.as_str(),
                object_key,
                ttl,
                SystemTime::now(),
            )?
            .url;
        let abort_url = self
            .presign_url_at(
                "DELETE",
                complete_u.as_str(),
                object_key,
                ttl,
                SystemTime::now(),
            )?
            .url;
        Ok(RamBlobMultipartUploadGrant {
            upload_id,
            part_size_bytes,
            part_urls,
            complete_url,
            abort_url: Some(abort_url),
        })
    }

    fn presign_url_at(
        &self,
        method: &str,
        base_url: &str,
        object_key: &str,
        ttl: Duration,
        now: SystemTime,
    ) -> Result<PresignedRamBlobUrl, RamBlobStoreError> {
        if ttl.is_zero() || ttl > MAX_PRESIGN_TTL {
            return Err(RamBlobStoreError::InvalidTtl(ttl));
        }
        let identity = Credentials::new(
            self.config.access_key_id.clone(),
            self.config.secret_access_key.as_str().to_owned(),
            None,
            None,
            "codewire-ram-blob",
        )
        .into();
        let mut settings = SigningSettings::default();
        settings.signature_location = SignatureLocation::QueryParams;
        settings.expires_in = Some(ttl);
        settings.percent_encoding_mode = PercentEncodingMode::Single;
        settings.payload_checksum_kind = PayloadChecksumKind::NoHeader;

        let signing_params = v4::SigningParams::builder()
            .identity(&identity)
            .region(&self.config.region)
            .name("s3")
            .time(now)
            .settings(settings)
            .build()
            .map_err(|e| RamBlobStoreError::Signing(e.to_string()))?
            .into();

        let signable = SignableRequest::new(
            method,
            base_url,
            std::iter::empty::<(&str, &str)>(),
            SignableBody::UnsignedPayload,
        )
        .map_err(|e| RamBlobStoreError::Signing(e.to_string()))?;

        let (instructions, _) = sign(signable, &signing_params)
            .map_err(|e| RamBlobStoreError::Signing(e.to_string()))?
            .into_parts();

        let mut url =
            Url::parse(base_url).map_err(|e| RamBlobStoreError::Signing(e.to_string()))?;
        {
            let mut pairs = url.query_pairs_mut();
            for (k, v) in instructions.params() {
                pairs.append_pair(k, v);
            }
        }
        Ok(PresignedRamBlobUrl {
            url,
            object_key: object_key.to_owned(),
            expires_at: now + ttl,
        })
    }

    fn object_url(&self, key: &str) -> String {
        format!(
            "{}/{}/{}",
            self.config.endpoint.trim_end_matches('/'),
            self.config.bucket,
            key.trim_start_matches('/')
        )
    }

    fn sign_empty_request_headers(
        &self,
        method: &str,
        url: &str,
    ) -> Result<reqwest::header::HeaderMap, RamBlobStoreError> {
        let identity = Credentials::new(
            self.config.access_key_id.clone(),
            self.config.secret_access_key.as_str().to_owned(),
            None,
            None,
            "codewire-ram-blob",
        )
        .into();
        let mut settings = SigningSettings::default();
        settings.payload_checksum_kind = PayloadChecksumKind::XAmzSha256;
        settings.percent_encoding_mode = PercentEncodingMode::Single;

        let signing_params = v4::SigningParams::builder()
            .identity(&identity)
            .region(&self.config.region)
            .name("s3")
            .time(SystemTime::now())
            .settings(settings)
            .build()
            .map_err(|e| RamBlobStoreError::Signing(e.to_string()))?
            .into();

        let signable = SignableRequest::new(
            method,
            url,
            std::iter::empty::<(&str, &str)>(),
            SignableBody::Bytes(b""),
        )
        .map_err(|e| RamBlobStoreError::Signing(e.to_string()))?;

        let (instructions, _) = sign(signable, &signing_params)
            .map_err(|e| RamBlobStoreError::Signing(e.to_string()))?
            .into_parts();

        let mut headers = reqwest::header::HeaderMap::new();
        for (name, value) in instructions.headers() {
            let header_name = reqwest::header::HeaderName::from_bytes(name.as_bytes())
                .map_err(|e| RamBlobStoreError::Signing(e.to_string()))?;
            let header_value = reqwest::header::HeaderValue::from_str(value)
                .map_err(|e| RamBlobStoreError::Signing(e.to_string()))?;
            headers.append(header_name, header_value);
        }
        Ok(headers)
    }

    fn sign_delete_headers(
        &self,
        url: &str,
    ) -> Result<reqwest::header::HeaderMap, RamBlobStoreError> {
        self.sign_empty_request_headers("DELETE", url)
    }
}

fn parse_xml_upload_id(xml: &str) -> Option<String> {
    let start = xml.find("<UploadId>")? + "<UploadId>".len();
    let end = xml[start..].find("</UploadId>")? + start;
    let id = xml[start..end].trim();
    (!id.is_empty()).then(|| id.to_owned())
}

/// Narrow deletion interface used by [`sweep_orphan_ram_blobs`].
#[async_trait]
pub trait RamBlobObjectDeleter: Send + Sync {
    async fn delete_object(&self, object_key: &str) -> Result<(), RamBlobStoreError>;
}

#[async_trait]
impl RamBlobObjectDeleter for RamBlobPresigner {
    async fn delete_object(&self, object_key: &str) -> Result<(), RamBlobStoreError> {
        let url = self.object_url(object_key);
        let headers = self.sign_delete_headers(&url)?;
        let resp = self
            .client
            .delete(&url)
            .headers(headers)
            .send()
            .await
            .map_err(|e| RamBlobStoreError::StorageBackend(e.to_string()))?;
        if resp.status().is_success() || resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(());
        }
        Err(RamBlobStoreError::StorageBackend(format!(
            "R2 DELETE failed with HTTP {}",
            resp.status()
        )))
    }
}

/// Wraps and unwraps per-blob 256-bit DEKs bound to a canonical Transit
/// context derived from `(org_id, env_id, checkpoint_id, operation_generation)`.
#[async_trait]
pub trait RamBlobKeyWrapper: Send + Sync {
    async fn wrap_dek(&self, dek: &[u8; 32], context: &[u8]) -> Result<String, RamBlobStoreError>;

    async fn unwrap_dek(
        &self,
        wrapped_dek: &str,
        context: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, RamBlobStoreError>;
}

/// Configuration for OpenBao Transit DEK wrapping.
#[derive(Clone, Debug)]
pub struct OpenBaoRamBlobTransitConfig {
    pub address: Url,
    pub transit_mount: String,
    pub key_name: String,
    pub auth_mount: String,
    pub auth_role: String,
}

impl OpenBaoRamBlobTransitConfig {
    pub fn from_lookup<F>(mut lookup: F) -> Result<Option<Self>, RamBlobStoreError>
    where
        F: FnMut(&str) -> Option<String>,
    {
        let transit_mount = lookup(RAM_BLOB_BAO_TRANSIT_MOUNT_ENV).unwrap_or_default();
        let auth_mount = lookup(RAM_BLOB_BAO_AUTH_MOUNT_ENV).unwrap_or_default();
        let auth_role = lookup(RAM_BLOB_BAO_ROLE_ENV).unwrap_or_default();
        let explicit_addr = lookup(RAM_BLOB_BAO_ADDR_ENV).unwrap_or_default();
        let any_set = !transit_mount.trim().is_empty()
            || !auth_mount.trim().is_empty()
            || !auth_role.trim().is_empty()
            || !explicit_addr.trim().is_empty();
        if !any_set {
            return Ok(None);
        }
        let raw_addr = if !explicit_addr.trim().is_empty() {
            explicit_addr
        } else {
            lookup("BAO_ADDR").unwrap_or_default()
        };
        let address = Url::parse(raw_addr.trim())
            .map_err(|_| RamBlobStoreError::InvalidConfig("invalid OpenBao address"))?;
        let is_loopback = matches!(
            address.host_str(),
            Some("127.0.0.1" | "localhost" | "[::1]")
        );
        if address.scheme() != "https" && !(address.scheme() == "http" && is_loopback) {
            return Err(RamBlobStoreError::InvalidConfig(
                "OpenBao address must use https",
            ));
        }
        if transit_mount.trim().is_empty()
            || auth_mount.trim().is_empty()
            || auth_role.trim().is_empty()
        {
            return Err(RamBlobStoreError::InvalidConfig(
                "incomplete OpenBao Transit RAM blob configuration",
            ));
        }
        let key_name = lookup(RAM_BLOB_BAO_TRANSIT_KEY_ENV)
            .map(|k| k.trim().to_owned())
            .filter(|k| !k.is_empty())
            .unwrap_or_else(|| DEFAULT_RAM_BLOB_TRANSIT_KEY.to_owned());
        Ok(Some(Self {
            address,
            transit_mount: transit_mount.trim().to_owned(),
            key_name,
            auth_mount: auth_mount.trim().to_owned(),
            auth_role: auth_role.trim().to_owned(),
        }))
    }
}

struct CachedTransitToken {
    value: Zeroizing<String>,
    expires_at: std::time::Instant,
}

/// OpenBao Transit client that wraps/unwraps ephemeral RAM blob DEKs via
/// `POST /v1/{mount}/encrypt/{key}` and `POST /v1/{mount}/decrypt/{key}` using
/// Kubernetes workload identity auth and context-bound derived keys.
pub struct OpenBaoTransitRamBlobKeyWrapper {
    config: OpenBaoRamBlobTransitConfig,
    identity: Arc<dyn OpenBaoWorkloadIdentity>,
    http: reqwest::Client,
    token: Mutex<Option<CachedTransitToken>>,
}

#[derive(Serialize)]
struct TransitLoginRequest<'a> {
    role: &'a str,
    jwt: &'a str,
}

#[derive(Deserialize)]
struct TransitLoginResponse {
    auth: TransitLoginAuth,
}

#[derive(Deserialize)]
struct TransitLoginAuth {
    client_token: Zeroizing<String>,
    #[serde(default)]
    lease_duration: u64,
}

#[derive(Serialize)]
struct TransitEncryptRequest {
    plaintext: String,
    context: String,
}

#[derive(Deserialize)]
struct TransitDataEnvelope<T> {
    data: T,
}

#[derive(Deserialize)]
struct TransitEncryptResponse {
    ciphertext: String,
}

#[derive(Serialize)]
struct TransitDecryptRequest<'a> {
    ciphertext: &'a str,
    context: String,
}

#[derive(Deserialize)]
struct TransitDecryptResponse {
    plaintext: Zeroizing<String>,
}

impl OpenBaoTransitRamBlobKeyWrapper {
    pub fn new(
        config: OpenBaoRamBlobTransitConfig,
        identity: Arc<dyn OpenBaoWorkloadIdentity>,
    ) -> Result<Self, RamBlobStoreError> {
        let https_only = config.address.scheme() == "https";
        let http = restricted_http_client(REQUEST_TIMEOUT, https_only, None)
            .map_err(|e| RamBlobStoreError::Transit(e.to_string()))?;
        Ok(Self {
            config,
            identity,
            http,
            token: Mutex::new(None),
        })
    }

    fn endpoint(&self, segments: &[&str]) -> Result<Url, RamBlobStoreError> {
        let mut url = self.config.address.clone();
        url.path_segments_mut()
            .map_err(|()| RamBlobStoreError::Transit("invalid OpenBao address".to_owned()))?
            .pop_if_empty()
            .extend(segments);
        Ok(url)
    }

    async fn authenticate(&self) -> Result<Zeroizing<String>, RamBlobStoreError> {
        let mut cached = self.token.lock().await;
        if let Some(tok) = cached.as_ref()
            && tok.expires_at > std::time::Instant::now()
        {
            return Ok(tok.value.clone());
        }
        let jwt =
            self.identity.token().await.map_err(|e| {
                RamBlobStoreError::Transit(format!("workload identity failed: {e}"))
            })?;
        let url = self.endpoint(&["v1", "auth", &self.config.auth_mount, "login"])?;
        let resp = self
            .http
            .post(url)
            .json(&TransitLoginRequest {
                role: &self.config.auth_role,
                jwt: jwt.as_str(),
            })
            .send()
            .await
            .map_err(|e| RamBlobStoreError::Transit(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(RamBlobStoreError::Transit(format!(
                "OpenBao login failed with HTTP {}",
                resp.status()
            )));
        }
        let parsed: TransitLoginResponse = resp
            .json()
            .await
            .map_err(|e| RamBlobStoreError::Transit(e.to_string()))?;
        let ttl = parsed.auth.lease_duration.saturating_sub(30).max(5);
        let token = parsed.auth.client_token;
        *cached = Some(CachedTransitToken {
            value: token.clone(),
            expires_at: std::time::Instant::now() + Duration::from_secs(ttl),
        });
        Ok(token)
    }
}

#[async_trait]
impl RamBlobKeyWrapper for OpenBaoTransitRamBlobKeyWrapper {
    async fn wrap_dek(&self, dek: &[u8; 32], context: &[u8]) -> Result<String, RamBlobStoreError> {
        let token = self.authenticate().await?;
        let url = self.endpoint(&[
            "v1",
            &self.config.transit_mount,
            "encrypt",
            &self.config.key_name,
        ])?;
        let resp = self
            .http
            .post(url)
            .header("X-Vault-Token", token.as_str())
            .json(&TransitEncryptRequest {
                plaintext: base64::engine::general_purpose::STANDARD.encode(dek),
                context: base64::engine::general_purpose::STANDARD.encode(context),
            })
            .send()
            .await
            .map_err(|e| RamBlobStoreError::Transit(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(RamBlobStoreError::Transit(format!(
                "OpenBao Transit encrypt failed with HTTP {}",
                resp.status()
            )));
        }
        let parsed: TransitDataEnvelope<TransitEncryptResponse> = resp
            .json()
            .await
            .map_err(|e| RamBlobStoreError::Transit(e.to_string()))?;
        if !parsed.data.ciphertext.starts_with("vault:v") {
            return Err(RamBlobStoreError::Transit(
                "OpenBao Transit returned invalid ciphertext prefix".to_owned(),
            ));
        }
        Ok(parsed.data.ciphertext)
    }

    async fn unwrap_dek(
        &self,
        wrapped_dek: &str,
        context: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, RamBlobStoreError> {
        let token = self.authenticate().await?;
        let url = self.endpoint(&[
            "v1",
            &self.config.transit_mount,
            "decrypt",
            &self.config.key_name,
        ])?;
        let resp = self
            .http
            .post(url)
            .header("X-Vault-Token", token.as_str())
            .json(&TransitDecryptRequest {
                ciphertext: wrapped_dek,
                context: base64::engine::general_purpose::STANDARD.encode(context),
            })
            .send()
            .await
            .map_err(|e| RamBlobStoreError::Transit(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(RamBlobStoreError::Transit(format!(
                "OpenBao Transit decrypt failed with HTTP {}",
                resp.status()
            )));
        }
        let parsed: TransitDataEnvelope<TransitDecryptResponse> = resp
            .json()
            .await
            .map_err(|e| RamBlobStoreError::Transit(e.to_string()))?;
        let decoded = Zeroizing::new(
            base64::engine::general_purpose::STANDARD
                .decode(parsed.data.plaintext.as_bytes())
                .map_err(|e| RamBlobStoreError::Transit(e.to_string()))?,
        );
        let dek: [u8; 32] = decoded
            .as_slice()
            .try_into()
            .map_err(|_| RamBlobStoreError::Transit("unwrapped DEK is not 32 bytes".to_owned()))?;
        Ok(Zeroizing::new(dek))
    }
}

/// One row from `checkpoint_ram_blobs` eligible for orphan-blob GC.
#[derive(Debug, Clone, FromRow)]
pub struct OrphanRamBlobRow {
    pub id: Uuid,
    pub object_key: String,
    pub gc_attempts: i32,
}

/// Computes the exponential backoff delay in seconds after `next_attempts`
/// failed R2 deletion attempts (1-indexed: 30s, 60s, 120s, ..., capped at 1h).
pub fn gc_backoff_secs(next_attempts: i32) -> i64 {
    let shift = next_attempts.saturating_sub(1).clamp(0, 16) as u32;
    let factor = 1_i64.checked_shl(shift).unwrap_or(i64::MAX);
    GC_BACKOFF_BASE_SECS
        .saturating_mul(factor)
        .min(GC_BACKOFF_MAX_SECS)
}

/// Summary of one orphan-blob GC sweep pass.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OrphanSweepSummary {
    pub inspected: usize,
    pub deleted: usize,
    pub failed: usize,
}

/// Lifecycle owner of a `checkpoint_ram_blobs` row so plain stop / cold-start
/// hibernate cleanup never deletes saved user checkpoints or hosted snapshots.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RamBlobPurpose {
    Hibernate,
    Checkpoint,
    Snapshot,
}

impl RamBlobPurpose {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hibernate => "hibernate",
            Self::Checkpoint => "checkpoint",
            Self::Snapshot => "snapshot",
        }
    }
}

/// Registers a newly minted presigned upload in `checkpoint_ram_blobs` so an
/// aborted or crashed upload is guaranteed to be reclaimed by GC.
pub async fn register_ram_blob_upload(
    pool: &PgPool,
    key: &RamBlobObjectKey,
    wrapped_dek: &str,
    expires_at: time::OffsetDateTime,
) -> Result<Uuid, RamBlobStoreError> {
    register_ram_blob_upload_with_purpose(
        pool,
        key,
        RamBlobPurpose::Hibernate,
        wrapped_dek,
        expires_at,
    )
    .await
}

/// Registers a newly minted presigned upload with an explicit [`RamBlobPurpose`].
pub async fn register_ram_blob_upload_with_purpose(
    pool: &PgPool,
    key: &RamBlobObjectKey,
    purpose: RamBlobPurpose,
    wrapped_dek: &str,
    expires_at: time::OffsetDateTime,
) -> Result<Uuid, RamBlobStoreError> {
    let op_gen = i64::try_from(key.operation_generation)
        .map_err(|_| RamBlobStoreError::InvalidKey("operation_generation exceeds i64"))?;
    let id: Uuid = sqlx::query_scalar(
        "INSERT INTO checkpoint_ram_blobs \
         (org_id, environment_id, checkpoint_id, operation_generation, object_key, wrapped_dek, state, purpose, expires_at) \
         VALUES ($1, $2, $3, $4, $5, $6, 'uploading', $7, $8) \
         RETURNING id",
    )
    .bind(&key.org_id)
    .bind(&key.env_id)
    .bind(key.checkpoint_id)
    .bind(op_gen)
    .bind(key.as_str())
    .bind(wrapped_dek)
    .bind(purpose.as_str())
    .bind(expires_at)
    .fetch_one(pool)
    .await?;
    Ok(id)
}

/// Marks a RAM blob upload `'ready'` once `pod-runtime` confirms completion.
pub async fn mark_ram_blob_ready(
    pool: &PgPool,
    blob_id: Uuid,
    ciphertext_bytes: i64,
    plaintext_bytes: i64,
) -> Result<bool, RamBlobStoreError> {
    let result = sqlx::query(
        "UPDATE checkpoint_ram_blobs \
         SET state = 'ready', ciphertext_bytes = $2, plaintext_bytes = $3, updated_at = now() \
         WHERE id = $1 AND state = 'uploading'",
    )
    .bind(blob_id)
    .bind(ciphertext_bytes)
    .bind(plaintext_bytes)
    .execute(pool)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// Marks non-snapshot RAM blobs belonging to `environment_id` for deletion when
/// the Sandbox is deleted, preserving blobs referenced by active
/// `hosted_snapshots` (which outlive their source Sandbox).
pub async fn mark_environment_ram_blobs_deleting(
    pool: &PgPool,
    org_id: &str,
    environment_id: &str,
) -> Result<u64, RamBlobStoreError> {
    let result = sqlx::query(
        "UPDATE checkpoint_ram_blobs AS b \
         SET state = 'deleting', updated_at = now() \
         WHERE b.org_id = $1 \
           AND b.environment_id = $2 \
           AND b.state <> 'deleting' \
           AND NOT ( \
               b.purpose = 'snapshot' \
               AND EXISTS ( \
                   SELECT 1 FROM hosted_snapshots AS s \
                   WHERE s.id = b.checkpoint_id::text AND s.state <> 'deleting' \
               ) \
           )",
    )
    .bind(org_id)
    .bind(environment_id)
    .execute(pool)
    .await?;
    Ok(result.rows_affected())
}

/// Marks all RAM blobs belonging to one checkpoint for deletion.
pub async fn mark_checkpoint_ram_blobs_deleting(
    pool: &PgPool,
    org_id: &str,
    environment_id: &str,
    checkpoint_id: Uuid,
) -> Result<u64, RamBlobStoreError> {
    let result = sqlx::query(
        "UPDATE checkpoint_ram_blobs \
         SET state = 'deleting', updated_at = now() \
         WHERE org_id = $1 AND environment_id = $2 AND checkpoint_id = $3 AND state <> 'deleting'",
    )
    .bind(org_id)
    .bind(environment_id)
    .bind(checkpoint_id)
    .execute(pool)
    .await?;
    Ok(result.rows_affected())
}

/// Sweeps up to `limit` orphaned or deleting RAM blobs from R2 and removes
/// their tracking rows only after R2 confirms deletion (or 404).
///
/// Safety guards:
/// - `'uploading'` rows get a 5-minute grace buffer past `expires_at` so
///   in-flight `confirm_hibernate_upload` calls never race with GC.
/// - Rows referenced by active `hosted_snapshots` or `environment_checkpoints`
///   are never swept solely because their source `environments` row was deleted.
/// - Rows whose R2 delete fails are deferred with exponential backoff
///   (`gc_attempts` / `gc_next_attempt_at`) so a persistent failure on one blob
///   cannot head-of-line stall sweeping subsequent orphan blobs.
pub async fn sweep_orphan_ram_blobs(
    pool: &PgPool,
    deleter: &dyn RamBlobObjectDeleter,
    limit: i64,
) -> Result<OrphanSweepSummary, RamBlobStoreError> {
    let candidates: Vec<OrphanRamBlobRow> = sqlx::query_as(
        "SELECT b.id, b.object_key, b.gc_attempts \
         FROM checkpoint_ram_blobs AS b \
         WHERE (b.gc_next_attempt_at IS NULL OR b.gc_next_attempt_at <= now()) \
           AND ( \
               b.state = 'deleting' \
               OR (b.state = 'uploading' AND b.expires_at <= now() - make_interval(secs => $2)) \
               OR ( \
                   NOT EXISTS (SELECT 1 FROM environments AS e WHERE e.id = b.environment_id) \
                   AND NOT EXISTS ( \
                       SELECT 1 FROM hosted_snapshots AS s \
                       WHERE s.id = b.checkpoint_id::text AND s.state <> 'deleting' \
                   ) \
                   AND NOT EXISTS ( \
                       SELECT 1 FROM environment_checkpoints AS c \
                       WHERE c.id = b.checkpoint_id::text AND c.state <> 'deleting' \
                   ) \
               ) \
           ) \
         ORDER BY COALESCE(b.gc_next_attempt_at, b.created_at) ASC, b.created_at ASC \
         LIMIT $1",
    )
    .bind(limit.max(1))
    .bind(UPLOAD_EXPIRY_GC_GRACE_SECS as f64)
    .fetch_all(pool)
    .await?;

    let mut summary = OrphanSweepSummary {
        inspected: candidates.len(),
        deleted: 0,
        failed: 0,
    };
    for row in candidates {
        match deleter.delete_object(&row.object_key).await {
            Ok(()) => {
                sqlx::query("DELETE FROM checkpoint_ram_blobs WHERE id = $1")
                    .bind(row.id)
                    .execute(pool)
                    .await?;
                summary.deleted += 1;
            }
            Err(error) => {
                let next_attempts = row.gc_attempts.saturating_add(1);
                let backoff_secs = gc_backoff_secs(next_attempts);
                tracing::warn!(
                    blob_id = %row.id,
                    object_key = %row.object_key,
                    gc_attempts = next_attempts,
                    backoff_secs,
                    %error,
                    "ram_blob: R2 delete failed during orphan sweep; backing off"
                );
                sqlx::query(
                    "UPDATE checkpoint_ram_blobs \
                     SET gc_attempts = $2, \
                         gc_next_attempt_at = now() + make_interval(secs => $3), \
                         updated_at = now() \
                     WHERE id = $1",
                )
                .bind(row.id)
                .bind(next_attempts)
                .bind(backoff_secs as f64)
                .execute(pool)
                .await?;
                summary.failed += 1;
            }
        }
    }
    Ok(summary)
}

/// Presigned S3 Multipart Upload grant minted by orchestration for blobs
/// exceeding [`SINGLE_PART_PUT_THRESHOLD_BYTES`].
#[derive(Clone)]
pub struct RamBlobMultipartUploadGrant {
    pub upload_id: String,
    pub part_size_bytes: u64,
    pub part_urls: Vec<Url>,
    pub complete_url: Url,
    pub abort_url: Option<Url>,
}

impl fmt::Debug for RamBlobMultipartUploadGrant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RamBlobMultipartUploadGrant")
            .field("upload_id", &self.upload_id)
            .field("part_size_bytes", &self.part_size_bytes)
            .field("part_count", &self.part_urls.len())
            .field("complete_url", &"<redacted>")
            .field("abort_url", &self.abort_url.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// One-shot single-object presigned upload grant issued by orchestration for a
/// raw Block PVC hibernate operation (#8023, Guardrail #4).
#[derive(Clone)]
pub struct RamBlobUploadGrant {
    pub blob_id: Uuid,
    pub object_key: String,
    pub presigned_put_url: Url,
    pub dek_b64: Zeroizing<String>,
    pub wrapped_dek: String,
    pub expires_at: time::OffsetDateTime,
    pub multipart: Option<RamBlobMultipartUploadGrant>,
}

impl fmt::Debug for RamBlobUploadGrant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RamBlobUploadGrant")
            .field("blob_id", &self.blob_id)
            .field("object_key", &self.object_key)
            .field("presigned_put_url", &"<redacted>")
            .field("dek_b64", &"<redacted>")
            .field("wrapped_dek", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .field("multipart", &self.multipart)
            .finish()
    }
}

/// One-shot single-object presigned download grant issued by orchestration for
/// a raw Block PVC restore operation (#8023, Guardrail #4).
#[derive(Clone)]
pub struct RamBlobDownloadGrant {
    pub object_key: String,
    pub presigned_get_url: Url,
    pub dek_b64: Zeroizing<String>,
    pub wrapped_dek: String,
    pub expires_at: time::OffsetDateTime,
}

impl fmt::Debug for RamBlobDownloadGrant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RamBlobDownloadGrant")
            .field("object_key", &self.object_key)
            .field("presigned_get_url", &"<redacted>")
            .field("dek_b64", &"<redacted>")
            .field("wrapped_dek", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Combined orchestration-side RAM blob store uniting single-object R2
/// presigning, OpenBao Transit DEK wrapping, and orphan-blob GC (#8023).
pub struct RamBlobRuntimeStore {
    presigner: RamBlobPresigner,
    key_wrapper: Arc<dyn RamBlobKeyWrapper>,
}

impl fmt::Debug for RamBlobRuntimeStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RamBlobRuntimeStore")
            .field("presigner", &"<configured>")
            .finish()
    }
}

impl RamBlobRuntimeStore {
    pub fn new(presigner: RamBlobPresigner, key_wrapper: Arc<dyn RamBlobKeyWrapper>) -> Self {
        Self {
            presigner,
            key_wrapper,
        }
    }

    /// Loads `RamBlobRuntimeStore` from environment variables. Returns
    /// `Ok(None)` when neither R2 nor OpenBao Transit RAM blob settings are
    /// configured; fails closed if only one side is configured.
    pub fn from_env(kube: Option<kube::Client>) -> Result<Option<Arc<Self>>, RamBlobStoreError> {
        let r2 = RamBlobR2Config::from_lookup(|k| std::env::var(k).ok())?;
        let transit = OpenBaoRamBlobTransitConfig::from_lookup(|k| std::env::var(k).ok())?;
        match (r2, transit) {
            (None, None) => Ok(None),
            (Some(_), None) | (None, Some(_)) => Err(RamBlobStoreError::InvalidConfig(
                "CODEWIRE_RAM_BLOB_R2_* and CODEWIRE_RAM_BLOB_BAO_* must be configured together",
            )),
            (Some(r2_cfg), Some(transit_cfg)) => {
                let kube = kube.ok_or(RamBlobStoreError::InvalidConfig(
                    "RAM blob OpenBao Transit auth requires Kubernetes client",
                ))?;
                let identity =
                    KubernetesOpenBaoWorkloadIdentity::from_env(kube, RAM_BLOB_BAO_AUDIENCE_ENV)
                        .map_err(|err| RamBlobStoreError::Transit(err.to_string()))?;
                let presigner = RamBlobPresigner::new(r2_cfg)?;
                let wrapper =
                    OpenBaoTransitRamBlobKeyWrapper::new(transit_cfg, Arc::new(identity))?;
                Ok(Some(Arc::new(Self::new(presigner, Arc::new(wrapper)))))
            }
        }
    }

    /// Generates a fresh per-blob 256-bit DEK, wraps it via OpenBao Transit
    /// bound to `(org_id, env_id, checkpoint_id, operation_generation)`, mints
    /// a single-object presigned `PUT` URL, and registers the upload in
    /// `checkpoint_ram_blobs` so aborted uploads are always swept by GC.
    pub async fn prepare_hibernate_upload(
        &self,
        pool: &PgPool,
        key: &RamBlobObjectKey,
        ttl: Duration,
    ) -> Result<RamBlobUploadGrant, RamBlobStoreError> {
        self.prepare_upload_with_purpose(pool, key, RamBlobPurpose::Hibernate, ttl, None)
            .await
    }

    /// Like [`Self::prepare_hibernate_upload`], with explicit [`RamBlobPurpose`]
    /// and automatic S3 Multipart Upload negotiation when
    /// `estimated_plaintext_bytes` exceeds [`SINGLE_PART_PUT_THRESHOLD_BYTES`].
    pub async fn prepare_upload_with_purpose(
        &self,
        pool: &PgPool,
        key: &RamBlobObjectKey,
        purpose: RamBlobPurpose,
        ttl: Duration,
        estimated_plaintext_bytes: Option<u64>,
    ) -> Result<RamBlobUploadGrant, RamBlobStoreError> {
        let mut dek = Zeroizing::new([0u8; 32]);
        getrandom::fill(dek.as_mut())
            .map_err(|err| RamBlobStoreError::Transit(format!("CSPRNG failed: {err}")))?;
        let wrapped_dek = self
            .key_wrapper
            .wrap_dek(&dek, &key.transit_context())
            .await?;
        let presigned_put_url = self.presigner.presign_put(key, ttl)?;
        let multipart = match estimated_plaintext_bytes {
            Some(bytes) if bytes > SINGLE_PART_PUT_THRESHOLD_BYTES => {
                // Add 2 extra parts of headroom for AEAD/bundle framing overhead.
                let needed = bytes
                    .div_ceil(DEFAULT_MULTIPART_PART_BYTES)
                    .saturating_add(2);
                let part_count = u32::try_from(needed).map_err(|_| {
                    RamBlobStoreError::InvalidConfig("multipart part count overflow")
                })?;
                Some(
                    self.presigner
                        .prepare_multipart_upload(
                            key,
                            part_count,
                            DEFAULT_MULTIPART_PART_BYTES,
                            ttl,
                        )
                        .await?,
                )
            }
            _ => None,
        };
        let expires_at = time::OffsetDateTime::now_utc()
            + time::Duration::try_from(ttl).map_err(|_| RamBlobStoreError::InvalidTtl(ttl))?;
        let blob_id =
            register_ram_blob_upload_with_purpose(pool, key, purpose, &wrapped_dek, expires_at)
                .await?;
        let dek_b64 =
            Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(dek.as_ref()));
        Ok(RamBlobUploadGrant {
            blob_id,
            object_key: key.as_str().to_owned(),
            presigned_put_url: presigned_put_url.url,
            dek_b64,
            wrapped_dek,
            expires_at,
            multipart,
        })
    }

    pub async fn confirm_hibernate_upload(
        &self,
        pool: &PgPool,
        blob_id: Uuid,
        ciphertext_bytes: i64,
        plaintext_bytes: i64,
    ) -> Result<bool, RamBlobStoreError> {
        mark_ram_blob_ready(pool, blob_id, ciphertext_bytes, plaintext_bytes).await
    }

    /// Looks up a `'ready'` RAM blob for `key`, unwraps its DEK via OpenBao
    /// Transit with the exact context binding, and mints a single-object
    /// presigned `GET` URL for the restoring `pod-runtime` Pod.
    pub async fn prepare_hibernate_download(
        &self,
        pool: &PgPool,
        key: &RamBlobObjectKey,
        ttl: Duration,
    ) -> Result<Option<RamBlobDownloadGrant>, RamBlobStoreError> {
        let op_gen = i64::try_from(key.operation_generation)
            .map_err(|_| RamBlobStoreError::InvalidKey("operation_generation exceeds i64"))?;
        let wrapped_dek: Option<String> = sqlx::query_scalar(
            "SELECT wrapped_dek FROM checkpoint_ram_blobs \
             WHERE org_id = $1 AND environment_id = $2 AND checkpoint_id = $3 \
               AND operation_generation = $4 AND state = 'ready'",
        )
        .bind(&key.org_id)
        .bind(&key.env_id)
        .bind(key.checkpoint_id)
        .bind(op_gen)
        .fetch_optional(pool)
        .await?;
        let Some(wrapped_dek) = wrapped_dek else {
            return Ok(None);
        };
        let dek = self
            .key_wrapper
            .unwrap_dek(&wrapped_dek, &key.transit_context())
            .await?;
        let presigned_get_url = self.presigner.presign_get(key, ttl)?;
        let expires_at = time::OffsetDateTime::now_utc()
            + time::Duration::try_from(ttl).map_err(|_| RamBlobStoreError::InvalidTtl(ttl))?;
        let dek_b64 =
            Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(dek.as_ref()));
        Ok(Some(RamBlobDownloadGrant {
            object_key: key.as_str().to_owned(),
            presigned_get_url: presigned_get_url.url,
            dek_b64,
            wrapped_dek,
            expires_at,
        }))
    }

    pub async fn mark_environment_deleting(
        &self,
        pool: &PgPool,
        org_id: &str,
        environment_id: &str,
    ) -> Result<u64, RamBlobStoreError> {
        mark_environment_ram_blobs_deleting(pool, org_id, environment_id).await
    }

    pub async fn sweep_orphans(
        &self,
        pool: &PgPool,
        limit: i64,
    ) -> Result<OrphanSweepSummary, RamBlobStoreError> {
        sweep_orphan_ram_blobs(pool, &self.presigner, limit).await
    }

    /// Generates a fresh per-snapshot 256-bit DEK, wraps it via OpenBao Transit
    /// bound to `(org_id, snapshot_id, capture_name)`, and mints a single-object
    /// presigned `PUT` URL (plus optional S3 Multipart Upload grant for disks
    /// exceeding [`SINGLE_PART_PUT_THRESHOLD_BYTES`]) for a Metal V2 portable
    /// disk snapshot (#8109).
    pub async fn prepare_disk_snapshot_upload(
        &self,
        key: &DiskSnapshotObjectKey,
        ttl: Duration,
        estimated_plaintext_bytes: Option<u64>,
    ) -> Result<DiskSnapshotUploadGrant, RamBlobStoreError> {
        let mut dek = Zeroizing::new([0u8; 32]);
        getrandom::fill(dek.as_mut())
            .map_err(|err| RamBlobStoreError::Transit(format!("CSPRNG failed: {err}")))?;
        let wrapped_dek = self
            .key_wrapper
            .wrap_dek(&dek, &key.transit_context())
            .await?;
        let presigned_put_url = self.presigner.presign_put_key(key.as_str(), ttl)?;
        let multipart = match estimated_plaintext_bytes {
            Some(bytes) if bytes > SINGLE_PART_PUT_THRESHOLD_BYTES => {
                let needed = bytes
                    .div_ceil(DEFAULT_MULTIPART_PART_BYTES)
                    .saturating_add(2);
                let part_count = u32::try_from(needed).map_err(|_| {
                    RamBlobStoreError::InvalidConfig("multipart part count overflow")
                })?;
                Some(
                    self.presigner
                        .prepare_multipart_upload_key(
                            key.as_str(),
                            part_count,
                            DEFAULT_MULTIPART_PART_BYTES,
                            ttl,
                        )
                        .await?,
                )
            }
            _ => None,
        };
        let expires_at = time::OffsetDateTime::now_utc()
            + time::Duration::try_from(ttl).map_err(|_| RamBlobStoreError::InvalidTtl(ttl))?;
        Ok(DiskSnapshotUploadGrant {
            object_key: key.as_str().to_owned(),
            presigned_put_url: presigned_put_url.url,
            dek_hex: encode_dek_hex(&dek),
            wrapped_dek,
            expires_at,
            multipart,
        })
    }

    /// Unwraps the stored Transit-wrapped DEK for `key` and mints a single-object
    /// presigned `GET` URL for cross-node Metal V2 disk snapshot hydration (#8109).
    pub async fn prepare_disk_snapshot_download(
        &self,
        key: &DiskSnapshotObjectKey,
        wrapped_dek: &str,
        ttl: Duration,
    ) -> Result<DiskSnapshotDownloadGrant, RamBlobStoreError> {
        let dek = self
            .key_wrapper
            .unwrap_dek(wrapped_dek, &key.transit_context())
            .await?;
        let presigned_get_url = self.presigner.presign_get_key(key.as_str(), ttl)?;
        let expires_at = time::OffsetDateTime::now_utc()
            + time::Duration::try_from(ttl).map_err(|_| RamBlobStoreError::InvalidTtl(ttl))?;
        Ok(DiskSnapshotDownloadGrant {
            object_key: key.as_str().to_owned(),
            presigned_get_url: presigned_get_url.url,
            dek_hex: encode_dek_hex(&dek),
            expires_at,
        })
    }

    /// Deletes a single R2 object key (used for Metal V2 disk snapshot cleanup
    /// on snapshot delete or abandoned capture). Treats 404 as already gone.
    pub async fn delete_object_key(&self, object_key: &str) -> Result<(), RamBlobStoreError> {
        self.presigner.delete_object(object_key).await
    }
}

/// Deterministic single-object R2 key for a Metal V2 portable disk snapshot
/// scoped strictly to `(org_id, snapshot_id, capture_name)` (#8109).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiskSnapshotObjectKey {
    pub org_id: String,
    pub snapshot_id: String,
    pub capture_name: String,
    key: String,
}

impl DiskSnapshotObjectKey {
    pub fn new(
        org_id: impl Into<String>,
        snapshot_id: impl Into<String>,
        capture_name: impl Into<String>,
    ) -> Result<Self, RamBlobStoreError> {
        let org_id = org_id.into();
        let snapshot_id = snapshot_id.into();
        let capture_name = capture_name.into();
        validate_key_segment(&org_id, "invalid org_id")?;
        validate_key_segment(&snapshot_id, "invalid snapshot_id")?;
        validate_key_segment(&capture_name, "invalid capture_name")?;
        let key =
            format!("metal-v2-disk-snapshots/orgs/{org_id}/snapshots/{snapshot_id}/disk.cwds");
        Ok(Self {
            org_id,
            snapshot_id,
            capture_name,
            key,
        })
    }

    pub fn as_str(&self) -> &str {
        &self.key
    }

    /// Canonical binary Transit context binding the wrapped DEK to
    /// `(org_id, snapshot_id, capture_name)`.
    pub fn transit_context(&self) -> Vec<u8> {
        let org_bytes = self.org_id.as_bytes();
        let snap_bytes = self.snapshot_id.as_bytes();
        let cap_bytes = self.capture_name.as_bytes();
        let mut out = Vec::with_capacity(
            DISK_SNAPSHOT_AAD_DOMAIN_PREFIX.len()
                + 4
                + org_bytes.len()
                + 4
                + snap_bytes.len()
                + 4
                + cap_bytes.len(),
        );
        out.extend_from_slice(DISK_SNAPSHOT_AAD_DOMAIN_PREFIX);
        out.extend_from_slice(
            &u32::try_from(org_bytes.len())
                .unwrap_or(u32::MAX)
                .to_le_bytes(),
        );
        out.extend_from_slice(org_bytes);
        out.extend_from_slice(
            &u32::try_from(snap_bytes.len())
                .unwrap_or(u32::MAX)
                .to_le_bytes(),
        );
        out.extend_from_slice(snap_bytes);
        out.extend_from_slice(
            &u32::try_from(cap_bytes.len())
                .unwrap_or(u32::MAX)
                .to_le_bytes(),
        );
        out.extend_from_slice(cap_bytes);
        out
    }
}

/// One-shot single-object presigned upload grant issued by orchestration for a
/// Metal V2 portable disk snapshot (#8109).
#[derive(Clone)]
pub struct DiskSnapshotUploadGrant {
    pub object_key: String,
    pub presigned_put_url: Url,
    pub dek_hex: Zeroizing<String>,
    pub wrapped_dek: String,
    pub expires_at: time::OffsetDateTime,
    pub multipart: Option<RamBlobMultipartUploadGrant>,
}

impl fmt::Debug for DiskSnapshotUploadGrant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DiskSnapshotUploadGrant")
            .field("object_key", &self.object_key)
            .field("presigned_put_url", &"<redacted>")
            .field("dek_hex", &"<redacted>")
            .field("wrapped_dek", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .field("multipart", &self.multipart)
            .finish()
    }
}

/// One-shot single-object presigned download grant issued by orchestration for
/// cross-node Metal V2 disk snapshot hydration (#8109).
#[derive(Clone)]
pub struct DiskSnapshotDownloadGrant {
    pub object_key: String,
    pub presigned_get_url: Url,
    pub dek_hex: Zeroizing<String>,
    pub expires_at: time::OffsetDateTime,
}

impl fmt::Debug for DiskSnapshotDownloadGrant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DiskSnapshotDownloadGrant")
            .field("object_key", &self.object_key)
            .field("presigned_get_url", &"<redacted>")
            .field("dek_hex", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

fn encode_dek_hex(dek: &[u8; 32]) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(64));
    for byte in dek {
        use std::fmt::Write as _;
        let _ = write!(&mut *out, "{byte:02x}");
    }
    out
}
