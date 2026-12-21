//! Stateless Slice 1 object storage abstraction: in-memory store for tests and
//! SigV4-signed R2/S3 HTTP client for production/Dev (docs/dev/BUILD-CACHE.md).

use std::collections::HashMap;
use std::sync::RwLock;
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use aws_credential_types::Credentials;
use aws_sigv4::http_request::{
    PayloadChecksumKind, PercentEncodingMode, SignableBody, SignableRequest, SigningSettings, sign,
};
use aws_sigv4::sign::v4;
use bytes::Bytes;
use thiserror::Error;

use crate::config::S3Config;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObjectMeta {
    pub size_bytes: u64,
}

/// Streamed object payload returned by [`ObjectStore::get`].
pub struct ObjectBody {
    pub body: axum::body::Body,
    pub content_length: Option<u64>,
}

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("object not found")]
    NotFound,
    #[error("storage backend error: {0}")]
    Backend(String),
}

#[async_trait]
pub trait ObjectStore: Send + Sync {
    async fn head(&self, key: &str) -> Result<Option<ObjectMeta>, StorageError>;
    async fn get(&self, key: &str) -> Result<Option<ObjectBody>, StorageError>;
    async fn put(&self, key: &str, body: Bytes) -> Result<(), StorageError>;
    async fn delete(&self, key: &str) -> Result<(), StorageError>;
}

/// In-memory object store for deterministic unit and integration tests.
#[derive(Default)]
pub struct MemoryObjectStore {
    objects: RwLock<HashMap<String, Bytes>>,
}

impl MemoryObjectStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn keys(&self) -> Vec<String> {
        let guard = self
            .objects
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.keys().cloned().collect()
    }
}

#[async_trait]
impl ObjectStore for MemoryObjectStore {
    async fn head(&self, key: &str) -> Result<Option<ObjectMeta>, StorageError> {
        let guard = self
            .objects
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(guard.get(key).map(|b| ObjectMeta {
            size_bytes: b.len() as u64,
        }))
    }

    async fn get(&self, key: &str) -> Result<Option<ObjectBody>, StorageError> {
        let guard = self
            .objects
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(guard.get(key).map(|bytes| ObjectBody {
            content_length: Some(bytes.len() as u64),
            body: axum::body::Body::from(bytes.clone()),
        }))
    }

    async fn put(&self, key: &str, body: Bytes) -> Result<(), StorageError> {
        let mut guard = self
            .objects
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.insert(key.to_owned(), body);
        Ok(())
    }

    async fn delete(&self, key: &str) -> Result<(), StorageError> {
        let mut guard = self
            .objects
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.remove(key);
        Ok(())
    }
}

/// SigV4-signed Cloudflare R2 / S3 object store (path-style addressing).
pub struct S3ObjectStore {
    config: S3Config,
    client: reqwest::Client,
}

impl S3ObjectStore {
    pub fn new(config: S3Config) -> anyhow::Result<Self> {
        let tls = codewire_tls::pq_client_config(true)?;
        let client = reqwest::Client::builder()
            .use_preconfigured_tls(tls)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(120))
            .build()?;
        Ok(Self { config, client })
    }

    fn object_url(&self, key: &str) -> String {
        format!(
            "{}/{}/{}",
            self.config.endpoint.trim_end_matches('/'),
            self.config.bucket,
            key.trim_start_matches('/')
        )
    }

    fn sign_request(
        &self,
        method: &str,
        url: &str,
        body: &[u8],
    ) -> Result<reqwest::header::HeaderMap, StorageError> {
        let identity = Credentials::new(
            self.config.access_key_id.clone(),
            self.config.secret_access_key.clone(),
            None,
            None,
            "codewire-cache",
        )
        .into();
        let mut settings = SigningSettings::default();
        // S3 and Cloudflare R2 require `x-amz-content-sha256` and single URI
        // percent-encoding; aws-sigv4 defaults omit the checksum header and
        // double-encode paths.
        settings.payload_checksum_kind = PayloadChecksumKind::XAmzSha256;
        settings.percent_encoding_mode = PercentEncodingMode::Single;

        let signing_params = v4::SigningParams::builder()
            .identity(&identity)
            .region(&self.config.region)
            .name("s3")
            .time(SystemTime::now())
            .settings(settings)
            .build()
            .map_err(|e| StorageError::Backend(e.to_string()))?
            .into();

        let signable = SignableRequest::new(
            method,
            url,
            std::iter::empty::<(&str, &str)>(),
            SignableBody::Bytes(body),
        )
        .map_err(|e| StorageError::Backend(e.to_string()))?;

        let (instructions, _) = sign(signable, &signing_params)
            .map_err(|e| StorageError::Backend(e.to_string()))?
            .into_parts();

        let mut headers = reqwest::header::HeaderMap::new();
        for (name, value) in instructions.headers() {
            let header_name = reqwest::header::HeaderName::from_bytes(name.as_bytes())
                .map_err(|e| StorageError::Backend(e.to_string()))?;
            let header_value = reqwest::header::HeaderValue::from_str(value)
                .map_err(|e| StorageError::Backend(e.to_string()))?;
            headers.append(header_name, header_value);
        }
        Ok(headers)
    }
}

#[async_trait]
impl ObjectStore for S3ObjectStore {
    async fn head(&self, key: &str) -> Result<Option<ObjectMeta>, StorageError> {
        let url = self.object_url(key);
        let headers = self.sign_request("HEAD", &url, b"")?;
        let resp = self
            .client
            .head(&url)
            .headers(headers)
            .send()
            .await
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status().is_success() {
            return Err(StorageError::Backend(format!(
                "s3 HEAD failed: {}",
                resp.status()
            )));
        }
        let size_bytes = resp
            .headers()
            .get(reqwest::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        Ok(Some(ObjectMeta { size_bytes }))
    }

    async fn get(&self, key: &str) -> Result<Option<ObjectBody>, StorageError> {
        let url = self.object_url(key);
        let headers = self.sign_request("GET", &url, b"")?;
        let resp = self
            .client
            .get(&url)
            .headers(headers)
            .send()
            .await
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status().is_success() {
            return Err(StorageError::Backend(format!(
                "s3 GET failed: {}",
                resp.status()
            )));
        }
        let content_length = resp
            .headers()
            .get(reqwest::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok());
        Ok(Some(ObjectBody {
            body: axum::body::Body::from_stream(resp.bytes_stream()),
            content_length,
        }))
    }

    async fn put(&self, key: &str, body: Bytes) -> Result<(), StorageError> {
        let url = self.object_url(key);
        let headers = self.sign_request("PUT", &url, &body)?;
        let resp = self
            .client
            .put(&url)
            .headers(headers)
            .body(body)
            .send()
            .await
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(StorageError::Backend(format!(
                "s3 PUT failed: {}",
                resp.status()
            )));
        }
        Ok(())
    }

    async fn delete(&self, key: &str) -> Result<(), StorageError> {
        let url = self.object_url(key);
        let headers = self.sign_request("DELETE", &url, b"")?;
        let resp = self
            .client
            .delete(&url)
            .headers(headers)
            .send()
            .await
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND || resp.status().is_success() {
            return Ok(());
        }
        Err(StorageError::Backend(format!(
            "s3 DELETE failed: {}",
            resp.status()
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_request_sets_x_amz_content_sha256_for_r2() {
        let store = S3ObjectStore::new(S3Config {
            endpoint: "https://example.r2.cloudflarestorage.com".to_owned(),
            bucket: "cache-dev".to_owned(),
            region: "auto".to_owned(),
            access_key_id: "AKIAEXAMPLE0000000000".to_owned(),
            secret_access_key: "secret-example-key-for-sigv4-unit-test".to_owned(),
        })
        .expect("build s3 store");

        let headers = store
            .sign_request(
                "PUT",
                "https://example.r2.cloudflarestorage.com/cache-dev/orgs/o1/scopes/main/webdav/a",
                b"hello",
            )
            .expect("sign request");

        let sha = headers
            .get("x-amz-content-sha256")
            .and_then(|v| v.to_str().ok())
            .expect("x-amz-content-sha256 header present");
        assert_eq!(
            sha,
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
        let auth = headers
            .get(reqwest::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .expect("authorization header present");
        assert!(auth.contains("x-amz-content-sha256"));
    }

    #[test]
    fn outbound_tls_prefers_post_quantum_x25519mlkem768() {
        let provider = codewire_tls::pq_crypto_provider();
        assert_eq!(
            provider
                .kx_groups
                .first()
                .map(|g| format!("{:?}", g.name())),
            Some("X25519MLKEM768".to_owned()),
            "codewire-tls PQ provider must prefer X25519MLKEM768 first"
        );
        assert!(codewire_tls::pq_client_config(true).is_ok());
        assert!(codewire_tls::pq_client_config(false).is_ok());
    }
}
