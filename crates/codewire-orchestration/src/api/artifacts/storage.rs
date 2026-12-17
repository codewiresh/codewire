//! Private S3-compatible (Cloudflare R2) object store client for Codewire
//! Artifacts (`docs/dev/ARTIFACTS.md`, #8074).
//!
//! Only `codewire-orchestration` holds this credential; the dashboard, CLI,
//! and Sandboxes never receive bucket credentials or presigned URLs.

use std::collections::HashMap;
use std::sync::RwLock;
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use aws_credential_types::Credentials;
use aws_sigv4::http_request::{
    PayloadChecksumKind, PercentEncodingMode, SignableBody, SignableRequest, SigningSettings, sign,
};
use aws_sigv4::sign::v4;

#[derive(Clone)]
pub struct ArtifactS3Config {
    pub endpoint: String,
    pub bucket: String,
    pub region: String,
    pub access_key_id: String,
    pub secret_access_key: String,
}

impl std::fmt::Debug for ArtifactS3Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ArtifactS3Config")
            .field("endpoint", &self.endpoint)
            .field("bucket", &self.bucket)
            .field("region", &self.region)
            .field("access_key_id", &"<redacted>")
            .field("secret_access_key", &"<redacted>")
            .finish()
    }
}

impl ArtifactS3Config {
    /// Loads optional Artifacts S3/R2 configuration from environment variables.
    ///
    /// Returns `Ok(None)` when `CODEWIRE_ARTIFACTS_S3_BUCKET` is unset or
    /// empty so deployments without an Artifacts bucket still start cleanly
    /// and fail closed on Artifacts RPCs.
    pub fn from_env() -> anyhow::Result<Option<Self>> {
        let bucket = match std::env::var("CODEWIRE_ARTIFACTS_S3_BUCKET") {
            Ok(v) if !v.trim().is_empty() => v.trim().to_owned(),
            _ => return Ok(None),
        };
        let endpoint = required_env("CODEWIRE_ARTIFACTS_S3_ENDPOINT")?
            .trim_end_matches('/')
            .to_owned();
        let region = std::env::var("CODEWIRE_ARTIFACTS_S3_REGION")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| "auto".to_owned());
        let access_key_id = required_env("CODEWIRE_ARTIFACTS_S3_ACCESS_KEY_ID")?;
        let secret_access_key = required_env("CODEWIRE_ARTIFACTS_S3_SECRET_ACCESS_KEY")?;
        Ok(Some(Self {
            endpoint,
            bucket,
            region,
            access_key_id,
            secret_access_key,
        }))
    }
}

fn required_env(name: &str) -> anyhow::Result<String> {
    let value = std::env::var(name).map_err(|_| {
        anyhow::anyhow!("{name} is required when CODEWIRE_ARTIFACTS_S3_BUCKET is set")
    })?;
    let trimmed = value.trim();
    if trimmed.is_empty() {
        anyhow::bail!("{name} must not be empty");
    }
    Ok(trimmed.to_owned())
}

#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    #[error("artifact storage backend error: {0}")]
    Backend(String),
}

#[async_trait]
pub trait ArtifactStore: Send + Sync {
    async fn put_object(&self, key: &str, body: Vec<u8>) -> Result<(), StorageError>;
    async fn get_object(&self, key: &str) -> Result<Option<Vec<u8>>, StorageError>;
    async fn delete_object(&self, key: &str) -> Result<(), StorageError>;
}

/// SigV4-signed Cloudflare R2 / S3 object store (path-style addressing).
pub struct S3ArtifactStore {
    config: ArtifactS3Config,
    client: reqwest::Client,
}

impl S3ArtifactStore {
    pub fn new(config: ArtifactS3Config) -> anyhow::Result<Self> {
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
            "codewire-artifacts",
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
impl ArtifactStore for S3ArtifactStore {
    async fn put_object(&self, key: &str, body: Vec<u8>) -> Result<(), StorageError> {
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
        if resp.status().is_success() {
            Ok(())
        } else {
            Err(StorageError::Backend(format!(
                "PUT {} failed with HTTP {}",
                key,
                resp.status()
            )))
        }
    }

    async fn get_object(&self, key: &str) -> Result<Option<Vec<u8>>, StorageError> {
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
                "GET {} failed with HTTP {}",
                key,
                resp.status()
            )));
        }
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        Ok(Some(bytes.to_vec()))
    }

    async fn delete_object(&self, key: &str) -> Result<(), StorageError> {
        let url = self.object_url(key);
        let headers = self.sign_request("DELETE", &url, b"")?;
        let resp = self
            .client
            .delete(&url)
            .headers(headers)
            .send()
            .await
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        if resp.status().is_success() || resp.status() == reqwest::StatusCode::NOT_FOUND {
            Ok(())
        } else {
            Err(StorageError::Backend(format!(
                "DELETE {} failed with HTTP {}",
                key,
                resp.status()
            )))
        }
    }
}

/// Thread-safe in-memory object store used in unit and database tests.
#[derive(Default)]
pub struct InMemoryArtifactStore {
    objects: RwLock<HashMap<String, Vec<u8>>>,
}

impl InMemoryArtifactStore {
    pub fn contains(&self, key: &str) -> bool {
        self.objects
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains_key(key)
    }

    pub fn len(&self) -> usize {
        self.objects
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[async_trait]
impl ArtifactStore for InMemoryArtifactStore {
    async fn put_object(&self, key: &str, body: Vec<u8>) -> Result<(), StorageError> {
        self.objects
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(key.to_owned(), body);
        Ok(())
    }

    async fn get_object(&self, key: &str) -> Result<Option<Vec<u8>>, StorageError> {
        Ok(self
            .objects
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(key)
            .cloned())
    }

    async fn delete_object(&self, key: &str) -> Result<(), StorageError> {
        self.objects
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(key);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_redacts_credentials() {
        let cfg = ArtifactS3Config {
            endpoint: "https://example.r2.cloudflarestorage.com".into(),
            bucket: "artifacts-dev".into(),
            region: "auto".into(),
            access_key_id: "AKIA_TEST_KEY".into(),
            secret_access_key: "SUPER_SECRET_VALUE".into(),
        };
        let rendered = format!("{cfg:?}");
        assert!(!rendered.contains("AKIA_TEST_KEY"));
        assert!(!rendered.contains("SUPER_SECRET_VALUE"));
        assert!(rendered.contains("artifacts-dev"));
    }

    #[test]
    fn path_style_object_url_is_deterministic() {
        let store = S3ArtifactStore::new(ArtifactS3Config {
            endpoint: "https://example.r2.cloudflarestorage.com/".into(),
            bucket: "artifacts-dev".into(),
            region: "auto".into(),
            access_key_id: "test".into(),
            secret_access_key: "test".into(),
        })
        .unwrap();
        assert_eq!(
            store.object_url("orgs/o1/artifacts/a1/v1/u1"),
            "https://example.r2.cloudflarestorage.com/artifacts-dev/orgs/o1/artifacts/a1/v1/u1"
        );
    }
}
