//! Stateless Slice 1 object storage abstraction: in-memory store for tests and
//! SigV4-signed R2/S3 HTTP client for production/Dev (docs/dev/BUILD-CACHE.md).

use std::collections::{BTreeMap, HashMap};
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletedPart {
    pub part_number: u32,
    pub etag: String,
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
    async fn create_multipart_upload(&self, key: &str) -> Result<String, StorageError>;
    async fn upload_part(
        &self,
        key: &str,
        upload_id: &str,
        part_number: u32,
        body: Bytes,
    ) -> Result<String, StorageError>;
    async fn complete_multipart_upload(
        &self,
        key: &str,
        upload_id: &str,
        parts: &[CompletedPart],
    ) -> Result<(), StorageError>;
    async fn abort_multipart_upload(&self, key: &str, upload_id: &str) -> Result<(), StorageError>;
}

struct MemoryMultipart {
    key: String,
    parts: BTreeMap<u32, (String, Bytes)>,
}

/// In-memory object store for deterministic unit and integration tests.
#[derive(Default)]
pub struct MemoryObjectStore {
    objects: RwLock<HashMap<String, Bytes>>,
    multiparts: RwLock<HashMap<String, MemoryMultipart>>,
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

    async fn create_multipart_upload(&self, key: &str) -> Result<String, StorageError> {
        let upload_id = format!("mem-mp-{}", uuid::Uuid::new_v4().simple());
        let mut guard = self
            .multiparts
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.insert(
            upload_id.clone(),
            MemoryMultipart {
                key: key.to_owned(),
                parts: BTreeMap::new(),
            },
        );
        Ok(upload_id)
    }

    async fn upload_part(
        &self,
        key: &str,
        upload_id: &str,
        part_number: u32,
        body: Bytes,
    ) -> Result<String, StorageError> {
        let etag = format!("\"{}\"", crate::scope::sha256_hex(&body));
        let mut guard = self
            .multiparts
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mp = guard
            .get_mut(upload_id)
            .filter(|m| m.key == key)
            .ok_or(StorageError::NotFound)?;
        mp.parts.insert(part_number, (etag.clone(), body));
        Ok(etag)
    }

    async fn complete_multipart_upload(
        &self,
        key: &str,
        upload_id: &str,
        parts: &[CompletedPart],
    ) -> Result<(), StorageError> {
        validate_completed_parts(parts)?;
        let assembled = {
            let mut guard = self
                .multiparts
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mp = guard
                .remove(upload_id)
                .filter(|m| m.key == key)
                .ok_or(StorageError::NotFound)?;
            let mut out = Vec::new();
            for part in parts {
                let (stored_etag, bytes) = mp
                    .parts
                    .get(&part.part_number)
                    .ok_or_else(|| StorageError::Backend("missing multipart part".to_owned()))?;
                if stored_etag != &part.etag {
                    return Err(StorageError::Backend("multipart etag mismatch".to_owned()));
                }
                out.extend_from_slice(bytes);
            }
            Bytes::from(out)
        };
        self.put(key, assembled).await
    }

    async fn abort_multipart_upload(&self, key: &str, upload_id: &str) -> Result<(), StorageError> {
        let mut guard = self
            .multiparts
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.get(upload_id).is_some_and(|m| m.key == key) {
            guard.remove(upload_id);
        }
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

    async fn create_multipart_upload(&self, key: &str) -> Result<String, StorageError> {
        let url = format!("{}?uploads=", self.object_url(key));
        let headers = self.sign_request("POST", &url, b"")?;
        let resp = self
            .client
            .post(&url)
            .headers(headers)
            .send()
            .await
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(StorageError::Backend(format!(
                "s3 CreateMultipartUpload failed: {}",
                resp.status()
            )));
        }
        let xml = resp
            .text()
            .await
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        extract_xml_tag(&xml, "UploadId")
            .ok_or_else(|| StorageError::Backend("s3 response missing UploadId".to_owned()))
    }

    async fn upload_part(
        &self,
        key: &str,
        upload_id: &str,
        part_number: u32,
        body: Bytes,
    ) -> Result<String, StorageError> {
        let encoded_id =
            url::form_urlencoded::byte_serialize(upload_id.as_bytes()).collect::<String>();
        let url = format!(
            "{}?partNumber={part_number}&uploadId={encoded_id}",
            self.object_url(key)
        );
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
                "s3 UploadPart failed: {}",
                resp.status()
            )));
        }
        let etag = resp
            .headers()
            .get(reqwest::header::ETAG)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
            .ok_or_else(|| StorageError::Backend("s3 UploadPart missing ETag".to_owned()))?;
        Ok(etag)
    }

    async fn complete_multipart_upload(
        &self,
        key: &str,
        upload_id: &str,
        parts: &[CompletedPart],
    ) -> Result<(), StorageError> {
        validate_completed_parts(parts)?;
        let encoded_id =
            url::form_urlencoded::byte_serialize(upload_id.as_bytes()).collect::<String>();
        let url = format!("{}?uploadId={encoded_id}", self.object_url(key));
        let mut xml = String::from("<CompleteMultipartUpload>");
        for part in parts {
            use std::fmt::Write as _;
            let escaped_etag = escape_xml(&part.etag);
            // Writing to a String is infallible.
            let _ = write!(
                &mut xml,
                "<Part><PartNumber>{}</PartNumber><ETag>{escaped_etag}</ETag></Part>",
                part.part_number
            );
        }
        xml.push_str("</CompleteMultipartUpload>");
        let body = Bytes::from(xml);
        let headers = self.sign_request("POST", &url, &body)?;
        let resp = self
            .client
            .post(&url)
            .headers(headers)
            .header(reqwest::header::CONTENT_TYPE, "application/xml")
            .body(body)
            .send()
            .await
            .map_err(|e| StorageError::Backend(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(StorageError::Backend(format!(
                "s3 CompleteMultipartUpload failed: {}",
                resp.status()
            )));
        }
        Ok(())
    }

    async fn abort_multipart_upload(&self, key: &str, upload_id: &str) -> Result<(), StorageError> {
        let encoded_id =
            url::form_urlencoded::byte_serialize(upload_id.as_bytes()).collect::<String>();
        let url = format!("{}?uploadId={encoded_id}", self.object_url(key));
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
            "s3 AbortMultipartUpload failed: {}",
            resp.status()
        )))
    }
}

/// S3/R2 `CompleteMultipartUpload` requires at least one part and strictly
/// ascending `PartNumber` values in `1..=10_000`.
fn validate_completed_parts(parts: &[CompletedPart]) -> Result<(), StorageError> {
    if parts.is_empty() {
        return Err(StorageError::Backend(
            "InvalidPart: multipart completion requires at least one part".to_owned(),
        ));
    }
    let mut prev = 0u32;
    for part in parts {
        if part.part_number == 0 || part.part_number > 10_000 {
            return Err(StorageError::Backend(
                "InvalidPart: part_number must be between 1 and 10000".to_owned(),
            ));
        }
        if part.part_number <= prev {
            return Err(StorageError::Backend(
                "InvalidPartOrder: parts must be in strictly ascending part_number order"
                    .to_owned(),
            ));
        }
        prev = part.part_number;
    }
    Ok(())
}

fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let rest = &xml[start..];
    let end = rest.find(&close)?;
    let value = rest[..end].trim();
    (!value.is_empty()).then(|| value.to_owned())
}

fn escape_xml(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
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

    #[tokio::test]
    async fn memory_complete_multipart_enforces_strictly_ascending_part_numbers() {
        let store = MemoryObjectStore::new();
        let up = store
            .create_multipart_upload("orgs/o1/blobs/b1")
            .await
            .expect("create multipart");
        let e1 = store
            .upload_part("orgs/o1/blobs/b1", &up, 1, Bytes::from_static(b"first"))
            .await
            .expect("part 1");
        let e2 = store
            .upload_part("orgs/o1/blobs/b1", &up, 2, Bytes::from_static(b"second"))
            .await
            .expect("part 2");

        // Descending order must be rejected (matches S3 InvalidPartOrder).
        let err = store
            .complete_multipart_upload(
                "orgs/o1/blobs/b1",
                &up,
                &[
                    CompletedPart {
                        part_number: 2,
                        etag: e2.clone(),
                    },
                    CompletedPart {
                        part_number: 1,
                        etag: e1.clone(),
                    },
                ],
            )
            .await
            .expect_err("non-ascending parts must fail");
        assert!(err.to_string().contains("InvalidPartOrder"));

        // Duplicate part numbers must be rejected.
        let dup_err = store
            .complete_multipart_upload(
                "orgs/o1/blobs/b1",
                &up,
                &[
                    CompletedPart {
                        part_number: 1,
                        etag: e1.clone(),
                    },
                    CompletedPart {
                        part_number: 1,
                        etag: e1.clone(),
                    },
                ],
            )
            .await
            .expect_err("duplicate parts must fail");
        assert!(dup_err.to_string().contains("InvalidPartOrder"));

        // Strictly ascending order succeeds and preserves multipart state until valid commit.
        store
            .complete_multipart_upload(
                "orgs/o1/blobs/b1",
                &up,
                &[
                    CompletedPart {
                        part_number: 1,
                        etag: e1,
                    },
                    CompletedPart {
                        part_number: 2,
                        etag: e2,
                    },
                ],
            )
            .await
            .expect("ascending parts succeed");
    }
}
