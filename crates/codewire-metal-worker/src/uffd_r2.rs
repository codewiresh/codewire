//! Chunked AEAD-encrypted R2/object-store [`ChunkSource`] for cold UFFD wakes
//! (#8109 Milestone 3 Slice 3).
//!
//! Security invariants:
//! - Every chunk is encrypted independently with AES-256-GCM using a 96-bit
//!   nonce `base_nonce (8B) || chunk_index.to_be_bytes() (4B)` so demand faults
//!   can decrypt any hot RAM chunk out of order without downloading the whole
//!   snapshot.
//! - Every chunk's AAD binds `(domain_prefix, organization_id, snapshot_id,
//!   chunk_index, plaintext_len, plaintext_sha256_hex)` with length-prefixed
//!   fields so cross-tenant chunk substitution, cross-snapshot substitution,
//!   chunk reordering, and truncation fail AEAD authentication immediately.
//! - After AEAD verification, the decrypted plaintext is additionally verified
//!   against the pinned [`ChunkDescriptor`] byte length and SHA-256 digest.
//! - Object keys validate `organization_id` and `snapshot_id` strictly to prevent
//!   path traversal or cross-tenant key aliasing.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use async_trait::async_trait;
use rand::RngCore as _;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use zeroize::Zeroizing;

use crate::error::WorkerError;
use crate::types::validate_vm_id;
use crate::uffd::{ChunkDescriptor, ChunkManifest, ChunkSource, MAX_CHUNK_BYTES, sha256_hex};

/// Fixed 8-byte binary header magic for AEAD-sealed UFFD R2 chunks.
pub const R2_CHUNK_MAGIC: [u8; 8] = *b"CWUFD01\0";
/// AES-256 DEK length in bytes.
pub const R2_AES_256_KEY_BYTES: usize = 32;
/// Per-snapshot random nonce prefix length in bytes.
pub const R2_BASE_NONCE_BYTES: usize = 8;
/// AES-GCM authentication tag length in bytes.
pub const R2_AEAD_TAG_BYTES: usize = 16;
/// Fixed header size: 8B magic + 8B base_nonce + 4B big-endian chunk_index.
pub const R2_CHUNK_HEADER_BYTES: usize = R2_CHUNK_MAGIC.len() + R2_BASE_NONCE_BYTES + 4;
/// Default timeout for HTTP R2 object fetches.
pub const DEFAULT_R2_FETCH_TIMEOUT: Duration = Duration::from_secs(20);

const AAD_DOMAIN_PREFIX: &[u8] = b"cwuffd-r2-v1\0";
const MAX_SEALED_CHUNK_HTTP_BYTES: usize =
    (MAX_CHUNK_BYTES as usize) + R2_CHUNK_HEADER_BYTES + R2_AEAD_TAG_BYTES + 16 * 1024;

/// Validate an organization identifier used in object keys and AAD bindings.
pub fn validate_org_id(org_id: &str) -> Result<(), WorkerError> {
    if org_id.is_empty() || org_id.len() > 128 {
        return Err(WorkerError::InvalidRequest(
            "organization_id must be 1..=128 ASCII characters".into(),
        ));
    }
    if !org_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(WorkerError::InvalidRequest(format!(
            "organization_id {org_id:?} contains disallowed key characters"
        )));
    }
    if org_id.starts_with('-') || org_id.starts_with('_') {
        return Err(WorkerError::InvalidRequest(format!(
            "organization_id {org_id:?} must start with an alphanumeric character"
        )));
    }
    Ok(())
}

/// Build the canonical tenant-isolated R2 object key for one encrypted chunk.
///
/// Format: `<prefix>/<organization_id>/<snapshot_id>/chunks/<chunk_index:08>.cwe`
pub fn r2_chunk_object_key(
    prefix: &str,
    organization_id: &str,
    snapshot_id: &str,
    chunk_index: u32,
) -> Result<String, WorkerError> {
    validate_org_id(organization_id)?;
    validate_vm_id(snapshot_id).map_err(WorkerError::InvalidRequest)?;
    let trimmed_prefix = prefix.trim().trim_matches('/');
    if trimmed_prefix.contains("..")
        || trimmed_prefix
            .bytes()
            .any(|b| b == b'\\' || b == 0 || b == b'\r' || b == b'\n' || b.is_ascii_whitespace())
    {
        return Err(WorkerError::InvalidRequest(
            "R2 key prefix contains disallowed characters".into(),
        ));
    }
    if trimmed_prefix.is_empty() {
        Ok(format!(
            "{organization_id}/{snapshot_id}/chunks/{chunk_index:08}.cwe"
        ))
    } else {
        Ok(format!(
            "{trimmed_prefix}/{organization_id}/{snapshot_id}/chunks/{chunk_index:08}.cwe"
        ))
    }
}

/// Encode canonical length-prefixed AAD binding a chunk to its exact tenant,
/// snapshot, chunk index, plaintext length, and pinned SHA-256 digest.
pub fn encode_r2_chunk_aad(
    organization_id: &str,
    snapshot_id: &str,
    descriptor: &ChunkDescriptor,
) -> Result<Vec<u8>, WorkerError> {
    validate_org_id(organization_id)?;
    validate_vm_id(snapshot_id).map_err(WorkerError::InvalidRequest)?;
    let org_bytes = organization_id.as_bytes();
    let snap_bytes = snapshot_id.as_bytes();
    let sha_bytes = descriptor.sha256_hex.as_bytes();
    let org_len = u32::try_from(org_bytes.len())
        .map_err(|_| WorkerError::InvalidRequest("organization_id too long".into()))?;
    let snap_len = u32::try_from(snap_bytes.len())
        .map_err(|_| WorkerError::InvalidRequest("snapshot_id too long".into()))?;
    let sha_len = u32::try_from(sha_bytes.len())
        .map_err(|_| WorkerError::InvalidRequest("sha256_hex too long".into()))?;

    let mut out = Vec::with_capacity(
        AAD_DOMAIN_PREFIX.len()
            + 4
            + org_bytes.len()
            + 4
            + snap_bytes.len()
            + 4
            + 4
            + 4
            + sha_bytes.len(),
    );
    out.extend_from_slice(AAD_DOMAIN_PREFIX);
    out.extend_from_slice(&org_len.to_le_bytes());
    out.extend_from_slice(org_bytes);
    out.extend_from_slice(&snap_len.to_le_bytes());
    out.extend_from_slice(snap_bytes);
    out.extend_from_slice(&descriptor.chunk_index.to_le_bytes());
    out.extend_from_slice(&descriptor.byte_len.to_le_bytes());
    out.extend_from_slice(&sha_len.to_le_bytes());
    out.extend_from_slice(sha_bytes);
    Ok(out)
}

fn derive_chunk_nonce(base_nonce: [u8; R2_BASE_NONCE_BYTES], chunk_index: u32) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[..R2_BASE_NONCE_BYTES].copy_from_slice(&base_nonce);
    nonce[R2_BASE_NONCE_BYTES..].copy_from_slice(&chunk_index.to_be_bytes());
    nonce
}

/// Generate a fresh random 256-bit DEK wrapped in [`Zeroizing`].
pub fn generate_r2_dek() -> Zeroizing<[u8; R2_AES_256_KEY_BYTES]> {
    let mut key = Zeroizing::new([0u8; R2_AES_256_KEY_BYTES]);
    rand::rngs::OsRng.fill_bytes(&mut *key);
    key
}

/// Encode a 256-bit R2 DEK as lowercase hex wrapped in [`Zeroizing`].
pub fn encode_r2_dek_hex(dek: &[u8; R2_AES_256_KEY_BYTES]) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(R2_AES_256_KEY_BYTES * 2));
    for b in dek {
        use std::fmt::Write as _;
        let _ = write!(&mut *out, "{b:02x}");
    }
    out
}

/// Decode a 64-character hex-encoded 256-bit R2 DEK into [`Zeroizing`] bytes.
pub fn decode_r2_dek_hex(hex: &str) -> Result<Zeroizing<[u8; R2_AES_256_KEY_BYTES]>, WorkerError> {
    let trimmed = hex.trim();
    if trimmed.len() != R2_AES_256_KEY_BYTES * 2 {
        return Err(WorkerError::InvalidRequest(format!(
            "R2 DEK must be {} hex characters",
            R2_AES_256_KEY_BYTES * 2
        )));
    }
    let mut out = Zeroizing::new([0u8; R2_AES_256_KEY_BYTES]);
    for (idx, chunk) in trimmed.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let hi = decode_hex_nibble(chunk[0])?;
        let lo = decode_hex_nibble(chunk[1])?;
        out[idx] = (hi << 4) | lo;
    }
    Ok(out)
}

fn decode_hex_nibble(byte: u8) -> Result<u8, WorkerError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(WorkerError::InvalidRequest(
            "R2 DEK contains non-hexadecimal character".into(),
        )),
    }
}

/// Cold R2 AEAD chunk wake configuration embedded in `LaunchMode::UffdLazyWake`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct R2WakeSource {
    /// Internal R2/S3 HTTP gateway URL (`http://<host>[:<port>][/<prefix>]`).
    pub r2_gateway_url: String,
    /// Bucket/key prefix under which tenant chunks are stored.
    pub key_prefix: String,
    /// Pinned sparse [`ChunkManifest`] describing every non-zero chunk.
    pub manifest: ChunkManifest,
    /// 64-character hex-encoded AES-256-GCM DEK (redacted in `Debug`).
    pub dek_hex: String,
}

impl std::fmt::Debug for R2WakeSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("R2WakeSource")
            .field("r2_gateway_url", &self.r2_gateway_url)
            .field("key_prefix", &self.key_prefix)
            .field("manifest_snapshot_id", &self.manifest.snapshot_id)
            .field("dek_hex", &"[REDACTED]")
            .finish()
    }
}

/// Request body for `POST /v1/snapshots/{snapshot_id}/upload-r2`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadSnapshotR2Request {
    pub r2_gateway_url: String,
    pub key_prefix: String,
    /// 64-character hex-encoded AES-256-GCM DEK (redacted in `Debug`).
    pub dek_hex: String,
}

impl std::fmt::Debug for UploadSnapshotR2Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UploadSnapshotR2Request")
            .field("r2_gateway_url", &self.r2_gateway_url)
            .field("key_prefix", &self.key_prefix)
            .field("dek_hex", &"[REDACTED]")
            .finish()
    }
}

/// Receipt returned by `POST /v1/snapshots/{snapshot_id}/upload-r2`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadSnapshotR2Response {
    pub snapshot_id: String,
    pub organization_id: String,
    pub key_prefix: String,
    pub uploaded_chunks: usize,
    pub total_ciphertext_bytes: u64,
    pub manifest: ChunkManifest,
}

/// Generate a fresh random 64-bit per-snapshot base nonce.
pub fn generate_r2_base_nonce() -> [u8; R2_BASE_NONCE_BYTES] {
    let mut nonce = [0u8; R2_BASE_NONCE_BYTES];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    nonce
}

/// Encrypt one plaintext RAM chunk into a self-describing AEAD-sealed R2 object.
pub fn encrypt_r2_chunk(
    dek: &[u8; R2_AES_256_KEY_BYTES],
    base_nonce: [u8; R2_BASE_NONCE_BYTES],
    organization_id: &str,
    snapshot_id: &str,
    descriptor: &ChunkDescriptor,
    plaintext: &[u8],
) -> Result<Vec<u8>, WorkerError> {
    let expected_len = usize::try_from(descriptor.byte_len)
        .map_err(|_| WorkerError::InvalidRequest("chunk byte_len exceeds usize".into()))?;
    if plaintext.len() != expected_len {
        return Err(WorkerError::InvalidRequest(format!(
            "chunk {} plaintext length {} does not match descriptor {}",
            descriptor.chunk_index,
            plaintext.len(),
            descriptor.byte_len
        )));
    }
    if sha256_hex(plaintext) != descriptor.sha256_hex {
        return Err(WorkerError::InvalidRequest(format!(
            "chunk {} plaintext SHA-256 does not match descriptor",
            descriptor.chunk_index
        )));
    }

    let aad = encode_r2_chunk_aad(organization_id, snapshot_id, descriptor)?;
    let nonce_bytes = derive_chunk_nonce(base_nonce, descriptor.chunk_index);
    let cipher = Aes256Gcm::new_from_slice(dek)
        .map_err(|_| WorkerError::Uffd("failed to initialize AES-256-GCM cipher".into()))?;
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| WorkerError::Uffd("R2 chunk AEAD encryption failed".into()))?;

    let mut sealed = Vec::with_capacity(R2_CHUNK_HEADER_BYTES + ciphertext.len());
    sealed.extend_from_slice(&R2_CHUNK_MAGIC);
    sealed.extend_from_slice(&base_nonce);
    sealed.extend_from_slice(&descriptor.chunk_index.to_be_bytes());
    sealed.extend_from_slice(&ciphertext);
    Ok(sealed)
}

/// Decrypt and authenticate one AEAD-sealed R2 chunk object against the
/// expected tenant/org/snapshot AAD and pinned [`ChunkDescriptor`] SHA-256.
pub fn decrypt_r2_chunk(
    dek: &[u8; R2_AES_256_KEY_BYTES],
    organization_id: &str,
    snapshot_id: &str,
    descriptor: &ChunkDescriptor,
    sealed: &[u8],
) -> Result<Vec<u8>, WorkerError> {
    let expected_len = usize::try_from(descriptor.byte_len)
        .map_err(|_| WorkerError::Uffd("chunk byte_len exceeds usize".into()))?;
    let expected_sealed_len = R2_CHUNK_HEADER_BYTES
        .checked_add(expected_len)
        .and_then(|n| n.checked_add(R2_AEAD_TAG_BYTES))
        .ok_or_else(|| WorkerError::Uffd("sealed chunk length overflow".into()))?;

    if sealed.len() != expected_sealed_len {
        return Err(WorkerError::EpochFencingViolation(format!(
            "sealed R2 chunk {snapshot_id}:chunk:{} length {} does not match expected {expected_sealed_len}",
            descriptor.chunk_index,
            sealed.len()
        )));
    }
    if sealed[..R2_CHUNK_MAGIC.len()] != R2_CHUNK_MAGIC {
        return Err(WorkerError::EpochFencingViolation(format!(
            "sealed R2 chunk {snapshot_id}:chunk:{} has invalid magic",
            descriptor.chunk_index
        )));
    }

    let mut base_nonce = [0u8; R2_BASE_NONCE_BYTES];
    base_nonce
        .copy_from_slice(&sealed[R2_CHUNK_MAGIC.len()..R2_CHUNK_MAGIC.len() + R2_BASE_NONCE_BYTES]);
    let mut index_bytes = [0u8; 4];
    index_bytes.copy_from_slice(
        &sealed[R2_CHUNK_MAGIC.len() + R2_BASE_NONCE_BYTES..R2_CHUNK_HEADER_BYTES],
    );
    let header_chunk_index = u32::from_be_bytes(index_bytes);
    if header_chunk_index != descriptor.chunk_index {
        return Err(WorkerError::EpochFencingViolation(format!(
            "sealed R2 chunk index mismatch: header={header_chunk_index}, expected={}",
            descriptor.chunk_index
        )));
    }

    let aad = encode_r2_chunk_aad(organization_id, snapshot_id, descriptor)?;
    let nonce_bytes = derive_chunk_nonce(base_nonce, descriptor.chunk_index);
    let cipher = Aes256Gcm::new_from_slice(dek)
        .map_err(|_| WorkerError::Uffd("failed to initialize AES-256-GCM cipher".into()))?;
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: &sealed[R2_CHUNK_HEADER_BYTES..],
                aad: &aad,
            },
        )
        .map_err(|_| {
            WorkerError::EpochFencingViolation(format!(
                "R2 chunk AEAD authentication failed for org={organization_id} snapshot={snapshot_id} chunk={}",
                descriptor.chunk_index
            ))
        })?;

    if plaintext.len() != expected_len || sha256_hex(&plaintext) != descriptor.sha256_hex {
        return Err(WorkerError::Uffd(format!(
            "decrypted R2 chunk {snapshot_id}:chunk:{} failed SHA-256 verification",
            descriptor.chunk_index
        )));
    }

    Ok(plaintext)
}

/// Async object-store transport for encrypted UFFD RAM chunks (Cloudflare R2 /
/// S3-compatible gateway or in-memory test store).
#[async_trait]
pub trait R2ObjectStore: Send + Sync {
    async fn get_object(&self, object_key: &str) -> Result<Vec<u8>, WorkerError>;
    async fn put_object(&self, object_key: &str, data: Vec<u8>) -> Result<(), WorkerError>;
}

/// In-memory R2 object store for deterministic tests and benchmarks.
#[derive(Default)]
pub struct InMemoryR2ObjectStore {
    objects: Mutex<HashMap<String, Vec<u8>>>,
    get_count: AtomicU64,
    put_count: AtomicU64,
}

impl std::fmt::Debug for InMemoryR2ObjectStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let object_count = self
            .objects
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len();
        f.debug_struct("InMemoryR2ObjectStore")
            .field("object_count", &object_count)
            .field("get_count", &self.get_count.load(Ordering::Acquire))
            .field("put_count", &self.put_count.load(Ordering::Acquire))
            .finish()
    }
}

impl InMemoryR2ObjectStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get_count(&self) -> u64 {
        self.get_count.load(Ordering::Acquire)
    }

    pub fn put_count(&self) -> u64 {
        self.put_count.load(Ordering::Acquire)
    }

    /// Seal and upload every present chunk in `manifest` under `key_prefix`.
    pub async fn upload_encrypted_snapshot(
        &self,
        key_prefix: &str,
        manifest: &ChunkManifest,
        chunks: &HashMap<u32, Vec<u8>>,
        dek: &[u8; R2_AES_256_KEY_BYTES],
        base_nonce: [u8; R2_BASE_NONCE_BYTES],
    ) -> Result<usize, WorkerError> {
        manifest.validate()?;
        let mut uploaded = 0usize;
        for desc in &manifest.present_chunks {
            let plaintext = chunks.get(&desc.chunk_index).ok_or_else(|| {
                WorkerError::InvalidRequest(format!(
                    "missing plaintext chunk {} for R2 upload",
                    desc.chunk_index
                ))
            })?;
            let sealed = encrypt_r2_chunk(
                dek,
                base_nonce,
                &manifest.organization_id,
                &manifest.snapshot_id,
                desc,
                plaintext,
            )?;
            let key = r2_chunk_object_key(
                key_prefix,
                &manifest.organization_id,
                &manifest.snapshot_id,
                desc.chunk_index,
            )?;
            self.put_object(&key, sealed).await?;
            uploaded += 1;
        }
        Ok(uploaded)
    }

    /// Directly overwrite an object key (used in tests to simulate tampering or
    /// cross-tenant object substitution in R2).
    pub fn overwrite_raw(&self, object_key: &str, data: Vec<u8>) {
        self.objects
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(object_key.to_owned(), data);
    }

    /// Inspect raw sealed bytes stored at `object_key`.
    pub fn get_raw(&self, object_key: &str) -> Option<Vec<u8>> {
        self.objects
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(object_key)
            .cloned()
    }
}

#[async_trait]
impl R2ObjectStore for InMemoryR2ObjectStore {
    async fn get_object(&self, object_key: &str) -> Result<Vec<u8>, WorkerError> {
        self.get_count.fetch_add(1, Ordering::AcqRel);
        let guard = self.objects.lock().unwrap_or_else(PoisonError::into_inner);
        guard
            .get(object_key)
            .cloned()
            .ok_or_else(|| WorkerError::NotFound(object_key.to_owned()))
    }

    async fn put_object(&self, object_key: &str, data: Vec<u8>) -> Result<(), WorkerError> {
        self.put_count.fetch_add(1, Ordering::AcqRel);
        self.objects
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(object_key.to_owned(), data);
        Ok(())
    }
}

/// Minimal HTTP/1.1 object-store client targeting an internal R2/S3 chunk
/// Default maximum HTTP GET attempts (initial + retries) for `HttpR2ObjectStore`.
const DEFAULT_HTTP_R2_MAX_ATTEMPTS: u32 = 3;
/// Base exponential backoff between transient HTTP R2 retries.
const DEFAULT_HTTP_R2_RETRY_BACKOFF: Duration = Duration::from_millis(50);

/// gateway endpoint (`http://<host>[:<port>][/<prefix>]`), matching the
/// zero-extra-dependency pattern of `HttpPeerChunkSource`.
#[derive(Clone)]
pub struct HttpR2ObjectStore {
    host_header: String,
    connect_addr: String,
    path_prefix: String,
    auth_token: Option<Arc<String>>,
    timeout: Duration,
    max_attempts: u32,
    base_retry_backoff: Duration,
}

impl std::fmt::Debug for HttpR2ObjectStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpR2ObjectStore")
            .field("connect_addr", &self.connect_addr)
            .field("path_prefix", &self.path_prefix)
            .field(
                "auth_token",
                &self.auth_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("timeout", &self.timeout)
            .field("max_attempts", &self.max_attempts)
            .finish()
    }
}

impl HttpR2ObjectStore {
    pub fn new(
        base_url: &str,
        auth_token: Option<Arc<String>>,
        timeout: Duration,
    ) -> Result<Self, WorkerError> {
        let trimmed = base_url.trim().trim_end_matches('/');
        if trimmed.is_empty()
            || trimmed
                .bytes()
                .any(|b| b == b'\r' || b == b'\n' || b == 0 || b.is_ascii_whitespace())
        {
            return Err(WorkerError::InvalidRequest(
                "R2 gateway base_url contains disallowed whitespace or control characters".into(),
            ));
        }
        let rest = trimmed.strip_prefix("http://").ok_or_else(|| {
            WorkerError::InvalidRequest(format!(
                "R2 gateway base_url {trimmed:?} must use the http:// scheme on the internal gateway"
            ))
        })?;
        let (authority, prefix) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, ""),
        };
        if authority.is_empty() || authority.contains('@') {
            return Err(WorkerError::InvalidRequest(format!(
                "R2 gateway base_url {trimmed:?} has an invalid authority"
            )));
        }
        let connect_addr = if authority.starts_with('[') {
            if authority.contains("]:") {
                authority.to_owned()
            } else {
                format!("{authority}:80")
            }
        } else if authority.contains(':') {
            authority.to_owned()
        } else {
            format!("{authority}:80")
        };
        Ok(Self {
            host_header: authority.to_owned(),
            connect_addr,
            path_prefix: prefix.trim_end_matches('/').to_owned(),
            auth_token,
            timeout,
            max_attempts: DEFAULT_HTTP_R2_MAX_ATTEMPTS,
            base_retry_backoff: DEFAULT_HTTP_R2_RETRY_BACKOFF,
        })
    }

    /// Override retry attempts (clamped to >= 1) and base exponential backoff.
    pub fn with_retry_policy(mut self, max_attempts: u32, base_retry_backoff: Duration) -> Self {
        self.max_attempts = max_attempts.max(1);
        self.base_retry_backoff = base_retry_backoff;
        self
    }

    fn path_for(&self, object_key: &str) -> Result<String, WorkerError> {
        let clean = object_key.trim_start_matches('/');
        if clean.is_empty()
            || clean.contains("..")
            || clean.bytes().any(|b| {
                b == b'\r' || b == b'\n' || b == 0 || b == b'\\' || b.is_ascii_whitespace()
            })
        {
            return Err(WorkerError::InvalidRequest(
                "R2 object_key contains disallowed characters".into(),
            ));
        }
        if self.path_prefix.is_empty() {
            Ok(format!("/{clean}"))
        } else {
            Ok(format!("{}/{clean}", self.path_prefix))
        }
    }

    async fn get_inner(&self, path: &str) -> Result<Vec<u8>, HttpFetchError> {
        let mut stream = TcpStream::connect(&self.connect_addr)
            .await
            .map_err(|err| {
                HttpFetchError::retryable(WorkerError::Uffd(format!(
                    "connect R2 gateway {} for {path}: {err}",
                    self.connect_addr
                )))
            })?;
        let mut req = format!(
            "GET {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
            self.host_header
        );
        if let Some(token) = &self.auth_token {
            if token.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
                return Err(HttpFetchError::permanent(WorkerError::InvalidRequest(
                    "invalid R2 gateway auth token".into(),
                )));
            }
            req.push_str("Authorization: Bearer ");
            req.push_str(token);
            req.push_str("\r\n");
        }
        req.push_str("\r\n");

        stream.write_all(req.as_bytes()).await.map_err(|err| {
            HttpFetchError::retryable(WorkerError::Uffd(format!("write R2 GET {path}: {err}")))
        })?;
        stream.flush().await.map_err(|err| {
            HttpFetchError::retryable(WorkerError::Uffd(format!("flush R2 GET {path}: {err}")))
        })?;

        let mut raw = Vec::new();
        let mut limited =
            stream.take(u64::try_from(MAX_SEALED_CHUNK_HTTP_BYTES).unwrap_or(u64::MAX));
        limited.read_to_end(&mut raw).await.map_err(|err| {
            HttpFetchError::retryable(WorkerError::Uffd(format!("read R2 GET {path}: {err}")))
        })?;

        let split = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| {
                HttpFetchError::retryable(WorkerError::Uffd(
                    "malformed HTTP response from R2 gateway".into(),
                ))
            })?;
        let head = std::str::from_utf8(&raw[..split]).map_err(|_| {
            HttpFetchError::permanent(WorkerError::Uffd(
                "non-UTF-8 HTTP headers from R2 gateway".into(),
            ))
        })?;
        let mut lines = head.lines();
        let status_line = lines.next().ok_or_else(|| {
            HttpFetchError::retryable(WorkerError::Uffd(
                "empty HTTP status line from R2 gateway".into(),
            ))
        })?;
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .ok_or_else(|| {
                HttpFetchError::permanent(WorkerError::Uffd(format!(
                    "malformed R2 status line: {status_line:?}"
                )))
            })?
            .parse()
            .map_err(|_| {
                HttpFetchError::permanent(WorkerError::Uffd(format!(
                    "invalid R2 status code: {status_line:?}"
                )))
            })?;

        let mut is_chunked = false;
        let mut content_length: Option<usize> = None;
        for line in lines {
            if let Some((name, value)) = line.split_once(':') {
                let name = name.trim();
                let value = value.trim();
                if name.eq_ignore_ascii_case("transfer-encoding")
                    && value
                        .split(',')
                        .any(|tok| tok.trim().eq_ignore_ascii_case("chunked"))
                {
                    is_chunked = true;
                } else if name.eq_ignore_ascii_case("content-length") {
                    content_length = value.parse::<usize>().ok();
                }
            }
        }

        let raw_body = &raw[split + 4..];
        match status {
            200..=299 => {
                if is_chunked {
                    decode_chunked_body(raw_body, MAX_SEALED_CHUNK_HTTP_BYTES)
                        .map_err(HttpFetchError::retryable)
                } else {
                    if let Some(expected) = content_length
                        && raw_body.len() < expected
                    {
                        return Err(HttpFetchError::retryable(WorkerError::Uffd(format!(
                            "truncated R2 HTTP body for {path}: got {} bytes, expected {expected}",
                            raw_body.len()
                        ))));
                    }
                    Ok(raw_body.to_vec())
                }
            }
            401 => Err(HttpFetchError::permanent(WorkerError::Unauthorized)),
            403 => Err(HttpFetchError::permanent(
                WorkerError::EpochFencingViolation(format!("R2 gateway denied access to {path}")),
            )),
            404 => Err(HttpFetchError::permanent(WorkerError::NotFound(
                path.to_owned(),
            ))),
            408 | 429 | 500..=599 => Err(HttpFetchError::retryable(WorkerError::Uffd(format!(
                "R2 gateway returned transient HTTP {status} for {path}"
            )))),
            code => Err(HttpFetchError::permanent(WorkerError::Uffd(format!(
                "R2 gateway returned HTTP {code} for {path}"
            )))),
        }
    }
    async fn put_inner(&self, path: &str, data: &[u8]) -> Result<(), HttpFetchError> {
        let mut stream = TcpStream::connect(&self.connect_addr)
            .await
            .map_err(|err| {
                HttpFetchError::retryable(WorkerError::Uffd(format!(
                    "connect R2 gateway {} for PUT {path}: {err}",
                    self.connect_addr
                )))
            })?;
        let mut req = format!(
            "PUT {path} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n",
            self.host_header,
            data.len()
        );
        if let Some(token) = &self.auth_token {
            if token.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
                return Err(HttpFetchError::permanent(WorkerError::InvalidRequest(
                    "invalid R2 gateway auth token".into(),
                )));
            }
            req.push_str("Authorization: Bearer ");
            req.push_str(token);
            req.push_str("\r\n");
        }
        req.push_str("\r\n");

        stream.write_all(req.as_bytes()).await.map_err(|err| {
            HttpFetchError::retryable(WorkerError::Uffd(format!(
                "write R2 PUT headers {path}: {err}"
            )))
        })?;
        stream.write_all(data).await.map_err(|err| {
            HttpFetchError::retryable(WorkerError::Uffd(format!(
                "write R2 PUT body {path}: {err}"
            )))
        })?;
        stream.flush().await.map_err(|err| {
            HttpFetchError::retryable(WorkerError::Uffd(format!("flush R2 PUT {path}: {err}")))
        })?;

        let mut raw = Vec::new();
        let mut limited = stream.take(64 * 1024);
        limited.read_to_end(&mut raw).await.map_err(|err| {
            HttpFetchError::retryable(WorkerError::Uffd(format!(
                "read R2 PUT response {path}: {err}"
            )))
        })?;

        let split = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| {
                HttpFetchError::retryable(WorkerError::Uffd(
                    "malformed HTTP PUT response from R2 gateway".into(),
                ))
            })?;
        let head = std::str::from_utf8(&raw[..split]).map_err(|_| {
            HttpFetchError::permanent(WorkerError::Uffd(
                "non-UTF-8 HTTP PUT headers from R2 gateway".into(),
            ))
        })?;
        let status_line = head.lines().next().ok_or_else(|| {
            HttpFetchError::retryable(WorkerError::Uffd(
                "empty HTTP PUT status line from R2 gateway".into(),
            ))
        })?;
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .ok_or_else(|| {
                HttpFetchError::permanent(WorkerError::Uffd(format!(
                    "malformed R2 PUT status line: {status_line:?}"
                )))
            })?
            .parse()
            .map_err(|_| {
                HttpFetchError::permanent(WorkerError::Uffd(format!(
                    "invalid R2 PUT status code: {status_line:?}"
                )))
            })?;

        match status {
            200..=299 => Ok(()),
            401 => Err(HttpFetchError::permanent(WorkerError::Unauthorized)),
            403 => Err(HttpFetchError::permanent(
                WorkerError::EpochFencingViolation(format!(
                    "R2 gateway denied PUT access to {path}"
                )),
            )),
            408 | 429 | 500..=599 => Err(HttpFetchError::retryable(WorkerError::Uffd(format!(
                "R2 gateway returned transient PUT HTTP {status} for {path}"
            )))),
            code => Err(HttpFetchError::permanent(WorkerError::Uffd(format!(
                "R2 gateway returned PUT HTTP {code} for {path}"
            )))),
        }
    }
}

struct HttpFetchError {
    err: WorkerError,
    retryable: bool,
}

impl HttpFetchError {
    fn retryable(err: WorkerError) -> Self {
        Self {
            err,
            retryable: true,
        }
    }

    fn permanent(err: WorkerError) -> Self {
        Self {
            err,
            retryable: false,
        }
    }
}

/// Decode an RFC 9112 `Transfer-Encoding: chunked` HTTP/1.1 body.
fn decode_chunked_body(raw: &[u8], max_bytes: usize) -> Result<Vec<u8>, WorkerError> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let Some(rel_crlf) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Err(WorkerError::Uffd(
                "truncated chunked HTTP response: missing chunk-size CRLF".into(),
            ));
        };
        let size_line = std::str::from_utf8(&raw[pos..pos + rel_crlf]).map_err(|_| {
            WorkerError::Uffd("invalid UTF-8 in chunked HTTP response size line".into())
        })?;
        // Strip optional chunk extensions (`;ext=val`) per RFC 9112 section 7.1.1.
        let hex_size = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_size, 16).map_err(|_| {
            WorkerError::Uffd(format!("invalid chunked HTTP chunk size {size_line:?}"))
        })?;
        pos += rel_crlf + 2;

        if chunk_len == 0 {
            // Terminal chunk followed by optional trailer fields and final CRLF.
            if raw[pos..].starts_with(b"\r\n") || raw[pos..].windows(4).any(|w| w == b"\r\n\r\n") {
                return Ok(out);
            }
            return Err(WorkerError::Uffd(
                "truncated chunked HTTP response: missing terminating CRLF".into(),
            ));
        }

        let next_total = out.len().saturating_add(chunk_len);
        if next_total > max_bytes {
            return Err(WorkerError::Uffd(format!(
                "chunked HTTP response exceeds maximum size {max_bytes}"
            )));
        }
        let chunk_end = pos
            .checked_add(chunk_len)
            .ok_or_else(|| WorkerError::Uffd("chunked HTTP response offset overflow".into()))?;
        if chunk_end + 2 > raw.len() {
            return Err(WorkerError::Uffd(
                "truncated chunked HTTP response: incomplete chunk payload".into(),
            ));
        }
        if &raw[chunk_end..chunk_end + 2] != b"\r\n" {
            return Err(WorkerError::Uffd(
                "malformed chunked HTTP response: missing CRLF after chunk payload".into(),
            ));
        }
        out.extend_from_slice(&raw[pos..chunk_end]);
        pos = chunk_end + 2;
    }
}

#[async_trait]
impl R2ObjectStore for HttpR2ObjectStore {
    async fn get_object(&self, object_key: &str) -> Result<Vec<u8>, WorkerError> {
        let path = self.path_for(object_key)?;
        let attempts = self.max_attempts.max(1);
        let mut last_err = None;
        for attempt in 1..=attempts {
            let result = match tokio::time::timeout(self.timeout, self.get_inner(&path)).await {
                Ok(res) => res,
                Err(_) => Err(HttpFetchError::retryable(WorkerError::Uffd(format!(
                    "R2 object fetch {path} timed out after {}s",
                    self.timeout.as_secs()
                )))),
            };
            match result {
                Ok(body) => return Ok(body),
                Err(fetch_err) => {
                    if !fetch_err.retryable || attempt == attempts {
                        return Err(fetch_err.err);
                    }
                    let shift = (attempt - 1).min(6);
                    let backoff = self.base_retry_backoff.saturating_mul(1u32 << shift);
                    tracing::warn!(
                        path = %path,
                        attempt,
                        max_attempts = attempts,
                        backoff_ms = backoff.as_millis(),
                        error = %fetch_err.err,
                        "retrying transient R2 object fetch"
                    );
                    last_err = Some(fetch_err.err);
                    if !backoff.is_zero() {
                        tokio::time::sleep(backoff).await;
                    }
                }
            }
        }
        Err(last_err.unwrap_or_else(|| {
            WorkerError::Uffd(format!("R2 object fetch {path} failed with no attempts"))
        }))
    }

    async fn put_object(&self, object_key: &str, data: Vec<u8>) -> Result<(), WorkerError> {
        let path = self.path_for(object_key)?;
        let attempts = self.max_attempts.max(1);
        let mut last_err = None;
        for attempt in 1..=attempts {
            let result =
                match tokio::time::timeout(self.timeout, self.put_inner(&path, &data)).await {
                    Ok(res) => res,
                    Err(_) => Err(HttpFetchError::retryable(WorkerError::Uffd(format!(
                        "R2 object PUT {path} timed out after {}s",
                        self.timeout.as_secs()
                    )))),
                };
            match result {
                Ok(()) => return Ok(()),
                Err(fetch_err) => {
                    if !fetch_err.retryable || attempt == attempts {
                        return Err(fetch_err.err);
                    }
                    let shift = (attempt - 1).min(6);
                    let backoff = self.base_retry_backoff.saturating_mul(1u32 << shift);
                    tracing::warn!(
                        path = %path,
                        attempt,
                        max_attempts = attempts,
                        backoff_ms = backoff.as_millis(),
                        error = %fetch_err.err,
                        "retrying transient R2 object PUT"
                    );
                    last_err = Some(fetch_err.err);
                    if !backoff.is_zero() {
                        tokio::time::sleep(backoff).await;
                    }
                }
            }
        }
        Err(last_err.unwrap_or_else(|| {
            WorkerError::Uffd(format!("R2 object PUT {path} failed with no attempts"))
        }))
    }
}

/// Chunked AEAD-encrypted R2 [`ChunkSource`] for cold UFFD wakes.
///
/// Fetches only requested chunks on demand (or during background prefetch),
/// authenticating each chunk's AES-256-GCM tag against the pinned tenant/org
/// AAD and verifying its plaintext SHA-256 digest before returning bytes.
pub struct R2AeadChunkSource {
    store: Arc<dyn R2ObjectStore>,
    manifest: ChunkManifest,
    descriptors: HashMap<u32, ChunkDescriptor>,
    dek: Zeroizing<[u8; R2_AES_256_KEY_BYTES]>,
    key_prefix: String,
    decrypted_chunks: AtomicU64,
    decrypted_bytes: AtomicU64,
    aead_failures: AtomicU64,
}

impl std::fmt::Debug for R2AeadChunkSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("R2AeadChunkSource")
            .field("snapshot_id", &self.manifest.snapshot_id)
            .field("organization_id", &self.manifest.organization_id)
            .field("key_prefix", &self.key_prefix)
            .field("dek", &"[REDACTED]")
            .field(
                "decrypted_chunks",
                &self.decrypted_chunks.load(Ordering::Acquire),
            )
            .field("aead_failures", &self.aead_failures.load(Ordering::Acquire))
            .finish()
    }
}

impl R2AeadChunkSource {
    pub fn new(
        store: Arc<dyn R2ObjectStore>,
        manifest: ChunkManifest,
        dek: Zeroizing<[u8; R2_AES_256_KEY_BYTES]>,
        key_prefix: impl Into<String>,
    ) -> Result<Self, WorkerError> {
        manifest.validate()?;
        validate_org_id(&manifest.organization_id)?;
        let key_prefix = key_prefix.into();
        // Validate key_prefix up front.
        let _ = r2_chunk_object_key(
            &key_prefix,
            &manifest.organization_id,
            &manifest.snapshot_id,
            0,
        )?;
        let mut descriptors = HashMap::with_capacity(manifest.present_chunks.len());
        for desc in &manifest.present_chunks {
            descriptors.insert(desc.chunk_index, desc.clone());
        }
        Ok(Self {
            store,
            manifest,
            descriptors,
            dek,
            key_prefix,
            decrypted_chunks: AtomicU64::new(0),
            decrypted_bytes: AtomicU64::new(0),
            aead_failures: AtomicU64::new(0),
        })
    }

    pub fn manifest(&self) -> &ChunkManifest {
        &self.manifest
    }

    pub fn decrypted_chunks(&self) -> u64 {
        self.decrypted_chunks.load(Ordering::Acquire)
    }

    pub fn decrypted_bytes(&self) -> u64 {
        self.decrypted_bytes.load(Ordering::Acquire)
    }

    pub fn aead_failures(&self) -> u64 {
        self.aead_failures.load(Ordering::Acquire)
    }
}

#[async_trait]
impl ChunkSource for R2AeadChunkSource {
    async fn fetch_chunk(
        &self,
        organization_id: &str,
        snapshot_id: &str,
        chunk_index: u32,
    ) -> Result<Vec<u8>, WorkerError> {
        if organization_id != self.manifest.organization_id
            || snapshot_id != self.manifest.snapshot_id
        {
            self.aead_failures.fetch_add(1, Ordering::AcqRel);
            return Err(WorkerError::EpochFencingViolation(format!(
                "cross-tenant R2 chunk fetch denied for org={organization_id} snapshot={snapshot_id}"
            )));
        }
        let desc = self
            .descriptors
            .get(&chunk_index)
            .ok_or_else(|| WorkerError::NotFound(format!("{snapshot_id}:chunk:{chunk_index}")))?;
        let key = r2_chunk_object_key(&self.key_prefix, organization_id, snapshot_id, chunk_index)?;
        let sealed = self.store.get_object(&key).await?;
        match decrypt_r2_chunk(&self.dek, organization_id, snapshot_id, desc, &sealed) {
            Ok(plaintext) => {
                self.decrypted_chunks.fetch_add(1, Ordering::AcqRel);
                self.decrypted_bytes
                    .fetch_add(plaintext.len() as u64, Ordering::AcqRel);
                Ok(plaintext)
            }
            Err(err) => {
                self.aead_failures.fetch_add(1, Ordering::AcqRel);
                Err(err)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_chunk(index: u32, fill: u8) -> (ChunkDescriptor, Vec<u8>) {
        let mut data = vec![fill; 4096];
        data[0..4].copy_from_slice(&index.to_le_bytes());
        let desc = ChunkDescriptor {
            chunk_index: index,
            byte_len: 4096,
            sha256_hex: sha256_hex(&data),
        };
        (desc, data)
    }

    #[test]
    fn r2_chunk_roundtrip_and_cross_tenant_aad_rejection() {
        let dek = generate_r2_dek();
        let nonce = generate_r2_base_nonce();
        let (desc, data) = sample_chunk(3, 0xAB);

        let sealed = encrypt_r2_chunk(&dek, nonce, "org-alpha", "snap-1", &desc, &data)
            .expect("encrypt chunk");
        let decrypted =
            decrypt_r2_chunk(&dek, "org-alpha", "snap-1", &desc, &sealed).expect("decrypt chunk");
        assert_eq!(decrypted, data);

        // Cross-tenant AAD substitution must fail AEAD verification.
        let err = decrypt_r2_chunk(&dek, "org-beta", "snap-1", &desc, &sealed)
            .expect_err("cross-tenant AAD must fail");
        assert!(matches!(err, WorkerError::EpochFencingViolation(_)));

        // Cross-snapshot AAD substitution must fail AEAD verification.
        let err = decrypt_r2_chunk(&dek, "org-alpha", "snap-2", &desc, &sealed)
            .expect_err("cross-snapshot AAD must fail");
        assert!(matches!(err, WorkerError::EpochFencingViolation(_)));

        // Bitflip in ciphertext must fail AEAD verification.
        let mut tampered = sealed.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(decrypt_r2_chunk(&dek, "org-alpha", "snap-1", &desc, &tampered).is_err());
    }

    #[test]
    fn r2_object_key_rejects_path_traversal() {
        let key = r2_chunk_object_key("ram-chunks", "org-alpha", "snap-1", 42).expect("valid key");
        assert_eq!(key, "ram-chunks/org-alpha/snap-1/chunks/00000042.cwe");

        assert!(r2_chunk_object_key("ram-chunks", "../evil", "snap-1", 0).is_err());
        assert!(r2_chunk_object_key("ram-chunks", "org-alpha", "../snap", 0).is_err());
        assert!(r2_chunk_object_key("../escape", "org-alpha", "snap-1", 0).is_err());
    }

    #[test]
    fn debug_redacts_r2_dek() {
        let (desc, _) = sample_chunk(0, 0x11);
        let manifest = ChunkManifest {
            snapshot_id: "snap-1".into(),
            organization_id: "org-alpha".into(),
            total_memory_bytes: 4096,
            chunk_size_bytes: 4096,
            present_chunks: vec![desc],
        };
        let src = R2AeadChunkSource::new(
            Arc::new(InMemoryR2ObjectStore::new()),
            manifest,
            generate_r2_dek(),
            "ram-chunks",
        )
        .expect("create R2AeadChunkSource");
        let dbg = format!("{src:?}");
        assert!(dbg.contains("[REDACTED]"));
    }
}
