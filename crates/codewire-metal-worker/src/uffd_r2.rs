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
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderValue, RANGE};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::WorkerError;
use crate::types::validate_vm_id;
use crate::uffd::{ChunkDescriptor, ChunkManifest, ChunkSource, sha256_hex};
pub use crate::uffd_packed::{
    DEFAULT_PACKED_CHUNK_BYTES, MAX_PACKED_COMPRESSED_BYTES, MAX_PACKED_UNCOMPRESSED_BYTES,
    R2_CHUNK_MAGIC_V2, R2_CHUNK_V2_HEADER_BYTES, R2ChunkFormat, compress_zstd_level1,
    decompress_zstd_bounded, decrypt_r2_chunk_v2, encode_r2_chunk_aad_v2, encrypt_r2_chunk_v2,
    is_zero_page, pack_nonzero_pages, pack_sparse_page_entries, seal_packed_payload_v2,
    unpack_nonzero_pages,
};
pub use crate::uffd_subframe::{
    CWUFD03_INDEX_PREFIX_FETCH_BYTES, Cwufd03Header, Cwufd03MiniIndex, DEFAULT_SUBFRAME_BYTES,
    MAX_MINI_INDEX_PREFIX_BYTES, MAX_SUBFRAME_BYTES, MIN_SUBFRAME_BYTES, R2_CHUNK_MAGIC_V3,
    R2_CHUNK_V3_HEADER_BYTES, SubframeIndexEntry, SubframeSlice, decrypt_mini_index_v3,
    decrypt_r2_chunk_v3, decrypt_subframe_v3, encrypt_r2_chunk_v3,
    encrypt_r2_chunk_v3_with_subframe_size, parse_cwufd03_header,
};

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
const MAX_SEALED_CHUNK_HTTP_BYTES: usize = MAX_PACKED_COMPRESSED_BYTES + 128 * 1024;
const DEFAULT_HTTP_R2_POOL_MAX_IDLE_PER_HOST: usize = 16;
const DEFAULT_HTTP_R2_POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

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

    /// Fetch an inclusive byte range `[start..=end_inclusive]` via HTTP
    /// `Range: bytes=start-end`. Clamps `end_inclusive` to EOF when it extends
    /// past the end of the object (per RFC 9110 §14.1.2).
    async fn get_object_range(
        &self,
        object_key: &str,
        start: u64,
        end_inclusive: u64,
    ) -> Result<Vec<u8>, WorkerError> {
        if start > end_inclusive {
            return Err(WorkerError::InvalidRequest(format!(
                "invalid R2 byte range {start}..={end_inclusive}"
            )));
        }
        let full = self.get_object(object_key).await?;
        let start_usize = usize::try_from(start)
            .map_err(|_| WorkerError::InvalidRequest("R2 range start exceeds usize".into()))?;
        if start_usize >= full.len() {
            return Err(WorkerError::EpochFencingViolation(format!(
                "R2 range start {start} out of bounds for object {object_key} ({} bytes)",
                full.len()
            )));
        }
        let end_exclusive = usize::try_from(end_inclusive)
            .ok()
            .and_then(|e| e.checked_add(1))
            .unwrap_or(full.len())
            .min(full.len());
        Ok(full[start_usize..end_exclusive].to_vec())
    }
}

/// In-memory R2 object store for deterministic tests and benchmarks.
#[derive(Default)]
pub struct InMemoryR2ObjectStore {
    objects: Mutex<HashMap<String, Vec<u8>>>,
    get_count: AtomicU64,
    range_get_count: AtomicU64,
    range_bytes_fetched: AtomicU64,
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
            .field(
                "range_get_count",
                &self.range_get_count.load(Ordering::Acquire),
            )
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

    pub fn range_get_count(&self) -> u64 {
        self.range_get_count.load(Ordering::Acquire)
    }

    pub fn range_bytes_fetched(&self) -> u64 {
        self.range_bytes_fetched.load(Ordering::Acquire)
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

    async fn get_object_range(
        &self,
        object_key: &str,
        start: u64,
        end_inclusive: u64,
    ) -> Result<Vec<u8>, WorkerError> {
        if start > end_inclusive {
            return Err(WorkerError::InvalidRequest(format!(
                "invalid R2 byte range {start}..={end_inclusive}"
            )));
        }
        self.range_get_count.fetch_add(1, Ordering::AcqRel);
        let guard = self.objects.lock().unwrap_or_else(PoisonError::into_inner);
        let obj = guard
            .get(object_key)
            .ok_or_else(|| WorkerError::NotFound(object_key.to_owned()))?;
        let start_usize = usize::try_from(start)
            .map_err(|_| WorkerError::InvalidRequest("R2 range start exceeds usize".into()))?;
        if start_usize >= obj.len() {
            return Err(WorkerError::EpochFencingViolation(format!(
                "R2 range start {start} out of bounds for object {object_key} ({} bytes)",
                obj.len()
            )));
        }
        let end_exclusive = usize::try_from(end_inclusive)
            .ok()
            .and_then(|e| e.checked_add(1))
            .unwrap_or(obj.len())
            .min(obj.len());
        let slice = obj[start_usize..end_exclusive].to_vec();
        self.range_bytes_fetched
            .fetch_add(slice.len() as u64, Ordering::AcqRel);
        Ok(slice)
    }
}

/// Default maximum HTTP GET/PUT attempts (initial + retries) for `HttpR2ObjectStore`.
const DEFAULT_HTTP_R2_MAX_ATTEMPTS: u32 = 3;
/// Base exponential backoff between transient HTTP R2 retries.
const DEFAULT_HTTP_R2_RETRY_BACKOFF: Duration = Duration::from_millis(50);

/// Pooled HTTP/2 + HTTP/1.1 keep-alive object-store client targeting an R2/S3
/// chunk gateway endpoint (`http[s]://<host>[:<port>][/<prefix>]`).
#[derive(Clone)]
pub struct HttpR2ObjectStore {
    client: reqwest::Client,
    base_url: String,
    auth_token: Option<Arc<String>>,
    timeout: Duration,
    max_attempts: u32,
    base_retry_backoff: Duration,
}

impl std::fmt::Debug for HttpR2ObjectStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpR2ObjectStore")
            .field("base_url", &self.base_url)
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
        Self::build(base_url, auth_token, timeout, false)
    }

    /// Construct an [`HttpR2ObjectStore`] configured for cleartext HTTP/2
    /// (`h2c` prior knowledge) against an internal HTTP/2 gateway.
    pub fn new_http2_prior_knowledge(
        base_url: &str,
        auth_token: Option<Arc<String>>,
        timeout: Duration,
    ) -> Result<Self, WorkerError> {
        Self::build(base_url, auth_token, timeout, true)
    }

    fn build(
        base_url: &str,
        auth_token: Option<Arc<String>>,
        timeout: Duration,
        http2_prior_knowledge: bool,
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
        let rest = trimmed
            .strip_prefix("http://")
            .or_else(|| trimmed.strip_prefix("https://"))
            .ok_or_else(|| {
                WorkerError::InvalidRequest(format!(
                    "R2 gateway base_url {trimmed:?} must use http:// or https://"
                ))
            })?;
        let authority = match rest.find('/') {
            Some(idx) => &rest[..idx],
            None => rest,
        };
        if authority.is_empty() || authority.contains('@') {
            return Err(WorkerError::InvalidRequest(format!(
                "R2 gateway base_url {trimmed:?} has an invalid authority"
            )));
        }
        if let Some(token) = &auth_token
            && token.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
        {
            return Err(WorkerError::InvalidRequest(
                "invalid R2 gateway auth token".into(),
            ));
        }

        let mut builder = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .tcp_nodelay(true)
            .pool_max_idle_per_host(DEFAULT_HTTP_R2_POOL_MAX_IDLE_PER_HOST)
            .pool_idle_timeout(DEFAULT_HTTP_R2_POOL_IDLE_TIMEOUT)
            .http2_adaptive_window(true)
            .http2_keep_alive_interval(Some(Duration::from_secs(20)))
            .http2_keep_alive_while_idle(true)
            .connect_timeout(timeout);
        if http2_prior_knowledge {
            builder = builder.http2_prior_knowledge();
        }
        let client = builder
            .build()
            .map_err(|err| WorkerError::Uffd(format!("build pooled HTTP/2 R2 client: {err}")))?;

        Ok(Self {
            client,
            base_url: trimmed.to_owned(),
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

    fn url_for(&self, object_key: &str) -> Result<String, WorkerError> {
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
        Ok(format!("{}/{clean}", self.base_url))
    }

    fn auth_header_value(&self) -> Result<Option<HeaderValue>, HttpFetchError> {
        let Some(token) = &self.auth_token else {
            return Ok(None);
        };
        if token.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
            return Err(HttpFetchError::permanent(WorkerError::InvalidRequest(
                "invalid R2 gateway auth token".into(),
            )));
        }
        HeaderValue::from_str(&format!("Bearer {token}"))
            .map(Some)
            .map_err(|_| {
                HttpFetchError::permanent(WorkerError::InvalidRequest(
                    "invalid R2 gateway auth token header".into(),
                ))
            })
    }

    async fn get_inner(&self, url: &str) -> Result<Vec<u8>, HttpFetchError> {
        let mut req = self.client.get(url);
        if let Some(auth) = self.auth_header_value()? {
            req = req.header(AUTHORIZATION, auth);
        }
        let mut resp = req.send().await.map_err(|err| {
            HttpFetchError::retryable(WorkerError::Uffd(format!("R2 GET {url}: {err}")))
        })?;
        let status = resp.status().as_u16();
        match status {
            200..=299 => {
                if let Some(cl) = resp.content_length()
                    && cl > u64::try_from(MAX_SEALED_CHUNK_HTTP_BYTES).unwrap_or(u64::MAX)
                {
                    return Err(HttpFetchError::permanent(WorkerError::Uffd(format!(
                        "R2 GET {url} Content-Length {cl} exceeds maximum allowed {MAX_SEALED_CHUNK_HTTP_BYTES}"
                    ))));
                }
                let cap = resp
                    .content_length()
                    .and_then(|n| usize::try_from(n).ok())
                    .map(|n| n.min(MAX_SEALED_CHUNK_HTTP_BYTES))
                    .unwrap_or(0);
                let mut body = Vec::with_capacity(cap);
                while let Some(chunk) = resp.chunk().await.map_err(|err| {
                    HttpFetchError::retryable(WorkerError::Uffd(format!(
                        "read R2 GET body {url}: {err}"
                    )))
                })? {
                    if body.len().saturating_add(chunk.len()) > MAX_SEALED_CHUNK_HTTP_BYTES {
                        return Err(HttpFetchError::permanent(WorkerError::Uffd(format!(
                            "R2 GET {url} body exceeds maximum allowed {MAX_SEALED_CHUNK_HTTP_BYTES} bytes"
                        ))));
                    }
                    body.extend_from_slice(&chunk);
                }
                Ok(body)
            }
            401 => Err(HttpFetchError::permanent(WorkerError::Unauthorized)),
            403 => Err(HttpFetchError::permanent(
                WorkerError::EpochFencingViolation(format!("R2 gateway denied access to {url}")),
            )),
            404 => Err(HttpFetchError::permanent(WorkerError::NotFound(
                url.to_owned(),
            ))),
            408 | 429 | 500..=599 => Err(HttpFetchError::retryable(WorkerError::Uffd(format!(
                "R2 gateway returned transient HTTP {status} for {url}"
            )))),
            code => Err(HttpFetchError::permanent(WorkerError::Uffd(format!(
                "R2 gateway returned HTTP {code} for {url}"
            )))),
        }
    }

    async fn get_range_inner(
        &self,
        url: &str,
        start: u64,
        end_inclusive: u64,
    ) -> Result<Vec<u8>, HttpFetchError> {
        let max_len = end_inclusive
            .checked_sub(start)
            .and_then(|n| n.checked_add(1))
            .and_then(|n| usize::try_from(n).ok())
            .ok_or_else(|| {
                HttpFetchError::permanent(WorkerError::InvalidRequest(format!(
                    "invalid R2 byte range {start}..={end_inclusive}"
                )))
            })?;
        if max_len > MAX_SEALED_CHUNK_HTTP_BYTES {
            return Err(HttpFetchError::permanent(WorkerError::InvalidRequest(
                format!(
                    "R2 Range GET {url} length {max_len} exceeds maximum allowed {MAX_SEALED_CHUNK_HTTP_BYTES}"
                ),
            )));
        }
        let mut req = self
            .client
            .get(url)
            .header(RANGE, format!("bytes={start}-{end_inclusive}"));
        if let Some(auth) = self.auth_header_value()? {
            req = req.header(AUTHORIZATION, auth);
        }
        let mut resp = req.send().await.map_err(|err| {
            HttpFetchError::retryable(WorkerError::Uffd(format!("R2 Range GET {url}: {err}")))
        })?;
        let status = resp.status().as_u16();
        match status {
            206 => {
                if let Some(cl) = resp.content_length()
                    && cl > u64::try_from(max_len).unwrap_or(u64::MAX)
                {
                    return Err(HttpFetchError::permanent(
                        WorkerError::EpochFencingViolation(format!(
                            "R2 Range GET {url} returned Content-Length {cl} exceeding requested {max_len}"
                        )),
                    ));
                }
                let cap = resp
                    .content_length()
                    .and_then(|n| usize::try_from(n).ok())
                    .map(|n| n.min(max_len))
                    .unwrap_or(0);
                let mut body = Vec::with_capacity(cap);
                while let Some(chunk) = resp.chunk().await.map_err(|err| {
                    HttpFetchError::retryable(WorkerError::Uffd(format!(
                        "read R2 Range GET body {url}: {err}"
                    )))
                })? {
                    if body.len().saturating_add(chunk.len()) > max_len {
                        return Err(HttpFetchError::permanent(
                            WorkerError::EpochFencingViolation(format!(
                                "R2 Range GET {url} body exceeded requested {max_len} bytes"
                            )),
                        ));
                    }
                    body.extend_from_slice(&chunk);
                }
                Ok(body)
            }
            200 => {
                let mut body = Vec::new();
                while let Some(chunk) = resp.chunk().await.map_err(|err| {
                    HttpFetchError::retryable(WorkerError::Uffd(format!(
                        "read R2 full fallback body {url}: {err}"
                    )))
                })? {
                    if body.len().saturating_add(chunk.len()) > MAX_SEALED_CHUNK_HTTP_BYTES {
                        return Err(HttpFetchError::permanent(WorkerError::Uffd(format!(
                            "R2 GET {url} body exceeds maximum allowed {MAX_SEALED_CHUNK_HTTP_BYTES} bytes"
                        ))));
                    }
                    body.extend_from_slice(&chunk);
                }
                let start_usize = usize::try_from(start).map_err(|_| {
                    HttpFetchError::permanent(WorkerError::InvalidRequest(
                        "R2 range start exceeds usize".into(),
                    ))
                })?;
                if start_usize >= body.len() {
                    return Err(HttpFetchError::permanent(
                        WorkerError::EpochFencingViolation(format!(
                            "R2 Range GET {url} start {start} exceeds object length {}",
                            body.len()
                        )),
                    ));
                }
                let end_exclusive = start_usize.saturating_add(max_len).min(body.len());
                Ok(body[start_usize..end_exclusive].to_vec())
            }
            401 => Err(HttpFetchError::permanent(WorkerError::Unauthorized)),
            403 => Err(HttpFetchError::permanent(
                WorkerError::EpochFencingViolation(format!("R2 gateway denied access to {url}")),
            )),
            404 => Err(HttpFetchError::permanent(WorkerError::NotFound(
                url.to_owned(),
            ))),
            416 => Err(HttpFetchError::permanent(
                WorkerError::EpochFencingViolation(format!(
                    "R2 Range GET {url} bytes={start}-{end_inclusive} not satisfiable (HTTP 416)"
                )),
            )),
            408 | 429 | 500..=599 => Err(HttpFetchError::retryable(WorkerError::Uffd(format!(
                "R2 gateway returned transient Range GET HTTP {status} for {url}"
            )))),
            code => Err(HttpFetchError::permanent(WorkerError::Uffd(format!(
                "R2 gateway returned Range GET HTTP {code} for {url}"
            )))),
        }
    }

    async fn put_inner(&self, url: &str, data: &[u8]) -> Result<(), HttpFetchError> {
        let mut req = self
            .client
            .put(url)
            .header(CONTENT_TYPE, "application/octet-stream")
            .body(data.to_vec());
        if let Some(auth) = self.auth_header_value()? {
            req = req.header(AUTHORIZATION, auth);
        }
        let resp = req.send().await.map_err(|err| {
            HttpFetchError::retryable(WorkerError::Uffd(format!("R2 PUT {url}: {err}")))
        })?;
        let status = resp.status().as_u16();
        match status {
            200..=299 => Ok(()),
            401 => Err(HttpFetchError::permanent(WorkerError::Unauthorized)),
            403 => Err(HttpFetchError::permanent(
                WorkerError::EpochFencingViolation(format!(
                    "R2 gateway denied PUT access to {url}"
                )),
            )),
            408 | 429 | 500..=599 => Err(HttpFetchError::retryable(WorkerError::Uffd(format!(
                "R2 gateway returned transient PUT HTTP {status} for {url}"
            )))),
            code => Err(HttpFetchError::permanent(WorkerError::Uffd(format!(
                "R2 gateway returned PUT HTTP {code} for {url}"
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

#[async_trait]
impl R2ObjectStore for HttpR2ObjectStore {
    async fn get_object(&self, object_key: &str) -> Result<Vec<u8>, WorkerError> {
        let url = self.url_for(object_key)?;
        let attempts = self.max_attempts.max(1);
        let mut last_err = None;
        for attempt in 1..=attempts {
            let result = match tokio::time::timeout(self.timeout, self.get_inner(&url)).await {
                Ok(res) => res,
                Err(_) => Err(HttpFetchError::retryable(WorkerError::Uffd(format!(
                    "R2 object fetch {url} timed out after {}s",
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
                        url = %url,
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
            WorkerError::Uffd(format!("R2 object fetch {url} failed with no attempts"))
        }))
    }

    async fn put_object(&self, object_key: &str, data: Vec<u8>) -> Result<(), WorkerError> {
        let url = self.url_for(object_key)?;
        let attempts = self.max_attempts.max(1);
        let mut last_err = None;
        for attempt in 1..=attempts {
            let result = match tokio::time::timeout(self.timeout, self.put_inner(&url, &data)).await
            {
                Ok(res) => res,
                Err(_) => Err(HttpFetchError::retryable(WorkerError::Uffd(format!(
                    "R2 object PUT {url} timed out after {}s",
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
                        url = %url,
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
            WorkerError::Uffd(format!("R2 object PUT {url} failed with no attempts"))
        }))
    }

    async fn get_object_range(
        &self,
        object_key: &str,
        start: u64,
        end_inclusive: u64,
    ) -> Result<Vec<u8>, WorkerError> {
        if start > end_inclusive {
            return Err(WorkerError::InvalidRequest(format!(
                "invalid R2 byte range {start}..={end_inclusive}"
            )));
        }
        let url = self.url_for(object_key)?;
        let attempts = self.max_attempts.max(1);
        let mut last_err = None;
        for attempt in 1..=attempts {
            let result = match tokio::time::timeout(
                self.timeout,
                self.get_range_inner(&url, start, end_inclusive),
            )
            .await
            {
                Ok(res) => res,
                Err(_) => Err(HttpFetchError::retryable(WorkerError::Uffd(format!(
                    "R2 range fetch {url} timed out after {}s",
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
                        url = %url,
                        start,
                        end_inclusive,
                        attempt,
                        max_attempts = attempts,
                        backoff_ms = backoff.as_millis(),
                        error = %fetch_err.err,
                        "retrying transient R2 range fetch"
                    );
                    last_err = Some(fetch_err.err);
                    if !backoff.is_zero() {
                        tokio::time::sleep(backoff).await;
                    }
                }
            }
        }
        Err(last_err.unwrap_or_else(|| {
            WorkerError::Uffd(format!("R2 range fetch {url} failed with no attempts"))
        }))
    }
}

#[derive(Clone)]
enum MiniIndexCacheEntry {
    V3(Arc<Cwufd03MiniIndex>),
    Legacy,
}

/// Chunked AEAD-encrypted R2 [`ChunkSource`] for cold UFFD wakes.
///
/// Fetches only requested chunks on demand (or during background prefetch),
/// authenticating each chunk's AES-256-GCM tag against the pinned tenant/org
/// AAD and verifying its plaintext SHA-256 digest before returning bytes.
/// For `CWUFD03\0` objects, demand faults fetch only the faulting 64–256 KiB
/// sub-frame via bounded HTTP `Range:` GET while background prefetch fetches
/// whole objects.
pub struct R2AeadChunkSource {
    store: Arc<dyn R2ObjectStore>,
    manifest: ChunkManifest,
    descriptors: HashMap<u32, ChunkDescriptor>,
    dek: Zeroizing<[u8; R2_AES_256_KEY_BYTES]>,
    key_prefix: String,
    mini_indexes: Mutex<HashMap<u32, MiniIndexCacheEntry>>,
    decrypted_chunks: AtomicU64,
    decrypted_bytes: AtomicU64,
    subframe_range_fetches: AtomicU64,
    subframe_bytes_fetched: AtomicU64,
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
            mini_indexes: Mutex::new(HashMap::new()),
            decrypted_chunks: AtomicU64::new(0),
            decrypted_bytes: AtomicU64::new(0),
            subframe_range_fetches: AtomicU64::new(0),
            subframe_bytes_fetched: AtomicU64::new(0),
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

    pub fn subframe_range_fetches(&self) -> u64 {
        self.subframe_range_fetches.load(Ordering::Acquire)
    }

    pub fn subframe_bytes_fetched(&self) -> u64 {
        self.subframe_bytes_fetched.load(Ordering::Acquire)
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
        let decrypted = if sealed.len() > 64 * 1024 {
            let dek = self.dek.clone();
            let org_id = organization_id.to_owned();
            let snap_id = snapshot_id.to_owned();
            let chunk_size_bytes = self.manifest.chunk_size_bytes;
            let desc = desc.clone();
            tokio::task::spawn_blocking(move || {
                if sealed.starts_with(&R2_CHUNK_MAGIC_V3) {
                    decrypt_r2_chunk_v3(&dek, &org_id, &snap_id, chunk_size_bytes, &desc, &sealed)
                } else if sealed.starts_with(&R2_CHUNK_MAGIC_V2) {
                    decrypt_r2_chunk_v2(&dek, &org_id, &snap_id, chunk_size_bytes, &desc, &sealed)
                } else {
                    decrypt_r2_chunk(&dek, &org_id, &snap_id, &desc, &sealed)
                }
            })
            .await
            .map_err(|err| WorkerError::Uffd(format!("R2 chunk decrypt task join failed: {err}")))?
        } else if sealed.starts_with(&R2_CHUNK_MAGIC_V3) {
            decrypt_r2_chunk_v3(
                &self.dek,
                organization_id,
                snapshot_id,
                self.manifest.chunk_size_bytes,
                desc,
                &sealed,
            )
        } else if sealed.starts_with(&R2_CHUNK_MAGIC_V2) {
            decrypt_r2_chunk_v2(
                &self.dek,
                organization_id,
                snapshot_id,
                self.manifest.chunk_size_bytes,
                desc,
                &sealed,
            )
        } else {
            decrypt_r2_chunk(&self.dek, organization_id, snapshot_id, desc, &sealed)
        };
        match decrypted {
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

    async fn fetch_subframe(
        &self,
        organization_id: &str,
        snapshot_id: &str,
        chunk_index: u32,
        offset_in_chunk: usize,
    ) -> Result<Option<SubframeSlice>, WorkerError> {
        if organization_id != self.manifest.organization_id
            || snapshot_id != self.manifest.snapshot_id
        {
            self.aead_failures.fetch_add(1, Ordering::AcqRel);
            return Err(WorkerError::EpochFencingViolation(format!(
                "cross-tenant R2 sub-frame fetch denied for org={organization_id} snapshot={snapshot_id}"
            )));
        }
        let desc = self
            .descriptors
            .get(&chunk_index)
            .ok_or_else(|| WorkerError::NotFound(format!("{snapshot_id}:chunk:{chunk_index}")))?;
        let key = r2_chunk_object_key(&self.key_prefix, organization_id, snapshot_id, chunk_index)?;

        let cached_entry = self
            .mini_indexes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&chunk_index)
            .cloned();

        let (mini_index, prefetched_prefix) = match cached_entry {
            Some(MiniIndexCacheEntry::Legacy) => return Ok(None),
            Some(MiniIndexCacheEntry::V3(idx)) => (idx, None),
            None => {
                let prefix = self
                    .store
                    .get_object_range(&key, 0, CWUFD03_INDEX_PREFIX_FETCH_BYTES - 1)
                    .await?;
                if !prefix.starts_with(&R2_CHUNK_MAGIC_V3) {
                    self.mini_indexes
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .insert(chunk_index, MiniIndexCacheEntry::Legacy);
                    return Ok(None);
                }
                let parsed = match decrypt_mini_index_v3(
                    &self.dek,
                    organization_id,
                    snapshot_id,
                    desc,
                    &prefix,
                ) {
                    Ok(idx) => Arc::new(idx),
                    Err(err) => {
                        self.aead_failures.fetch_add(1, Ordering::AcqRel);
                        return Err(err);
                    }
                };
                self.mini_indexes
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(chunk_index, MiniIndexCacheEntry::V3(Arc::clone(&parsed)));
                (parsed, Some(prefix))
            }
        };

        let sf_idx = mini_index.subframe_index_for_offset(offset_in_chunk)?;
        let (sf_off, sf_len) = mini_index.subframe_logical_range(sf_idx)?;
        let entry = mini_index.entry(sf_idx).ok_or_else(|| {
            WorkerError::Uffd(format!("CWUFD03 missing mini-index entry {sf_idx}"))
        })?;
        if entry.is_zero() {
            return Ok(Some(SubframeSlice::Zero {
                offset_in_chunk: sf_off,
                subframe_size_bytes: mini_index.header.subframe_size_bytes,
                subframe_index: sf_idx,
                byte_len: sf_len,
            }));
        }

        let (range_start, range_end) = entry.http_byte_range().ok_or_else(|| {
            WorkerError::EpochFencingViolation("CWUFD03 non-zero sub-frame missing range".into())
        })?;
        let sealed_subframe = if let Some(prefix) = &prefetched_prefix
            && usize::try_from(range_end)
                .ok()
                .and_then(|e| e.checked_add(1))
                .is_some_and(|end_excl| end_excl <= prefix.len())
        {
            let start_usize = usize::try_from(range_start).unwrap_or(0);
            let end_excl = usize::try_from(range_end).unwrap_or(0) + 1;
            prefix[start_usize..end_excl].to_vec()
        } else {
            self.store
                .get_object_range(&key, range_start, range_end)
                .await?
        };
        let fetched_wire_bytes = sealed_subframe.len() as u64;

        let decrypted = decrypt_subframe_v3(
            &self.dek,
            organization_id,
            snapshot_id,
            self.manifest.chunk_size_bytes,
            desc,
            &mini_index,
            sf_idx,
            &sealed_subframe,
        );
        match decrypted {
            Ok(data) => {
                self.subframe_range_fetches.fetch_add(1, Ordering::AcqRel);
                self.subframe_bytes_fetched
                    .fetch_add(fetched_wire_bytes, Ordering::AcqRel);
                self.decrypted_bytes
                    .fetch_add(data.len() as u64, Ordering::AcqRel);
                Ok(Some(SubframeSlice::Data {
                    offset_in_chunk: sf_off,
                    subframe_size_bytes: mini_index.header.subframe_size_bytes,
                    subframe_index: sf_idx,
                    data,
                }))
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
            hot_chunks: Vec::new(),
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
