//! Client-side streaming chunked AEAD encryption and single-object presigned
//! R2/S3 transfer for off-disk `standard` VM hibernate/checkpoint RAM blobs
//! (#8023, Guardrail #4).
//!
//! Security invariants:
//! - `pod-runtime` never holds broad R2/S3 or OpenBao credentials. It receives
//!   only a single-object, time-bounded presigned `PUT`/`GET` URL plus the
//!   ephemeral per-blob 256-bit DEK and its OpenBao Transit-wrapped ciphertext.
//! - Every blob uses a fresh random 64-bit `base_nonce`; each chunk `i` uses
//!   96-bit AES-256-GCM nonce `base_nonce || i.to_be_bytes()`.
//! - Every chunk's AAD binds `(org_id, env_id, checkpoint_id,
//!   operation_generation, chunk_index, is_final)` with length-prefixed fields,
//!   preventing cross-tenant/cross-checkpoint substitution, chunk reordering,
//!   duplication, and silent truncation.

use std::io::{self, Read, Write};
use std::path::Path;
use std::time::Duration;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use rand::RngCore as _;
use serde::Deserialize;
use uuid::Uuid;
use zeroize::Zeroizing;

/// Fixed 8-byte binary header magic for legacy uncompressed encrypted Codewire RAM blobs.
pub const RAM_BLOB_MAGIC: [u8; 8] = *b"CWRAM01\0";
/// Fixed 8-byte binary header magic for zstd-1 compressed encrypted Codewire RAM blobs.
pub const RAM_BLOB_MAGIC_V2: [u8; 8] = *b"CWRAM02\0";
/// Inner archive magic packing `record.json` + VMM checkpoint files (`CWBNDL1\0`).
pub const HIBERNATE_BUNDLE_MAGIC: [u8; 8] = *b"CWBNDL1\0";
/// Inner archive magic packing sparse-extent `record.json` + VMM checkpoint files (`CWBNDL2\0`).
pub const HIBERNATE_BUNDLE_MAGIC_V2: [u8; 8] = *b"CWBNDL2\0";
/// Host-only one-shot upload grant filename placed under `run_directory` before
/// SIGTERM hibernating a raw Block PVC Pod (#8023, Guardrail #4).
pub const RAM_BLOB_UPLOAD_GRANT_FILE_NAME: &str = "ram-blob-upload.json";
pub const RAM_BLOB_UPLOAD_GRANT_FILE_ENV: &str = "CODEWIRE_RAM_BLOB_UPLOAD_GRANT_FILE";
/// Host-only one-shot upload grant filename placed under `run_directory` before
/// capturing a live `vm.snapshot` checkpoint on a raw Block PVC Pod (#8177).
pub const RAM_BLOB_SNAPSHOT_UPLOAD_GRANT_FILE_NAME: &str = "ram-blob-snapshot-upload.json";
pub const RAM_BLOB_SNAPSHOT_UPLOAD_GRANT_FILE_ENV: &str =
    "CODEWIRE_RAM_BLOB_SNAPSHOT_UPLOAD_GRANT_FILE";
pub const RAM_BLOB_DOWNLOAD_URL_ENV: &str = "CODEWIRE_RAM_BLOB_DOWNLOAD_URL";
pub const RAM_BLOB_DEK_B64_ENV: &str = "CODEWIRE_RAM_BLOB_DEK_B64";
pub const RAM_BLOB_ORG_ID_ENV: &str = "CODEWIRE_RAM_BLOB_ORG_ID";
pub const RAM_BLOB_ENV_ID_ENV: &str = "CODEWIRE_RAM_BLOB_ENV_ID";
pub const RAM_BLOB_CHECKPOINT_ID_ENV: &str = "CODEWIRE_RAM_BLOB_CHECKPOINT_ID";
pub const RAM_BLOB_OPERATION_GENERATION_ENV: &str = "CODEWIRE_RAM_BLOB_OPERATION_GENERATION";
/// Default plaintext chunk size (1 MiB) for streaming encryption.
pub const DEFAULT_CHUNK_BYTES: u32 = 1024 * 1024;
/// Minimum admitted chunk size (4 KiB).
pub const MIN_CHUNK_BYTES: u32 = 4 * 1024;
/// Maximum admitted chunk size (16 MiB) to bound per-chunk memory overhead.
pub const MAX_CHUNK_BYTES: u32 = 16 * 1024 * 1024;
/// AES-256 DEK length in bytes.
pub const AES_256_KEY_BYTES: usize = 32;
/// AES-GCM authentication tag length in bytes.
pub const AEAD_TAG_BYTES: usize = 16;
/// Per-blob random nonce prefix length in bytes.
pub const BASE_NONCE_BYTES: usize = 8;
/// Maximum byte length of an OpenBao Transit-wrapped DEK stored in the header.
pub const MAX_WRAPPED_DEK_BYTES: usize = 4_096;
/// Bounded HTTP timeout for single-object presigned R2 transfers.
const PRESIGNED_TRANSFER_TIMEOUT: Duration = Duration::from_secs(300);
/// Cloudflare R2 / S3 maximum single-part `PutObject` payload size (5 GiB).
pub const MAX_SINGLE_PART_PUT_BYTES: u64 = 5 * 1024 * 1024 * 1024;
/// Default S3 Multipart Upload part size (64 MiB), well above S3's 5 MiB
/// minimum and small enough to keep per-part memory bounded.
pub const DEFAULT_MULTIPART_PART_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum number of parts permitted by S3 / Cloudflare R2 Multipart Upload.
pub const MAX_MULTIPART_PARTS: usize = 10_000;

const CHUNK_FLAG_NON_FINAL: u8 = 0x00;
const CHUNK_FLAG_FINAL: u8 = 0x01;
const CHUNK_CODEC_RAW: u8 = 0x00;
const CHUNK_CODEC_ZSTD: u8 = 0x01;
const AAD_DOMAIN_PREFIX: &[u8] = b"cwram-v1\0";
const AAD_DOMAIN_PREFIX_V2: &[u8] = b"cwram-v2\0";

/// Binary framing version for encrypted Codewire RAM blobs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RamBlobFormatVersion {
    /// Legacy uncompressed chunked AES-256-GCM (`CWRAM01\0`).
    V1,
    /// Per-chunk zstd-1 compressed + chunked AES-256-GCM (`CWRAM02\0`).
    V2,
}

#[derive(Debug, thiserror::Error)]
pub enum RamBlobError {
    #[error("invalid RAM blob AAD binding: {0}")]
    InvalidAad(&'static str),
    #[error(
        "invalid RAM blob chunk size {0} (must be between {MIN_CHUNK_BYTES} and {MAX_CHUNK_BYTES})"
    )]
    InvalidChunkSize(u32),
    #[error("invalid wrapped DEK metadata: {0}")]
    InvalidWrappedDek(&'static str),
    #[error("invalid RAM blob header: {0}")]
    InvalidHeader(&'static str),
    #[error("RAM blob chunk count exceeded u32::MAX")]
    TooManyChunks,
    #[error("RAM blob AEAD encryption failed")]
    EncryptFailed,
    #[error("RAM blob AEAD authentication failed at chunk {chunk_index}")]
    AuthenticationFailed { chunk_index: u32 },
    #[error("RAM blob decompression failed at chunk {chunk_index}")]
    DecompressionFailed { chunk_index: u32 },
    #[error("RAM blob decompressed chunk {chunk_index} exceeded chunk_size limit")]
    DecompressionLimitExceeded { chunk_index: u32 },
    #[error("RAM blob stream was truncated before final chunk")]
    TruncatedStream,
    #[error("RAM blob stream contains unexpected trailing bytes after final chunk")]
    TrailingBytes,
    #[error("RAM blob presigned URL is not permitted: {0}")]
    InvalidPresignedUrl(&'static str),
    #[error("RAM blob HTTP transfer failed: {0}")]
    HttpTransfer(String),
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// Canonical AAD context binding every encrypted RAM blob chunk to its exact
/// tenant, Sandbox, checkpoint, and operation generation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RamBlobAadBinding {
    pub org_id: String,
    pub env_id: String,
    pub checkpoint_id: Uuid,
    pub operation_generation: u64,
}

impl RamBlobAadBinding {
    pub fn new(
        org_id: impl Into<String>,
        env_id: impl Into<String>,
        checkpoint_id: Uuid,
        operation_generation: u64,
    ) -> Result<Self, RamBlobError> {
        let org_id = org_id.into();
        let env_id = env_id.into();
        validate_binding_id(
            &org_id,
            "org_id must be non-empty without whitespace or NUL",
        )?;
        validate_binding_id(
            &env_id,
            "env_id must be non-empty without whitespace or NUL",
        )?;
        if operation_generation == 0 {
            return Err(RamBlobError::InvalidAad(
                "operation_generation must be >= 1",
            ));
        }
        Ok(Self {
            org_id,
            env_id,
            checkpoint_id,
            operation_generation,
        })
    }

    /// Canonical length-prefixed binary AAD for one `CWRAM01\0` chunk.
    pub fn encode_chunk_aad(&self, chunk_index: u32, is_final: bool) -> Vec<u8> {
        self.encode_chunk_aad_for_version(RamBlobFormatVersion::V1, chunk_index, is_final)
    }

    /// Canonical length-prefixed binary AAD for one chunk bound to `version`,
    /// preventing unencrypted header magic downgrade between `CWRAM01\0` and `CWRAM02\0`.
    pub fn encode_chunk_aad_for_version(
        &self,
        version: RamBlobFormatVersion,
        chunk_index: u32,
        is_final: bool,
    ) -> Vec<u8> {
        let domain_prefix = match version {
            RamBlobFormatVersion::V1 => AAD_DOMAIN_PREFIX,
            RamBlobFormatVersion::V2 => AAD_DOMAIN_PREFIX_V2,
        };
        let org_bytes = self.org_id.as_bytes();
        let env_bytes = self.env_id.as_bytes();
        let mut out = Vec::with_capacity(
            domain_prefix.len() + 4 + org_bytes.len() + 4 + env_bytes.len() + 16 + 8 + 4 + 1,
        );
        out.extend_from_slice(domain_prefix);
        let org_len = u32::try_from(org_bytes.len()).unwrap_or(u32::MAX);
        let env_len = u32::try_from(env_bytes.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&org_len.to_le_bytes());
        out.extend_from_slice(org_bytes);
        out.extend_from_slice(&env_len.to_le_bytes());
        out.extend_from_slice(env_bytes);
        out.extend_from_slice(self.checkpoint_id.as_bytes());
        out.extend_from_slice(&self.operation_generation.to_le_bytes());
        out.extend_from_slice(&chunk_index.to_le_bytes());
        out.push(u8::from(is_final));
        out
    }

    /// Canonical binary context passed to OpenBao Transit when wrapping or
    /// unwrapping the blob's DEK.
    pub fn encode_transit_context(&self) -> Vec<u8> {
        let org_bytes = self.org_id.as_bytes();
        let env_bytes = self.env_id.as_bytes();
        let mut out = Vec::with_capacity(
            AAD_DOMAIN_PREFIX.len() + 4 + org_bytes.len() + 4 + env_bytes.len() + 16 + 8,
        );
        out.extend_from_slice(AAD_DOMAIN_PREFIX);
        let org_len = u32::try_from(org_bytes.len()).unwrap_or(u32::MAX);
        let env_len = u32::try_from(env_bytes.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&org_len.to_le_bytes());
        out.extend_from_slice(org_bytes);
        out.extend_from_slice(&env_len.to_le_bytes());
        out.extend_from_slice(env_bytes);
        out.extend_from_slice(self.checkpoint_id.as_bytes());
        out.extend_from_slice(&self.operation_generation.to_le_bytes());
        out
    }
}

fn validate_binding_id(value: &str, err: &'static str) -> Result<(), RamBlobError> {
    if value.is_empty()
        || value.len() > 256
        || value
            .bytes()
            .any(|b| b == 0 || b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(RamBlobError::InvalidAad(err));
    }
    Ok(())
}

/// Unencrypted binary framing header stored at the start of an encrypted RAM
/// blob object in R2. Contains only public framing parameters and the OpenBao
/// Transit-wrapped DEK ciphertext.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RamBlobHeader {
    pub format_version: RamBlobFormatVersion,
    pub chunk_size: u32,
    pub base_nonce: [u8; BASE_NONCE_BYTES],
    pub wrapped_dek: String,
}

impl RamBlobHeader {
    pub fn write_to<W: Write>(&self, writer: &mut W) -> Result<u64, RamBlobError> {
        validate_chunk_size(self.chunk_size)?;
        validate_wrapped_dek(&self.wrapped_dek)?;
        let dek_bytes = self.wrapped_dek.as_bytes();
        let dek_len = u16::try_from(dek_bytes.len())
            .map_err(|_| RamBlobError::InvalidWrappedDek("wrapped DEK exceeds u16 length"))?;
        let magic = match self.format_version {
            RamBlobFormatVersion::V1 => &RAM_BLOB_MAGIC,
            RamBlobFormatVersion::V2 => &RAM_BLOB_MAGIC_V2,
        };
        writer.write_all(magic)?;
        writer.write_all(&self.chunk_size.to_le_bytes())?;
        writer.write_all(&self.base_nonce)?;
        writer.write_all(&dek_len.to_le_bytes())?;
        writer.write_all(dek_bytes)?;
        Ok(u64::try_from(magic.len() + 4 + BASE_NONCE_BYTES + 2 + dek_bytes.len()).unwrap_or(0))
    }

    pub fn read_from<R: Read>(reader: &mut R) -> Result<Self, RamBlobError> {
        let mut fixed = [0_u8; 8 + 4 + BASE_NONCE_BYTES + 2];
        reader
            .read_exact(&mut fixed)
            .map_err(|_| RamBlobError::InvalidHeader("truncated header"))?;
        let format_version = if fixed[..8] == RAM_BLOB_MAGIC {
            RamBlobFormatVersion::V1
        } else if fixed[..8] == RAM_BLOB_MAGIC_V2 {
            RamBlobFormatVersion::V2
        } else {
            return Err(RamBlobError::InvalidHeader("magic mismatch"));
        };
        let chunk_size = u32::from_le_bytes([fixed[8], fixed[9], fixed[10], fixed[11]]);
        validate_chunk_size(chunk_size)?;
        let mut base_nonce = [0_u8; BASE_NONCE_BYTES];
        base_nonce.copy_from_slice(&fixed[12..20]);
        let dek_len = usize::from(u16::from_le_bytes([fixed[20], fixed[21]]));
        if dek_len == 0 || dek_len > MAX_WRAPPED_DEK_BYTES {
            return Err(RamBlobError::InvalidHeader(
                "wrapped DEK length out of range",
            ));
        }
        let mut dek_buf = vec![0_u8; dek_len];
        reader
            .read_exact(&mut dek_buf)
            .map_err(|_| RamBlobError::InvalidHeader("truncated wrapped DEK"))?;
        let wrapped_dek = String::from_utf8(dek_buf)
            .map_err(|_| RamBlobError::InvalidHeader("wrapped DEK is not UTF-8"))?;
        validate_wrapped_dek(&wrapped_dek)?;
        Ok(Self {
            format_version,
            chunk_size,
            base_nonce,
            wrapped_dek,
        })
    }
}

/// Summary metrics for one encrypted RAM blob upload or download.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RamBlobTransferStats {
    pub plaintext_bytes: u64,
    pub ciphertext_bytes: u64,
    pub chunk_count: u32,
}

/// Computes the exact ciphertext byte length that [`encrypt_ram_stream`] will
/// produce for `plaintext_bytes`, `wrapped_dek_len`, and `chunk_size`.
pub fn encrypted_stream_len(
    plaintext_bytes: u64,
    wrapped_dek_len: usize,
    chunk_size: u32,
) -> Result<u64, RamBlobError> {
    validate_chunk_size(chunk_size)?;
    if wrapped_dek_len == 0 || wrapped_dek_len > MAX_WRAPPED_DEK_BYTES {
        return Err(RamBlobError::InvalidHeader(
            "wrapped DEK missing or exceeds maximum length",
        ));
    }
    let header_len = (RAM_BLOB_MAGIC.len() + 4 + BASE_NONCE_BYTES + 2 + wrapped_dek_len) as u64;
    let chunk_count = if plaintext_bytes == 0 {
        1
    } else {
        plaintext_bytes.div_ceil(u64::from(chunk_size))
    };
    if chunk_count > u64::from(u32::MAX) {
        return Err(RamBlobError::TooManyChunks);
    }
    let framing_per_chunk = 5_u64 + AEAD_TAG_BYTES as u64;
    let overhead = chunk_count
        .checked_mul(framing_per_chunk)
        .ok_or(RamBlobError::TooManyChunks)?;
    header_len
        .checked_add(plaintext_bytes)
        .and_then(|n| n.checked_add(overhead))
        .ok_or(RamBlobError::TooManyChunks)
}

/// Generates a fresh 256-bit DEK from the OS CSPRNG, zeroized on drop.
pub fn generate_ephemeral_dek() -> Zeroizing<[u8; AES_256_KEY_BYTES]> {
    let mut dek = Zeroizing::new([0_u8; AES_256_KEY_BYTES]);
    rand::rngs::OsRng.fill_bytes(dek.as_mut());
    dek
}

/// Encrypts `reader` into `writer` using legacy uncompressed `CWRAM01\0`
/// streaming chunked AES-256-GCM bound to `aad`.
pub fn encrypt_ram_stream<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    dek: &[u8; AES_256_KEY_BYTES],
    wrapped_dek: &str,
    aad: &RamBlobAadBinding,
    chunk_size: u32,
) -> Result<RamBlobTransferStats, RamBlobError> {
    encrypt_ram_stream_versioned(
        reader,
        writer,
        dek,
        wrapped_dek,
        aad,
        chunk_size,
        RamBlobFormatVersion::V1,
    )
}

/// Encrypts `reader` into `writer` using `CWRAM02\0` per-chunk zstd-1
/// compression + streaming chunked AES-256-GCM bound to `aad`, never holding
/// more than a fixed number of chunks in memory.
pub fn encrypt_ram_stream_v2<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    dek: &[u8; AES_256_KEY_BYTES],
    wrapped_dek: &str,
    aad: &RamBlobAadBinding,
    chunk_size: u32,
) -> Result<RamBlobTransferStats, RamBlobError> {
    encrypt_ram_stream_versioned(
        reader,
        writer,
        dek,
        wrapped_dek,
        aad,
        chunk_size,
        RamBlobFormatVersion::V2,
    )
}

fn encrypt_ram_stream_versioned<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    dek: &[u8; AES_256_KEY_BYTES],
    wrapped_dek: &str,
    aad: &RamBlobAadBinding,
    chunk_size: u32,
    version: RamBlobFormatVersion,
) -> Result<RamBlobTransferStats, RamBlobError> {
    validate_chunk_size(chunk_size)?;
    validate_wrapped_dek(wrapped_dek)?;
    let mut base_nonce = [0_u8; BASE_NONCE_BYTES];
    rand::rngs::OsRng.fill_bytes(&mut base_nonce);
    let header = RamBlobHeader {
        format_version: version,
        chunk_size,
        base_nonce,
        wrapped_dek: wrapped_dek.to_owned(),
    };
    let mut ciphertext_bytes = header.write_to(writer)?;
    let cipher = Aes256Gcm::new_from_slice(dek).map_err(|_| RamBlobError::EncryptFailed)?;
    let chunk_cap =
        usize::try_from(chunk_size).map_err(|_| RamBlobError::InvalidChunkSize(chunk_size))?;
    let mut current = vec![0_u8; chunk_cap];
    let mut next = vec![0_u8; chunk_cap];
    let mut zstd_buf = Vec::new();
    let mut framed_payload = Vec::new();

    let mut current_len = read_chunk(reader, &mut current)?;
    let mut plaintext_bytes: u64 = 0;
    let mut chunk_index: u32 = 0;

    loop {
        let next_len = if current_len == 0 {
            0
        } else {
            read_chunk(reader, &mut next)?
        };
        let is_final = next_len == 0;
        let nonce_bytes = chunk_nonce(&base_nonce, chunk_index);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let chunk_aad = aad.encode_chunk_aad_for_version(version, chunk_index, is_final);
        let raw_chunk = &current[..current_len];
        let payload_bytes: &[u8] = match version {
            RamBlobFormatVersion::V1 => raw_chunk,
            RamBlobFormatVersion::V2 => {
                framed_payload.clear();
                if !raw_chunk.is_empty() {
                    zstd_buf.clear();
                    ruzstd::encoding::compress(
                        raw_chunk,
                        &mut zstd_buf,
                        ruzstd::encoding::CompressionLevel::Fastest,
                    );
                    if zstd_buf.len() < raw_chunk.len() {
                        framed_payload.push(CHUNK_CODEC_ZSTD);
                        framed_payload.extend_from_slice(&zstd_buf);
                    } else {
                        framed_payload.push(CHUNK_CODEC_RAW);
                        framed_payload.extend_from_slice(raw_chunk);
                    }
                } else {
                    framed_payload.push(CHUNK_CODEC_RAW);
                }
                &framed_payload
            }
        };
        let ciphertext = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: payload_bytes,
                    aad: &chunk_aad,
                },
            )
            .map_err(|_| RamBlobError::EncryptFailed)?;
        let ct_len = u32::try_from(ciphertext.len()).map_err(|_| RamBlobError::EncryptFailed)?;
        let flag = if is_final {
            CHUNK_FLAG_FINAL
        } else {
            CHUNK_FLAG_NON_FINAL
        };
        writer.write_all(&[flag])?;
        writer.write_all(&ct_len.to_le_bytes())?;
        writer.write_all(&ciphertext)?;
        plaintext_bytes = plaintext_bytes.saturating_add(current_len as u64);
        ciphertext_bytes = ciphertext_bytes
            .saturating_add(5)
            .saturating_add(ciphertext.len() as u64);
        chunk_index = chunk_index
            .checked_add(1)
            .ok_or(RamBlobError::TooManyChunks)?;
        if is_final {
            break;
        }
        std::mem::swap(&mut current, &mut next);
        current_len = next_len;
    }

    writer.flush()?;
    Ok(RamBlobTransferStats {
        plaintext_bytes,
        ciphertext_bytes,
        chunk_count: chunk_index,
    })
}

/// Decrypts and authenticates a streaming chunked AES-256-GCM RAM blob
/// (`CWRAM01\0` or `CWRAM02\0`) from `reader` into `writer`, failing closed on
/// any tamper, AAD mismatch, decompression overflow, truncation, or trailing
/// bytes.
pub fn decrypt_ram_stream<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    dek: &[u8; AES_256_KEY_BYTES],
    aad: &RamBlobAadBinding,
) -> Result<(RamBlobHeader, RamBlobTransferStats), RamBlobError> {
    let header = RamBlobHeader::read_from(reader)?;
    let cipher = Aes256Gcm::new_from_slice(dek)
        .map_err(|_| RamBlobError::AuthenticationFailed { chunk_index: 0 })?;
    let (min_ct_len, max_ct_len) = match header.format_version {
        RamBlobFormatVersion::V1 => (
            AEAD_TAG_BYTES as u32,
            header
                .chunk_size
                .checked_add(AEAD_TAG_BYTES as u32)
                .ok_or(RamBlobError::InvalidChunkSize(header.chunk_size))?,
        ),
        RamBlobFormatVersion::V2 => (
            1_u32 + AEAD_TAG_BYTES as u32,
            header
                .chunk_size
                .checked_add(1 + AEAD_TAG_BYTES as u32)
                .ok_or(RamBlobError::InvalidChunkSize(header.chunk_size))?,
        ),
    };
    let mut header_bytes =
        (RAM_BLOB_MAGIC.len() + 4 + BASE_NONCE_BYTES + 2 + header.wrapped_dek.len()) as u64;
    let mut plaintext_bytes: u64 = 0;
    let mut chunk_index: u32 = 0;
    let mut decompressed = Vec::new();

    loop {
        let mut frame = [0_u8; 5];
        match read_exact_or_eof(reader, &mut frame)? {
            ReadFrameStatus::Eof => return Err(RamBlobError::TruncatedStream),
            ReadFrameStatus::Partial => return Err(RamBlobError::TruncatedStream),
            ReadFrameStatus::Complete => {}
        }
        let is_final = match frame[0] {
            CHUNK_FLAG_NON_FINAL => false,
            CHUNK_FLAG_FINAL => true,
            _ => return Err(RamBlobError::InvalidHeader("unknown chunk flag")),
        };
        let ct_len = u32::from_le_bytes([frame[1], frame[2], frame[3], frame[4]]);
        if ct_len < min_ct_len || ct_len > max_ct_len {
            return Err(RamBlobError::InvalidHeader(
                "chunk ciphertext length out of range",
            ));
        }
        let mut ciphertext = vec![0_u8; ct_len as usize];
        reader
            .read_exact(&mut ciphertext)
            .map_err(|_| RamBlobError::TruncatedStream)?;
        let nonce_bytes = chunk_nonce(&header.base_nonce, chunk_index);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let chunk_aad =
            aad.encode_chunk_aad_for_version(header.format_version, chunk_index, is_final);
        let decrypted = cipher
            .decrypt(
                nonce,
                Payload {
                    msg: &ciphertext,
                    aad: &chunk_aad,
                },
            )
            .map_err(|_| RamBlobError::AuthenticationFailed { chunk_index })?;
        let chunk_plain: &[u8] = match header.format_version {
            RamBlobFormatVersion::V1 => &decrypted,
            RamBlobFormatVersion::V2 => {
                let (&codec, body) = decrypted
                    .split_first()
                    .ok_or(RamBlobError::InvalidHeader("empty v2 chunk payload"))?;
                match codec {
                    CHUNK_CODEC_RAW => body,
                    CHUNK_CODEC_ZSTD => {
                        decompressed.clear();
                        let decoder = ruzstd::decoding::StreamingDecoder::new(body)
                            .map_err(|_| RamBlobError::DecompressionFailed { chunk_index })?;
                        let limit = u64::from(header.chunk_size).saturating_add(1);
                        decoder
                            .take(limit)
                            .read_to_end(&mut decompressed)
                            .map_err(|_| RamBlobError::DecompressionFailed { chunk_index })?;
                        if decompressed.len() > header.chunk_size as usize {
                            return Err(RamBlobError::DecompressionLimitExceeded { chunk_index });
                        }
                        &decompressed
                    }
                    _ => {
                        return Err(RamBlobError::InvalidHeader(
                            "unknown chunk compression codec",
                        ));
                    }
                }
            }
        };
        writer.write_all(chunk_plain)?;
        plaintext_bytes = plaintext_bytes.saturating_add(chunk_plain.len() as u64);
        header_bytes = header_bytes
            .saturating_add(5)
            .saturating_add(ciphertext.len() as u64);
        chunk_index = chunk_index
            .checked_add(1)
            .ok_or(RamBlobError::TooManyChunks)?;
        if is_final {
            let mut extra = [0_u8; 1];
            if reader.read(&mut extra)? != 0 {
                return Err(RamBlobError::TrailingBytes);
            }
            break;
        }
    }

    writer.flush()?;
    Ok((
        header,
        RamBlobTransferStats {
            plaintext_bytes,
            ciphertext_bytes: header_bytes,
            chunk_count: chunk_index,
        },
    ))
}

/// Validates that a presigned URL is HTTPS (or loopback HTTP for tests) and
/// carries no embedded credentials.
pub fn validate_presigned_url(url: &url::Url) -> Result<(), RamBlobError> {
    if !url.username().is_empty() || url.password().is_some() {
        return Err(RamBlobError::InvalidPresignedUrl(
            "presigned URL must not embed userinfo",
        ));
    }
    let Some(host) = url.host_str() else {
        return Err(RamBlobError::InvalidPresignedUrl("missing host"));
    };
    let is_loopback = host == "127.0.0.1" || host == "localhost" || host == "[::1]";
    match url.scheme() {
        "https" => Ok(()),
        "http" if is_loopback => Ok(()),
        _ => Err(RamBlobError::InvalidPresignedUrl(
            "presigned URL must use https",
        )),
    }
}

/// Opens an anonymous (unlinked) mode-`0600` ciphertext spool file in `dir`
/// so single-part `PUT` uploads can send an exact `Content-Length` after
/// zstd-1 compression without buffering gigabytes in RAM or leaving files on
/// disk if the process exits unexpectedly.
pub(super) fn create_unlinked_ciphertext_spool(dir: &Path) -> io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut nonce = [0_u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let suffix = u64::from_le_bytes(nonce);
    let path = dir.join(format!(
        ".cwram-upload-{}-{suffix:016x}.tmp",
        std::process::id()
    ));
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path)?;
    // Unlink immediately so the kernel reclaims the inode on drop or SIGKILL.
    let _ = std::fs::remove_file(&path);
    Ok(file)
}

/// Streams an already-positioned `std::fs::File` into a `reqwest::Body` in
/// fixed 64 KiB chunks.
pub(super) fn stream_file_body(mut file: std::fs::File) -> reqwest::Body {
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<bytes::Bytes, io::Error>>(4);
    tokio::task::spawn_blocking(move || {
        let mut buf = vec![0_u8; 64 * 1024];
        loop {
            match file.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if tx
                        .blocking_send(Ok(bytes::Bytes::copy_from_slice(&buf[..n])))
                        .is_err()
                    {
                        break;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    let _ = tx.blocking_send(Err(e));
                    break;
                }
            }
        }
    });
    reqwest::Body::wrap_stream(tokio_stream::wrappers::ReceiverStream::new(rx))
}

/// Compresses (`zstd-1`) and encrypts `plaintext_path` chunk-by-chunk as
/// `CWRAM02\0` and streams the ciphertext to the single-object presigned `PUT`
/// URL with an exact `Content-Length` and redirects disabled.
pub async fn upload_encrypted_ram_file(
    presigned_put_url: &url::Url,
    plaintext_path: &Path,
    dek: &Zeroizing<[u8; AES_256_KEY_BYTES]>,
    wrapped_dek: &str,
    aad: &RamBlobAadBinding,
) -> Result<RamBlobTransferStats, RamBlobError> {
    use std::io::Seek as _;

    validate_presigned_url(presigned_put_url)?;
    let plaintext_path = plaintext_path.to_owned();
    let spool_dir = plaintext_path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(std::env::temp_dir);
    let dek_copy = dek.clone();
    let wrapped_dek = wrapped_dek.to_owned();
    let aad = aad.clone();

    let (spool, stats) = tokio::task::spawn_blocking(move || {
        let mut src = std::fs::File::open(&plaintext_path)?;
        let mut spool = create_unlinked_ciphertext_spool(&spool_dir)?;
        let stats = encrypt_ram_stream_v2(
            &mut src,
            &mut spool,
            &dek_copy,
            &wrapped_dek,
            &aad,
            DEFAULT_CHUNK_BYTES,
        )?;
        spool.seek(io::SeekFrom::Start(0))?;
        Ok::<(std::fs::File, RamBlobTransferStats), RamBlobError>((spool, stats))
    })
    .await
    .map_err(|e| RamBlobError::HttpTransfer(e.to_string()))??;

    if stats.ciphertext_bytes > MAX_SINGLE_PART_PUT_BYTES {
        return Err(RamBlobError::HttpTransfer(format!(
            "encrypted RAM blob ({} bytes) exceeds 5 GiB single-part PUT limit; multipart upload grant required",
            stats.ciphertext_bytes
        )));
    }

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(PRESIGNED_TRANSFER_TIMEOUT)
        .build()
        .map_err(|e| RamBlobError::HttpTransfer(e.to_string()))?;
    let resp = client
        .put(presigned_put_url.clone())
        .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
        .header(reqwest::header::CONTENT_LENGTH, stats.ciphertext_bytes)
        .body(stream_file_body(spool))
        .send()
        .await
        .map_err(|e| RamBlobError::HttpTransfer(e.to_string()))?;
    if !resp.status().is_success() {
        return Err(RamBlobError::HttpTransfer(format!(
            "presigned PUT failed with HTTP {}",
            resp.status()
        )));
    }
    Ok(stats)
}

/// Streams an encrypted RAM blob from a single-object presigned `GET` URL and
/// decrypts/authenticates it chunk-by-chunk into `output_path` (`0600`).
pub async fn download_and_decrypt_ram_file(
    presigned_get_url: &url::Url,
    output_path: &Path,
    dek: &Zeroizing<[u8; AES_256_KEY_BYTES]>,
    aad: &RamBlobAadBinding,
) -> Result<(RamBlobHeader, RamBlobTransferStats), RamBlobError> {
    use futures::StreamExt as _;

    validate_presigned_url(presigned_get_url)?;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(PRESIGNED_TRANSFER_TIMEOUT)
        .build()
        .map_err(|e| RamBlobError::HttpTransfer(e.to_string()))?;
    let resp = client
        .get(presigned_get_url.clone())
        .send()
        .await
        .map_err(|e| RamBlobError::HttpTransfer(e.to_string()))?;
    if !resp.status().is_success() {
        return Err(RamBlobError::HttpTransfer(format!(
            "presigned GET failed with HTTP {}",
            resp.status()
        )));
    }

    let (tx, rx) = tokio::sync::mpsc::channel::<Result<bytes::Bytes, io::Error>>(4);
    let output_path = output_path.to_owned();
    let dek_copy = dek.clone();
    let aad = aad.clone();
    let decrypt_task = tokio::task::spawn_blocking(move || {
        use std::os::unix::fs::OpenOptionsExt as _;
        let mut src = ChannelReader::new(rx);
        let mut dst = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&output_path)?;
        let res = decrypt_ram_stream(&mut src, &mut dst, &dek_copy, &aad);
        if res.is_err() {
            // Best-effort cleanup of partially written plaintext on AEAD or I/O error.
            let _ = std::fs::remove_file(&output_path);
        }
        res
    });

    let mut stream = resp.bytes_stream();
    while let Some(item) = stream.next().await {
        let mapped = item.map_err(|e| io::Error::other(e.to_string()));
        if tx.send(mapped).await.is_err() {
            break;
        }
    }
    drop(tx);

    decrypt_task
        .await
        .map_err(|e| RamBlobError::HttpTransfer(e.to_string()))?
}

/// Presigned S3 Multipart Upload grant for encrypted RAM blobs larger than R2's
/// 5 GiB single-part `PutObject` limit (or whenever multipart is preferred).
#[derive(Clone)]
pub struct RamBlobMultipartUploadGrant {
    pub part_size_bytes: u64,
    pub part_urls: Vec<url::Url>,
    pub complete_url: url::Url,
    pub abort_url: Option<url::Url>,
}

impl std::fmt::Debug for RamBlobMultipartUploadGrant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RamBlobMultipartUploadGrant")
            .field("part_size_bytes", &self.part_size_bytes)
            .field("part_count", &self.part_urls.len())
            .field("complete_url", &"<redacted>")
            .field("abort_url", &self.abort_url.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// Host-only one-shot upload grant for streaming a raw Block PVC hibernate
/// checkpoint to encrypted Cloudflare R2 (#8023, Guardrail #4).
#[derive(Clone)]
pub struct RamBlobUploadGrant {
    pub presigned_put_url: url::Url,
    pub dek: Zeroizing<[u8; AES_256_KEY_BYTES]>,
    pub wrapped_dek: String,
    pub aad: RamBlobAadBinding,
    pub multipart: Option<RamBlobMultipartUploadGrant>,
}

impl std::fmt::Debug for RamBlobUploadGrant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RamBlobUploadGrant")
            .field("presigned_put_url", &"<redacted>")
            .field("dek", &"<redacted>")
            .field("wrapped_dek", &"<redacted>")
            .field("aad", &self.aad)
            .field("multipart", &self.multipart)
            .finish()
    }
}

#[derive(Deserialize)]
struct RawMultipartUploadGrant {
    part_size_bytes: u64,
    part_urls: Vec<String>,
    complete_url: String,
    #[serde(default)]
    abort_url: Option<String>,
}

#[derive(Deserialize)]
struct RawUploadGrantFile {
    presigned_put_url: String,
    dek_b64: Zeroizing<String>,
    wrapped_dek: String,
    org_id: String,
    env_id: String,
    checkpoint_id: uuid::Uuid,
    operation_generation: u64,
    #[serde(default)]
    multipart: Option<RawMultipartUploadGrant>,
}

fn decode_dek_b64(raw: &str) -> Result<Zeroizing<[u8; AES_256_KEY_BYTES]>, RamBlobError> {
    let s = raw.trim().as_bytes();
    if s.len() != 44 || s[43] != b'=' {
        return Err(RamBlobError::InvalidHeader("DEK must be 32 bytes"));
    }
    let val = |c: u8| -> Result<u8, RamBlobError> {
        match c {
            b'A'..=b'Z' => Ok(c - b'A'),
            b'a'..=b'z' => Ok(c - b'a' + 26),
            b'0'..=b'9' => Ok(c - b'0' + 52),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err(RamBlobError::InvalidHeader("invalid base64 DEK")),
        }
    };
    let mut out = Zeroizing::new([0u8; AES_256_KEY_BYTES]);
    let mut pos = 0usize;
    for chunk in s[..40].as_chunks::<4>().0 {
        let (a, b, c, d) = (
            val(chunk[0])?,
            val(chunk[1])?,
            val(chunk[2])?,
            val(chunk[3])?,
        );
        out[pos] = (a << 2) | (b >> 4);
        out[pos + 1] = (b << 4) | (c >> 2);
        out[pos + 2] = (c << 6) | d;
        pos += 3;
    }
    let (a, b, c) = (val(s[40])?, val(s[41])?, val(s[42])?);
    if (c & 0x03) != 0 {
        return Err(RamBlobError::InvalidHeader("invalid base64 DEK"));
    }
    out[30] = (a << 2) | (b >> 4);
    out[31] = (b << 4) | (c >> 2);
    Ok(out)
}

/// Maximum byte length of a staged host-only upload grant JSON file (2 MiB,
/// enough for 10,000 multipart part URLs while bounding stdin memory).
pub const MAX_UPLOAD_GRANT_FILE_BYTES: usize = 2 * 1024 * 1024;

impl RamBlobUploadGrant {
    /// Parses and validates a host-only upload grant JSON document.
    pub fn from_json_str(raw: &str) -> Result<Self, RamBlobError> {
        let parsed: RawUploadGrantFile = serde_json::from_str(raw)
            .map_err(|_| RamBlobError::InvalidHeader("malformed RAM blob upload grant"))?;
        let presigned_put_url = url::Url::parse(parsed.presigned_put_url.trim())
            .map_err(|_| RamBlobError::InvalidPresignedUrl("invalid upload URL"))?;
        validate_presigned_url(&presigned_put_url)?;
        validate_wrapped_dek(&parsed.wrapped_dek)?;
        let dek = decode_dek_b64(&parsed.dek_b64)?;
        let aad = RamBlobAadBinding::new(
            parsed.org_id,
            parsed.env_id,
            parsed.checkpoint_id,
            parsed.operation_generation,
        )?;
        let multipart = match parsed.multipart {
            Some(raw_mp) => {
                if raw_mp.part_size_bytes == 0
                    || raw_mp.part_urls.is_empty()
                    || raw_mp.part_urls.len() > MAX_MULTIPART_PARTS
                {
                    return Err(RamBlobError::InvalidPresignedUrl(
                        "invalid multipart upload grant",
                    ));
                }
                let mut part_urls = Vec::with_capacity(raw_mp.part_urls.len());
                for raw_part in raw_mp.part_urls {
                    let u = url::Url::parse(raw_part.trim()).map_err(|_| {
                        RamBlobError::InvalidPresignedUrl("invalid multipart part URL")
                    })?;
                    validate_presigned_url(&u)?;
                    part_urls.push(u);
                }
                let complete_url = url::Url::parse(raw_mp.complete_url.trim()).map_err(|_| {
                    RamBlobError::InvalidPresignedUrl("invalid multipart complete URL")
                })?;
                validate_presigned_url(&complete_url)?;
                let abort_url = match raw_mp.abort_url {
                    Some(raw_abort) => {
                        let u = url::Url::parse(raw_abort.trim()).map_err(|_| {
                            RamBlobError::InvalidPresignedUrl("invalid multipart abort URL")
                        })?;
                        validate_presigned_url(&u)?;
                        Some(u)
                    }
                    None => None,
                };
                Some(RamBlobMultipartUploadGrant {
                    part_size_bytes: raw_mp.part_size_bytes,
                    part_urls,
                    complete_url,
                    abort_url,
                })
            }
            None => None,
        };
        Ok(Self {
            presigned_put_url,
            dek,
            wrapped_dek: parsed.wrapped_dek,
            aad,
            multipart,
        })
    }

    /// Reads and immediately unlinks a host-only upload grant file so the
    /// one-shot presigned URL and DEK never remain on disk.
    pub fn consume_from_file(path: &Path) -> Result<Self, RamBlobError> {
        let raw = Zeroizing::new(std::fs::read_to_string(path)?);
        let _ = std::fs::remove_file(path);
        Self::from_json_str(&raw)
    }
}

/// Validates a host-only upload grant JSON payload from `reader` and stages it
/// atomically at `target_path` (mode `0600`, `O_NOFOLLOW`, refusing symlinked
/// parent directories or targets) for `cw __pod-runtime` to consume on SIGTERM.
pub fn stage_upload_grant_from_reader<R: Read>(
    reader: R,
    target_path: &Path,
) -> Result<(), RamBlobError> {
    use std::os::unix::fs::OpenOptionsExt as _;

    let mut raw_bytes = Zeroizing::new(Vec::new());
    reader
        .take((MAX_UPLOAD_GRANT_FILE_BYTES as u64).saturating_add(1))
        .read_to_end(&mut raw_bytes)?;
    if raw_bytes.is_empty() || raw_bytes.len() > MAX_UPLOAD_GRANT_FILE_BYTES {
        return Err(RamBlobError::InvalidHeader(
            "RAM blob upload grant size out of bounds",
        ));
    }
    let raw_str = Zeroizing::new(
        String::from_utf8(raw_bytes.to_vec())
            .map_err(|_| RamBlobError::InvalidHeader("RAM blob upload grant is not UTF-8"))?,
    );
    let _validated = RamBlobUploadGrant::from_json_str(&raw_str)?;

    let parent = target_path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "grant path has no parent"))?;
    let parent_meta = std::fs::symlink_metadata(parent)?;
    if !parent_meta.file_type().is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "grant parent is not a directory",
        )
        .into());
    }
    if let Ok(target_meta) = std::fs::symlink_metadata(target_path)
        && target_meta.file_type().is_symlink()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to overwrite symlinked grant path",
        )
        .into());
    }
    let file_name = target_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid grant filename"))?;
    let staged_path = parent.join(format!(".{file_name}.tmp.{}", std::process::id()));
    let _ = std::fs::remove_file(&staged_path);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&staged_path)?;
    if let Err(error) = file
        .write_all(raw_str.as_bytes())
        .and_then(|()| file.sync_all())
    {
        drop(file);
        let _ = std::fs::remove_file(&staged_path);
        return Err(error.into());
    }
    drop(file);
    if let Err(error) = std::fs::rename(&staged_path, target_path) {
        let _ = std::fs::remove_file(&staged_path);
        return Err(error.into());
    }
    Ok(())
}

/// Host-only one-shot download grant passed to a restoring raw Block PVC Pod.
#[derive(Clone)]
pub struct RamBlobDownloadGrant {
    pub presigned_get_url: url::Url,
    pub dek: Zeroizing<[u8; AES_256_KEY_BYTES]>,
    pub aad: RamBlobAadBinding,
}

impl std::fmt::Debug for RamBlobDownloadGrant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RamBlobDownloadGrant")
            .field("presigned_get_url", &"<redacted>")
            .field("dek", &"<redacted>")
            .field("aad", &self.aad)
            .finish()
    }
}

impl RamBlobDownloadGrant {
    pub fn from_env() -> Result<Option<Self>, RamBlobError> {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    pub fn from_lookup<F>(mut lookup: F) -> Result<Option<Self>, RamBlobError>
    where
        F: FnMut(&str) -> Option<String>,
    {
        let raw_url = lookup(RAM_BLOB_DOWNLOAD_URL_ENV).unwrap_or_default();
        let raw_dek = Zeroizing::new(lookup(RAM_BLOB_DEK_B64_ENV).unwrap_or_default());
        let org_id = lookup(RAM_BLOB_ORG_ID_ENV).unwrap_or_default();
        let env_id = lookup(RAM_BLOB_ENV_ID_ENV).unwrap_or_default();
        let raw_ckpt = lookup(RAM_BLOB_CHECKPOINT_ID_ENV).unwrap_or_default();
        let raw_gen = lookup(RAM_BLOB_OPERATION_GENERATION_ENV).unwrap_or_default();
        let any_set = !raw_url.trim().is_empty()
            || !raw_dek.trim().is_empty()
            || !org_id.trim().is_empty()
            || !env_id.trim().is_empty()
            || !raw_ckpt.trim().is_empty()
            || !raw_gen.trim().is_empty();
        if !any_set {
            return Ok(None);
        }
        let presigned_get_url = url::Url::parse(raw_url.trim())
            .map_err(|_| RamBlobError::InvalidPresignedUrl("invalid download URL"))?;
        validate_presigned_url(&presigned_get_url)?;
        let dek = decode_dek_b64(&raw_dek)?;
        let checkpoint_id = uuid::Uuid::parse_str(raw_ckpt.trim())
            .map_err(|_| RamBlobError::InvalidAad("invalid checkpoint_id"))?;
        let operation_generation: u64 = raw_gen
            .trim()
            .parse()
            .map_err(|_| RamBlobError::InvalidAad("invalid operation_generation"))?;
        let aad = RamBlobAadBinding::new(
            org_id.trim().to_owned(),
            env_id.trim().to_owned(),
            checkpoint_id,
            operation_generation,
        )?;
        Ok(Some(Self {
            presigned_get_url,
            dek,
            aad,
        }))
    }
}

mod bundle;
pub use bundle::{download_hibernate_bundle, upload_hibernate_bundle, upload_snapshot_bundle};

struct ChannelReader {
    rx: tokio::sync::mpsc::Receiver<Result<bytes::Bytes, io::Error>>,
    current: bytes::Bytes,
}

impl ChannelReader {
    fn new(rx: tokio::sync::mpsc::Receiver<Result<bytes::Bytes, io::Error>>) -> Self {
        Self {
            rx,
            current: bytes::Bytes::new(),
        }
    }
}

impl Read for ChannelReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        while self.current.is_empty() {
            match self.rx.blocking_recv() {
                Some(Ok(chunk)) => self.current = chunk,
                Some(Err(err)) => return Err(err),
                None => return Ok(0),
            }
        }
        let n = buf.len().min(self.current.len());
        buf[..n].copy_from_slice(&self.current[..n]);
        let _ = self.current.split_to(n); // Advances past the bytes just copied into `buf`.
        Ok(n)
    }
}

fn validate_chunk_size(chunk_size: u32) -> Result<(), RamBlobError> {
    if !(MIN_CHUNK_BYTES..=MAX_CHUNK_BYTES).contains(&chunk_size) {
        return Err(RamBlobError::InvalidChunkSize(chunk_size));
    }
    Ok(())
}

fn validate_wrapped_dek(wrapped_dek: &str) -> Result<(), RamBlobError> {
    if wrapped_dek.is_empty() || wrapped_dek.len() > MAX_WRAPPED_DEK_BYTES {
        return Err(RamBlobError::InvalidWrappedDek(
            "wrapped DEK must be non-empty and <= 4096 bytes",
        ));
    }
    if wrapped_dek
        .bytes()
        .any(|b| b == 0 || b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(RamBlobError::InvalidWrappedDek(
            "wrapped DEK contains invalid control or whitespace characters",
        ));
    }
    Ok(())
}

fn chunk_nonce(base_nonce: &[u8; BASE_NONCE_BYTES], chunk_index: u32) -> [u8; 12] {
    let mut nonce = [0_u8; 12];
    nonce[..BASE_NONCE_BYTES].copy_from_slice(base_nonce);
    nonce[BASE_NONCE_BYTES..].copy_from_slice(&chunk_index.to_be_bytes());
    nonce
}

fn read_chunk<R: Read>(reader: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        match reader.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}

enum ReadFrameStatus {
    Eof,
    Partial,
    Complete,
}

fn read_exact_or_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> io::Result<ReadFrameStatus> {
    let mut total = 0;
    while total < buf.len() {
        match reader.read(&mut buf[total..]) {
            Ok(0) => {
                return Ok(if total == 0 {
                    ReadFrameStatus::Eof
                } else {
                    ReadFrameStatus::Partial
                });
            }
            Ok(n) => total += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(ReadFrameStatus::Complete)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_aad() -> RamBlobAadBinding {
        RamBlobAadBinding::new(
            "org-123",
            "env-456",
            Uuid::from_u128(0x1111_2222_3333_4444_5555_6666_7777_8888),
            7,
        )
        .expect("valid aad")
    }

    #[test]
    fn round_trips_empty_single_and_multi_chunk_payloads() {
        let dek = generate_ephemeral_dek();
        let aad = sample_aad();
        let wrapped = "vault:v1:dGVzdC13cmFwcGVkLWRlaw==";

        for payload_len in [0_usize, 1, 4095, 4096, 4097, 10_000] {
            let plaintext: Vec<u8> = (0..payload_len).map(|i| (i % 251) as u8).collect();
            let mut encrypted = Vec::new();
            let enc_stats = encrypt_ram_stream(
                &mut io::Cursor::new(&plaintext),
                &mut encrypted,
                &dek,
                wrapped,
                &aad,
                MIN_CHUNK_BYTES,
            )
            .expect("encrypt");
            assert_eq!(enc_stats.plaintext_bytes, payload_len as u64);
            assert_eq!(enc_stats.ciphertext_bytes, encrypted.len() as u64);

            let mut decrypted = Vec::new();
            let (header, dec_stats) =
                decrypt_ram_stream(&mut io::Cursor::new(&encrypted), &mut decrypted, &dek, &aad)
                    .expect("decrypt");
            assert_eq!(header.wrapped_dek, wrapped);
            assert_eq!(header.chunk_size, MIN_CHUNK_BYTES);
            assert_eq!(dec_stats, enc_stats);
            assert_eq!(decrypted, plaintext);
        }
    }

    #[test]
    fn rejects_aad_mismatch_on_every_binding_field() {
        let dek = generate_ephemeral_dek();
        let aad = sample_aad();
        let mut encrypted = Vec::new();
        encrypt_ram_stream(
            &mut io::Cursor::new(b"guest-memory-pages"),
            &mut encrypted,
            &dek,
            "vault:v1:abc",
            &aad,
            MIN_CHUNK_BYTES,
        )
        .expect("encrypt");

        let wrong_bindings = [
            RamBlobAadBinding::new(
                "org-other",
                &aad.env_id,
                aad.checkpoint_id,
                aad.operation_generation,
            )
            .unwrap(),
            RamBlobAadBinding::new(
                &aad.org_id,
                "env-other",
                aad.checkpoint_id,
                aad.operation_generation,
            )
            .unwrap(),
            RamBlobAadBinding::new(
                &aad.org_id,
                &aad.env_id,
                Uuid::new_v4(),
                aad.operation_generation,
            )
            .unwrap(),
            RamBlobAadBinding::new(
                &aad.org_id,
                &aad.env_id,
                aad.checkpoint_id,
                aad.operation_generation + 1,
            )
            .unwrap(),
        ];
        for wrong in wrong_bindings {
            let mut out = Vec::new();
            let err = decrypt_ram_stream(&mut io::Cursor::new(&encrypted), &mut out, &dek, &wrong)
                .expect_err("AAD mismatch must fail");
            assert!(matches!(
                err,
                RamBlobError::AuthenticationFailed { chunk_index: 0 }
            ));
        }
    }

    #[test]
    fn rejects_tampered_truncated_and_trailing_streams() {
        let dek = generate_ephemeral_dek();
        let aad = sample_aad();
        let plaintext = vec![0xAB_u8; (MIN_CHUNK_BYTES as usize) * 2 + 17];
        let mut encrypted = Vec::new();
        encrypt_ram_stream(
            &mut io::Cursor::new(&plaintext),
            &mut encrypted,
            &dek,
            "vault:v1:abc",
            &aad,
            MIN_CHUNK_BYTES,
        )
        .expect("encrypt");

        // Tamper one ciphertext byte.
        let mut tampered = encrypted.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        let err = decrypt_ram_stream(&mut io::Cursor::new(&tampered), &mut Vec::new(), &dek, &aad)
            .expect_err("tampered ciphertext must fail");
        assert!(matches!(err, RamBlobError::AuthenticationFailed { .. }));

        // Truncate before final chunk.
        let truncated = encrypted[..encrypted.len() - 20].to_vec();
        let err = decrypt_ram_stream(
            &mut io::Cursor::new(&truncated),
            &mut Vec::new(),
            &dek,
            &aad,
        )
        .expect_err("truncated stream must fail");
        assert!(matches!(err, RamBlobError::TruncatedStream));

        // Append trailing garbage after final chunk.
        let mut trailing = encrypted.clone();
        trailing.push(0x00);
        let err = decrypt_ram_stream(&mut io::Cursor::new(&trailing), &mut Vec::new(), &dek, &aad)
            .expect_err("trailing bytes must fail");
        assert!(matches!(err, RamBlobError::TrailingBytes));
    }

    #[test]
    fn rejects_non_https_remote_presigned_url() {
        let remote_http =
            url::Url::parse("http://example.r2.cloudflarestorage.com/bucket/key").unwrap();
        assert!(matches!(
            validate_presigned_url(&remote_http),
            Err(RamBlobError::InvalidPresignedUrl(_))
        ));
        let remote_https = url::Url::parse(
            "https://example.r2.cloudflarestorage.com/bucket/key?X-Amz-Signature=deadbeef",
        )
        .unwrap();
        assert!(validate_presigned_url(&remote_https).is_ok());
        let with_creds =
            url::Url::parse("https://user:pass@example.r2.cloudflarestorage.com/bucket/key")
                .unwrap();
        assert!(matches!(
            validate_presigned_url(&with_creds),
            Err(RamBlobError::InvalidPresignedUrl(_))
        ));
    }

    #[tokio::test]
    async fn uploads_and_downloads_encrypted_ram_file_via_presigned_urls() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let captured = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        let captured_put = captured.clone();
        Mock::given(method("PUT"))
            .and(path("/ram-blob"))
            .respond_with(move |req: &wiremock::Request| {
                *captured_put.lock().unwrap() = req.body.clone();
                ResponseTemplate::new(200)
            })
            .mount(&server)
            .await;

        let dir = tempfile::tempdir().unwrap();
        let src_path = dir.path().join("memory-ranges");
        let dst_path = dir.path().join("memory-ranges.restored");
        let payload = vec![0x42_u8; 64 * 1024 + 13];
        std::fs::write(&src_path, &payload).unwrap();

        let dek = generate_ephemeral_dek();
        let aad = sample_aad();
        let put_url =
            url::Url::parse(&format!("{}/ram-blob?X-Amz-Signature=test", server.uri())).unwrap();
        let put_stats = upload_encrypted_ram_file(&put_url, &src_path, &dek, "vault:v1:dek", &aad)
            .await
            .expect("upload");
        assert_eq!(put_stats.plaintext_bytes, payload.len() as u64);

        let stored = captured.lock().unwrap().clone();
        assert!(
            !stored.windows(16).any(|w| w == [0x42_u8; 16]),
            "ciphertext must not leak plaintext"
        );

        Mock::given(method("GET"))
            .and(path("/ram-blob"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(stored))
            .mount(&server)
            .await;

        let get_url =
            url::Url::parse(&format!("{}/ram-blob?X-Amz-Signature=test", server.uri())).unwrap();
        let (header, get_stats) = download_and_decrypt_ram_file(&get_url, &dst_path, &dek, &aad)
            .await
            .expect("download");
        assert_eq!(header.wrapped_dek, "vault:v1:dek");
        assert_eq!(get_stats, put_stats);
        assert_eq!(std::fs::read(&dst_path).unwrap(), payload);
    }

    #[tokio::test]
    async fn hibernate_bundle_streams_encrypted_to_r2_and_restores_into_fresh_engine_root() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let captured = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
        let captured_put = captured.clone();
        Mock::given(method("PUT"))
            .and(path("/bundle"))
            .respond_with(move |req: &wiremock::Request| {
                *captured_put.lock().unwrap() = req.body.clone();
                ResponseTemplate::new(200)
            })
            .mount(&server)
            .await;

        let src_dir = tempfile::tempdir().unwrap();
        let hib_dir = src_dir
            .path()
            .join(super::super::hibernate::HIBERNATE_DIR_NAME);
        let ckpt_in = super::super::hibernate::vm_checkpoints_dir(src_dir.path())
            .join(crate::state::CHECKPOINT_IN);
        std::fs::create_dir_all(&hib_dir).unwrap();
        std::fs::create_dir_all(&ckpt_in).unwrap();

        let record = super::super::hibernate::HibernateRecord {
            schema_version: 1,
            restore_generation: 9,
            checkpoint_id: uuid::Uuid::new_v4(),
            source_generation: 1,
            config_sha256: "a".repeat(64),
            state_sha256: "b".repeat(64),
            setup_disk_bytes: None,
            cw_runtime_catalog_generation: None,
            daemon_vsock_port: 7777,
            vmm_sha256: "c".repeat(64),
            runtime_image_digest: "sha256:1234".to_owned(),
            workspace_image: "ghcr.io/codewiresh/workspace:1".to_owned(),
            image_disk_id: "img-1".to_owned(),
            build_id: "build-1".to_owned(),
            vcpus: 2,
            memory_mib: 2048,
            egress_mode: "broker".to_owned(),
            docker: false,
            unified_disk: true,
            memory_bytes: 4096,
        };
        std::fs::write(
            hib_dir.join(super::super::hibernate::RECORD_FILE_NAME),
            serde_json::to_vec(&record).unwrap(),
        )
        .unwrap();
        std::fs::write(ckpt_in.join("config.json"), b"{\"vcpus\":2}").unwrap();
        std::fs::write(ckpt_in.join("state.json"), b"{\"state\":\"ok\"}").unwrap();
        std::fs::write(ckpt_in.join("memory-ranges"), vec![0x7a_u8; 4096]).unwrap();

        let dek = generate_ephemeral_dek();
        let aad = sample_aad();
        let upload_grant = RamBlobUploadGrant {
            presigned_put_url: url::Url::parse(&format!(
                "{}/bundle?X-Amz-Signature=put",
                server.uri()
            ))
            .unwrap(),
            dek: dek.clone(),
            wrapped_dek: "vault:v1:bundle-dek".to_owned(),
            aad: aad.clone(),
            multipart: None,
        };
        let put_stats = upload_hibernate_bundle(src_dir.path(), &upload_grant)
            .await
            .expect("bundle upload");
        assert!(put_stats.plaintext_bytes > 4096);

        let stored = captured.lock().unwrap().clone();
        Mock::given(method("GET"))
            .and(path("/bundle"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(stored))
            .mount(&server)
            .await;

        let dst_dir = tempfile::tempdir().unwrap();
        let download_grant = RamBlobDownloadGrant {
            presigned_get_url: url::Url::parse(&format!(
                "{}/bundle?X-Amz-Signature=get",
                server.uri()
            ))
            .unwrap(),
            dek,
            aad,
        };
        let (header, _) = download_hibernate_bundle(dst_dir.path(), &download_grant)
            .await
            .expect("bundle download");
        assert_eq!(header.wrapped_dek, "vault:v1:bundle-dek");
        assert_eq!(
            std::fs::read_to_string(
                dst_dir
                    .path()
                    .join(super::super::hibernate::HIBERNATE_DIR_NAME)
                    .join(super::super::hibernate::GENERATION_FILE_NAME)
            )
            .unwrap()
            .trim(),
            "9"
        );
        assert_eq!(
            std::fs::read(
                super::super::hibernate::vm_checkpoints_dir(dst_dir.path())
                    .join(crate::state::CHECKPOINT_IN)
                    .join("memory-ranges")
            )
            .unwrap(),
            vec![0x7a_u8; 4096]
        );
    }

    #[tokio::test]
    async fn snapshot_bundle_upload_and_download_round_trips_snapshot_checkpoint() {
        use std::sync::{Arc, Mutex};
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, Request, ResponseTemplate};

        let server = MockServer::start().await;
        let captured = Arc::new(Mutex::new(Vec::<u8>::new()));
        let captured_put = Arc::clone(&captured);
        Mock::given(method("PUT"))
            .and(path("/snapshot-bundle"))
            .respond_with(move |req: &Request| {
                *captured_put.lock().unwrap() = req.body.clone();
                ResponseTemplate::new(200)
            })
            .mount(&server)
            .await;

        let src_dir = tempfile::tempdir().unwrap();
        let snap_dir = src_dir
            .path()
            .join(super::super::snapshot_checkpoint::SNAPSHOT_CHECKPOINT_DIR_NAME);
        let ckpt_snap = super::super::hibernate::vm_checkpoints_dir(src_dir.path())
            .join(crate::state::CHECKPOINT_SNAPSHOT);
        std::fs::create_dir_all(&snap_dir).unwrap();
        std::fs::create_dir_all(&ckpt_snap).unwrap();
        let record = super::super::hibernate::HibernateRecord {
            schema_version: 1,
            restore_generation: 11,
            checkpoint_id: uuid::Uuid::new_v4(),
            source_generation: 2,
            config_sha256: "a".repeat(64),
            state_sha256: "b".repeat(64),
            setup_disk_bytes: None,
            cw_runtime_catalog_generation: None,
            daemon_vsock_port: 7777,
            vmm_sha256: "c".repeat(64),
            runtime_image_digest: "sha256:5678".to_owned(),
            workspace_image: "ghcr.io/codewiresh/workspace:1".to_owned(),
            image_disk_id: "img-1".to_owned(),
            build_id: "build-1".to_owned(),
            vcpus: 2,
            memory_mib: 2048,
            egress_mode: "broker".to_owned(),
            docker: false,
            unified_disk: true,
            memory_bytes: 2048,
        };
        std::fs::write(
            snap_dir.join(super::super::hibernate::RECORD_FILE_NAME),
            serde_json::to_vec(&record).unwrap(),
        )
        .unwrap();
        std::fs::write(ckpt_snap.join("config.json"), b"{\"vcpus\":2}").unwrap();
        std::fs::write(ckpt_snap.join("state.json"), b"{\"state\":\"snap\"}").unwrap();
        std::fs::write(ckpt_snap.join("memory-ranges"), vec![0x5c_u8; 2048]).unwrap();

        let dek = generate_ephemeral_dek();
        let aad = sample_aad();
        let upload_grant = RamBlobUploadGrant {
            presigned_put_url: url::Url::parse(&format!(
                "{}/snapshot-bundle?X-Amz-Signature=put",
                server.uri()
            ))
            .unwrap(),
            dek: dek.clone(),
            wrapped_dek: "vault:v1:snap-bundle-dek".to_owned(),
            aad: aad.clone(),
            multipart: None,
        };
        let put_stats = upload_snapshot_bundle(src_dir.path(), &upload_grant)
            .await
            .expect("snapshot bundle upload");
        assert!(put_stats.plaintext_bytes > 2048);

        let stored = captured.lock().unwrap().clone();
        Mock::given(method("GET"))
            .and(path("/snapshot-bundle"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(stored))
            .mount(&server)
            .await;

        let dst_dir = tempfile::tempdir().unwrap();
        let download_grant = RamBlobDownloadGrant {
            presigned_get_url: url::Url::parse(&format!(
                "{}/snapshot-bundle?X-Amz-Signature=get",
                server.uri()
            ))
            .unwrap(),
            dek,
            aad,
        };
        let (header, _) = download_hibernate_bundle(dst_dir.path(), &download_grant)
            .await
            .expect("snapshot bundle download");
        assert_eq!(header.wrapped_dek, "vault:v1:snap-bundle-dek");
        assert_eq!(
            std::fs::read_to_string(
                dst_dir
                    .path()
                    .join(super::super::snapshot_checkpoint::SNAPSHOT_CHECKPOINT_DIR_NAME)
                    .join(super::super::hibernate::GENERATION_FILE_NAME)
            )
            .unwrap()
            .trim(),
            "11"
        );
        assert_eq!(
            std::fs::read(
                super::super::hibernate::vm_checkpoints_dir(dst_dir.path())
                    .join(crate::state::CHECKPOINT_SNAPSHOT)
                    .join("memory-ranges")
            )
            .unwrap(),
            vec![0x5c_u8; 2048]
        );
        assert!(
            !dst_dir
                .path()
                .join(super::super::hibernate::HIBERNATE_DIR_NAME)
                .exists(),
            "snapshot bundle must unpack into snapshot-checkpoint/, not hibernate/"
        );
    }

    #[test]
    fn encrypted_stream_len_matches_actual_ciphertext_for_edge_sizes() {
        let dek = generate_ephemeral_dek();
        let aad = sample_aad();
        let wrapped = "vault:v1:exact-len-dek";
        let chunk_size = MIN_CHUNK_BYTES;
        for size in [
            0usize,
            1,
            chunk_size as usize - 1,
            chunk_size as usize,
            chunk_size as usize + 1,
            chunk_size as usize * 3 + 17,
        ] {
            let input = vec![0xab_u8; size];
            let mut out = Vec::new();
            let stats = encrypt_ram_stream(
                &mut std::io::Cursor::new(&input),
                &mut out,
                &dek,
                wrapped,
                &aad,
                chunk_size,
            )
            .expect("encrypt");
            let predicted =
                encrypted_stream_len(size as u64, wrapped.len(), chunk_size).expect("predict");
            assert_eq!(predicted, stats.ciphertext_bytes, "size={size}");
            assert_eq!(predicted, out.len() as u64, "size={size}");
        }
    }

    #[tokio::test]
    async fn single_part_bundle_put_sets_exact_content_length_without_chunked_encoding() {
        use std::sync::{Arc, Mutex};
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, Request, ResponseTemplate};

        let server = MockServer::start().await;
        let seen_content_length = Arc::new(Mutex::new(None::<u64>));
        let seen_transfer_encoding = Arc::new(Mutex::new(None::<String>));
        let cl_ref = Arc::clone(&seen_content_length);
        let te_ref = Arc::clone(&seen_transfer_encoding);
        Mock::given(method("PUT"))
            .and(path("/exact-cl"))
            .respond_with(move |req: &Request| {
                let cl = req
                    .headers
                    .get("content-length")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.parse::<u64>().ok());
                *cl_ref.lock().unwrap() = cl;
                let te = req
                    .headers
                    .get("transfer-encoding")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                *te_ref.lock().unwrap() = te;
                ResponseTemplate::new(200)
            })
            .mount(&server)
            .await;

        let src_dir = tempfile::tempdir().unwrap();
        let hib_dir = src_dir
            .path()
            .join(super::super::hibernate::HIBERNATE_DIR_NAME);
        let ckpt_in = super::super::hibernate::vm_checkpoints_dir(src_dir.path())
            .join(crate::state::CHECKPOINT_IN);
        std::fs::create_dir_all(&hib_dir).unwrap();
        std::fs::create_dir_all(&ckpt_in).unwrap();
        let record = super::super::hibernate::HibernateRecord {
            schema_version: 1,
            restore_generation: 3,
            checkpoint_id: uuid::Uuid::new_v4(),
            source_generation: 1,
            config_sha256: "a".repeat(64),
            state_sha256: "b".repeat(64),
            setup_disk_bytes: None,
            cw_runtime_catalog_generation: None,
            daemon_vsock_port: 7777,
            vmm_sha256: "c".repeat(64),
            runtime_image_digest: "sha256:1234".to_owned(),
            workspace_image: "ghcr.io/codewiresh/workspace:1".to_owned(),
            image_disk_id: "img-1".to_owned(),
            build_id: "build-1".to_owned(),
            vcpus: 2,
            memory_mib: 2048,
            egress_mode: "broker".to_owned(),
            docker: false,
            unified_disk: true,
            memory_bytes: 1024,
        };
        std::fs::write(
            hib_dir.join(super::super::hibernate::RECORD_FILE_NAME),
            serde_json::to_vec(&record).unwrap(),
        )
        .unwrap();
        std::fs::write(ckpt_in.join("config.json"), b"{}").unwrap();
        std::fs::write(ckpt_in.join("state.json"), b"{}").unwrap();
        std::fs::write(ckpt_in.join("memory-ranges"), vec![0x33_u8; 1024]).unwrap();

        let upload_grant = RamBlobUploadGrant {
            presigned_put_url: url::Url::parse(&format!(
                "{}/exact-cl?X-Amz-Signature=put",
                server.uri()
            ))
            .unwrap(),
            dek: generate_ephemeral_dek(),
            wrapped_dek: "vault:v1:exact-cl-dek".to_owned(),
            aad: sample_aad(),
            multipart: None,
        };
        let stats = upload_hibernate_bundle(src_dir.path(), &upload_grant)
            .await
            .expect("single-part upload");
        assert_eq!(
            *seen_content_length.lock().unwrap(),
            Some(stats.ciphertext_bytes)
        );
        assert_eq!(*seen_transfer_encoding.lock().unwrap(), None);
    }

    #[tokio::test]
    async fn multipart_bundle_upload_and_streaming_unpack_round_trips_without_staging_copy() {
        use std::sync::{Arc, Mutex};
        use wiremock::matchers::{method, path, query_param};
        use wiremock::{Mock, MockServer, Request, ResponseTemplate};

        let server = MockServer::start().await;
        type UploadedParts = Arc<Mutex<Vec<(usize, Vec<u8>)>>>;
        let parts: UploadedParts = Arc::new(Mutex::new(Vec::new()));
        let complete_xml: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));

        for part_num in 1..=4usize {
            let parts_ref = Arc::clone(&parts);
            Mock::given(method("PUT"))
                .and(path("/mp-bundle"))
                .and(query_param("partNumber", part_num.to_string()))
                .respond_with(move |req: &Request| {
                    assert!(
                        req.headers.get("content-length").is_some(),
                        "part {part_num} must include exact Content-Length"
                    );
                    parts_ref.lock().unwrap().push((part_num, req.body.clone()));
                    ResponseTemplate::new(200).insert_header("ETag", format!("\"etag-{part_num}\""))
                })
                .mount(&server)
                .await;
        }
        let xml_ref = Arc::clone(&complete_xml);
        Mock::given(method("POST"))
            .and(path("/mp-bundle"))
            .and(query_param("uploadId", "u-1"))
            .respond_with(move |req: &Request| {
                *xml_ref.lock().unwrap() = String::from_utf8_lossy(&req.body).into_owned();
                ResponseTemplate::new(200)
            })
            .mount(&server)
            .await;

        let src_dir = tempfile::tempdir().unwrap();
        let hib_dir = src_dir
            .path()
            .join(super::super::hibernate::HIBERNATE_DIR_NAME);
        let ckpt_in = super::super::hibernate::vm_checkpoints_dir(src_dir.path())
            .join(crate::state::CHECKPOINT_IN);
        std::fs::create_dir_all(&hib_dir).unwrap();
        std::fs::create_dir_all(&ckpt_in).unwrap();
        let record = super::super::hibernate::HibernateRecord {
            schema_version: 1,
            restore_generation: 14,
            checkpoint_id: uuid::Uuid::new_v4(),
            source_generation: 2,
            config_sha256: "a".repeat(64),
            state_sha256: "b".repeat(64),
            setup_disk_bytes: None,
            cw_runtime_catalog_generation: None,
            daemon_vsock_port: 7777,
            vmm_sha256: "c".repeat(64),
            runtime_image_digest: "sha256:mp".to_owned(),
            workspace_image: "ghcr.io/codewiresh/workspace:1".to_owned(),
            image_disk_id: "img-1".to_owned(),
            build_id: "build-1".to_owned(),
            vcpus: 2,
            memory_mib: 2048,
            egress_mode: "broker".to_owned(),
            docker: false,
            unified_disk: true,
            memory_bytes: 5000,
        };
        std::fs::write(
            hib_dir.join(super::super::hibernate::RECORD_FILE_NAME),
            serde_json::to_vec(&record).unwrap(),
        )
        .unwrap();
        std::fs::write(ckpt_in.join("config.json"), b"{\"vcpus\":2}").unwrap();
        std::fs::write(ckpt_in.join("state.json"), b"{\"state\":\"mp\"}").unwrap();
        // Use incompressible pseudo-random bytes so CWRAM02 stays > 4 KiB and
        // exercises >= 3 multipart parts at part_size_bytes = 2048.
        let mut memory_bytes = vec![0u8; 5000];
        let mut lcg: u64 = 0x5eed_cafe_1234_5678;
        for b in &mut memory_bytes {
            lcg = lcg
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            *b = (lcg >> 33) as u8;
        }
        std::fs::write(ckpt_in.join("memory-ranges"), &memory_bytes).unwrap();

        let dek = generate_ephemeral_dek();
        let aad = sample_aad();
        let part_urls = (1..=4)
            .map(|n| {
                url::Url::parse(&format!(
                    "{}/mp-bundle?partNumber={n}&uploadId=u-1",
                    server.uri()
                ))
                .unwrap()
            })
            .collect();
        let upload_grant = RamBlobUploadGrant {
            presigned_put_url: url::Url::parse(&format!("{}/mp-bundle", server.uri())).unwrap(),
            dek: dek.clone(),
            wrapped_dek: "vault:v1:mp-dek".to_owned(),
            aad: aad.clone(),
            multipart: Some(RamBlobMultipartUploadGrant {
                part_size_bytes: 2048,
                part_urls,
                complete_url: url::Url::parse(&format!("{}/mp-bundle?uploadId=u-1", server.uri()))
                    .unwrap(),
                abort_url: None,
            }),
        };
        let stats = upload_hibernate_bundle(src_dir.path(), &upload_grant)
            .await
            .expect("multipart upload");
        let mut uploaded = parts.lock().unwrap().clone();
        uploaded.sort_by_key(|(n, _)| *n);
        assert!(
            uploaded.len() >= 3,
            "expected >= 3 multipart parts, got {}",
            uploaded.len()
        );
        let xml = complete_xml.lock().unwrap().clone();
        assert!(xml.contains("<PartNumber>1</PartNumber><ETag>&quot;etag-1&quot;</ETag>"));
        assert!(xml.contains("<PartNumber>2</PartNumber><ETag>&quot;etag-2&quot;</ETag>"));

        let mut combined = Vec::new();
        for (_, chunk) in uploaded {
            combined.extend_from_slice(&chunk);
        }
        assert_eq!(combined.len() as u64, stats.ciphertext_bytes);

        Mock::given(method("GET"))
            .and(path("/mp-bundle"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(combined))
            .mount(&server)
            .await;

        let dst_dir = tempfile::tempdir().unwrap();
        let download_grant = RamBlobDownloadGrant {
            presigned_get_url: url::Url::parse(&format!("{}/mp-bundle", server.uri())).unwrap(),
            dek,
            aad,
        };
        let (header, _) = download_hibernate_bundle(dst_dir.path(), &download_grant)
            .await
            .expect("streaming bundle download");
        assert_eq!(header.wrapped_dek, "vault:v1:mp-dek");
        assert!(
            !dst_dir.path().join(".ram-blob-bundle.tmp").exists(),
            "streaming restore must not leave or require .ram-blob-bundle.tmp"
        );
        assert_eq!(
            std::fs::read(
                super::super::hibernate::vm_checkpoints_dir(dst_dir.path())
                    .join(crate::state::CHECKPOINT_IN)
                    .join("memory-ranges")
            )
            .unwrap(),
            memory_bytes
        );
    }

    #[test]
    fn stage_upload_grant_validates_writes_0600_and_refuses_symlinks_and_garbage() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join(RAM_BLOB_UPLOAD_GRANT_FILE_NAME);
        let ckpt = Uuid::new_v4();
        let valid_json = serde_json::json!({
            "presigned_put_url": "https://r2.example.test/bucket/obj?X-Amz-Signature=abc",
            "dek_b64": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "wrapped_dek": "vault:v1:wrapped",
            "org_id": "org-1",
            "env_id": "env-1",
            "checkpoint_id": ckpt,
            "operation_generation": 4,
        })
        .to_string();

        stage_upload_grant_from_reader(valid_json.as_bytes(), &target).expect("stage valid grant");
        let mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let consumed = RamBlobUploadGrant::consume_from_file(&target).expect("consume grant");
        assert!(!target.exists(), "consume_from_file must unlink grant");
        assert_eq!(consumed.aad.org_id, "org-1");
        assert_eq!(consumed.aad.env_id, "env-1");
        assert_eq!(consumed.aad.checkpoint_id, ckpt);
        assert_eq!(consumed.aad.operation_generation, 4);

        // Malformed JSON is refused without creating the file.
        assert!(stage_upload_grant_from_reader(&b"{not-json"[..], &target).is_err());
        assert!(!target.exists());

        // Symlinked target is refused.
        let decoy = dir.path().join("decoy");
        std::fs::write(&decoy, b"keep").unwrap();
        std::os::unix::fs::symlink(&decoy, &target).unwrap();
        assert!(stage_upload_grant_from_reader(valid_json.as_bytes(), &target).is_err());
        assert_eq!(std::fs::read(&decoy).unwrap(), b"keep");
    }

    #[test]
    fn cwram02_round_trips_and_compresses_compressible_payloads() {
        let dek = generate_ephemeral_dek();
        let aad = sample_aad();
        let wrapped = "vault:v1:dGVzdC13cmFwcGVkLWRlaw==";

        // 1. Edge sizes including empty, single-chunk, and multi-chunk.
        for payload_len in [0_usize, 1, 4095, 4096, 4097, 20_000] {
            let plaintext: Vec<u8> = (0..payload_len).map(|i| (i % 19) as u8).collect();
            let mut encrypted = Vec::new();
            let enc_stats = encrypt_ram_stream_v2(
                &mut io::Cursor::new(&plaintext),
                &mut encrypted,
                &dek,
                wrapped,
                &aad,
                MIN_CHUNK_BYTES,
            )
            .expect("encrypt v2");
            assert_eq!(&encrypted[..8], &RAM_BLOB_MAGIC_V2);
            assert_eq!(enc_stats.plaintext_bytes, payload_len as u64);
            assert_eq!(enc_stats.ciphertext_bytes, encrypted.len() as u64);

            let mut decrypted = Vec::new();
            let (header, dec_stats) =
                decrypt_ram_stream(&mut io::Cursor::new(&encrypted), &mut decrypted, &dek, &aad)
                    .expect("decrypt v2");
            assert_eq!(header.format_version, RamBlobFormatVersion::V2);
            assert_eq!(header.wrapped_dek, wrapped);
            assert_eq!(dec_stats, enc_stats);
            assert_eq!(decrypted, plaintext);
        }

        // 2. Highly compressible guest-RAM-like payload shrinks >50%.
        let mut compressible = vec![0u8; 2 * 1024 * 1024];
        for (idx, chunk) in compressible
            .as_chunks_mut::<4096>()
            .0
            .iter_mut()
            .enumerate()
        {
            if idx % 4 == 0 {
                for (j, b) in chunk.iter_mut().enumerate() {
                    *b = ((idx + j) % 16) as u8;
                }
            }
        }
        let mut encrypted = Vec::new();
        let stats = encrypt_ram_stream_v2(
            &mut io::Cursor::new(&compressible),
            &mut encrypted,
            &dek,
            wrapped,
            &aad,
            DEFAULT_CHUNK_BYTES,
        )
        .expect("encrypt compressible");
        assert!(
            stats.ciphertext_bytes * 2 < compressible.len() as u64,
            "expected >50% compression, got {} bytes from {}",
            stats.ciphertext_bytes,
            compressible.len()
        );
        let mut decrypted = Vec::new();
        decrypt_ram_stream(&mut io::Cursor::new(&encrypted), &mut decrypted, &dek, &aad)
            .expect("decrypt compressible");
        assert_eq!(decrypted, compressible);

        // 3. Incompressible payload falls back to raw codec cleanly without failing.
        let mut random_data = vec![0u8; 10_000];
        let mut lcg: u64 = 0x1234_5678_9abc_def0;
        for b in &mut random_data {
            lcg = lcg
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            *b = (lcg >> 33) as u8;
        }
        let mut encrypted_rand = Vec::new();
        encrypt_ram_stream_v2(
            &mut io::Cursor::new(&random_data),
            &mut encrypted_rand,
            &dek,
            wrapped,
            &aad,
            MIN_CHUNK_BYTES,
        )
        .expect("encrypt incompressible");
        let mut decrypted_rand = Vec::new();
        decrypt_ram_stream(
            &mut io::Cursor::new(&encrypted_rand),
            &mut decrypted_rand,
            &dek,
            &aad,
        )
        .expect("decrypt incompressible");
        assert_eq!(decrypted_rand, random_data);
    }

    #[test]
    fn cwram02_rejects_header_magic_downgrade_to_cwram01() {
        let dek = generate_ephemeral_dek();
        let aad = sample_aad();
        let mut encrypted = Vec::new();
        encrypt_ram_stream_v2(
            &mut io::Cursor::new(b"secret-ram-pages"),
            &mut encrypted,
            &dek,
            "vault:v1:abc",
            &aad,
            MIN_CHUNK_BYTES,
        )
        .expect("encrypt v2");

        // Flipping the unencrypted header magic to CWRAM01\0 must fail AEAD auth.
        encrypted[..8].copy_from_slice(&RAM_BLOB_MAGIC);
        let err = decrypt_ram_stream(
            &mut io::Cursor::new(&encrypted),
            &mut Vec::new(),
            &dek,
            &aad,
        )
        .expect_err("magic downgrade must fail authentication");
        assert!(matches!(
            err,
            RamBlobError::AuthenticationFailed { chunk_index: 0 }
        ));
    }

    #[test]
    fn cwram02_enforces_strict_bounded_decompression_limit() {
        let dek = generate_ephemeral_dek();
        let aad = sample_aad();
        let chunk_size = MIN_CHUNK_BYTES;
        let base_nonce = [0x42_u8; BASE_NONCE_BYTES];
        let header = RamBlobHeader {
            format_version: RamBlobFormatVersion::V2,
            chunk_size,
            base_nonce,
            wrapped_dek: "vault:v1:bomb".to_owned(),
        };
        let mut wire = Vec::new();
        header.write_to(&mut wire).expect("write header");

        // Craft a valid zstd frame that expands to chunk_size + 1 bytes while
        // its compressed size is tiny (fits well within chunk_size).
        let oversized_plain = vec![0x00_u8; chunk_size as usize + 1];
        let compressed = ruzstd::encoding::compress_to_vec(
            oversized_plain.as_slice(),
            ruzstd::encoding::CompressionLevel::Fastest,
        );
        assert!(compressed.len() < chunk_size as usize);

        let mut inner = Vec::with_capacity(1 + compressed.len());
        inner.push(CHUNK_CODEC_ZSTD);
        inner.extend_from_slice(&compressed);

        let cipher = Aes256Gcm::new_from_slice(&dek[..]).unwrap();
        let nonce_bytes = chunk_nonce(&base_nonce, 0);
        let chunk_aad = aad.encode_chunk_aad_for_version(RamBlobFormatVersion::V2, 0, true);
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &inner,
                    aad: &chunk_aad,
                },
            )
            .unwrap();
        wire.push(CHUNK_FLAG_FINAL);
        wire.extend_from_slice(&(ct.len() as u32).to_le_bytes());
        wire.extend_from_slice(&ct);

        let err = decrypt_ram_stream(&mut io::Cursor::new(&wire), &mut Vec::new(), &dek, &aad)
            .expect_err("oversized zstd expansion must be rejected");
        assert!(matches!(
            err,
            RamBlobError::DecompressionLimitExceeded { chunk_index: 0 }
        ));
    }

    #[tokio::test]
    async fn sparse_bundle_round_trip_preserves_holes_and_cuts_blob_size() {
        use std::io::Seek as _;
        use std::sync::{Arc, Mutex};
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, Request, ResponseTemplate};

        let server = MockServer::start().await;
        let stored: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
        let put_ref = Arc::clone(&stored);
        Mock::given(method("PUT"))
            .and(path("/sparse-bundle"))
            .respond_with(move |req: &Request| {
                assert!(req.headers.get("content-length").is_some());
                *put_ref.lock().unwrap() = req.body.clone();
                ResponseTemplate::new(200)
            })
            .mount(&server)
            .await;

        let src_dir = tempfile::tempdir().unwrap();
        let hib_dir = src_dir
            .path()
            .join(super::super::hibernate::HIBERNATE_DIR_NAME);
        let ckpt_in = super::super::hibernate::vm_checkpoints_dir(src_dir.path())
            .join(crate::state::CHECKPOINT_IN);
        std::fs::create_dir_all(&hib_dir).unwrap();
        std::fs::create_dir_all(&ckpt_in).unwrap();

        // Create a 32 MiB sparse memory-ranges file with two 64 KiB non-zero extents.
        let logical_ram: u64 = 32 * 1024 * 1024;
        let extent_a_off: u64 = 1024 * 1024;
        let extent_b_off: u64 = 24 * 1024 * 1024;
        let extent_a = vec![0xab_u8; 64 * 1024];
        let extent_b: Vec<u8> = (0..64 * 1024).map(|i| (i % 251) as u8).collect();
        {
            let mut mem = std::fs::File::create(ckpt_in.join("memory-ranges")).unwrap();
            mem.set_len(logical_ram).unwrap();
            mem.seek(io::SeekFrom::Start(extent_a_off)).unwrap();
            mem.write_all(&extent_a).unwrap();
            mem.seek(io::SeekFrom::Start(extent_b_off)).unwrap();
            mem.write_all(&extent_b).unwrap();
            mem.sync_all().unwrap();
        }
        let record = super::super::hibernate::HibernateRecord {
            schema_version: 1,
            restore_generation: 21,
            checkpoint_id: uuid::Uuid::new_v4(),
            source_generation: 3,
            config_sha256: "a".repeat(64),
            state_sha256: "b".repeat(64),
            setup_disk_bytes: None,
            cw_runtime_catalog_generation: None,
            daemon_vsock_port: 7777,
            vmm_sha256: "c".repeat(64),
            runtime_image_digest: "sha256:sparse".to_owned(),
            workspace_image: "ghcr.io/codewiresh/workspace:1".to_owned(),
            image_disk_id: "img-1".to_owned(),
            build_id: "build-1".to_owned(),
            vcpus: 2,
            memory_mib: 32,
            egress_mode: "broker".to_owned(),
            docker: false,
            unified_disk: true,
            memory_bytes: logical_ram,
        };
        std::fs::write(
            hib_dir.join(super::super::hibernate::RECORD_FILE_NAME),
            serde_json::to_vec(&record).unwrap(),
        )
        .unwrap();
        std::fs::write(ckpt_in.join("config.json"), b"{\"vcpus\":2}").unwrap();
        std::fs::write(ckpt_in.join("state.json"), b"{\"state\":\"sparse\"}").unwrap();

        let dek = generate_ephemeral_dek();
        let aad = sample_aad();
        let upload_grant = RamBlobUploadGrant {
            presigned_put_url: url::Url::parse(&format!("{}/sparse-bundle", server.uri())).unwrap(),
            dek: dek.clone(),
            wrapped_dek: "vault:v1:sparse-dek".to_owned(),
            aad: aad.clone(),
            multipart: None,
        };
        let stats = upload_hibernate_bundle(src_dir.path(), &upload_grant)
            .await
            .expect("sparse upload");
        let blob = stored.lock().unwrap().clone();
        assert_eq!(&blob[..8], &RAM_BLOB_MAGIC_V2);
        assert_eq!(blob.len() as u64, stats.ciphertext_bytes);
        // 32 MiB logical RAM with two 64 KiB extents must compress far below 50%.
        assert!(
            stats.ciphertext_bytes < logical_ram / 10,
            "expected >90% reduction on sparse 32 MiB RAM, got {} bytes",
            stats.ciphertext_bytes
        );

        Mock::given(method("GET"))
            .and(path("/sparse-bundle"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(blob))
            .mount(&server)
            .await;

        let dst_dir = tempfile::tempdir().unwrap();
        let download_grant = RamBlobDownloadGrant {
            presigned_get_url: url::Url::parse(&format!("{}/sparse-bundle", server.uri())).unwrap(),
            dek,
            aad,
        };
        let (header, _) = download_hibernate_bundle(dst_dir.path(), &download_grant)
            .await
            .expect("sparse download");
        assert_eq!(header.format_version, RamBlobFormatVersion::V2);

        let restored_path = super::super::hibernate::vm_checkpoints_dir(dst_dir.path())
            .join(crate::state::CHECKPOINT_IN)
            .join("memory-ranges");
        assert_eq!(
            std::fs::metadata(&restored_path).unwrap().len(),
            logical_ram
        );
        let mut restored = std::fs::File::open(&restored_path).unwrap();
        let mut buf_a = vec![0u8; extent_a.len()];
        restored.seek(io::SeekFrom::Start(extent_a_off)).unwrap();
        restored.read_exact(&mut buf_a).unwrap();
        assert_eq!(buf_a, extent_a);

        let mut buf_b = vec![0u8; extent_b.len()];
        restored.seek(io::SeekFrom::Start(extent_b_off)).unwrap();
        restored.read_exact(&mut buf_b).unwrap();
        assert_eq!(buf_b, extent_b);

        // Spot-check that hole regions read back as zero.
        let mut hole_probe = vec![0xff_u8; 4096];
        restored.seek(io::SeekFrom::Start(4 * 1024 * 1024)).unwrap();
        restored.read_exact(&mut hole_probe).unwrap();
        assert!(hole_probe.iter().all(|&b| b == 0));
    }

    #[tokio::test]
    async fn legacy_cwram01_cwbndl1_bundle_decodes_cleanly() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let record = super::super::hibernate::HibernateRecord {
            schema_version: 1,
            restore_generation: 9,
            checkpoint_id: uuid::Uuid::new_v4(),
            source_generation: 1,
            config_sha256: "a".repeat(64),
            state_sha256: "b".repeat(64),
            setup_disk_bytes: None,
            cw_runtime_catalog_generation: None,
            daemon_vsock_port: 7777,
            vmm_sha256: "c".repeat(64),
            runtime_image_digest: "sha256:v1".to_owned(),
            workspace_image: "ghcr.io/codewiresh/workspace:1".to_owned(),
            image_disk_id: "img-1".to_owned(),
            build_id: "build-1".to_owned(),
            vcpus: 2,
            memory_mib: 512,
            egress_mode: "broker".to_owned(),
            docker: false,
            unified_disk: true,
            memory_bytes: 16,
        };
        let record_bytes = serde_json::to_vec(&record).unwrap();
        let entries: [(&str, &[u8]); 4] = [
            ("hibernate/record.json", &record_bytes),
            ("checkpoints/in/config.json", b"{\"vcpus\":2}"),
            ("checkpoints/in/state.json", b"{\"state\":\"v1\"}"),
            ("checkpoints/in/memory-ranges", b"0123456789abcdef"),
        ];
        let mut legacy_bundle = Vec::new();
        legacy_bundle.extend_from_slice(&HIBERNATE_BUNDLE_MAGIC);
        legacy_bundle.extend_from_slice(&(entries.len() as u32).to_be_bytes());
        for (name, body) in entries {
            legacy_bundle.extend_from_slice(&(name.len() as u16).to_be_bytes());
            legacy_bundle.extend_from_slice(name.as_bytes());
            legacy_bundle.extend_from_slice(&(body.len() as u64).to_be_bytes());
            legacy_bundle.extend_from_slice(body);
        }

        let dek = generate_ephemeral_dek();
        let aad = sample_aad();
        let mut encrypted_v1 = Vec::new();
        encrypt_ram_stream(
            &mut io::Cursor::new(&legacy_bundle),
            &mut encrypted_v1,
            &dek,
            "vault:v1:legacy",
            &aad,
            MIN_CHUNK_BYTES,
        )
        .expect("encrypt legacy v1");
        assert_eq!(&encrypted_v1[..8], &RAM_BLOB_MAGIC);

        Mock::given(method("GET"))
            .and(path("/legacy-bundle"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(encrypted_v1))
            .mount(&server)
            .await;

        let dst_dir = tempfile::tempdir().unwrap();
        let download_grant = RamBlobDownloadGrant {
            presigned_get_url: url::Url::parse(&format!("{}/legacy-bundle", server.uri())).unwrap(),
            dek,
            aad,
        };
        let (header, _) = download_hibernate_bundle(dst_dir.path(), &download_grant)
            .await
            .expect("legacy v1 bundle download");
        assert_eq!(header.format_version, RamBlobFormatVersion::V1);
        assert_eq!(
            std::fs::read(
                super::super::hibernate::vm_checkpoints_dir(dst_dir.path())
                    .join(crate::state::CHECKPOINT_IN)
                    .join("memory-ranges")
            )
            .unwrap(),
            b"0123456789abcdef"
        );
    }
}
