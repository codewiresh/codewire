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
use uuid::Uuid;
use zeroize::Zeroizing;

/// Fixed 8-byte binary header magic for encrypted Codewire RAM blobs.
pub const RAM_BLOB_MAGIC: [u8; 8] = *b"CWRAM01\0";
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

const CHUNK_FLAG_NON_FINAL: u8 = 0x00;
const CHUNK_FLAG_FINAL: u8 = 0x01;
const AAD_DOMAIN_PREFIX: &[u8] = b"cwram-v1\0";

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

    /// Canonical length-prefixed binary AAD for one chunk.
    pub fn encode_chunk_aad(&self, chunk_index: u32, is_final: bool) -> Vec<u8> {
        let org_bytes = self.org_id.as_bytes();
        let env_bytes = self.env_id.as_bytes();
        let mut out = Vec::with_capacity(
            AAD_DOMAIN_PREFIX.len() + 4 + org_bytes.len() + 4 + env_bytes.len() + 16 + 8 + 4 + 1,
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
        writer.write_all(&RAM_BLOB_MAGIC)?;
        writer.write_all(&self.chunk_size.to_le_bytes())?;
        writer.write_all(&self.base_nonce)?;
        writer.write_all(&dek_len.to_le_bytes())?;
        writer.write_all(dek_bytes)?;
        Ok(
            u64::try_from(RAM_BLOB_MAGIC.len() + 4 + BASE_NONCE_BYTES + 2 + dek_bytes.len())
                .unwrap_or(0),
        )
    }

    pub fn read_from<R: Read>(reader: &mut R) -> Result<Self, RamBlobError> {
        let mut fixed = [0_u8; 8 + 4 + BASE_NONCE_BYTES + 2];
        reader
            .read_exact(&mut fixed)
            .map_err(|_| RamBlobError::InvalidHeader("truncated header"))?;
        if fixed[..8] != RAM_BLOB_MAGIC {
            return Err(RamBlobError::InvalidHeader("magic mismatch"));
        }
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

/// Generates a fresh 256-bit DEK from the OS CSPRNG, zeroized on drop.
pub fn generate_ephemeral_dek() -> Zeroizing<[u8; AES_256_KEY_BYTES]> {
    let mut dek = Zeroizing::new([0_u8; AES_256_KEY_BYTES]);
    rand::rngs::OsRng.fill_bytes(dek.as_mut());
    dek
}

/// Encrypts `reader` into `writer` using streaming chunked AES-256-GCM bound
/// to `aad`, never holding more than one chunk in memory.
pub fn encrypt_ram_stream<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    dek: &[u8; AES_256_KEY_BYTES],
    wrapped_dek: &str,
    aad: &RamBlobAadBinding,
    chunk_size: u32,
) -> Result<RamBlobTransferStats, RamBlobError> {
    validate_chunk_size(chunk_size)?;
    validate_wrapped_dek(wrapped_dek)?;
    let mut base_nonce = [0_u8; BASE_NONCE_BYTES];
    rand::rngs::OsRng.fill_bytes(&mut base_nonce);
    let header = RamBlobHeader {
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
        let chunk_aad = aad.encode_chunk_aad(chunk_index, is_final);
        let ciphertext = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: &current[..current_len],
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

/// Decrypts and authenticates a streaming chunked AES-256-GCM RAM blob from
/// `reader` into `writer`, failing closed on any tamper, AAD mismatch,
/// truncation, or trailing bytes.
pub fn decrypt_ram_stream<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    dek: &[u8; AES_256_KEY_BYTES],
    aad: &RamBlobAadBinding,
) -> Result<(RamBlobHeader, RamBlobTransferStats), RamBlobError> {
    let header = RamBlobHeader::read_from(reader)?;
    let cipher = Aes256Gcm::new_from_slice(dek)
        .map_err(|_| RamBlobError::AuthenticationFailed { chunk_index: 0 })?;
    let max_ct_len = header
        .chunk_size
        .checked_add(AEAD_TAG_BYTES as u32)
        .ok_or(RamBlobError::InvalidChunkSize(header.chunk_size))?;
    let mut header_bytes =
        (RAM_BLOB_MAGIC.len() + 4 + BASE_NONCE_BYTES + 2 + header.wrapped_dek.len()) as u64;
    let mut plaintext_bytes: u64 = 0;
    let mut chunk_index: u32 = 0;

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
        if ct_len < AEAD_TAG_BYTES as u32 || ct_len > max_ct_len {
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
        let chunk_aad = aad.encode_chunk_aad(chunk_index, is_final);
        let plaintext = cipher
            .decrypt(
                nonce,
                Payload {
                    msg: &ciphertext,
                    aad: &chunk_aad,
                },
            )
            .map_err(|_| RamBlobError::AuthenticationFailed { chunk_index })?;
        writer.write_all(&plaintext)?;
        plaintext_bytes = plaintext_bytes.saturating_add(plaintext.len() as u64);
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

/// Encrypts `plaintext_path` chunk-by-chunk and streams ciphertext to the
/// single-object presigned `PUT` URL with redirects disabled, keeping memory
/// usage bounded to a small fixed number of chunks regardless of VM RAM size.
pub async fn upload_encrypted_ram_file(
    presigned_put_url: &url::Url,
    plaintext_path: &Path,
    dek: &Zeroizing<[u8; AES_256_KEY_BYTES]>,
    wrapped_dek: &str,
    aad: &RamBlobAadBinding,
) -> Result<RamBlobTransferStats, RamBlobError> {
    validate_presigned_url(presigned_put_url)?;
    let plaintext_path = plaintext_path.to_owned();
    let dek_copy = dek.clone();
    let wrapped_dek = wrapped_dek.to_owned();
    let aad = aad.clone();

    let (tx, rx) = tokio::sync::mpsc::channel::<Result<bytes::Bytes, io::Error>>(4);
    let encrypt_task = tokio::task::spawn_blocking(move || {
        let mut src = std::fs::File::open(&plaintext_path)?;
        let mut sink = ChannelWriter::new(tx);
        encrypt_ram_stream(
            &mut src,
            &mut sink,
            &dek_copy,
            &wrapped_dek,
            &aad,
            DEFAULT_CHUNK_BYTES,
        )
    });

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(PRESIGNED_TRANSFER_TIMEOUT)
        .build()
        .map_err(|e| RamBlobError::HttpTransfer(e.to_string()))?;
    let body = reqwest::Body::wrap_stream(tokio_stream::wrappers::ReceiverStream::new(rx));
    let resp = client
        .put(presigned_put_url.clone())
        .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
        .body(body)
        .send()
        .await
        .map_err(|e| RamBlobError::HttpTransfer(e.to_string()))?;
    let stats = encrypt_task
        .await
        .map_err(|e| RamBlobError::HttpTransfer(e.to_string()))??;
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

struct ChannelWriter {
    tx: tokio::sync::mpsc::Sender<Result<bytes::Bytes, io::Error>>,
}

impl ChannelWriter {
    fn new(tx: tokio::sync::mpsc::Sender<Result<bytes::Bytes, io::Error>>) -> Self {
        Self { tx }
    }
}

impl Write for ChannelWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        self.tx
            .blocking_send(Ok(bytes::Bytes::copy_from_slice(buf)))
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "upload stream closed"))?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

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
}
