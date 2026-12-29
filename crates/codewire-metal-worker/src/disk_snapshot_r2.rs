//! Sparse, zstd-compressed, AEAD-encrypted disk snapshot transfer (`CWDS01\0\0`)
//! for portable Metal V2 disk snapshots backed by Cloudflare R2 (#8109).
//!
//! Security invariants:
//! - `cw-metal-worker` never holds broad R2 or OpenBao credentials; it receives
//!   only one-shot, single-object presigned URLs and an ephemeral 256-bit DEK
//!   held in [`zeroize::Zeroizing`] memory and redacted from `Debug`.
//! - Every chunk is encrypted with AES-256-GCM using a 96-bit nonce
//!   `base_nonce (8B) || record_index.to_be_bytes() (4B)` and canonical AAD
//!   binding `(domain_prefix, organization_id, capture_name, logical_size_bytes,
//!   record_index, disk_offset, plaintext_len, compressed_len, record_flags)`.
//! - A mandatory authenticated EOF sentinel record (`record_flags = 0x01`)
//!   binds the final `record_index` and `logical_size_bytes`, defeating silent
//!   truncation, chunk reordering, duplication, offset tampering, and trailing
//!   bytes.
//! - Sparse holes (`SEEK_DATA`/`SEEK_HOLE`) and all-zero chunks are omitted on
//!   upload and preserved as sparse extents on XFS hydration via `set_len()`.

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::os::unix::fs::{FileExt as _, PermissionsExt as _};
use std::path::Path;
use std::time::Duration;

#[cfg(target_os = "linux")]
use std::os::unix::fs::OpenOptionsExt as _;
#[cfg(target_os = "linux")]
use std::os::unix::io::AsRawFd as _;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use rand::RngCore as _;
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use crate::error::WorkerError;
use crate::types::{
    CaptureDiskR2MultipartGrant, HydrateCaptureDiskR2Request, UploadCaptureDiskR2Request,
    UploadCaptureDiskR2Response, validate_vm_id,
};
use crate::uffd_r2::{
    R2_AEAD_TAG_BYTES, R2_AES_256_KEY_BYTES, R2_BASE_NONCE_BYTES, decode_r2_dek_hex,
    validate_org_id,
};
use crate::uffd_zstd::{compress_zstd_level1, decompress_zstd_bounded};

/// Fixed 8-byte binary header magic for sparse AEAD-encrypted disk snapshots.
pub const DISK_SNAPSHOT_MAGIC: [u8; 8] = *b"CWDS01\0\0";
/// Fixed file header size: 8B magic + 8B logical_size + 4B chunk_size + 8B base_nonce + 4B flags.
pub const DISK_SNAPSHOT_HEADER_BYTES: usize = 32;
/// Fixed per-record frame header size: 8B disk_offset + 4B plaintext_len + 4B compressed_len + 1B flags.
pub const DISK_SNAPSHOT_RECORD_HEADER_BYTES: usize = 17;
/// Default plaintext chunk size (4 MiB).
pub const DEFAULT_DISK_CHUNK_BYTES: u32 = 4 * 1024 * 1024;
/// Minimum permitted chunk size (4 KiB).
pub const MIN_DISK_CHUNK_BYTES: u32 = 4 * 1024;
/// Maximum permitted chunk size (16 MiB).
pub const MAX_DISK_CHUNK_BYTES: u32 = 16 * 1024 * 1024;
/// Threshold above which uploads switch from single-part PUT to S3 Multipart Upload (4 GiB).
pub const SINGLE_PART_PUT_THRESHOLD_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// Hard upper bound on a single S3 Multipart Upload part size (128 MiB) to cap
/// per-part heap allocation.
pub const MAX_MULTIPART_PART_BYTES: u64 = 128 * 1024 * 1024;
/// Hard upper bound on `logical_size_bytes` admitted from an unauthenticated
/// `CWDS01\0\0` header before calling `set_len()` (1 TiB).
pub const MAX_LOGICAL_DISK_BYTES: u64 = 1024 * 1024 * 1024 * 1024;
/// Hard upper bound on streamed `download.cwds` ciphertext bytes before
/// aborting the download (1 TiB + 64 MiB framing headroom).
pub const MAX_DOWNLOAD_CWDS_BYTES: u64 = MAX_LOGICAL_DISK_BYTES + 64 * 1024 * 1024;

const RECORD_FLAG_DATA: u8 = 0x00;
const RECORD_FLAG_EOF: u8 = 0x01;
const AAD_DOMAIN_PREFIX: &[u8] = b"cwdisksnap-v1\0";
const TRANSFER_TIMEOUT: Duration = Duration::from_secs(300);

/// Summary produced when sealing a sparse disk image into `CWDS01\0\0`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedDiskStats {
    pub logical_size_bytes: u64,
    pub ciphertext_bytes: u64,
    pub sha256_hex: String,
    pub chunk_count: u32,
}

/// Summary produced when decrypting and hydrating a `CWDS01\0\0` stream into a
/// sparse disk image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HydratedDiskStats {
    pub logical_size_bytes: u64,
    pub ciphertext_bytes: u64,
    pub sha256_hex: String,
    pub chunk_count: u32,
}

fn validate_presigned_url(raw: &str) -> Result<reqwest::Url, WorkerError> {
    let parsed = reqwest::Url::parse(raw.trim())
        .map_err(|err| WorkerError::InvalidRequest(format!("invalid presigned R2 URL: {err}")))?;
    let is_loopback = matches!(parsed.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"));
    if parsed.scheme() != "https" && !(parsed.scheme() == "http" && is_loopback) {
        return Err(WorkerError::InvalidRequest(
            "presigned R2 URL must use https (http allowed only on loopback)".into(),
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(WorkerError::InvalidRequest(
            "presigned R2 URL must not embed credentials".into(),
        ));
    }
    Ok(parsed)
}

fn build_transfer_client(url: &reqwest::Url) -> Result<reqwest::Client, WorkerError> {
    let builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(TRANSFER_TIMEOUT);
    let builder = if url.scheme() == "https" {
        let tls = codewire_tls::pq_client_config(true)
            .map_err(|err| WorkerError::Vmm(format!("build R2 TLS config: {err}")))?;
        builder.use_preconfigured_tls(tls)
    } else {
        builder
    };
    builder
        .build()
        .map_err(|err| WorkerError::Vmm(format!("build R2 HTTP client: {err}")))
}

fn derive_record_nonce(base_nonce: [u8; R2_BASE_NONCE_BYTES], record_index: u32) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[..R2_BASE_NONCE_BYTES].copy_from_slice(&base_nonce);
    nonce[R2_BASE_NONCE_BYTES..].copy_from_slice(&record_index.to_be_bytes());
    nonce
}

#[allow(clippy::too_many_arguments)]
fn encode_record_aad(
    organization_id: &str,
    capture_name: &str,
    logical_size_bytes: u64,
    record_index: u32,
    disk_offset: u64,
    plaintext_len: u32,
    compressed_len: u32,
    record_flags: u8,
) -> Result<Vec<u8>, WorkerError> {
    validate_org_id(organization_id)?;
    validate_vm_id(capture_name).map_err(WorkerError::InvalidRequest)?;
    let org_bytes = organization_id.as_bytes();
    let cap_bytes = capture_name.as_bytes();
    let org_len = u32::try_from(org_bytes.len())
        .map_err(|_| WorkerError::InvalidRequest("organization_id too long".into()))?;
    let cap_len = u32::try_from(cap_bytes.len())
        .map_err(|_| WorkerError::InvalidRequest("capture_name too long".into()))?;

    let mut out = Vec::with_capacity(
        AAD_DOMAIN_PREFIX.len() + 4 + org_bytes.len() + 4 + cap_bytes.len() + 8 + 4 + 8 + 4 + 4 + 1,
    );
    out.extend_from_slice(AAD_DOMAIN_PREFIX);
    out.extend_from_slice(&org_len.to_le_bytes());
    out.extend_from_slice(org_bytes);
    out.extend_from_slice(&cap_len.to_le_bytes());
    out.extend_from_slice(cap_bytes);
    out.extend_from_slice(&logical_size_bytes.to_le_bytes());
    out.extend_from_slice(&record_index.to_le_bytes());
    out.extend_from_slice(&disk_offset.to_le_bytes());
    out.extend_from_slice(&plaintext_len.to_le_bytes());
    out.extend_from_slice(&compressed_len.to_le_bytes());
    out.push(record_flags);
    Ok(out)
}

fn is_all_zero(buf: &[u8]) -> bool {
    let (chunks, rem) = buf.as_chunks::<8>();
    chunks.iter().all(|&c| u64::from_ne_bytes(c) == 0) && rem.iter().all(|&b| b == 0)
}

fn encode_sha256_hex(digest: [u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

#[cfg(target_os = "linux")]
fn seek_sparse(file: &File, offset: u64, whence: libc::c_int) -> io::Result<Option<u64>> {
    let off = libc::off_t::try_from(offset)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "sparse seek offset overflow"))?;
    // SAFETY: `file` is a live open descriptor; `lseek` does not dereference any pointer.
    let rc = unsafe { libc::lseek(file.as_raw_fd(), off, whence) };
    if rc < 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENXIO) {
            return Ok(None);
        }
        return Err(err);
    }
    u64::try_from(rc)
        .map(Some)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "negative lseek offset"))
}

struct HashingWriter<W: Write> {
    inner: W,
    hasher: Sha256,
    written: u64,
}

impl<W: Write> HashingWriter<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            written: 0,
        }
    }

    fn finish(mut self) -> io::Result<(u64, String)> {
        self.inner.flush()?;
        let digest: [u8; 32] = self.hasher.finalize().into();
        Ok((self.written, encode_sha256_hex(digest)))
    }
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        self.written = self.written.saturating_add(n as u64);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

struct HashingReader<R: Read> {
    inner: R,
    hasher: Sha256,
    read_bytes: u64,
}

impl<R: Read> HashingReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            read_bytes: 0,
        }
    }

    fn finish(self) -> (u64, String) {
        let digest: [u8; 32] = self.hasher.finalize().into();
        (self.read_bytes, encode_sha256_hex(digest))
    }
}

impl<R: Read> Read for HashingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.hasher.update(&buf[..n]);
        self.read_bytes = self.read_bytes.saturating_add(n as u64);
        Ok(n)
    }
}

/// Seal a sparse regular disk image at `src_disk_path` into `CWDS01\0\0` format
/// written to `dst_writer`.
pub fn seal_sparse_disk_to_writer<W: Write>(
    src_disk_path: &Path,
    organization_id: &str,
    capture_name: &str,
    dek: &[u8; R2_AES_256_KEY_BYTES],
    chunk_size_bytes: u32,
    dst_writer: W,
) -> Result<SealedDiskStats, WorkerError> {
    validate_org_id(organization_id)?;
    validate_vm_id(capture_name).map_err(WorkerError::InvalidRequest)?;
    if !(MIN_DISK_CHUNK_BYTES..=MAX_DISK_CHUNK_BYTES).contains(&chunk_size_bytes) {
        return Err(WorkerError::InvalidRequest(format!(
            "chunk_size_bytes {chunk_size_bytes} out of bounds ({MIN_DISK_CHUNK_BYTES}..={MAX_DISK_CHUNK_BYTES})"
        )));
    }

    let meta = fs::symlink_metadata(src_disk_path).map_err(WorkerError::Io)?;
    if !meta.file_type().is_file() {
        return Err(WorkerError::InvalidRequest(format!(
            "refusing non-regular disk file {}",
            src_disk_path.display()
        )));
    }
    let src_file = {
        #[cfg(target_os = "linux")]
        {
            OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(src_disk_path)
                .map_err(WorkerError::Io)?
        }
        #[cfg(not(target_os = "linux"))]
        {
            File::open(src_disk_path).map_err(WorkerError::Io)?
        }
    };
    let logical_size_bytes = src_file.metadata().map_err(WorkerError::Io)?.len();

    let mut base_nonce = [0u8; R2_BASE_NONCE_BYTES];
    rand::rngs::OsRng.fill_bytes(&mut base_nonce);

    let cipher = Aes256Gcm::new_from_slice(dek)
        .map_err(|_| WorkerError::Vmm("failed to initialize AES-256-GCM cipher".into()))?;

    let mut writer = HashingWriter::new(BufWriter::new(dst_writer));
    let mut header = [0u8; DISK_SNAPSHOT_HEADER_BYTES];
    header[0..8].copy_from_slice(&DISK_SNAPSHOT_MAGIC);
    header[8..16].copy_from_slice(&logical_size_bytes.to_le_bytes());
    header[16..20].copy_from_slice(&chunk_size_bytes.to_le_bytes());
    header[20..28].copy_from_slice(&base_nonce);
    header[28..32].copy_from_slice(&0u32.to_le_bytes());
    writer.write_all(&header).map_err(WorkerError::Io)?;

    let mut record_index: u32 = 0;
    let mut buf = vec![0u8; chunk_size_bytes as usize];

    const SPARSE_ZERO_BLOCK_BYTES: usize = 4096;

    let mut emit_nonzero_slice = |disk_pos: u64, data: &[u8]| -> Result<(), WorkerError> {
        let compressed = compress_zstd_level1(data);
        let plaintext_len = u32::try_from(data.len())
            .map_err(|_| WorkerError::Vmm("disk chunk plaintext length overflow".into()))?;
        let compressed_len = u32::try_from(compressed.len())
            .map_err(|_| WorkerError::Vmm("disk chunk compressed length overflow".into()))?;
        let aad = encode_record_aad(
            organization_id,
            capture_name,
            logical_size_bytes,
            record_index,
            disk_pos,
            plaintext_len,
            compressed_len,
            RECORD_FLAG_DATA,
        )?;
        let nonce = derive_record_nonce(base_nonce, record_index);
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &compressed,
                    aad: &aad,
                },
            )
            .map_err(|_| WorkerError::Vmm("disk snapshot AEAD encryption failed".into()))?;

        let mut rec_hdr = [0u8; DISK_SNAPSHOT_RECORD_HEADER_BYTES];
        rec_hdr[0..8].copy_from_slice(&disk_pos.to_le_bytes());
        rec_hdr[8..12].copy_from_slice(&plaintext_len.to_le_bytes());
        rec_hdr[12..16].copy_from_slice(&compressed_len.to_le_bytes());
        rec_hdr[16] = RECORD_FLAG_DATA;
        writer.write_all(&rec_hdr).map_err(WorkerError::Io)?;
        writer.write_all(&ciphertext).map_err(WorkerError::Io)?;

        record_index = record_index
            .checked_add(1)
            .ok_or_else(|| WorkerError::Vmm("disk snapshot record count overflow".into()))?;
        Ok(())
    };

    let mut write_data_range = |start: u64, end: u64| -> Result<(), WorkerError> {
        let mut pos = start;
        while pos < end {
            let want = usize::try_from((end - pos).min(u64::from(chunk_size_bytes)))
                .unwrap_or(chunk_size_bytes as usize);
            let slice = &mut buf[..want];
            src_file
                .read_exact_at(slice, pos)
                .map_err(WorkerError::Io)?;

            // Skip all-zero 4 KiB blocks within each read window and emit one
            // record per contiguous non-zero run so sparse holes survive R2
            // round-trips without inflating snapshot bytes.
            let mut cursor = 0usize;
            while cursor < want {
                let mut run_start = None;
                while cursor < want {
                    let block_end = (cursor + SPARSE_ZERO_BLOCK_BYTES).min(want);
                    if !is_all_zero(&slice[cursor..block_end]) {
                        run_start = Some(cursor);
                        cursor = block_end;
                        break;
                    }
                    cursor = block_end;
                }
                let Some(start_idx) = run_start else {
                    break;
                };
                let mut run_end = cursor;
                while cursor < want {
                    let block_end = (cursor + SPARSE_ZERO_BLOCK_BYTES).min(want);
                    if is_all_zero(&slice[cursor..block_end]) {
                        break;
                    }
                    run_end = block_end;
                    cursor = block_end;
                }
                let run_pos = pos.saturating_add(u64::try_from(start_idx).unwrap_or(0));
                emit_nonzero_slice(run_pos, &slice[start_idx..run_end])?;
            }
            pos = pos.saturating_add(u64::try_from(want).unwrap_or(0));
        }
        Ok(())
    };

    #[cfg(target_os = "linux")]
    {
        let mut offset = 0u64;
        while offset < logical_size_bytes {
            let Some(start) =
                seek_sparse(&src_file, offset, libc::SEEK_DATA).map_err(WorkerError::Io)?
            else {
                break;
            };
            let end = seek_sparse(&src_file, start, libc::SEEK_HOLE)
                .map_err(WorkerError::Io)?
                .unwrap_or(logical_size_bytes)
                .min(logical_size_bytes);
            write_data_range(start, end)?;
            offset = end;
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        write_data_range(0, logical_size_bytes)?;
    }

    // Write mandatory authenticated EOF sentinel record.
    let eof_aad = encode_record_aad(
        organization_id,
        capture_name,
        logical_size_bytes,
        record_index,
        logical_size_bytes,
        0,
        0,
        RECORD_FLAG_EOF,
    )?;
    let eof_nonce = derive_record_nonce(base_nonce, record_index);
    let eof_tag = cipher
        .encrypt(
            Nonce::from_slice(&eof_nonce),
            Payload {
                msg: b"",
                aad: &eof_aad,
            },
        )
        .map_err(|_| WorkerError::Vmm("disk snapshot EOF AEAD encryption failed".into()))?;
    let mut eof_hdr = [0u8; DISK_SNAPSHOT_RECORD_HEADER_BYTES];
    eof_hdr[0..8].copy_from_slice(&logical_size_bytes.to_le_bytes());
    eof_hdr[8..12].copy_from_slice(&0u32.to_le_bytes());
    eof_hdr[12..16].copy_from_slice(&0u32.to_le_bytes());
    eof_hdr[16] = RECORD_FLAG_EOF;
    writer.write_all(&eof_hdr).map_err(WorkerError::Io)?;
    writer.write_all(&eof_tag).map_err(WorkerError::Io)?;

    let (ciphertext_bytes, sha256_hex) = writer.finish().map_err(WorkerError::Io)?;
    Ok(SealedDiskStats {
        logical_size_bytes,
        ciphertext_bytes,
        sha256_hex,
        chunk_count: record_index,
    })
}

/// Decrypt, authenticate, decompress, and hydrate a `CWDS01\0\0` stream into a
/// new sparse regular file at `dst_disk_path`.
pub fn hydrate_sparse_disk_from_reader<R: Read>(
    src_reader: R,
    dst_disk_path: &Path,
    organization_id: &str,
    capture_name: &str,
    dek: &[u8; R2_AES_256_KEY_BYTES],
    expected_sha256_hex: Option<&str>,
) -> Result<HydratedDiskStats, WorkerError> {
    validate_org_id(organization_id)?;
    validate_vm_id(capture_name).map_err(WorkerError::InvalidRequest)?;

    if let Some(parent) = dst_disk_path.parent() {
        fs::create_dir_all(parent).map_err(WorkerError::Io)?;
    }

    let mut reader = HashingReader::new(BufReader::new(src_reader));
    let mut header = [0u8; DISK_SNAPSHOT_HEADER_BYTES];
    reader.read_exact(&mut header).map_err(|err| {
        WorkerError::EpochFencingViolation(format!("truncated disk snapshot header: {err}"))
    })?;
    if header[0..8] != DISK_SNAPSHOT_MAGIC {
        return Err(WorkerError::EpochFencingViolation(
            "invalid disk snapshot magic".into(),
        ));
    }
    let logical_size_bytes = u64::from_le_bytes(header[8..16].try_into().expect("8 bytes"));
    if logical_size_bytes > MAX_LOGICAL_DISK_BYTES {
        return Err(WorkerError::EpochFencingViolation(format!(
            "disk snapshot logical_size_bytes {logical_size_bytes} exceeds cap {MAX_LOGICAL_DISK_BYTES}"
        )));
    }
    let chunk_size_bytes = u32::from_le_bytes(header[16..20].try_into().expect("4 bytes"));
    if !(MIN_DISK_CHUNK_BYTES..=MAX_DISK_CHUNK_BYTES).contains(&chunk_size_bytes) {
        return Err(WorkerError::EpochFencingViolation(format!(
            "disk snapshot chunk_size_bytes {chunk_size_bytes} out of bounds"
        )));
    }
    let mut base_nonce = [0u8; R2_BASE_NONCE_BYTES];
    base_nonce.copy_from_slice(&header[20..28]);
    let flags = u32::from_le_bytes(header[28..32].try_into().expect("4 bytes"));
    if flags != 0 {
        return Err(WorkerError::EpochFencingViolation(format!(
            "unsupported disk snapshot header flags {flags}"
        )));
    }

    let dst_file = {
        #[cfg(target_os = "linux")]
        {
            OpenOptions::new()
                .create_new(true)
                .write(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(dst_disk_path)
                .map_err(WorkerError::Io)?
        }
        #[cfg(not(target_os = "linux"))]
        {
            OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(dst_disk_path)
                .map_err(WorkerError::Io)?
        }
    };

    let hydrate_res = (|| -> Result<u32, WorkerError> {
        dst_file
            .set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(WorkerError::Io)?;
        dst_file
            .set_len(logical_size_bytes)
            .map_err(WorkerError::Io)?;

        let cipher = Aes256Gcm::new_from_slice(dek)
            .map_err(|_| WorkerError::Vmm("failed to initialize AES-256-GCM cipher".into()))?;
        let max_compressed_len = (chunk_size_bytes as usize).saturating_add(64 * 1024);

        let mut record_index: u32 = 0;
        let mut rec_hdr = [0u8; DISK_SNAPSHOT_RECORD_HEADER_BYTES];

        loop {
            match reader.read_exact(&mut rec_hdr) {
                Ok(()) => {}
                Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => {
                    return Err(WorkerError::EpochFencingViolation(
                        "disk snapshot stream truncated before authenticated EOF sentinel".into(),
                    ));
                }
                Err(err) => return Err(WorkerError::Io(err)),
            }

            let disk_offset = u64::from_le_bytes(rec_hdr[0..8].try_into().expect("8 bytes"));
            let plaintext_len = u32::from_le_bytes(rec_hdr[8..12].try_into().expect("4 bytes"));
            let compressed_len = u32::from_le_bytes(rec_hdr[12..16].try_into().expect("4 bytes"));
            let record_flags = rec_hdr[16];

            if record_flags == RECORD_FLAG_EOF {
                if disk_offset != logical_size_bytes || plaintext_len != 0 || compressed_len != 0 {
                    return Err(WorkerError::EpochFencingViolation(
                        "malformed disk snapshot EOF sentinel metadata".into(),
                    ));
                }
                let mut eof_tag = [0u8; R2_AEAD_TAG_BYTES];
                reader.read_exact(&mut eof_tag).map_err(|err| {
                    WorkerError::EpochFencingViolation(format!(
                        "truncated disk snapshot EOF tag: {err}"
                    ))
                })?;
                let aad = encode_record_aad(
                    organization_id,
                    capture_name,
                    logical_size_bytes,
                    record_index,
                    disk_offset,
                    0,
                    0,
                    RECORD_FLAG_EOF,
                )?;
                let nonce = derive_record_nonce(base_nonce, record_index);
                let plaintext = cipher
                    .decrypt(
                        Nonce::from_slice(&nonce),
                        Payload {
                            msg: &eof_tag,
                            aad: &aad,
                        },
                    )
                    .map_err(|_| {
                        WorkerError::EpochFencingViolation(
                            "disk snapshot EOF sentinel AEAD authentication failed".into(),
                        )
                    })?;
                if !plaintext.is_empty() {
                    return Err(WorkerError::EpochFencingViolation(
                        "disk snapshot EOF sentinel had non-empty payload".into(),
                    ));
                }
                break;
            }

            if record_flags != RECORD_FLAG_DATA {
                return Err(WorkerError::EpochFencingViolation(format!(
                    "unknown disk snapshot record flag {record_flags:#x}"
                )));
            }
            if plaintext_len == 0 || plaintext_len > chunk_size_bytes {
                return Err(WorkerError::EpochFencingViolation(format!(
                    "disk snapshot record {record_index} invalid plaintext_len {plaintext_len}"
                )));
            }
            let end_offset = disk_offset
                .checked_add(u64::from(plaintext_len))
                .ok_or_else(|| {
                    WorkerError::EpochFencingViolation("disk snapshot offset overflow".into())
                })?;
            if end_offset > logical_size_bytes {
                return Err(WorkerError::EpochFencingViolation(format!(
                    "disk snapshot record {record_index} exceeds logical_size_bytes"
                )));
            }
            if (compressed_len as usize) > max_compressed_len {
                return Err(WorkerError::EpochFencingViolation(format!(
                    "disk snapshot record {record_index} compressed_len {compressed_len} exceeds cap"
                )));
            }

            let ct_len = (compressed_len as usize)
                .checked_add(R2_AEAD_TAG_BYTES)
                .ok_or_else(|| {
                    WorkerError::EpochFencingViolation("ciphertext length overflow".into())
                })?;
            let mut ciphertext = vec![0u8; ct_len];
            reader.read_exact(&mut ciphertext).map_err(|err| {
                WorkerError::EpochFencingViolation(format!(
                    "truncated disk snapshot record {record_index}: {err}"
                ))
            })?;

            let aad = encode_record_aad(
                organization_id,
                capture_name,
                logical_size_bytes,
                record_index,
                disk_offset,
                plaintext_len,
                compressed_len,
                RECORD_FLAG_DATA,
            )?;
            let nonce = derive_record_nonce(base_nonce, record_index);
            let compressed = cipher
                .decrypt(
                    Nonce::from_slice(&nonce),
                    Payload {
                        msg: &ciphertext,
                        aad: &aad,
                    },
                )
                .map_err(|_| {
                    WorkerError::EpochFencingViolation(format!(
                        "disk snapshot AEAD authentication failed at record {record_index}"
                    ))
                })?;
            if compressed.len() != compressed_len as usize {
                return Err(WorkerError::EpochFencingViolation(format!(
                    "disk snapshot record {record_index} decrypted length mismatch"
                )));
            }

            let plaintext = decompress_zstd_bounded(&compressed, plaintext_len as usize)?;
            if plaintext.len() != plaintext_len as usize {
                return Err(WorkerError::EpochFencingViolation(format!(
                    "disk snapshot record {record_index} decompressed length {} != expected {plaintext_len}",
                    plaintext.len()
                )));
            }
            dst_file
                .write_all_at(&plaintext, disk_offset)
                .map_err(WorkerError::Io)?;

            record_index = record_index
                .checked_add(1)
                .ok_or_else(|| WorkerError::Vmm("disk snapshot record count overflow".into()))?;
        }

        // Refuse any trailing bytes after the authenticated EOF sentinel.
        let mut trailing = [0u8; 1];
        if reader.read(&mut trailing).map_err(WorkerError::Io)? != 0 {
            return Err(WorkerError::EpochFencingViolation(
                "disk snapshot contains trailing bytes after EOF sentinel".into(),
            ));
        }

        dst_file.sync_all().map_err(WorkerError::Io)?;
        Ok(record_index)
    })();

    let chunk_count = match hydrate_res {
        Ok(count) => count,
        Err(err) => {
            drop(dst_file);
            let _ = fs::remove_file(dst_disk_path);
            return Err(err);
        }
    };
    drop(dst_file);

    let (ciphertext_bytes, sha256_hex) = reader.finish();
    if let Some(expected) = expected_sha256_hex {
        let expected_trimmed = expected.trim().to_ascii_lowercase();
        if sha256_hex != expected_trimmed {
            let _ = fs::remove_file(dst_disk_path);
            return Err(WorkerError::EpochFencingViolation(format!(
                "disk snapshot SHA-256 mismatch: expected {expected_trimmed}, got {sha256_hex}"
            )));
        }
    }

    Ok(HydratedDiskStats {
        logical_size_bytes,
        ciphertext_bytes,
        sha256_hex,
        chunk_count,
    })
}

async fn upload_file_single_part(
    client: &reqwest::Client,
    put_url: &reqwest::Url,
    sealed_path: &Path,
    content_length: u64,
) -> Result<(), WorkerError> {
    let file = tokio::fs::File::open(sealed_path)
        .await
        .map_err(WorkerError::Io)?;
    let resp = client
        .put(put_url.clone())
        .header(reqwest::header::CONTENT_LENGTH, content_length)
        .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
        .body(reqwest::Body::from(file))
        .send()
        .await
        .map_err(|err| WorkerError::Vmm(format!("R2 presigned PUT failed: {err}")))?;
    if !resp.status().is_success() {
        return Err(WorkerError::Vmm(format!(
            "R2 presigned PUT returned HTTP {}",
            resp.status()
        )));
    }
    Ok(())
}

fn validate_multipart_grant(multipart: &CaptureDiskR2MultipartGrant) -> Result<(), WorkerError> {
    if multipart.part_size_bytes == 0
        || multipart.part_size_bytes > MAX_MULTIPART_PART_BYTES
        || multipart.part_urls.is_empty()
    {
        return Err(WorkerError::InvalidRequest(format!(
            "invalid multipart upload grant (part_size_bytes={}, part_count={})",
            multipart.part_size_bytes,
            multipart.part_urls.len()
        )));
    }
    Ok(())
}

fn validate_s3_etag(raw: &str) -> Result<String, WorkerError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 256 {
        return Err(WorkerError::Vmm(
            "R2 multipart PUT returned empty or overlong ETag header".into(),
        ));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'"' | b'-' | b'_' | b'.' | b':'))
    {
        return Err(WorkerError::Vmm(
            "R2 multipart PUT returned ETag containing disallowed characters".into(),
        ));
    }
    Ok(trimmed.to_owned())
}

async fn upload_file_multipart(
    client: &reqwest::Client,
    sealed_path: &Path,
    total_bytes: u64,
    multipart: &CaptureDiskR2MultipartGrant,
) -> Result<(), WorkerError> {
    validate_multipart_grant(multipart)?;
    let complete_url = validate_presigned_url(&multipart.complete_url)?;
    let abort_url = multipart
        .abort_url
        .as_deref()
        .map(validate_presigned_url)
        .transpose()?;

    let mut etags: Vec<(usize, String)> = Vec::new();
    let upload_res: Result<(), WorkerError> = async {
        let mut file = tokio::fs::File::open(sealed_path)
            .await
            .map_err(WorkerError::Io)?;
        let mut remaining = total_bytes;
        let mut part_idx = 0usize;
        while remaining > 0 {
            let raw_url = multipart.part_urls.get(part_idx).ok_or_else(|| {
                WorkerError::Vmm("sealed disk snapshot exceeded presigned multipart URLs".into())
            })?;
            let part_url = validate_presigned_url(raw_url)?;
            let part_len = remaining.min(multipart.part_size_bytes);
            let mut buf = vec![0u8; usize::try_from(part_len).unwrap_or(usize::MAX)];
            tokio::io::AsyncReadExt::read_exact(&mut file, &mut buf)
                .await
                .map_err(WorkerError::Io)?;
            let resp = client
                .put(part_url)
                .header(reqwest::header::CONTENT_LENGTH, part_len)
                .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
                .body(buf)
                .send()
                .await
                .map_err(|err| {
                    WorkerError::Vmm(format!(
                        "R2 multipart PUT part {} failed: {err}",
                        part_idx + 1
                    ))
                })?;
            if !resp.status().is_success() {
                return Err(WorkerError::Vmm(format!(
                    "R2 multipart PUT part {} returned HTTP {}",
                    part_idx + 1,
                    resp.status()
                )));
            }
            let raw_etag = resp
                .headers()
                .get(reqwest::header::ETAG)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| {
                    WorkerError::Vmm(format!(
                        "R2 multipart PUT part {} missing ETag header",
                        part_idx + 1
                    ))
                })?;
            let etag = validate_s3_etag(raw_etag)?;
            etags.push((part_idx + 1, etag));
            remaining -= part_len;
            part_idx += 1;
        }

        let mut xml = String::from("<CompleteMultipartUpload>");
        for (part_num, etag) in &etags {
            use std::fmt::Write as _;
            let _ = write!(
                &mut xml,
                "<Part><PartNumber>{part_num}</PartNumber><ETag>{etag}</ETag></Part>"
            );
        }
        xml.push_str("</CompleteMultipartUpload>");

        let resp = client
            .post(complete_url)
            .header(reqwest::header::CONTENT_TYPE, "application/xml")
            .body(xml)
            .send()
            .await
            .map_err(|err| WorkerError::Vmm(format!("R2 CompleteMultipartUpload failed: {err}")))?;
        if !resp.status().is_success() {
            return Err(WorkerError::Vmm(format!(
                "R2 CompleteMultipartUpload returned HTTP {}",
                resp.status()
            )));
        }
        Ok(())
    }
    .await;

    if upload_res.is_err()
        && let Some(abort_url) = abort_url
    {
        // Best-effort abort so R2 does not retain orphan multipart parts.
        let _ = client.delete(abort_url).send().await;
    }
    upload_res
}

/// Seal a kept capture's `state.raw` into `CWDS01\0\0` and upload it via the
/// orchestration-minted presigned R2 URL (or S3 Multipart Upload).
pub async fn upload_capture_disk_to_r2(
    src_disk_path: &Path,
    staging_root: &Path,
    node_name: &str,
    capture_name: &str,
    req: &UploadCaptureDiskR2Request,
) -> Result<UploadCaptureDiskR2Response, WorkerError> {
    validate_org_id(&req.organization_id)?;
    validate_vm_id(capture_name).map_err(WorkerError::InvalidRequest)?;
    let put_url = validate_presigned_url(&req.presigned_put_url)?;
    let dek: Zeroizing<[u8; R2_AES_256_KEY_BYTES]> = decode_r2_dek_hex(req.dek_hex.as_str())?;

    fs::create_dir_all(staging_root).map_err(WorkerError::Io)?;
    let sealed_path = staging_root.join(format!(
        ".upload-r2-{capture_name}-{}.cwds",
        uuid::Uuid::new_v4()
    ));

    let src_owned = src_disk_path.to_path_buf();
    let sealed_owned = sealed_path.clone();
    let org_owned = req.organization_id.clone();
    let cap_owned = capture_name.to_owned();

    let stats = tokio::task::spawn_blocking(move || {
        let out_file = {
            #[cfg(target_os = "linux")]
            {
                OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .mode(0o600)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                    .open(&sealed_owned)
                    .map_err(WorkerError::Io)?
            }
            #[cfg(not(target_os = "linux"))]
            {
                OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .open(&sealed_owned)
                    .map_err(WorkerError::Io)?
            }
        };
        out_file
            .set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(WorkerError::Io)?;
        seal_sparse_disk_to_writer(
            &src_owned,
            &org_owned,
            &cap_owned,
            &dek,
            DEFAULT_DISK_CHUNK_BYTES,
            out_file,
        )
    })
    .await
    .map_err(|err| WorkerError::Vmm(format!("disk snapshot seal task failed: {err}")))?;

    let stats = match stats {
        Ok(stats) => stats,
        Err(err) => {
            let _ = fs::remove_file(&sealed_path);
            return Err(err);
        }
    };

    let client = build_transfer_client(&put_url)?;
    let upload_res = if stats.ciphertext_bytes > SINGLE_PART_PUT_THRESHOLD_BYTES {
        match req.multipart.as_ref() {
            Some(mp) => upload_file_multipart(&client, &sealed_path, stats.ciphertext_bytes, mp).await,
            None => Err(WorkerError::InvalidRequest(
                "sealed disk snapshot exceeds 4 GiB single-part limit and no multipart grant was supplied".into(),
            )),
        }
    } else {
        upload_file_single_part(&client, &put_url, &sealed_path, stats.ciphertext_bytes).await
    };

    let _ = fs::remove_file(&sealed_path);
    upload_res?;

    Ok(UploadCaptureDiskR2Response {
        capture_name: capture_name.to_owned(),
        organization_id: req.organization_id.clone(),
        node_name: node_name.to_owned(),
        logical_size_bytes: stats.logical_size_bytes,
        ciphertext_bytes: stats.ciphertext_bytes,
        sha256_hex: stats.sha256_hex,
        chunk_count: stats.chunk_count,
    })
}

/// Download a `CWDS01\0\0` object from an orchestration-minted presigned R2 GET
/// URL, authenticate/decrypt/decompress it, and hydrate it into a sparse file
/// at `dst_disk_path`.
pub async fn download_and_hydrate_capture_disk_from_r2(
    dst_disk_path: &Path,
    staging_dir: &Path,
    capture_name: &str,
    req: &HydrateCaptureDiskR2Request,
) -> Result<HydratedDiskStats, WorkerError> {
    validate_org_id(&req.organization_id)?;
    validate_vm_id(capture_name).map_err(WorkerError::InvalidRequest)?;
    let get_url = validate_presigned_url(&req.presigned_get_url)?;
    let dek: Zeroizing<[u8; R2_AES_256_KEY_BYTES]> = decode_r2_dek_hex(req.dek_hex.as_str())?;

    let client = build_transfer_client(&get_url)?;
    let resp = client
        .get(get_url)
        .send()
        .await
        .map_err(|err| WorkerError::Vmm(format!("R2 presigned GET failed: {err}")))?;
    if !resp.status().is_success() {
        return Err(WorkerError::Vmm(format!(
            "R2 presigned GET returned HTTP {}",
            resp.status()
        )));
    }
    if let Some(content_len) = resp.content_length()
        && content_len > MAX_DOWNLOAD_CWDS_BYTES
    {
        return Err(WorkerError::EpochFencingViolation(format!(
            "R2 presigned GET Content-Length {content_len} exceeds cap {MAX_DOWNLOAD_CWDS_BYTES}"
        )));
    }

    let tmp_blob_path = staging_dir.join("download.cwds");
    let mut tmp_file = {
        let mut opts = tokio::fs::OpenOptions::new();
        opts.create_new(true).write(true).mode(0o600);
        #[cfg(target_os = "linux")]
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        opts.open(&tmp_blob_path).await.map_err(WorkerError::Io)?
    };
    let mut stream = resp.bytes_stream();
    let mut downloaded_bytes: u64 = 0;
    let download_res: Result<(), WorkerError> = async {
        while let Some(chunk) = futures::StreamExt::next(&mut stream).await {
            let bytes = chunk.map_err(|err| {
                WorkerError::Vmm(format!("R2 presigned GET stream failed: {err}"))
            })?;
            downloaded_bytes = downloaded_bytes
                .checked_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX))
                .ok_or_else(|| {
                    WorkerError::EpochFencingViolation("R2 download byte count overflow".into())
                })?;
            if downloaded_bytes > MAX_DOWNLOAD_CWDS_BYTES {
                return Err(WorkerError::EpochFencingViolation(format!(
                    "R2 presigned GET stream exceeded cap {MAX_DOWNLOAD_CWDS_BYTES} bytes"
                )));
            }
            tokio::io::AsyncWriteExt::write_all(&mut tmp_file, &bytes)
                .await
                .map_err(WorkerError::Io)?;
        }
        tokio::io::AsyncWriteExt::flush(&mut tmp_file)
            .await
            .map_err(WorkerError::Io)?;
        Ok(())
    }
    .await;
    drop(tmp_file);
    if let Err(err) = download_res {
        let _ = fs::remove_file(&tmp_blob_path);
        return Err(err);
    }

    let dst_owned = dst_disk_path.to_path_buf();
    let tmp_owned = tmp_blob_path.clone();
    let org_owned = req.organization_id.clone();
    let cap_owned = capture_name.to_owned();
    let expected_sha = req.expected_sha256_hex.clone();

    let res = tokio::task::spawn_blocking(move || {
        let reader = File::open(&tmp_owned).map_err(WorkerError::Io)?;
        hydrate_sparse_disk_from_reader(
            reader,
            &dst_owned,
            &org_owned,
            &cap_owned,
            &dek,
            expected_sha.as_deref(),
        )
    })
    .await
    .map_err(|err| WorkerError::Vmm(format!("disk snapshot hydrate task failed: {err}")))?;

    let _ = fs::remove_file(&tmp_blob_path);
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn test_dek() -> Zeroizing<[u8; R2_AES_256_KEY_BYTES]> {
        Zeroizing::new([0x42u8; R2_AES_256_KEY_BYTES])
    }

    #[test]
    fn sparse_disk_seal_and_hydrate_round_trip_preserves_holes_and_data() {
        let dir = tempfile::tempdir().expect("tempdir");
        let src = dir.path().join("src-state.raw");
        let dst = dir.path().join("dst-state.raw");

        // 16 MiB sparse file with two non-zero islands and large holes.
        let logical_size = 16 * 1024 * 1024u64;
        let f = File::create(&src).expect("create src");
        f.set_len(logical_size).expect("set_len");
        let island_a = vec![0xABu8; 8192];
        let island_b = b"codewire-portable-xfs-reflink-snapshot-marker".to_vec();
        f.write_all_at(&island_a, 4096).expect("write island A");
        f.write_all_at(&island_b, 12 * 1024 * 1024 + 512)
            .expect("write island B");
        f.sync_all().expect("sync src");
        drop(f);

        let dek = test_dek();
        let mut sealed = Vec::new();
        let seal_stats = seal_sparse_disk_to_writer(
            &src,
            "org-alpha",
            "cw-snap-abc123",
            &dek,
            1024 * 1024,
            &mut sealed,
        )
        .expect("seal sparse disk");

        assert_eq!(seal_stats.logical_size_bytes, logical_size);
        assert_eq!(seal_stats.chunk_count, 2);
        // Sparse + zstd compressed payload must be dramatically smaller than 16 MiB.
        assert!(
            sealed.len() < 4096,
            "expected compact sparse compressed stream, got {} bytes",
            sealed.len()
        );

        let hydrate_stats = hydrate_sparse_disk_from_reader(
            Cursor::new(&sealed),
            &dst,
            "org-alpha",
            "cw-snap-abc123",
            &dek,
            Some(&seal_stats.sha256_hex),
        )
        .expect("hydrate sparse disk");

        assert_eq!(hydrate_stats.logical_size_bytes, logical_size);
        assert_eq!(hydrate_stats.chunk_count, 2);
        assert_eq!(hydrate_stats.sha256_hex, seal_stats.sha256_hex);

        let dst_file = File::open(&dst).expect("open dst");
        assert_eq!(dst_file.metadata().expect("meta").len(), logical_size);

        let mut got_a = vec![0u8; island_a.len()];
        dst_file.read_exact_at(&mut got_a, 4096).expect("read A");
        assert_eq!(got_a, island_a);

        let mut got_b = vec![0u8; island_b.len()];
        dst_file
            .read_exact_at(&mut got_b, 12 * 1024 * 1024 + 512)
            .expect("read B");
        assert_eq!(got_b, island_b);

        let mut hole = vec![0xFFu8; 4096];
        dst_file
            .read_exact_at(&mut hole, 4 * 1024 * 1024)
            .expect("read hole");
        assert!(hole.iter().all(|&b| b == 0));
    }

    #[test]
    fn hydrate_rejects_wrong_org_wrong_capture_tamper_truncation_and_trailing_bytes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let src = dir.path().join("src.raw");
        let f = File::create(&src).expect("create");
        f.set_len(64 * 1024).expect("set_len");
        f.write_all_at(b"secret-tenant-disk-data", 0)
            .expect("write");
        drop(f);

        let dek = test_dek();
        let mut sealed = Vec::new();
        let stats = seal_sparse_disk_to_writer(
            &src,
            "org-alpha",
            "cw-snap-1",
            &dek,
            16 * 1024,
            &mut sealed,
        )
        .expect("seal");

        // Wrong org fails AEAD AAD check.
        let err = hydrate_sparse_disk_from_reader(
            Cursor::new(&sealed),
            &dir.path().join("wrong-org.raw"),
            "org-beta",
            "cw-snap-1",
            &dek,
            None,
        )
        .expect_err("wrong org must fail");
        assert!(matches!(err, WorkerError::EpochFencingViolation(_)));
        assert!(!dir.path().join("wrong-org.raw").exists());

        // Wrong capture_name fails AEAD AAD check.
        let err = hydrate_sparse_disk_from_reader(
            Cursor::new(&sealed),
            &dir.path().join("wrong-cap.raw"),
            "org-alpha",
            "cw-snap-2",
            &dek,
            None,
        )
        .expect_err("wrong capture must fail");
        assert!(matches!(err, WorkerError::EpochFencingViolation(_)));

        // Wrong DEK fails AEAD check.
        let wrong_dek = Zeroizing::new([0x99u8; R2_AES_256_KEY_BYTES]);
        let err = hydrate_sparse_disk_from_reader(
            Cursor::new(&sealed),
            &dir.path().join("wrong-dek.raw"),
            "org-alpha",
            "cw-snap-1",
            &wrong_dek,
            None,
        )
        .expect_err("wrong DEK must fail");
        assert!(matches!(err, WorkerError::EpochFencingViolation(_)));

        // Bit-flip tamper fails AEAD check.
        let mut tampered = sealed.clone();
        let mid = DISK_SNAPSHOT_HEADER_BYTES + DISK_SNAPSHOT_RECORD_HEADER_BYTES + 2;
        tampered[mid] ^= 0x01;
        let err = hydrate_sparse_disk_from_reader(
            Cursor::new(&tampered),
            &dir.path().join("tampered.raw"),
            "org-alpha",
            "cw-snap-1",
            &dek,
            None,
        )
        .expect_err("tampered ciphertext must fail");
        assert!(matches!(err, WorkerError::EpochFencingViolation(_)));

        // Truncated before EOF sentinel fails.
        let truncated = &sealed[..sealed.len() - 10];
        let err = hydrate_sparse_disk_from_reader(
            Cursor::new(truncated),
            &dir.path().join("truncated.raw"),
            "org-alpha",
            "cw-snap-1",
            &dek,
            None,
        )
        .expect_err("truncated stream must fail");
        assert!(matches!(err, WorkerError::EpochFencingViolation(_)));

        // Trailing bytes after EOF sentinel fail.
        let mut trailing = sealed.clone();
        trailing.push(0x00);
        let err = hydrate_sparse_disk_from_reader(
            Cursor::new(&trailing),
            &dir.path().join("trailing.raw"),
            "org-alpha",
            "cw-snap-1",
            &dek,
            None,
        )
        .expect_err("trailing bytes must fail");
        assert!(matches!(err, WorkerError::EpochFencingViolation(_)));

        // Wrong expected SHA-256 fails and removes partial file.
        let err = hydrate_sparse_disk_from_reader(
            Cursor::new(&sealed),
            &dir.path().join("bad-sha.raw"),
            "org-alpha",
            "cw-snap-1",
            &dek,
            Some(&"0".repeat(64)),
        )
        .expect_err("SHA-256 mismatch must fail");
        assert!(matches!(err, WorkerError::EpochFencingViolation(_)));
        assert!(!dir.path().join("bad-sha.raw").exists());

        // Sanity: valid SHA-256 still succeeds.
        hydrate_sparse_disk_from_reader(
            Cursor::new(&sealed),
            &dir.path().join("ok.raw"),
            "org-alpha",
            "cw-snap-1",
            &dek,
            Some(&stats.sha256_hex),
        )
        .expect("valid hydrate");
    }

    #[test]
    fn hardening_caps_logical_size_multipart_part_size_and_validates_etags() {
        let dir = tempfile::tempdir().expect("tempdir");
        let dek = test_dek();

        // Unauthenticated header claiming > MAX_LOGICAL_DISK_BYTES must fail before creating file.
        let mut fake_hdr = [0u8; DISK_SNAPSHOT_HEADER_BYTES];
        fake_hdr[0..8].copy_from_slice(&DISK_SNAPSHOT_MAGIC);
        fake_hdr[8..16].copy_from_slice(&(MAX_LOGICAL_DISK_BYTES + 4096).to_le_bytes());
        fake_hdr[16..20].copy_from_slice(&DEFAULT_DISK_CHUNK_BYTES.to_le_bytes());
        let dst = dir.path().join("oversized.raw");
        let err = hydrate_sparse_disk_from_reader(
            Cursor::new(&fake_hdr),
            &dst,
            "org-alpha",
            "cw-snap-1",
            &dek,
            None,
        )
        .expect_err("oversized logical_size_bytes must fail closed");
        assert!(matches!(err, WorkerError::EpochFencingViolation(_)));
        assert!(!dst.exists(), "must fail before creating output file");

        // Multipart part_size_bytes cap.
        let valid_grant = CaptureDiskR2MultipartGrant {
            upload_id: "u1".into(),
            part_size_bytes: 64 * 1024 * 1024,
            part_urls: vec!["https://example.invalid/part1".into()],
            complete_url: "https://example.invalid/complete".into(),
            abort_url: None,
        };
        validate_multipart_grant(&valid_grant).expect("valid 64 MiB part size");

        let mut huge_grant = valid_grant.clone();
        huge_grant.part_size_bytes = MAX_MULTIPART_PART_BYTES + 1;
        validate_multipart_grant(&huge_grant)
            .expect_err("part_size_bytes above cap must be rejected");

        let mut zero_grant = valid_grant;
        zero_grant.part_size_bytes = 0;
        validate_multipart_grant(&zero_grant).expect_err("zero part_size_bytes must be rejected");

        // ETag validation blocks XML injection while allowing standard S3/R2 ETags.
        assert_eq!(
            validate_s3_etag("\"d41d8cd98f00b204e9800998ecf8427e-2\"").expect("valid quoted etag"),
            "\"d41d8cd98f00b204e9800998ecf8427e-2\""
        );
        validate_s3_etag("").expect_err("empty etag rejected");
        validate_s3_etag("\"abc</ETag><Part>").expect_err("xml injection rejected");
        validate_s3_etag("\"abc&amp;\"").expect_err("ampersand rejected");
        validate_s3_etag(&"a".repeat(257)).expect_err("overlong etag rejected");
    }

    #[test]
    fn seal_and_hydrate_skips_4kib_zero_blocks_within_chunk() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let src = tmp.path().join("sparse-4k.raw");
        let dst = tmp.path().join("hydrated-4k.raw");

        // Allocate a 4 MiB file containing zeroes except two separated 4 KiB
        // blocks inside the same 4 MiB chunk.
        let total_len: usize = 4 * 1024 * 1024;
        let mut raw = vec![0u8; total_len];
        raw[4096..8192].fill(0x5A);
        raw[2 * 1024 * 1024..2 * 1024 * 1024 + 4096].fill(0xA5);
        fs::write(&src, &raw).expect("write source disk");

        let dek = [0x42u8; R2_AES_256_KEY_BYTES];
        let mut wire = Vec::new();
        let sealed = seal_sparse_disk_to_writer(
            &src,
            "org-sparse",
            "cw-snap-4k",
            &dek,
            4 * 1024 * 1024,
            &mut wire,
        )
        .expect("seal sparse disk");

        // Two separated 4 KiB non-zero blocks must emit 2 small records rather
        // than sealing the entire 4 MiB chunk.
        assert_eq!(sealed.chunk_count, 2);
        assert!(
            sealed.ciphertext_bytes < 16 * 1024,
            "expected tiny ciphertext for two 4 KiB blocks, got {} bytes",
            sealed.ciphertext_bytes
        );

        let hydrated = hydrate_sparse_disk_from_reader(
            wire.as_slice(),
            &dst,
            "org-sparse",
            "cw-snap-4k",
            &dek,
            Some(&sealed.sha256_hex),
        )
        .expect("hydrate sparse disk");
        assert_eq!(hydrated.logical_size_bytes, total_len as u64);
        assert_eq!(hydrated.chunk_count, 2);
        assert_eq!(fs::read(&dst).expect("read hydrated disk"), raw);
    }
}
