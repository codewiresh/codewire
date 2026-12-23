//! Streaming bundle packing, S3 Multipart Upload, and zero-staging-copy
//! streaming unpack for encrypted raw-Block hibernate and live-snapshot RAM
//! blobs (#8023, #8177).

use std::io::{self, Read, Seek as _, Write};
use std::path::Path;

use super::{
    ChannelReader, DEFAULT_CHUNK_BYTES, HIBERNATE_BUNDLE_MAGIC, HIBERNATE_BUNDLE_MAGIC_V2,
    MAX_MULTIPART_PARTS, MAX_SINGLE_PART_PUT_BYTES, PRESIGNED_TRANSFER_TIMEOUT,
    RamBlobDownloadGrant, RamBlobError, RamBlobHeader, RamBlobMultipartUploadGrant,
    RamBlobTransferStats, RamBlobUploadGrant, create_unlinked_ciphertext_spool, decrypt_ram_stream,
    encrypt_ram_stream_v2, stream_file_body, validate_presigned_url,
};
use crate::pod_runtime::{hibernate, snapshot_checkpoint};

/// Maximum logical byte length permitted for one sparse bundle entry (256 GiB).
const MAX_SPARSE_ENTRY_BYTES: u64 = 256 * 1024 * 1024 * 1024;
/// Maximum number of sparse extents permitted for one bundle entry.
const MAX_SPARSE_EXTENTS: usize = 1_048_576;

const BUNDLE_RECORD_ENTRY: &str = "hibernate/record.json";
const BUNDLE_CONFIG_ENTRY: &str = "checkpoints/in/config.json";
const BUNDLE_STATE_ENTRY: &str = "checkpoints/in/state.json";
const BUNDLE_MEMORY_ENTRY: &str = "checkpoints/in/memory-ranges";

const SNAPSHOT_BUNDLE_RECORD_ENTRY: &str = "snapshot-checkpoint/record.json";
const SNAPSHOT_BUNDLE_CONFIG_ENTRY: &str = "checkpoints/snapshot/config.json";
const SNAPSHOT_BUNDLE_STATE_ENTRY: &str = "checkpoints/snapshot/state.json";
const SNAPSHOT_BUNDLE_MEMORY_ENTRY: &str = "checkpoints/snapshot/memory-ranges";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BundleKind {
    Hibernate,
    Snapshot,
}

fn bundle_entries(
    engine_root: &Path,
    kind: BundleKind,
) -> [(&'static str, std::path::PathBuf, u32); 4] {
    match kind {
        BundleKind::Hibernate => {
            let ckpt_in =
                hibernate::vm_checkpoints_dir(engine_root).join(crate::state::CHECKPOINT_IN);
            [
                (
                    BUNDLE_RECORD_ENTRY,
                    engine_root
                        .join(hibernate::HIBERNATE_DIR_NAME)
                        .join(hibernate::RECORD_FILE_NAME),
                    0o600,
                ),
                (BUNDLE_CONFIG_ENTRY, ckpt_in.join("config.json"), 0o400),
                (BUNDLE_STATE_ENTRY, ckpt_in.join("state.json"), 0o400),
                (BUNDLE_MEMORY_ENTRY, ckpt_in.join("memory-ranges"), 0o400),
            ]
        }
        BundleKind::Snapshot => {
            let ckpt_snap =
                hibernate::vm_checkpoints_dir(engine_root).join(crate::state::CHECKPOINT_SNAPSHOT);
            [
                (
                    SNAPSHOT_BUNDLE_RECORD_ENTRY,
                    engine_root
                        .join(snapshot_checkpoint::SNAPSHOT_CHECKPOINT_DIR_NAME)
                        .join(hibernate::RECORD_FILE_NAME),
                    0o600,
                ),
                (
                    SNAPSHOT_BUNDLE_CONFIG_ENTRY,
                    ckpt_snap.join("config.json"),
                    0o400,
                ),
                (
                    SNAPSHOT_BUNDLE_STATE_ENTRY,
                    ckpt_snap.join("state.json"),
                    0o400,
                ),
                (
                    SNAPSHOT_BUNDLE_MEMORY_ENTRY,
                    ckpt_snap.join("memory-ranges"),
                    0o400,
                ),
            ]
        }
    }
}

/// Enumerates allocated `(offset, len)` data extents of `file` using
/// `SEEK_DATA`/`SEEK_HOLE` on Linux, falling back to a single dense extent when
/// the underlying filesystem does not support sparse hole queries or has too
/// many fragmented extents.
#[cfg(target_os = "linux")]
fn enumerate_file_extents(file: &std::fs::File, logical_len: u64) -> io::Result<Vec<(u64, u64)>> {
    use std::os::fd::AsRawFd as _;

    if logical_len == 0 {
        return Ok(Vec::new());
    }
    let Ok(len_i64) = i64::try_from(logical_len) else {
        return Ok(vec![(0, logical_len)]);
    };
    let fd = file.as_raw_fd();
    let mut extents = Vec::new();
    let mut pos: i64 = 0;
    while pos < len_i64 {
        // SAFETY: `fd` is a valid open file descriptor borrowed from `file`,
        // and `lseek` with `SEEK_DATA` only queries file extent metadata.
        let data_start = unsafe { libc::lseek(fd, pos, libc::SEEK_DATA) };
        if data_start < 0 {
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::ENXIO) => break,
                Some(libc::EINVAL | libc::EOPNOTSUPP | libc::ESPIPE) => {
                    return Ok(vec![(0, logical_len)]);
                }
                _ => return Err(err),
            }
        }
        if data_start >= len_i64 {
            break;
        }
        // SAFETY: `fd` is a valid open file descriptor borrowed from `file`.
        let hole_start = unsafe { libc::lseek(fd, data_start, libc::SEEK_HOLE) };
        let data_end = if hole_start < 0 {
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::ENXIO) => len_i64,
                Some(libc::EINVAL | libc::EOPNOTSUPP | libc::ESPIPE) => {
                    return Ok(vec![(0, logical_len)]);
                }
                _ => return Err(err),
            }
        } else {
            hole_start.min(len_i64)
        };
        if data_end > data_start {
            extents.push((data_start as u64, (data_end - data_start) as u64));
            if extents.len() > MAX_SPARSE_EXTENTS {
                return Ok(vec![(0, logical_len)]);
            }
        }
        pos = data_end.max(data_start.saturating_add(1));
    }
    // SAFETY: `fd` is a valid open file descriptor borrowed from `file`.
    let _ = unsafe { libc::lseek(fd, 0, libc::SEEK_SET) };
    Ok(extents)
}

#[cfg(not(target_os = "linux"))]
fn enumerate_file_extents(_file: &std::fs::File, logical_len: u64) -> io::Result<Vec<(u64, u64)>> {
    Ok(if logical_len == 0 {
        Vec::new()
    } else {
        vec![(0, logical_len)]
    })
}

struct BundleEntryReader {
    prefix: std::io::Cursor<Vec<u8>>,
    file: std::fs::File,
    extents: std::collections::VecDeque<(u64, u64)>,
    current_extent_header: std::io::Cursor<[u8; 16]>,
    current_extent_remaining: u64,
}

struct BundleReader {
    header: std::io::Cursor<Vec<u8>>,
    entries: std::collections::VecDeque<BundleEntryReader>,
    current: Option<BundleEntryReader>,
}

impl BundleReader {
    fn open(engine_root: &Path, kind: BundleKind) -> io::Result<Self> {
        let mut entries = std::collections::VecDeque::new();
        for (name, path, _) in bundle_entries(engine_root, kind) {
            let file = std::fs::File::open(&path)?;
            let logical_len = file.metadata()?.len();
            let extents = enumerate_file_extents(&file, logical_len)?;
            let extent_count = u32::try_from(extents.len())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "too many extents"))?;
            let mut prefix = Vec::with_capacity(2 + name.len() + 8 + 4);
            prefix.extend_from_slice(&(name.len() as u16).to_be_bytes());
            prefix.extend_from_slice(name.as_bytes());
            prefix.extend_from_slice(&logical_len.to_be_bytes());
            prefix.extend_from_slice(&extent_count.to_be_bytes());
            let mut empty_extent_hdr = std::io::Cursor::new([0u8; 16]);
            empty_extent_hdr.set_position(16);
            entries.push_back(BundleEntryReader {
                prefix: std::io::Cursor::new(prefix),
                file,
                extents: extents.into(),
                current_extent_header: empty_extent_hdr,
                current_extent_remaining: 0,
            });
        }
        let mut header = Vec::with_capacity(12);
        header.extend_from_slice(&HIBERNATE_BUNDLE_MAGIC_V2);
        header.extend_from_slice(&(entries.len() as u32).to_be_bytes());
        Ok(Self {
            header: std::io::Cursor::new(header),
            entries,
            current: None,
        })
    }
}

impl Read for BundleReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let n = self.header.read(buf)?;
        if n > 0 {
            return Ok(n);
        }
        loop {
            if self.current.is_none() {
                let Some(next_entry) = self.entries.pop_front() else {
                    return Ok(0);
                };
                self.current = Some(next_entry);
            }
            let entry = self.current.as_mut().unwrap();
            let pn = entry.prefix.read(buf)?;
            if pn > 0 {
                return Ok(pn);
            }
            let hn = entry.current_extent_header.read(buf)?;
            if hn > 0 {
                return Ok(hn);
            }
            if entry.current_extent_remaining == 0 {
                let Some((offset, len)) = entry.extents.pop_front() else {
                    self.current = None;
                    continue;
                };
                entry.file.seek(io::SeekFrom::Start(offset))?;
                let mut hdr = [0u8; 16];
                hdr[..8].copy_from_slice(&offset.to_be_bytes());
                hdr[8..16].copy_from_slice(&len.to_be_bytes());
                entry.current_extent_header = std::io::Cursor::new(hdr);
                entry.current_extent_remaining = len;
                continue;
            }
            let max_read = usize::try_from(entry.current_extent_remaining.min(buf.len() as u64))
                .unwrap_or(buf.len());
            let fn_read = entry.file.read(&mut buf[..max_read])?;
            if fn_read == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "hibernate bundle source file truncated during upload",
                ));
            }
            entry.current_extent_remaining -= fn_read as u64;
            return Ok(fn_read);
        }
    }
}

/// Streams the 4 hibernate checkpoint files (`record.json`, `config.json`,
/// `state.json`, `memory-ranges`) directly through chunked AES-256-GCM into
/// R2 (via S3 Multipart Upload when `grant.multipart` is present, or a
/// fixed-`Content-Length` single-object `PUT` when <= 5 GiB).
pub async fn upload_hibernate_bundle(
    engine_root: &Path,
    grant: &RamBlobUploadGrant,
) -> Result<RamBlobTransferStats, RamBlobError> {
    upload_bundle(engine_root, grant, BundleKind::Hibernate).await
}

/// Streams the 4 live-snapshot checkpoint files (`snapshot-checkpoint/record.json`
/// and `checkpoints/snapshot/{config.json,state.json,memory-ranges}`) directly
/// through chunked AES-256-GCM into R2 for raw Block PVC live snapshots (#8177).
pub async fn upload_snapshot_bundle(
    engine_root: &Path,
    grant: &RamBlobUploadGrant,
) -> Result<RamBlobTransferStats, RamBlobError> {
    upload_bundle(engine_root, grant, BundleKind::Snapshot).await
}

async fn upload_bundle(
    engine_root: &Path,
    grant: &RamBlobUploadGrant,
    kind: BundleKind,
) -> Result<RamBlobTransferStats, RamBlobError> {
    if let Some(mp) = &grant.multipart {
        return upload_bundle_multipart(engine_root, grant, mp, kind).await;
    }
    validate_presigned_url(&grant.presigned_put_url)?;
    let src = BundleReader::open(engine_root, kind)?;
    let spool_dir = engine_root.to_owned();
    let dek_copy = grant.dek.clone();
    let wrapped_dek = grant.wrapped_dek.clone();
    let aad = grant.aad.clone();

    let (spool, stats) = tokio::task::spawn_blocking(move || {
        let mut src = src;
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
            "encrypted RAM bundle ({} bytes) exceeds 5 GiB single-part PUT limit; multipart upload grant required",
            stats.ciphertext_bytes
        )));
    }

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(PRESIGNED_TRANSFER_TIMEOUT)
        .build()
        .map_err(|e| RamBlobError::HttpTransfer(e.to_string()))?;
    let resp = client
        .put(grant.presigned_put_url.clone())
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

async fn upload_bundle_multipart(
    engine_root: &Path,
    grant: &RamBlobUploadGrant,
    mp: &RamBlobMultipartUploadGrant,
    kind: BundleKind,
) -> Result<RamBlobTransferStats, RamBlobError> {
    let part_size = usize::try_from(mp.part_size_bytes)
        .map_err(|_| RamBlobError::InvalidPresignedUrl("multipart part_size_bytes overflow"))?;
    if part_size == 0 || mp.part_urls.is_empty() || mp.part_urls.len() > MAX_MULTIPART_PARTS {
        return Err(RamBlobError::InvalidPresignedUrl(
            "invalid multipart upload grant",
        ));
    }
    for u in &mp.part_urls {
        validate_presigned_url(u)?;
    }
    validate_presigned_url(&mp.complete_url)?;
    if let Some(abort_url) = &mp.abort_url {
        validate_presigned_url(abort_url)?;
    }

    let src = BundleReader::open(engine_root, kind)?;
    let dek_copy = grant.dek.clone();
    let wrapped_dek = grant.wrapped_dek.clone();
    let aad = grant.aad.clone();

    // Capacity 1 keeps at most two fixed-size parts in memory at once.
    let (tx, mut rx) = tokio::sync::mpsc::channel::<bytes::Bytes>(1);
    let encrypt_task = tokio::task::spawn_blocking(move || {
        let mut src = src;
        let mut sink = PartChannelWriter::new(tx, part_size);
        let stats = encrypt_ram_stream_v2(
            &mut src,
            &mut sink,
            &dek_copy,
            &wrapped_dek,
            &aad,
            DEFAULT_CHUNK_BYTES,
        )?;
        sink.finish()?;
        Ok::<RamBlobTransferStats, RamBlobError>(stats)
    });

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(PRESIGNED_TRANSFER_TIMEOUT)
        .build()
        .map_err(|e| RamBlobError::HttpTransfer(e.to_string()))?;

    let upload_res = upload_multipart_parts(&client, &mut rx, &mp.part_urls).await;
    let completed_parts = match upload_res {
        Ok(parts) => parts,
        Err(err) => {
            drop(rx);
            abort_multipart_best_effort(&client, mp.abort_url.as_ref()).await;
            return Err(err);
        }
    };
    let stats = match encrypt_task
        .await
        .map_err(|e| RamBlobError::HttpTransfer(e.to_string()))
    {
        Ok(Ok(stats)) => stats,
        Ok(Err(err)) | Err(err) => {
            abort_multipart_best_effort(&client, mp.abort_url.as_ref()).await;
            return Err(err);
        }
    };

    let xml = format_complete_multipart_xml(&completed_parts);
    let complete_resp = client
        .post(mp.complete_url.clone())
        .header(reqwest::header::CONTENT_TYPE, "application/xml")
        .header(reqwest::header::CONTENT_LENGTH, xml.len())
        .body(xml)
        .send()
        .await
        .map_err(|e| RamBlobError::HttpTransfer(e.to_string()));
    match complete_resp {
        Ok(resp) if resp.status().is_success() => Ok(stats),
        Ok(resp) => {
            abort_multipart_best_effort(&client, mp.abort_url.as_ref()).await;
            Err(RamBlobError::HttpTransfer(format!(
                "multipart complete POST failed with HTTP {}",
                resp.status()
            )))
        }
        Err(err) => {
            abort_multipart_best_effort(&client, mp.abort_url.as_ref()).await;
            Err(err)
        }
    }
}

async fn upload_multipart_parts(
    client: &reqwest::Client,
    rx: &mut tokio::sync::mpsc::Receiver<bytes::Bytes>,
    part_urls: &[url::Url],
) -> Result<Vec<(usize, String)>, RamBlobError> {
    let mut completed_parts = Vec::new();
    while let Some(part_bytes) = rx.recv().await {
        let part_idx = completed_parts.len();
        let Some(part_url) = part_urls.get(part_idx) else {
            return Err(RamBlobError::HttpTransfer(format!(
                "multipart upload exceeded presigned part URL count ({})",
                part_urls.len()
            )));
        };
        let part_len = part_bytes.len();
        let resp = client
            .put(part_url.clone())
            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
            .header(reqwest::header::CONTENT_LENGTH, part_len)
            .body(part_bytes)
            .send()
            .await
            .map_err(|e| RamBlobError::HttpTransfer(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(RamBlobError::HttpTransfer(format!(
                "multipart part {} PUT failed with HTTP {}",
                part_idx + 1,
                resp.status()
            )));
        }
        let etag = resp
            .headers()
            .get(reqwest::header::ETAG)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                RamBlobError::HttpTransfer(format!(
                    "multipart part {} response missing ETag header",
                    part_idx + 1
                ))
            })?
            .to_owned();
        completed_parts.push((part_idx + 1, etag));
    }
    if completed_parts.is_empty() {
        return Err(RamBlobError::HttpTransfer(
            "multipart upload produced zero parts".to_owned(),
        ));
    }
    Ok(completed_parts)
}

async fn abort_multipart_best_effort(client: &reqwest::Client, abort_url: Option<&url::Url>) {
    if let Some(url) = abort_url {
        // Best-effort abort; R2 lifecycle/GC cleans up incomplete multipart uploads.
        let _ = client.delete(url.clone()).send().await;
    }
}

fn format_complete_multipart_xml(parts: &[(usize, String)]) -> String {
    let mut xml = String::from("<CompleteMultipartUpload>");
    for (part_number, etag) in parts {
        let escaped = etag
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;");
        xml.push_str(&format!(
            "<Part><PartNumber>{part_number}</PartNumber><ETag>{escaped}</ETag></Part>"
        ));
    }
    xml.push_str("</CompleteMultipartUpload>");
    xml
}

struct PartChannelWriter {
    tx: tokio::sync::mpsc::Sender<bytes::Bytes>,
    part_size: usize,
    buf: Vec<u8>,
}

impl PartChannelWriter {
    fn new(tx: tokio::sync::mpsc::Sender<bytes::Bytes>, part_size: usize) -> Self {
        Self {
            tx,
            part_size,
            buf: Vec::with_capacity(part_size.min(4 * 1024 * 1024)),
        }
    }

    fn finish(&mut self) -> io::Result<()> {
        if !self.buf.is_empty() {
            let chunk = std::mem::take(&mut self.buf);
            self.tx
                .blocking_send(bytes::Bytes::from(chunk))
                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "upload stream closed"))?;
        }
        Ok(())
    }
}

impl Write for PartChannelWriter {
    fn write(&mut self, mut src: &[u8]) -> io::Result<usize> {
        let total = src.len();
        while !src.is_empty() {
            let space = self.part_size.saturating_sub(self.buf.len());
            let take = src.len().min(space);
            self.buf.extend_from_slice(&src[..take]);
            src = &src[take..];
            if self.buf.len() == self.part_size {
                let full = std::mem::replace(
                    &mut self.buf,
                    Vec::with_capacity(self.part_size.min(4 * 1024 * 1024)),
                );
                self.tx
                    .blocking_send(bytes::Bytes::from(full))
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::BrokenPipe, "upload stream closed")
                    })?;
            }
        }
        Ok(total)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Streams, decrypts, and unpacks a hibernate or snapshot bundle directly from
/// R2 into `engine_root` (`hibernate/record.json`, `hibernate/generation`, and
/// `vms/<POD_VM_ID>/checkpoints/{in|snapshot}/{config.json,state.json,memory-ranges}`)
/// without staging a duplicate bundle copy on disk.
pub async fn download_hibernate_bundle(
    engine_root: &Path,
    grant: &RamBlobDownloadGrant,
) -> Result<(RamBlobHeader, RamBlobTransferStats), RamBlobError> {
    use futures::StreamExt as _;

    validate_presigned_url(&grant.presigned_get_url)?;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(PRESIGNED_TRANSFER_TIMEOUT)
        .build()
        .map_err(|e| RamBlobError::HttpTransfer(e.to_string()))?;
    let resp = client
        .get(grant.presigned_get_url.clone())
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
    let engine_root = engine_root.to_owned();
    let dek_copy = grant.dek.clone();
    let aad = grant.aad.clone();
    let decrypt_unpack_task = tokio::task::spawn_blocking(move || {
        let mut src = ChannelReader::new(rx);
        let mut unpacker = StreamingBundleUnpacker::new(engine_root.clone());
        let res = decrypt_ram_stream(&mut src, &mut unpacker, &dek_copy, &aad)
            .and_then(|(header, stats)| unpacker.finish().map(|()| (header, stats)));
        if res.is_err() {
            snapshot_checkpoint::clear_all_restore_artifacts(&engine_root);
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

    decrypt_unpack_task
        .await
        .map_err(|e| RamBlobError::HttpTransfer(e.to_string()))?
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BundleFormatVersion {
    V1Dense,
    V2Sparse,
}

enum UnpackPhase {
    Header {
        buf: [u8; 12],
        filled: usize,
    },
    EntryNameLen {
        buf: [u8; 2],
        filled: usize,
    },
    EntryName {
        buf: Vec<u8>,
        target: usize,
    },
    EntryLen {
        name: String,
        buf: [u8; 8],
        filled: usize,
    },
    EntryBody {
        file: std::fs::File,
        remaining: u64,
    },
    SparseExtentCount {
        file: std::fs::File,
        logical_len: u64,
        buf: [u8; 4],
        filled: usize,
    },
    SparseExtentHeader {
        file: std::fs::File,
        logical_len: u64,
        extents_left: u32,
        prev_end: u64,
        buf: [u8; 16],
        filled: usize,
    },
    SparseExtentBody {
        file: std::fs::File,
        logical_len: u64,
        extents_left: u32,
        prev_end: u64,
        remaining: u64,
    },
    Done,
}

struct StreamingBundleUnpacker {
    engine_root: std::path::PathBuf,
    format: Option<BundleFormatVersion>,
    phase: UnpackPhase,
    entries_done: u32,
    kind: Option<BundleKind>,
    entries: Option<[(&'static str, std::path::PathBuf, u32); 4]>,
    seen: [bool; 4],
    parse_error: Option<RamBlobError>,
}

impl StreamingBundleUnpacker {
    fn new(engine_root: std::path::PathBuf) -> Self {
        Self {
            engine_root,
            format: None,
            phase: UnpackPhase::Header {
                buf: [0u8; 12],
                filled: 0,
            },
            entries_done: 0,
            kind: None,
            entries: None,
            seen: [false; 4],
            parse_error: None,
        }
    }

    fn fail(&mut self, err: RamBlobError) -> io::Error {
        let msg = err.to_string();
        self.parse_error = Some(err);
        io::Error::new(io::ErrorKind::InvalidData, msg)
    }

    fn open_entry(&mut self, name: &str) -> Result<std::fs::File, io::Error> {
        use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};

        let active_entries = match self.entries.as_ref() {
            Some(existing) => existing,
            None => {
                let detected = if name.starts_with("snapshot-checkpoint/")
                    || name.starts_with("checkpoints/snapshot/")
                {
                    BundleKind::Snapshot
                } else {
                    BundleKind::Hibernate
                };
                self.kind = Some(detected);
                self.entries
                    .insert(bundle_entries(&self.engine_root, detected))
            }
        };
        let Some(slot) = active_entries
            .iter()
            .position(|(allowed, _, _)| *allowed == name)
        else {
            return Err(self.fail(RamBlobError::InvalidHeader(
                "unexpected hibernate bundle entry",
            )));
        };
        if self.seen[slot] {
            return Err(self.fail(RamBlobError::InvalidHeader(
                "duplicate hibernate bundle entry",
            )));
        }
        self.seen[slot] = true;
        let (_, dst_path, mode) = &active_entries[slot];
        if let Some(parent) = dst_path.parent() {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)?;
        }
        std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(*mode)
            .open(dst_path)
    }

    fn finish(self) -> Result<(), RamBlobError> {
        use std::os::unix::fs::OpenOptionsExt as _;

        if let Some(err) = self.parse_error {
            return Err(err);
        }
        if !matches!(self.phase, UnpackPhase::Done) {
            return Err(RamBlobError::TruncatedStream);
        }
        let active_entries = self
            .entries
            .as_ref()
            .ok_or(RamBlobError::InvalidHeader("empty checkpoint bundle"))?;
        let record_bytes = std::fs::read(&active_entries[0].1)?;
        let record: hibernate::HibernateRecord = serde_json::from_slice(&record_bytes)
            .map_err(|_| RamBlobError::InvalidHeader("invalid hibernate record in bundle"))?;
        let gen_dir = match self.kind.unwrap_or(BundleKind::Hibernate) {
            BundleKind::Hibernate => hibernate::HIBERNATE_DIR_NAME,
            BundleKind::Snapshot => snapshot_checkpoint::SNAPSHOT_CHECKPOINT_DIR_NAME,
        };
        let gen_path = self
            .engine_root
            .join(gen_dir)
            .join(hibernate::GENERATION_FILE_NAME);
        let mut gen_file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&gen_path)?;
        gen_file.write_all(format!("{}\n", record.restore_generation).as_bytes())?;
        gen_file.sync_all()?;
        Ok(())
    }
}

impl Write for StreamingBundleUnpacker {
    fn write(&mut self, mut input: &[u8]) -> io::Result<usize> {
        let total = input.len();
        while !input.is_empty() {
            match &mut self.phase {
                UnpackPhase::Header { buf, filled } => {
                    let take = input.len().min(buf.len() - *filled);
                    buf[*filled..*filled + take].copy_from_slice(&input[..take]);
                    *filled += take;
                    input = &input[take..];
                    if *filled == buf.len() {
                        if buf[..8] == HIBERNATE_BUNDLE_MAGIC {
                            self.format = Some(BundleFormatVersion::V1Dense);
                        } else if buf[..8] == HIBERNATE_BUNDLE_MAGIC_V2 {
                            self.format = Some(BundleFormatVersion::V2Sparse);
                        } else {
                            return Err(self.fail(RamBlobError::InvalidHeader(
                                "hibernate bundle magic mismatch",
                            )));
                        }
                        let count = u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]);
                        if count != 4 {
                            return Err(self.fail(RamBlobError::InvalidHeader(
                                "unexpected hibernate bundle entry count",
                            )));
                        }
                        self.phase = UnpackPhase::EntryNameLen {
                            buf: [0u8; 2],
                            filled: 0,
                        };
                    }
                }
                UnpackPhase::EntryNameLen { buf, filled } => {
                    let take = input.len().min(buf.len() - *filled);
                    buf[*filled..*filled + take].copy_from_slice(&input[..take]);
                    *filled += take;
                    input = &input[take..];
                    if *filled == buf.len() {
                        let name_len = usize::from(u16::from_be_bytes(*buf));
                        if name_len == 0 || name_len > 128 {
                            return Err(self.fail(RamBlobError::InvalidHeader(
                                "invalid hibernate bundle entry name",
                            )));
                        }
                        self.phase = UnpackPhase::EntryName {
                            buf: Vec::with_capacity(name_len),
                            target: name_len,
                        };
                    }
                }
                UnpackPhase::EntryName { buf, target } => {
                    let take = input.len().min(*target - buf.len());
                    buf.extend_from_slice(&input[..take]);
                    input = &input[take..];
                    if buf.len() == *target {
                        let raw = std::mem::take(buf);
                        let name = String::from_utf8(raw).map_err(|_| {
                            self.fail(RamBlobError::InvalidHeader(
                                "non-UTF8 hibernate bundle entry name",
                            ))
                        })?;
                        self.phase = UnpackPhase::EntryLen {
                            name,
                            buf: [0u8; 8],
                            filled: 0,
                        };
                    }
                }
                UnpackPhase::EntryLen { name, buf, filled } => {
                    let take = input.len().min(buf.len() - *filled);
                    buf[*filled..*filled + take].copy_from_slice(&input[..take]);
                    *filled += take;
                    input = &input[take..];
                    if *filled == buf.len() {
                        let logical_len = u64::from_be_bytes(*buf);
                        if logical_len > MAX_SPARSE_ENTRY_BYTES {
                            return Err(self.fail(RamBlobError::InvalidHeader(
                                "hibernate bundle entry size exceeds maximum",
                            )));
                        }
                        let entry_name = std::mem::take(name);
                        let file = self.open_entry(&entry_name)?;
                        match self.format {
                            Some(BundleFormatVersion::V2Sparse) => {
                                file.set_len(logical_len)?;
                                self.phase = UnpackPhase::SparseExtentCount {
                                    file,
                                    logical_len,
                                    buf: [0u8; 4],
                                    filled: 0,
                                };
                            }
                            _ => {
                                if logical_len == 0 {
                                    file.sync_all()?;
                                    self.entries_done += 1;
                                    self.phase = if self.entries_done == 4 {
                                        UnpackPhase::Done
                                    } else {
                                        UnpackPhase::EntryNameLen {
                                            buf: [0u8; 2],
                                            filled: 0,
                                        }
                                    };
                                } else {
                                    self.phase = UnpackPhase::EntryBody {
                                        file,
                                        remaining: logical_len,
                                    };
                                }
                            }
                        }
                    }
                }
                UnpackPhase::EntryBody { file, remaining } => {
                    let take = usize::try_from((*remaining).min(input.len() as u64))
                        .unwrap_or(input.len());
                    file.write_all(&input[..take])?;
                    *remaining -= take as u64;
                    input = &input[take..];
                    if *remaining == 0 {
                        file.sync_all()?;
                        self.entries_done += 1;
                        self.phase = if self.entries_done == 4 {
                            UnpackPhase::Done
                        } else {
                            UnpackPhase::EntryNameLen {
                                buf: [0u8; 2],
                                filled: 0,
                            }
                        };
                    }
                }
                UnpackPhase::SparseExtentCount {
                    file,
                    logical_len,
                    buf,
                    filled,
                } => {
                    let take = input.len().min(buf.len() - *filled);
                    buf[*filled..*filled + take].copy_from_slice(&input[..take]);
                    *filled += take;
                    input = &input[take..];
                    if *filled == buf.len() {
                        let extent_count = u32::from_be_bytes(*buf);
                        if extent_count as usize > MAX_SPARSE_EXTENTS {
                            return Err(self.fail(RamBlobError::InvalidHeader(
                                "hibernate bundle sparse extent count exceeds maximum",
                            )));
                        }
                        let logical_len = *logical_len;
                        if extent_count == 0 {
                            file.sync_all()?;
                            self.entries_done += 1;
                            self.phase = if self.entries_done == 4 {
                                UnpackPhase::Done
                            } else {
                                UnpackPhase::EntryNameLen {
                                    buf: [0u8; 2],
                                    filled: 0,
                                }
                            };
                        } else {
                            let UnpackPhase::SparseExtentCount { file, .. } =
                                std::mem::replace(&mut self.phase, UnpackPhase::Done)
                            else {
                                unreachable!();
                            };
                            self.phase = UnpackPhase::SparseExtentHeader {
                                file,
                                logical_len,
                                extents_left: extent_count,
                                prev_end: 0,
                                buf: [0u8; 16],
                                filled: 0,
                            };
                        }
                    }
                }
                UnpackPhase::SparseExtentHeader {
                    file,
                    logical_len,
                    extents_left,
                    prev_end,
                    buf,
                    filled,
                } => {
                    let take = input.len().min(buf.len() - *filled);
                    buf[*filled..*filled + take].copy_from_slice(&input[..take]);
                    *filled += take;
                    input = &input[take..];
                    if *filled == buf.len() {
                        let offset = u64::from_be_bytes([
                            buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
                        ]);
                        let data_len = u64::from_be_bytes([
                            buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
                        ]);
                        let logical_len = *logical_len;
                        let extents_left = *extents_left;
                        let prev_end = *prev_end;
                        let Some(end) = offset.checked_add(data_len) else {
                            return Err(self.fail(RamBlobError::InvalidHeader(
                                "hibernate bundle sparse extent overflow",
                            )));
                        };
                        if data_len == 0 || offset < prev_end || end > logical_len {
                            return Err(self.fail(RamBlobError::InvalidHeader(
                                "hibernate bundle sparse extent out of bounds",
                            )));
                        }
                        file.seek(io::SeekFrom::Start(offset))?;
                        let UnpackPhase::SparseExtentHeader { file, .. } =
                            std::mem::replace(&mut self.phase, UnpackPhase::Done)
                        else {
                            unreachable!();
                        };
                        self.phase = UnpackPhase::SparseExtentBody {
                            file,
                            logical_len,
                            extents_left,
                            prev_end: end,
                            remaining: data_len,
                        };
                    }
                }
                UnpackPhase::SparseExtentBody {
                    file,
                    logical_len,
                    extents_left,
                    prev_end,
                    remaining,
                } => {
                    let take = usize::try_from((*remaining).min(input.len() as u64))
                        .unwrap_or(input.len());
                    file.write_all(&input[..take])?;
                    *remaining -= take as u64;
                    input = &input[take..];
                    if *remaining == 0 {
                        let next_left = *extents_left - 1;
                        let logical_len = *logical_len;
                        let prev_end = *prev_end;
                        if next_left == 0 {
                            file.sync_all()?;
                            self.entries_done += 1;
                            self.phase = if self.entries_done == 4 {
                                UnpackPhase::Done
                            } else {
                                UnpackPhase::EntryNameLen {
                                    buf: [0u8; 2],
                                    filled: 0,
                                }
                            };
                        } else {
                            let UnpackPhase::SparseExtentBody { file, .. } =
                                std::mem::replace(&mut self.phase, UnpackPhase::Done)
                            else {
                                unreachable!();
                            };
                            self.phase = UnpackPhase::SparseExtentHeader {
                                file,
                                logical_len,
                                extents_left: next_left,
                                prev_end,
                                buf: [0u8; 16],
                                filled: 0,
                            };
                        }
                    }
                }
                UnpackPhase::Done => {
                    return Err(self.fail(RamBlobError::TrailingBytes));
                }
            }
        }
        Ok(total)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
