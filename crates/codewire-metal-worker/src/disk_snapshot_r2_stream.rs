//! Zero-staging parallel streaming R2 upload and download helpers for
//! `CWDS01`/`CWDS02` disk snapshots (#9047).
//!
//! Eliminates both local NVMe staging files (`.upload-r2-*.cwds` on upload and
//! `download.cwds` on download) by piping the sealing pipeline directly into
//! bounded-memory parallel multipart HTTP PUTs and piping the HTTP GET byte
//! stream directly into the authenticating hydration reader.

use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use bytes::{Bytes, BytesMut};
use futures::stream::{self, StreamExt as _, TryStreamExt as _};
use tokio::sync::mpsc;
use zeroize::Zeroizing;

use crate::disk_snapshot_cwds02::{
    Cwds02ParentHydrateSource, Cwds02ParentInput, seal_cwds02_to_writer,
};
use crate::disk_snapshot_r2::{
    DEFAULT_DISK_CHUNK_BYTES, HydratedDiskStats, MAX_DOWNLOAD_CWDS_BYTES,
    SINGLE_PART_PUT_THRESHOLD_BYTES, build_transfer_client,
    hydrate_sparse_disk_from_reader_with_parent, seal_sparse_disk_to_writer,
    validate_multipart_grant, validate_presigned_url, validate_s3_etag,
};
use crate::error::WorkerError;
use crate::types::{
    CaptureDiskR2MultipartGrant, DiskSnapshotFormat, HydrateCaptureDiskR2Request,
    UploadCaptureDiskR2Request, UploadCaptureDiskR2Response, validate_vm_id,
};
use crate::uffd_r2::{R2_AES_256_KEY_BYTES, decode_r2_dek_hex, validate_org_id};

/// Maximum number of S3 Multipart Upload parts uploaded in parallel.
pub const DEFAULT_MULTIPART_UPLOAD_CONCURRENCY: usize = 4;
/// Bounded channel depth for streaming HTTP download chunks into the hydration task.
const DOWNLOAD_STREAM_CHANNEL_CAPACITY: usize = 16;

/// Summary produced by sealing either `CWDS01` or `CWDS02` into a writer.
struct UnifiedSealStats {
    logical_size_bytes: u64,
    ciphertext_bytes: u64,
    sha256_hex: String,
    chunk_count: u32,
    parent_ref_chunk_count: u32,
    delta_bytes_skipped: u64,
}

/// Channel message streamed from a blocking CWDS seal task to an async
/// multipart uploader:
/// - `Ok(Some((part_num, payload)))`: one sealed multipart chunk.
/// - `Ok(None)`: explicit clean EOF sentinel after the seal task succeeded.
/// - `Err(err)`: explicit abort signal after a mid-stream seal failure.
pub(crate) type MultipartStreamItem = Result<Option<(usize, Bytes)>, WorkerError>;

/// `std::io::Write` adapter that accumulates sealed ciphertext into fixed-size
/// multipart buffers and sends them to an async parallel uploader with zero
/// local disk staging.
pub(crate) struct MultipartChannelWriter {
    part_size: usize,
    buf: BytesMut,
    next_part_num: usize,
    tx: mpsc::Sender<MultipartStreamItem>,
}

impl MultipartChannelWriter {
    pub(crate) fn new(part_size: usize, tx: mpsc::Sender<MultipartStreamItem>) -> Self {
        Self {
            part_size,
            buf: BytesMut::with_capacity(part_size),
            next_part_num: 1,
            tx,
        }
    }

    fn flush_full_part(&mut self) -> io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let part_num = self.next_part_num;
        self.next_part_num = self.next_part_num.saturating_add(1);
        let payload = self.buf.split().freeze();
        self.tx
            .blocking_send(Ok(Some((part_num, payload))))
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "multipart uploader closed"))
    }
}

impl Write for MultipartChannelWriter {
    fn write(&mut self, mut src: &[u8]) -> io::Result<usize> {
        let total = src.len();
        while !src.is_empty() {
            let space = self.part_size.saturating_sub(self.buf.len());
            let take = space.min(src.len());
            self.buf.extend_from_slice(&src[..take]);
            src = &src[take..];
            if self.buf.len() >= self.part_size {
                self.flush_full_part()?;
            }
        }
        Ok(total)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flush_full_part()
    }
}

/// `std::io::Read` adapter fed by a bounded Tokio channel from a streaming
/// `reqwest` response, eliminating the local `download.cwds` staging file.
struct ChannelReader {
    rx: mpsc::Receiver<Result<Bytes, WorkerError>>,
    current: Bytes,
    offset: usize,
}

impl ChannelReader {
    fn new(rx: mpsc::Receiver<Result<Bytes, WorkerError>>) -> Self {
        Self {
            rx,
            current: Bytes::new(),
            offset: 0,
        }
    }
}

impl Read for ChannelReader {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        while self.offset >= self.current.len() {
            match self.rx.blocking_recv() {
                Some(Ok(chunk)) => {
                    self.current = chunk;
                    self.offset = 0;
                }
                Some(Err(err)) => {
                    return Err(io::Error::other(err.to_string()));
                }
                None => return Ok(0),
            }
        }
        let avail = &self.current[self.offset..];
        let n = avail.len().min(dst.len());
        dst[..n].copy_from_slice(&avail[..n]);
        self.offset += n;
        Ok(n)
    }
}

/// `Write` sink backed by an in-memory `Vec<u8>` with a hard upper bound so
/// single-part uploads without a multipart grant never allocate unbounded RAM.
struct BoundedVecWriter {
    buf: Vec<u8>,
    max_bytes: usize,
}

impl BoundedVecWriter {
    fn new(max_bytes: usize) -> Self {
        Self {
            buf: Vec::new(),
            max_bytes,
        }
    }

    fn into_inner(self) -> Vec<u8> {
        self.buf
    }
}

impl Write for BoundedVecWriter {
    fn write(&mut self, src: &[u8]) -> io::Result<usize> {
        let next = self.buf.len().saturating_add(src.len());
        if next > self.max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::FileTooLarge,
                "sealed disk snapshot exceeded single-part upload limit without multipart grant",
            ));
        }
        self.buf.extend_from_slice(src);
        Ok(src.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
fn seal_into_writer<W: Write>(
    format: DiskSnapshotFormat,
    src_disk_path: &Path,
    parent_capture_name: Option<&str>,
    parent_disk_path: Option<&Path>,
    organization_id: &str,
    capture_name: &str,
    dek: &[u8; R2_AES_256_KEY_BYTES],
    writer: W,
) -> Result<UnifiedSealStats, WorkerError> {
    match format {
        DiskSnapshotFormat::Cwds01 => {
            let stats = seal_sparse_disk_to_writer(
                src_disk_path,
                organization_id,
                capture_name,
                dek,
                DEFAULT_DISK_CHUNK_BYTES,
                writer,
            )?;
            Ok(UnifiedSealStats {
                logical_size_bytes: stats.logical_size_bytes,
                ciphertext_bytes: stats.ciphertext_bytes,
                sha256_hex: stats.sha256_hex,
                chunk_count: stats.chunk_count,
                parent_ref_chunk_count: 0,
                delta_bytes_skipped: 0,
            })
        }
        DiskSnapshotFormat::Cwds02 => {
            let parent_input = parent_capture_name.map(|name| Cwds02ParentInput {
                parent_capture_name: name,
                parent_disk_path,
                parent_chunk_digests: None,
            });
            let stats = seal_cwds02_to_writer(
                src_disk_path,
                organization_id,
                capture_name,
                dek,
                DEFAULT_DISK_CHUNK_BYTES,
                parent_input.as_ref(),
                writer,
            )?;
            Ok(UnifiedSealStats {
                logical_size_bytes: stats.logical_size_bytes,
                ciphertext_bytes: stats.ciphertext_bytes,
                sha256_hex: stats.sha256_hex,
                chunk_count: stats
                    .data_chunk_count
                    .saturating_add(stats.parent_ref_chunk_count),
                parent_ref_chunk_count: stats.parent_ref_chunk_count,
                delta_bytes_skipped: stats.delta_bytes_skipped,
            })
        }
    }
}

async fn upload_streaming_multipart(
    client: &reqwest::Client,
    multipart: &CaptureDiskR2MultipartGrant,
    rx: mpsc::Receiver<MultipartStreamItem>,
) -> Result<(), WorkerError> {
    validate_multipart_grant(multipart)?;
    let complete_url = validate_presigned_url(&multipart.complete_url)?;
    let abort_url = multipart
        .abort_url
        .as_deref()
        .map(validate_presigned_url)
        .transpose()?;

    let validated_urls: Vec<reqwest::Url> = multipart
        .part_urls
        .iter()
        .map(|u| validate_presigned_url(u))
        .collect::<Result<Vec<_>, _>>()?;

    let upload_res: Result<(), WorkerError> = async {
        let seal_completed = Arc::new(AtomicBool::new(false));
        let seal_completed_for_stream = Arc::clone(&seal_completed);
        let part_stream = stream::unfold(rx, move |mut rx| {
            let seal_completed = Arc::clone(&seal_completed_for_stream);
            async move {
                match rx.recv().await {
                    Some(Ok(Some((part_num, payload)))) => Some((Ok((part_num, payload)), rx)),
                    Some(Ok(None)) => {
                        seal_completed.store(true, Ordering::Release);
                        None
                    }
                    Some(Err(err)) => Some((Err(err), rx)),
                    None => None,
                }
            }
        });

        let mut uploaded_parts: Vec<(usize, String)> = part_stream
            .map(|item| {
                let client = client.clone();
                let url_res = match &item {
                    Ok((part_num, _)) => validated_urls
                        .get(part_num.saturating_sub(1))
                        .cloned()
                        .ok_or_else(|| {
                            WorkerError::Vmm(
                                "sealed disk snapshot exceeded presigned multipart URLs".into(),
                            )
                        }),
                    Err(_) => Err(WorkerError::Vmm(String::new())),
                };
                async move {
                    let (part_num, payload) = item?;
                    let part_url = url_res?;
                    let part_len = payload.len();
                    let resp = client
                        .put(part_url)
                        .header(reqwest::header::CONTENT_LENGTH, part_len)
                        .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
                        .body(payload)
                        .send()
                        .await
                        .map_err(|err| {
                            WorkerError::Vmm(format!(
                                "R2 multipart PUT part {part_num} failed: {err}"
                            ))
                        })?;
                    if !resp.status().is_success() {
                        return Err(WorkerError::Vmm(format!(
                            "R2 multipart PUT part {part_num} returned HTTP {}",
                            resp.status()
                        )));
                    }
                    let raw_etag = resp
                        .headers()
                        .get(reqwest::header::ETAG)
                        .and_then(|v| v.to_str().ok())
                        .ok_or_else(|| {
                            WorkerError::Vmm(format!(
                                "R2 multipart PUT part {part_num} missing ETag header"
                            ))
                        })?;
                    let etag = validate_s3_etag(raw_etag)?;
                    Ok::<(usize, String), WorkerError>((part_num, etag))
                }
            })
            .buffer_unordered(DEFAULT_MULTIPART_UPLOAD_CONCURRENCY)
            .try_collect::<Vec<_>>()
            .await?;

        if !seal_completed.load(Ordering::Acquire) {
            return Err(WorkerError::Vmm(
                "disk snapshot seal stream ended before completion; aborting multipart upload"
                    .into(),
            ));
        }

        uploaded_parts.sort_unstable_by_key(|(part_num, _)| *part_num);

        let mut xml = String::from("<CompleteMultipartUpload>");
        for (part_num, etag) in &uploaded_parts {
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

/// Seal a kept capture's `state.raw` (in `CWDS02` by default, or `CWDS01` when
/// explicitly requested) and stream it directly to Cloudflare R2 with zero
/// local `.upload-r2-*.cwds` staging file.
pub async fn upload_capture_disk_to_r2_streaming(
    src_disk_path: &Path,
    parent_disk_path: Option<&Path>,
    node_name: &str,
    capture_name: &str,
    req: &UploadCaptureDiskR2Request,
) -> Result<UploadCaptureDiskR2Response, WorkerError> {
    validate_org_id(&req.organization_id)?;
    validate_vm_id(capture_name).map_err(WorkerError::InvalidRequest)?;
    if let Some(parent_name) = req.parent_capture_name.as_deref() {
        validate_vm_id(parent_name).map_err(WorkerError::InvalidRequest)?;
    }
    let put_url = validate_presigned_url(&req.presigned_put_url)?;
    let dek: Zeroizing<[u8; R2_AES_256_KEY_BYTES]> = decode_r2_dek_hex(req.dek_hex.as_str())?;
    let format = req.format.unwrap_or(DiskSnapshotFormat::Cwds02);
    let client = build_transfer_client(&put_url)?;

    let src_owned = src_disk_path.to_path_buf();
    let parent_path_owned: Option<PathBuf> = parent_disk_path.map(Path::to_path_buf);
    let parent_name_owned = req.parent_capture_name.clone();
    let org_owned = req.organization_id.clone();
    let cap_owned = capture_name.to_owned();

    let stats = if let Some(mp) = req.multipart.as_ref() {
        validate_multipart_grant(mp)?;
        let part_size = usize::try_from(mp.part_size_bytes).map_err(|_| {
            WorkerError::InvalidRequest("multipart part_size_bytes overflow".into())
        })?;
        let (tx, rx) = mpsc::channel::<MultipartStreamItem>(DEFAULT_MULTIPART_UPLOAD_CONCURRENCY);
        let tx_signal = tx.clone();

        let seal_handle = tokio::task::spawn_blocking(move || {
            let writer = MultipartChannelWriter::new(part_size, tx);
            let res = seal_into_writer(
                format,
                &src_owned,
                parent_name_owned.as_deref(),
                parent_path_owned.as_deref(),
                &org_owned,
                &cap_owned,
                &dek,
                writer,
            );
            match &res {
                Ok(_) => {
                    let _ = tx_signal.blocking_send(Ok(None));
                }
                Err(err) => {
                    let _ = tx_signal.blocking_send(Err(WorkerError::Vmm(format!(
                        "disk snapshot seal failed: {err}"
                    ))));
                }
            }
            res
        });

        let upload_res = upload_streaming_multipart(&client, mp, rx).await;
        let seal_res = seal_handle
            .await
            .map_err(|err| WorkerError::Vmm(format!("disk snapshot seal task failed: {err}")))?;
        match (seal_res, upload_res) {
            (Ok(stats), Ok(())) => stats,
            (Ok(_), Err(upload_err)) => return Err(upload_err),
            (Err(WorkerError::Io(ref io_err)), Err(upload_err))
                if io_err.kind() == io::ErrorKind::BrokenPipe =>
            {
                return Err(upload_err);
            }
            (Err(seal_err), _) => return Err(seal_err),
        }
    } else {
        let max_single = usize::try_from(SINGLE_PART_PUT_THRESHOLD_BYTES).unwrap_or(usize::MAX);
        let (stats, sealed_bytes) = tokio::task::spawn_blocking(move || {
            let mut sink = BoundedVecWriter::new(max_single);
            let stats = seal_into_writer(
                format,
                &src_owned,
                parent_name_owned.as_deref(),
                parent_path_owned.as_deref(),
                &org_owned,
                &cap_owned,
                &dek,
                &mut sink,
            )?;
            Ok::<_, WorkerError>((stats, sink.into_inner()))
        })
        .await
        .map_err(|err| WorkerError::Vmm(format!("disk snapshot seal task failed: {err}")))??;

        let resp = client
            .put(put_url)
            .header(reqwest::header::CONTENT_LENGTH, sealed_bytes.len())
            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
            .body(sealed_bytes)
            .send()
            .await
            .map_err(|err| WorkerError::Vmm(format!("R2 presigned PUT failed: {err}")))?;
        if !resp.status().is_success() {
            return Err(WorkerError::Vmm(format!(
                "R2 presigned PUT returned HTTP {}",
                resp.status()
            )));
        }
        stats
    };

    Ok(UploadCaptureDiskR2Response {
        capture_name: capture_name.to_owned(),
        organization_id: req.organization_id.clone(),
        node_name: node_name.to_owned(),
        logical_size_bytes: stats.logical_size_bytes,
        ciphertext_bytes: stats.ciphertext_bytes,
        sha256_hex: stats.sha256_hex,
        chunk_count: stats.chunk_count,
        format: Some(format),
        parent_capture_name: req.parent_capture_name.clone(),
        parent_ref_chunk_count: stats.parent_ref_chunk_count,
        delta_bytes_skipped: stats.delta_bytes_skipped,
    })
}

/// Stream a `CWDS01\0\0` or `CWDS02\0\0` object directly from an
/// orchestration-minted presigned R2 GET URL into the authenticating hydration
/// pipeline with zero local `download.cwds` staging file.
pub async fn download_and_hydrate_capture_disk_streaming(
    dst_disk_path: &Path,
    parent_disk_path: Option<&Path>,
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

    let (tx, rx) = mpsc::channel::<Result<Bytes, WorkerError>>(DOWNLOAD_STREAM_CHANNEL_CAPACITY);
    let dst_owned = dst_disk_path.to_path_buf();
    let parent_owned = parent_disk_path.map(Path::to_path_buf);
    let org_owned = req.organization_id.clone();
    let cap_owned = capture_name.to_owned();
    let expected_sha = req.expected_sha256_hex.clone();

    let hydrate_handle = tokio::task::spawn_blocking(move || {
        let reader = ChannelReader::new(rx);
        let parent_src = parent_owned
            .as_deref()
            .map(|path| Cwds02ParentHydrateSource {
                parent_disk_path: path,
                digest_verify_key: None,
            });
        hydrate_sparse_disk_from_reader_with_parent(
            reader,
            &dst_owned,
            &org_owned,
            &cap_owned,
            &dek,
            parent_src.as_ref(),
            expected_sha.as_deref(),
        )
    });

    let mut byte_stream = resp.bytes_stream();
    let mut downloaded_bytes: u64 = 0;
    let mut stream_err: Option<WorkerError> = None;

    while let Some(chunk) = byte_stream.next().await {
        match chunk {
            Ok(bytes) => {
                downloaded_bytes = match downloaded_bytes
                    .checked_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX))
                {
                    Some(v) => v,
                    None => {
                        let err = WorkerError::EpochFencingViolation(
                            "R2 download byte count overflow".into(),
                        );
                        // Notify reader of stream failure; ignore if reader already exited.
                        let _ = tx
                            .send(Err(WorkerError::EpochFencingViolation(
                                "R2 download byte count overflow".into(),
                            )))
                            .await;
                        stream_err = Some(err);
                        break;
                    }
                };
                if downloaded_bytes > MAX_DOWNLOAD_CWDS_BYTES {
                    let msg = format!(
                        "R2 presigned GET stream exceeded cap {MAX_DOWNLOAD_CWDS_BYTES} bytes"
                    );
                    // Notify reader of cap violation; ignore if reader already exited.
                    let _ = tx
                        .send(Err(WorkerError::EpochFencingViolation(msg.clone())))
                        .await;
                    stream_err = Some(WorkerError::EpochFencingViolation(msg));
                    break;
                }
                if tx.send(Ok(bytes)).await.is_err() {
                    break;
                }
            }
            Err(err) => {
                let msg = format!("R2 presigned GET stream failed: {err}");
                // Notify reader of transport error; ignore if reader already exited.
                let _ = tx.send(Err(WorkerError::Vmm(msg.clone()))).await;
                stream_err = Some(WorkerError::Vmm(msg));
                break;
            }
        }
    }
    drop(tx);

    let hydrate_res = hydrate_handle
        .await
        .map_err(|err| WorkerError::Vmm(format!("disk snapshot hydrate task failed: {err}")))?;

    if let Some(err) = stream_err {
        return Err(err);
    }
    hydrate_res
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs::{self, File};
    use std::os::unix::fs::FileExt as _;
    use std::sync::{Arc, Mutex};

    use axum::Router;
    use axum::body::Bytes as AxumBytes;
    use axum::extract::{Path as AxumPath, State};
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::{delete, get, post, put};
    use zeroize::Zeroizing;

    use super::*;
    use crate::disk_snapshot_cwds02::DISK_SNAPSHOT_MAGIC_V2;
    use crate::disk_snapshot_r2::{DISK_SNAPSHOT_MAGIC, seal_sparse_disk_to_writer};

    #[derive(Default)]
    struct MockR2State {
        single_object: Mutex<Vec<u8>>,
        multipart_parts: Mutex<BTreeMap<usize, Vec<u8>>>,
        completed_object: Mutex<Vec<u8>>,
        complete_calls: Mutex<usize>,
        abort_calls: Mutex<usize>,
    }

    async fn handle_single_put(
        State(state): State<Arc<MockR2State>>,
        body: AxumBytes,
    ) -> StatusCode {
        *state.single_object.lock().unwrap() = body.to_vec();
        StatusCode::OK
    }

    async fn handle_single_get(State(state): State<Arc<MockR2State>>) -> (StatusCode, Vec<u8>) {
        let data = state.single_object.lock().unwrap().clone();
        (StatusCode::OK, data)
    }

    async fn handle_part_put(
        State(state): State<Arc<MockR2State>>,
        AxumPath(part_num): AxumPath<usize>,
        body: AxumBytes,
    ) -> (StatusCode, HeaderMap) {
        state
            .multipart_parts
            .lock()
            .unwrap()
            .insert(part_num, body.to_vec());
        let mut headers = HeaderMap::new();
        headers.insert(
            reqwest::header::ETAG,
            format!("\"etag-part-{part_num}\"").parse().unwrap(),
        );
        (StatusCode::OK, headers)
    }

    async fn handle_complete_multipart(
        State(state): State<Arc<MockR2State>>,
        body: AxumBytes,
    ) -> StatusCode {
        let xml = String::from_utf8_lossy(&body);
        assert!(xml.contains("<CompleteMultipartUpload>"));
        let parts = state.multipart_parts.lock().unwrap();
        let mut merged = Vec::new();
        for bytes in parts.values() {
            merged.extend_from_slice(bytes);
        }
        *state.completed_object.lock().unwrap() = merged;
        *state.complete_calls.lock().unwrap() += 1;
        StatusCode::OK
    }

    async fn handle_abort_multipart(State(state): State<Arc<MockR2State>>) -> StatusCode {
        *state.abort_calls.lock().unwrap() += 1;
        state.multipart_parts.lock().unwrap().clear();
        StatusCode::NO_CONTENT
    }

    async fn handle_completed_get(State(state): State<Arc<MockR2State>>) -> (StatusCode, Vec<u8>) {
        let data = state.completed_object.lock().unwrap().clone();
        (StatusCode::OK, data)
    }

    async fn spawn_mock_r2() -> (String, Arc<MockR2State>) {
        let state = Arc::new(MockR2State::default());
        let app = Router::new()
            .route("/single", put(handle_single_put).get(handle_single_get))
            .route("/part/{part_num}", put(handle_part_put))
            .route("/complete", post(handle_complete_multipart))
            .route("/abort", delete(handle_abort_multipart))
            .route("/completed", get(handle_completed_get))
            .with_state(Arc::clone(&state));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://{addr}"), state)
    }

    #[tokio::test]
    async fn streaming_multipart_upload_and_download_create_zero_staging_files() {
        let (base_url, state) = spawn_mock_r2().await;
        let dir = tempfile::tempdir().expect("tempdir");
        let src = dir.path().join("src-state.raw");
        let dst = dir.path().join("dst-state.raw");

        // Build a 1 MiB disk with incompressible random bytes so the sealed
        // payload spans multiple 64 KiB multipart parts.
        let logical_size = 1024 * 1024u64;
        let mut raw = vec![0u8; usize::try_from(logical_size).unwrap()];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut raw);
        fs::write(&src, &raw).expect("write src");

        let dek_hex = Zeroizing::new("42".repeat(32));
        let part_urls: Vec<String> = (1..=32).map(|n| format!("{base_url}/part/{n}")).collect();
        let req = UploadCaptureDiskR2Request {
            organization_id: "org-stream".into(),
            presigned_put_url: format!("{base_url}/single"),
            dek_hex: dek_hex.clone(),
            multipart: Some(CaptureDiskR2MultipartGrant {
                upload_id: "mp-stream-1".into(),
                part_size_bytes: 64 * 1024,
                part_urls,
                complete_url: format!("{base_url}/complete"),
                abort_url: None,
            }),
            format: Some(DiskSnapshotFormat::Cwds02),
            parent_capture_name: None,
        };

        let receipt =
            upload_capture_disk_to_r2_streaming(&src, None, "metal-node-0", "cw-snap-mp-1", &req)
                .await
                .expect("streaming multipart upload");

        assert_eq!(receipt.format, Some(DiskSnapshotFormat::Cwds02));
        assert_eq!(*state.complete_calls.lock().unwrap(), 1);
        assert!(
            state.multipart_parts.lock().unwrap().len() >= 2,
            "expected multi-part parallel upload"
        );
        let stored = state.completed_object.lock().unwrap().clone();
        assert_eq!(&stored[0..8], &DISK_SNAPSHOT_MAGIC_V2);

        // Verify zero `.upload-r2-*` temp files exist in dir.
        for entry in fs::read_dir(dir.path()).expect("read_dir") {
            let name = entry
                .expect("entry")
                .file_name()
                .to_string_lossy()
                .to_string();
            assert!(
                !name.starts_with(".upload-r2-"),
                "unexpected temp file {name}"
            );
        }

        // Stream directly back into dst without any local download.cwds file.
        let hydrate_req = HydrateCaptureDiskR2Request {
            organization_id: "org-stream".into(),
            presigned_get_url: format!("{base_url}/completed"),
            dek_hex,
            expected_sha256_hex: Some(receipt.sha256_hex.clone()),
            parent_capture_name: None,
        };
        let hydrated =
            download_and_hydrate_capture_disk_streaming(&dst, None, "cw-snap-mp-1", &hydrate_req)
                .await
                .expect("streaming download + hydrate");

        assert_eq!(hydrated.logical_size_bytes, logical_size);
        assert_eq!(hydrated.sha256_hex, receipt.sha256_hex);
        assert_eq!(fs::read(&dst).expect("read dst"), raw);
        assert!(!dir.path().join("download.cwds").exists());
    }

    #[tokio::test]
    async fn streaming_download_hydrates_legacy_cwds01_object() {
        let (base_url, state) = spawn_mock_r2().await;
        let dir = tempfile::tempdir().expect("tempdir");
        let src = dir.path().join("legacy-src.raw");
        let dst = dir.path().join("legacy-dst.raw");

        let f = File::create(&src).expect("create");
        f.set_len(256 * 1024).expect("set_len");
        f.write_all_at(b"legacy-cwds01-payload", 8192)
            .expect("write");
        drop(f);

        let dek = [0x42u8; R2_AES_256_KEY_BYTES];
        let mut wire = Vec::new();
        let sealed = seal_sparse_disk_to_writer(
            &src,
            "org-legacy",
            "cw-snap-legacy",
            &dek,
            64 * 1024,
            &mut wire,
        )
        .expect("seal CWDS01");
        assert_eq!(&wire[0..8], &DISK_SNAPSHOT_MAGIC);
        *state.single_object.lock().unwrap() = wire;

        let hydrate_req = HydrateCaptureDiskR2Request {
            organization_id: "org-legacy".into(),
            presigned_get_url: format!("{base_url}/single"),
            dek_hex: Zeroizing::new("42".repeat(32)),
            expected_sha256_hex: Some(sealed.sha256_hex.clone()),
            parent_capture_name: None,
        };
        let hydrated =
            download_and_hydrate_capture_disk_streaming(&dst, None, "cw-snap-legacy", &hydrate_req)
                .await
                .expect("hydrate legacy CWDS01");

        assert_eq!(hydrated.logical_size_bytes, 256 * 1024);
        let dst_file = File::open(&dst).expect("open dst");
        let mut got = vec![0u8; b"legacy-cwds01-payload".len()];
        dst_file.read_exact_at(&mut got, 8192).expect("read");
        assert_eq!(&got, b"legacy-cwds01-payload");
    }

    #[tokio::test]
    async fn seal_error_aborts_multipart_upload_and_never_completes() {
        let (base_url, state) = spawn_mock_r2().await;
        let client =
            build_transfer_client(&validate_presigned_url(&format!("{base_url}/single")).unwrap())
                .expect("client");
        let multipart = CaptureDiskR2MultipartGrant {
            upload_id: "mp-abort-on-err".into(),
            part_size_bytes: 64 * 1024,
            part_urls: (1..=4).map(|n| format!("{base_url}/part/{n}")).collect(),
            complete_url: format!("{base_url}/complete"),
            abort_url: Some(format!("{base_url}/abort")),
        };

        let (tx, rx) = mpsc::channel::<MultipartStreamItem>(4);
        tx.send(Ok(Some((1, Bytes::from(vec![0xAAu8; 64 * 1024])))))
            .await
            .expect("send part 1");
        tx.send(Err(WorkerError::Vmm(
            "simulated mid-stream seal I/O error".into(),
        )))
        .await
        .expect("send seal error");
        drop(tx);

        let err = upload_streaming_multipart(&client, &multipart, rx)
            .await
            .expect_err("seal error must fail multipart upload");
        assert!(
            err.to_string()
                .contains("simulated mid-stream seal I/O error"),
            "unexpected error: {err}"
        );
        assert_eq!(
            *state.complete_calls.lock().unwrap(),
            0,
            "CompleteMultipartUpload must never be called after a seal error"
        );
        assert_eq!(
            *state.abort_calls.lock().unwrap(),
            1,
            "AbortMultipartUpload must be called after a seal error"
        );
    }

    #[tokio::test]
    async fn unexpected_seal_channel_drop_aborts_multipart_upload_and_never_completes() {
        let (base_url, state) = spawn_mock_r2().await;
        let client =
            build_transfer_client(&validate_presigned_url(&format!("{base_url}/single")).unwrap())
                .expect("client");
        let multipart = CaptureDiskR2MultipartGrant {
            upload_id: "mp-abort-on-drop".into(),
            part_size_bytes: 64 * 1024,
            part_urls: (1..=4).map(|n| format!("{base_url}/part/{n}")).collect(),
            complete_url: format!("{base_url}/complete"),
            abort_url: Some(format!("{base_url}/abort")),
        };

        let (tx, rx) = mpsc::channel::<MultipartStreamItem>(4);
        tx.send(Ok(Some((1, Bytes::from(vec![0xBBu8; 64 * 1024])))))
            .await
            .expect("send part 1");
        // Drop sender without sending explicit Ok(None) EOF marker (e.g., seal panic).
        drop(tx);

        let err = upload_streaming_multipart(&client, &multipart, rx)
            .await
            .expect_err("unexpected channel close must fail multipart upload");
        assert!(
            err.to_string().contains("ended before completion"),
            "unexpected error: {err}"
        );
        assert_eq!(
            *state.complete_calls.lock().unwrap(),
            0,
            "CompleteMultipartUpload must never be called on unexpected EOF"
        );
        assert_eq!(
            *state.abort_calls.lock().unwrap(),
            1,
            "AbortMultipartUpload must be called on unexpected EOF"
        );
    }
}
