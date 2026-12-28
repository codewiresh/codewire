//! Zero-scratch streaming and bounded-parallel pipelined OCI layer download
//! with strictly ordered unpack inside the Phase 1 pull+unpack KVM VM.
//!
//! Eliminates `pull-scratch.raw` completely:
//! - Layer 0 (and any layer larger than [`MAX_INFLIGHT_MEM_MIB`]) streams
//!   directly from the HTTP response body through a bounded backpressure
//!   channel into [`StreamingImageDiskUnpacker::apply_verified_layer_reader`],
//!   overlapping network I/O, SHA-256 verification, SIMD `zlib-rs`
//!   decompression, and ext4 unpack from the first chunk with zero disk
//!   scratch.
//! - Upcoming layers `1..N` (up to [`MAX_CONCURRENT_LAYER_DOWNLOADS`] in
//!   flight, bounded by [`MAX_INFLIGHT_MEM_MIB`] so the guest VM never OOMs)
//!   download concurrently into memory while earlier layers unpack, and are
//!   freed immediately after each layer is applied in exact OCI manifest
//!   order `0..N`.

use std::io::{self, Cursor, Read};
use std::sync::Arc;

use bytes::Bytes;
use codewire_vmm_guest_probe::oci_unpack::StreamingImageDiskUnpacker;
use futures::stream::{self, StreamExt as _, TryStreamExt as _};
use tokio::sync::{Mutex as AsyncMutex, OwnedSemaphorePermit, Semaphore, mpsc, oneshot};

use super::{
    PullClient, PullEndpoint, RegistryAuthHeader, RegistryResolverError, ResolvedPullPlan,
    StreamingPullError, layer_encoding, sha256_value,
};

/// Maximum number of OCI layer blobs downloaded concurrently.
pub(super) const MAX_CONCURRENT_LAYER_DOWNLOADS: usize = 4;
/// Maximum combined compressed size (MiB) of concurrently prefetched layer
/// blobs buffered in guest RAM. Layer 0 and any layer larger than this budget
/// stream directly without holding RAM permits.
const MAX_INFLIGHT_MEM_MIB: u32 = 128;
const MAX_INFLIGHT_MEM_BYTES: u64 = (MAX_INFLIGHT_MEM_MIB as u64) * 1024 * 1024;
/// Bounded chunk channel depth for direct streaming (~2-4 MiB backpressure).
const STREAM_CHANNEL_CHUNKS: usize = 32;

pub(super) enum StagedLayer {
    Buffered {
        bytes: Vec<u8>,
        _budget_permit: OwnedSemaphorePermit,
    },
    Streamed {
        rx: mpsc::Receiver<Result<Bytes, StreamingPullError>>,
    },
}

pub(super) enum StagedReadError<E> {
    Stream(StreamingPullError),
    Consumer(E),
}

impl StagedLayer {
    pub(super) fn read_with<F, T, E>(self, f: F) -> Result<T, StagedReadError<E>>
    where
        F: FnOnce(&mut dyn Read) -> Result<T, E>,
    {
        match self {
            Self::Buffered {
                bytes,
                _budget_permit,
            } => {
                let mut cursor = Cursor::new(bytes);
                let res = f(&mut cursor).map_err(StagedReadError::Consumer);
                drop(_budget_permit);
                res
            }
            Self::Streamed { rx } => {
                let mut reader = ChannelReader::new(rx);
                let res = f(&mut reader);
                if let Some(stream_err) = reader.take_error() {
                    return Err(StagedReadError::Stream(stream_err));
                }
                res.map_err(StagedReadError::Consumer)
            }
        }
    }
}

struct ChannelReader {
    rx: mpsc::Receiver<Result<Bytes, StreamingPullError>>,
    current: Bytes,
    offset: usize,
    stream_error: Option<StreamingPullError>,
}

impl ChannelReader {
    fn new(rx: mpsc::Receiver<Result<Bytes, StreamingPullError>>) -> Self {
        Self {
            rx,
            current: Bytes::new(),
            offset: 0,
            stream_error: None,
        }
    }

    fn take_error(&mut self) -> Option<StreamingPullError> {
        self.stream_error.take()
    }
}

impl Read for ChannelReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            if self.offset < self.current.len() {
                let remaining = &self.current[self.offset..];
                let to_copy = remaining.len().min(buf.len());
                buf[..to_copy].copy_from_slice(&remaining[..to_copy]);
                self.offset += to_copy;
                return Ok(to_copy);
            }
            match self.rx.blocking_recv() {
                Some(Ok(chunk)) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    self.current = chunk;
                    self.offset = 0;
                }
                Some(Err(err)) => {
                    let message = err.to_string();
                    self.stream_error = Some(err);
                    return Err(io::Error::other(message));
                }
                None => return Ok(0),
            }
        }
    }
}

fn layer_budget_permits(compressed_bytes: u64) -> u32 {
    let mib = compressed_bytes.div_ceil(1024 * 1024);
    u32::try_from(mib)
        .unwrap_or(MAX_INFLIGHT_MEM_MIB)
        .clamp(1, MAX_INFLIGHT_MEM_MIB)
}

pub(super) async fn download_selected_layers(
    client: &PullClient,
    plan: &ResolvedPullPlan,
    upstream: &PullEndpoint,
    layer_indices: &[usize],
    senders: Vec<oneshot::Sender<StagedLayer>>,
) -> Result<(), StreamingPullError> {
    let mem_budget = Arc::new(Semaphore::new(MAX_INFLIGHT_MEM_MIB as usize));
    let upstream_auth: AsyncMutex<Option<RegistryAuthHeader>> = AsyncMutex::new(None);

    stream::iter(layer_indices.iter().copied().zip(senders).enumerate())
        .map(|(pos, (layer_idx, tx))| {
            let layer = &plan.layers[layer_idx];
            let mem_budget = Arc::clone(&mem_budget);
            let upstream_auth_ref = &upstream_auth;
            async move {
                // Stream the first scheduled layer directly so decompression +
                // unpack/conversion start on the first HTTP chunk; also stream
                // any layer larger than the in-memory prefetch budget so huge
                // layers never OOM the Pull VM.
                if pos == 0 || layer.size > MAX_INFLIGHT_MEM_BYTES {
                    let response = client
                        .open_layer_response_with_shared_fallback(
                            &plan.endpoint,
                            plan.auth_header.as_ref(),
                            upstream,
                            upstream_auth_ref,
                            layer,
                        )
                        .await?;
                    let (chunk_tx, chunk_rx) = mpsc::channel(STREAM_CHANNEL_CHUNKS);
                    if tx.send(StagedLayer::Streamed { rx: chunk_rx }).is_err() {
                        return Ok(());
                    }
                    let mut stream = response.bytes_stream();
                    let mut written = 0_u64;
                    while let Some(item) = stream.next().await {
                        match item {
                            Ok(chunk) => {
                                let next_written = match written.checked_add(chunk.len() as u64) {
                                    Some(n) if n <= layer.size => n,
                                    _ => {
                                        let _ = chunk_tx
                                            .send(Err(StreamingPullError::Registry(
                                                RegistryResolverError::DescriptorMismatch,
                                            )))
                                            .await;
                                        return Err(StreamingPullError::Registry(
                                            RegistryResolverError::DescriptorMismatch,
                                        ));
                                    }
                                };
                                written = next_written;
                                if chunk_tx.send(Ok(chunk)).await.is_err() {
                                    // Consumer stopped early; let it surface its error.
                                    return Ok(());
                                }
                            }
                            Err(_) => {
                                let _ = chunk_tx
                                    .send(Err(StreamingPullError::Registry(
                                        RegistryResolverError::Transport,
                                    )))
                                    .await;
                                return Err(StreamingPullError::Registry(
                                    RegistryResolverError::Transport,
                                ));
                            }
                        }
                    }
                    if written != layer.size {
                        let _ = chunk_tx
                            .send(Err(StreamingPullError::Registry(
                                RegistryResolverError::Transport,
                            )))
                            .await;
                        return Err(StreamingPullError::Registry(
                            RegistryResolverError::Transport,
                        ));
                    }
                    return Ok(());
                }

                let permits = layer_budget_permits(layer.size);
                let budget_permit = mem_budget.acquire_many_owned(permits).await.map_err(|_| {
                    StreamingPullError::Io(io::Error::other("in-memory layer budget closed"))
                })?;
                let bytes = client
                    .download_layer_bytes_with_shared_fallback(
                        &plan.endpoint,
                        plan.auth_header.as_ref(),
                        upstream,
                        upstream_auth_ref,
                        layer,
                    )
                    .await?;
                let _ = tx.send(StagedLayer::Buffered {
                    bytes,
                    _budget_permit: budget_permit,
                });
                Ok::<(), StreamingPullError>(())
            }
        })
        .buffer_unordered(MAX_CONCURRENT_LAYER_DOWNLOADS)
        .try_for_each(|()| async { Ok(()) })
        .await
}

pub(super) async fn unpack_layers_pipelined(
    client: &PullClient,
    plan: &ResolvedPullPlan,
    upstream: &PullEndpoint,
    mut unpacker: StreamingImageDiskUnpacker,
) -> Result<StreamingImageDiskUnpacker, StreamingPullError> {
    let layer_count = plan.layers.len();
    let layer_indices: Vec<usize> = (0..layer_count).collect();
    let mut senders = Vec::with_capacity(layer_count);
    let mut receivers = Vec::with_capacity(layer_count);
    for _ in 0..layer_count {
        let (tx, rx) = oneshot::channel::<StagedLayer>();
        senders.push(tx);
        receivers.push(rx);
    }

    let download_fut = download_selected_layers(client, plan, upstream, &layer_indices, senders);

    let unpack_fut = async {
        for ((layer, diff_id), rx) in plan.layers.iter().zip(&plan.diff_ids).zip(receivers) {
            let encoding = layer_encoding(&layer.media_type)?;
            let compressed_sha = sha256_value(&layer.digest)?;
            let diff_sha = sha256_value(diff_id)?;
            let expected_size = layer.size;
            let staged = rx.await.map_err(|_| {
                StreamingPullError::Io(io::Error::other("layer download channel closed"))
            })?;
            let returned_unpacker =
                tokio::task::spawn_blocking(move || -> Result<_, StreamingPullError> {
                    staged
                        .read_with(|reader| {
                            unpacker.apply_verified_layer_reader(
                                reader,
                                expected_size,
                                compressed_sha,
                                diff_sha,
                                encoding,
                            )
                        })
                        .map_err(|err| match err {
                            StagedReadError::Stream(e) => e,
                            StagedReadError::Consumer(e) => e.into(),
                        })?;
                    Ok(unpacker)
                })
                .await
                .map_err(|_| {
                    StreamingPullError::Io(io::Error::other("layer unpack task terminated"))
                })??;
            unpacker = returned_unpacker;
        }
        Ok::<StreamingImageDiskUnpacker, StreamingPullError>(unpacker)
    };

    let ((), unpacker) = tokio::try_join!(download_fut, unpack_fut)?;
    Ok(unpacker)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::Write as _;
    use std::time::Duration;

    use codewire_vmm_guest_probe::Sha256Value;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use ruzstd::encoding::{CompressionLevel, compress_to_vec};
    use serde_json::json;
    use url::Url;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::super::{
        OCI_LAYER_GZIP, OCI_LAYER_ZSTD, OciArchitecture, PullClient, RegistryResolverError,
        StreamingPullError, StreamingPullLimits,
    };
    use crate::supervisor_metadata::oci::{OCI_CONFIG, OCI_MANIFEST};

    fn tar_entries(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let uid = u64::from(rustix::process::getuid().as_raw());
        let gid = u64::from(rustix::process::getgid().as_raw());
        let mut builder = tar::Builder::new(Vec::new());
        for (entry_path, content) in entries {
            let mut header = tar::Header::new_ustar();
            header.set_path(entry_path).unwrap();
            header.set_entry_type(tar::EntryType::Regular);
            header.set_mode(0o644);
            header.set_uid(uid);
            header.set_gid(gid);
            header.set_mtime(1);
            header.set_size(content.len() as u64);
            header.set_cksum();
            builder.append(&header, *content).unwrap();
        }
        builder.finish().unwrap();
        builder.into_inner().unwrap()
    }

    fn gzip(bytes: &[u8]) -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(bytes).unwrap();
        encoder.finish().unwrap()
    }

    #[tokio::test]
    async fn parallel_downloads_preserve_layer_order_whiteouts_and_opaque_dirs_when_delayed() {
        let server = MockServer::start().await;
        let base = Url::parse(&format!("{}/", server.uri())).unwrap();

        let layers_raw = [
            tar_entries(&[
                ("etc/version.txt", b"v0"),
                ("etc/drop.txt", b"initial"),
                ("opt/dir/stale.txt", b"stale"),
            ]),
            tar_entries(&[("etc/version.txt", b"v1"), ("opt/dir/mid.txt", b"mid")]),
            tar_entries(&[
                ("etc/.wh.drop.txt", b""),
                ("opt/dir/.wh..wh..opq", b""),
                ("opt/dir/fresh.txt", b"fresh"),
            ]),
            tar_entries(&[("etc/drop.txt", b"reborn"), ("etc/version.txt", b"v3")]),
            tar_entries(&[("etc/version.txt", b"v4-final")]),
        ];
        // Reverse delays so later layers finish downloading before earlier ones.
        let delays_ms = [80_u64, 60, 30, 10, 0];

        let mut layer_descs = Vec::new();
        let mut diff_ids = Vec::new();
        for ((idx, raw), delay_ms) in layers_raw.iter().enumerate().zip(delays_ms) {
            let diff_sha = format!("sha256:{}", Sha256Value::calculate(raw));
            diff_ids.push(diff_sha);
            let (media_type, compressed) = if idx % 2 == 0 {
                (OCI_LAYER_GZIP, gzip(raw))
            } else {
                (
                    OCI_LAYER_ZSTD,
                    compress_to_vec(raw.as_slice(), CompressionLevel::Fastest),
                )
            };
            let comp_sha = format!("sha256:{}", Sha256Value::calculate(&compressed));
            Mock::given(method("GET"))
                .and(path(format!("/v2/library/ordered/blobs/{comp_sha}")))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_delay(Duration::from_millis(delay_ms))
                        .insert_header("content-length", compressed.len().to_string())
                        .set_body_bytes(compressed.clone()),
                )
                .mount(&server)
                .await;
            layer_descs.push(json!({
                "mediaType": media_type,
                "digest": comp_sha,
                "size": compressed.len(),
            }));
        }

        let config_bytes = serde_json::to_vec(&json!({
            "architecture": "amd64",
            "os": "linux",
            "rootfs": { "type": "layers", "diff_ids": diff_ids }
        }))
        .unwrap();
        let config_sha = format!("sha256:{}", Sha256Value::calculate(&config_bytes));
        Mock::given(method("GET"))
            .and(path(format!("/v2/library/ordered/blobs/{config_sha}")))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-length", config_bytes.len().to_string())
                    .set_body_bytes(config_bytes.clone()),
            )
            .mount(&server)
            .await;

        let manifest_bytes = serde_json::to_vec(&json!({
            "schemaVersion": 2,
            "mediaType": OCI_MANIFEST,
            "config": {
                "mediaType": OCI_CONFIG,
                "digest": config_sha,
                "size": config_bytes.len(),
            },
            "layers": layer_descs,
        }))
        .unwrap();
        let manifest_sha = format!("sha256:{}", Sha256Value::calculate(&manifest_bytes));
        Mock::given(method("GET"))
            .and(path("/v2/library/ordered/manifests/latest"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", OCI_MANIFEST)
                    .insert_header("docker-content-digest", manifest_sha)
                    .set_body_bytes(manifest_bytes),
            )
            .mount(&server)
            .await;

        let image_dir = tempfile::tempdir().unwrap();
        let client = PullClient::for_test(
            base,
            OciArchitecture::Amd64,
            StreamingPullLimits::HOSTED_DEFAULT,
        )
        .unwrap();
        let outcome = client
            .pull_and_unpack("ordered:latest", image_dir.path(), [0xab; 16])
            .await
            .unwrap();
        assert_eq!(outcome.layer_count, 5);
        assert_eq!(
            fs::read_to_string(image_dir.path().join("lower/etc/version.txt")).unwrap(),
            "v4-final"
        );
        assert_eq!(
            fs::read_to_string(image_dir.path().join("lower/etc/drop.txt")).unwrap(),
            "reborn"
        );
        assert_eq!(
            fs::read_to_string(image_dir.path().join("lower/opt/dir/fresh.txt")).unwrap(),
            "fresh"
        );
        assert!(!image_dir.path().join("lower/opt/dir/stale.txt").exists());
        assert!(!image_dir.path().join("lower/opt/dir/mid.txt").exists());
        assert!(image_dir.path().join("rootfs.complete").is_file());
    }

    #[tokio::test]
    async fn parallel_download_surfaces_corrupt_layer_digest_without_publishing_completion() {
        let server = MockServer::start().await;
        let base = Url::parse(&format!("{}/", server.uri())).unwrap();

        let layer0_tar = tar_entries(&[("etc/a.txt", b"a")]);
        let layer0_gz = gzip(&layer0_tar);
        let layer1_tar = tar_entries(&[("etc/b.txt", b"b")]);
        let layer1_gz = gzip(&layer1_tar);
        let mut corrupt_layer1_gz = layer1_gz.clone();
        corrupt_layer1_gz[0] ^= 0xff;

        let layer0_sha = format!("sha256:{}", Sha256Value::calculate(&layer0_gz));
        let layer1_sha = format!("sha256:{}", Sha256Value::calculate(&layer1_gz));

        Mock::given(method("GET"))
            .and(path(format!("/v2/library/corrupt/blobs/{layer0_sha}")))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-length", layer0_gz.len().to_string())
                    .set_body_bytes(layer0_gz.clone()),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/v2/library/corrupt/blobs/{layer1_sha}")))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-length", corrupt_layer1_gz.len().to_string())
                    .set_body_bytes(corrupt_layer1_gz),
            )
            .mount(&server)
            .await;

        let config_bytes = serde_json::to_vec(&json!({
            "architecture": "amd64",
            "os": "linux",
            "rootfs": {
                "type": "layers",
                "diff_ids": [
                    format!("sha256:{}", Sha256Value::calculate(&layer0_tar)),
                    format!("sha256:{}", Sha256Value::calculate(&layer1_tar)),
                ]
            }
        }))
        .unwrap();
        let config_sha = format!("sha256:{}", Sha256Value::calculate(&config_bytes));
        Mock::given(method("GET"))
            .and(path(format!("/v2/library/corrupt/blobs/{config_sha}")))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-length", config_bytes.len().to_string())
                    .set_body_bytes(config_bytes.clone()),
            )
            .mount(&server)
            .await;

        let manifest_bytes = serde_json::to_vec(&json!({
            "schemaVersion": 2,
            "mediaType": OCI_MANIFEST,
            "config": {
                "mediaType": OCI_CONFIG,
                "digest": config_sha,
                "size": config_bytes.len(),
            },
            "layers": [
                { "mediaType": OCI_LAYER_GZIP, "digest": layer0_sha, "size": layer0_gz.len() },
                { "mediaType": OCI_LAYER_GZIP, "digest": layer1_sha, "size": layer1_gz.len() },
            ],
        }))
        .unwrap();
        let manifest_sha = format!("sha256:{}", Sha256Value::calculate(&manifest_bytes));
        Mock::given(method("GET"))
            .and(path("/v2/library/corrupt/manifests/latest"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", OCI_MANIFEST)
                    .insert_header("docker-content-digest", manifest_sha)
                    .set_body_bytes(manifest_bytes),
            )
            .mount(&server)
            .await;

        let image_dir = tempfile::tempdir().unwrap();
        let client = PullClient::for_test(
            base,
            OciArchitecture::Amd64,
            StreamingPullLimits::HOSTED_DEFAULT,
        )
        .unwrap();
        let err = client
            .pull_and_unpack("corrupt:latest", image_dir.path(), [0xcd; 16])
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            StreamingPullError::Registry(RegistryResolverError::DigestMismatch)
        ));
        assert!(!image_dir.path().join("rootfs.complete").exists());
    }
}
