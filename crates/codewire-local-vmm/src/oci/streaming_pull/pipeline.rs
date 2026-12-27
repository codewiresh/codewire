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

enum StagedLayer {
    Buffered {
        bytes: Vec<u8>,
        _budget_permit: OwnedSemaphorePermit,
    },
    Streamed {
        rx: mpsc::Receiver<Result<Bytes, StreamingPullError>>,
    },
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

pub(super) async fn unpack_layers_pipelined(
    client: &PullClient,
    plan: &ResolvedPullPlan,
    upstream: &PullEndpoint,
    mut unpacker: StreamingImageDiskUnpacker,
) -> Result<StreamingImageDiskUnpacker, StreamingPullError> {
    let layer_count = plan.layers.len();
    let mut senders = Vec::with_capacity(layer_count);
    let mut receivers = Vec::with_capacity(layer_count);
    for _ in 0..layer_count {
        let (tx, rx) = oneshot::channel::<StagedLayer>();
        senders.push(tx);
        receivers.push(rx);
    }

    let mem_budget = Arc::new(Semaphore::new(MAX_INFLIGHT_MEM_MIB as usize));
    let upstream_auth: AsyncMutex<Option<RegistryAuthHeader>> = AsyncMutex::new(None);

    let download_fut = stream::iter(plan.layers.iter().zip(senders).enumerate())
        .map(|(idx, (layer, tx))| {
            let mem_budget = Arc::clone(&mem_budget);
            let upstream_auth_ref = &upstream_auth;
            async move {
                // Stream layer 0 directly so decompression + unpack start on
                // the first HTTP chunk; also stream any layer larger than the
                // in-memory prefetch budget so huge layers never OOM the VM.
                if idx == 0 || layer.size > MAX_INFLIGHT_MEM_BYTES {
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
                                    // Unpacker stopped early; let unpack_fut surface its error.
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
        .try_for_each(|()| async { Ok(()) });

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
                    match staged {
                        StagedLayer::Buffered {
                            bytes,
                            _budget_permit,
                        } => {
                            unpacker.apply_verified_layer_reader(
                                Cursor::new(bytes),
                                expected_size,
                                compressed_sha,
                                diff_sha,
                                encoding,
                            )?;
                            drop(_budget_permit);
                        }
                        StagedLayer::Streamed { rx } => {
                            let mut reader = ChannelReader::new(rx);
                            let res = unpacker.apply_verified_layer_reader(
                                &mut reader,
                                expected_size,
                                compressed_sha,
                                diff_sha,
                                encoding,
                            );
                            if let Some(stream_err) = reader.take_error() {
                                return Err(stream_err);
                            }
                            res?;
                        }
                    }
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
