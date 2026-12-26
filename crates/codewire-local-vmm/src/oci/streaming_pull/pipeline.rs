//! Bounded-parallel pipelined OCI layer download and strictly ordered unpack
//! for multi-layer images in the Phase 1 pull+unpack VM.
//!
//! Overlaps network downloads of upcoming layers (up to
//! [`MAX_CONCURRENT_LAYER_DOWNLOADS`] in flight, bounded by
//! [`MAX_INFLIGHT_SCRATCH_MIB`] so the 4 GiB transient scratch disk is never
//! exhausted) with CPU-bound decompression and tar unpack of earlier layers,
//! while still applying layers in exact OCI manifest order `0..N` and deleting
//! each layer's scratch file immediately after unpack.

use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use codewire_vmm_guest_probe::oci_unpack::StreamingImageDiskUnpacker;
use futures::stream::{self, StreamExt as _, TryStreamExt as _};
use tokio::sync::{Mutex as AsyncMutex, OwnedSemaphorePermit, Semaphore, oneshot};

use super::{
    PullClient, PullEndpoint, RegistryAuthHeader, ResolvedPullPlan, StreamingPullError,
    layer_encoding, open_scratch_file, sha256_value,
};

/// Maximum number of OCI layer blobs downloaded concurrently.
pub(super) const MAX_CONCURRENT_LAYER_DOWNLOADS: usize = 4;
/// Maximum combined compressed size (MiB) of concurrently staged layer blobs
/// inside the 4 GiB transient scratch disk. A single layer larger than this
/// budget acquires all permits so it runs exclusively with 0 other staged blobs.
const MAX_INFLIGHT_SCRATCH_MIB: u32 = 2_048;

struct StagedLayer {
    file: File,
    path: PathBuf,
    _budget_permit: OwnedSemaphorePermit,
}

struct MultiScratchCleanup(Vec<PathBuf>);

impl Drop for MultiScratchCleanup {
    fn drop(&mut self) {
        for path in &self.0 {
            let _ = fs::remove_file(path); // Best-effort scratch cleanup on error or cancellation.
        }
    }
}

fn layer_budget_permits(compressed_bytes: u64) -> u32 {
    let mib = compressed_bytes.div_ceil(1024 * 1024);
    u32::try_from(mib)
        .unwrap_or(MAX_INFLIGHT_SCRATCH_MIB)
        .clamp(1, MAX_INFLIGHT_SCRATCH_MIB)
}

fn layer_scratch_path(scratch_file_path: &Path, index: usize) -> PathBuf {
    let parent = scratch_file_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let stem = scratch_file_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("layer.blob");
    parent.join(format!(".{stem}.p{index}"))
}

pub(super) async fn unpack_layers_pipelined(
    client: &PullClient,
    plan: &ResolvedPullPlan,
    upstream: &PullEndpoint,
    scratch_file_path: &Path,
    mut unpacker: StreamingImageDiskUnpacker,
) -> Result<StreamingImageDiskUnpacker, StreamingPullError> {
    let layer_count = plan.layers.len();
    let scratch_paths: Vec<PathBuf> = (0..layer_count)
        .map(|idx| layer_scratch_path(scratch_file_path, idx))
        .collect();
    let _cleanup = MultiScratchCleanup(scratch_paths.clone());

    let mut senders = Vec::with_capacity(layer_count);
    let mut receivers = Vec::with_capacity(layer_count);
    for _ in 0..layer_count {
        let (tx, rx) = oneshot::channel::<StagedLayer>();
        senders.push(tx);
        receivers.push(rx);
    }

    let scratch_budget = Arc::new(Semaphore::new(MAX_INFLIGHT_SCRATCH_MIB as usize));
    let upstream_auth: AsyncMutex<Option<RegistryAuthHeader>> = AsyncMutex::new(None);

    let download_fut = stream::iter(plan.layers.iter().zip(senders).enumerate())
        .map(|(idx, (layer, tx))| {
            let scratch_budget = Arc::clone(&scratch_budget);
            let path = scratch_paths[idx].clone();
            let upstream_auth_ref = &upstream_auth;
            async move {
                let permits = layer_budget_permits(layer.size);
                let budget_permit =
                    scratch_budget
                        .acquire_many_owned(permits)
                        .await
                        .map_err(|_| {
                            StreamingPullError::Io(io::Error::other("scratch budget closed"))
                        })?;
                let mut file = open_scratch_file(&path)?;
                client
                    .download_layer_with_shared_fallback(
                        &plan.endpoint,
                        plan.auth_header.as_ref(),
                        upstream,
                        upstream_auth_ref,
                        layer,
                        &mut file,
                    )
                    .await?;
                let _ = tx.send(StagedLayer {
                    file,
                    path,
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
            let StagedLayer {
                mut file,
                path,
                _budget_permit,
            } = staged;
            let returned_unpacker =
                tokio::task::spawn_blocking(move || -> Result<_, StreamingPullError> {
                    unpacker.apply_verified_layer(
                        &mut file,
                        expected_size,
                        compressed_sha,
                        diff_sha,
                        encoding,
                    )?;
                    drop(file);
                    let _ = fs::remove_file(&path);
                    Ok(unpacker)
                })
                .await
                .map_err(|_| {
                    StreamingPullError::Io(io::Error::other("layer unpack task terminated"))
                })??;
            unpacker = returned_unpacker;
            drop(_budget_permit);
        }
        Ok::<StreamingImageDiskUnpacker, StreamingPullError>(unpacker)
    };

    let ((), unpacker) = tokio::try_join!(download_fut, unpack_fut)?;
    Ok(unpacker)
}
