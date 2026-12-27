//! In-KVM per-layer EROFS conversion + authenticated vsock upload for Phase-1
//! OCI pulls (`For #8109`, Wave 1B 3b).
//!
//! For each planned layer group (`<= 8` groups, flattening upper layers on deep
//! images):
//! - If the group's content key is already in `cached_layers` (advertised by
//!   the host), skip downloading and converting the group completely.
//! - Otherwise download the group's layer(s), verify compressed SHA-256 +
//!   uncompressed diff-ID + tar safety inside KVM, build an uncompressed
//!   `.erofs` image in a temporary file on `image_dir`, stream the opaque
//!   `.erofs` bytes to the host over `GUEST_EROFS_UPLOAD_VSOCK_PORT`, and
//!   immediately unlink the temporary file.
//! - If an image cannot be represented as independent EROFS layers (e.g., 0
//!   layers or a cross-group hardlink), returns [`ErofsPullResult::FallbackExt4`]
//!   so the caller falls back cleanly to the existing ext4 unpack path.

use std::collections::BTreeSet;
use std::io::{self, Cursor};
use std::path::{Path, PathBuf};

use codewire_vmm_guest_probe::SetupArchitecture;
use codewire_vmm_guest_probe::erofs_layer::{
    ErofsUploadKey, GUEST_EROFS_UPLOAD_VSOCK_PORT, MAX_EROFS_LAYER_DISKS, erofs_layer_cache_key,
    plan_erofs_layer_groups, send_erofs_layer_vsock, send_erofs_manifest_vsock,
};
use codewire_vmm_guest_probe::erofs_writer::{ErofsBuildError, ErofsLayerBuilder};
use codewire_vmm_guest_probe::image_disk::BuildId;
use codewire_vmm_guest_probe::oci_unpack::{OciUnpackError, publish_erofs_image_metadata};
use tokio::sync::Mutex as AsyncMutex;

use super::{
    OciArchitecture, PullClient, PullEndpoint, RegistryAuthHeader, RegistryReference,
    ResolvedPullPlan, StreamingPullError, StreamingPullOutcome, layer_encoding, sha256_value,
};

const TEMP_EROFS_FILENAME: &str = ".tmp-erofs-layer.erofs";

/// Transport target for uploading opaque `.erofs` blobs from Phase-1 KVM to host.
#[derive(Clone, Debug)]
pub enum ErofsUploadTarget {
    /// Production path inside Phase-1 KVM: `AF_VSOCK` to `VMADDR_CID_HOST`.
    VsockPort(u32),
    /// Local Unix socket path used by integration tests without KVM.
    UnixSocket(PathBuf),
}

impl Default for ErofsUploadTarget {
    fn default() -> Self {
        Self::VsockPort(GUEST_EROFS_UPLOAD_VSOCK_PORT)
    }
}

/// Phase-1 EROFS conversion options passed from `cw __guest-oci-pull`.
#[derive(Clone)]
pub struct ErofsPullOptions {
    pub upload_key: ErofsUploadKey,
    pub cached_layers: BTreeSet<String>,
    pub target: ErofsUploadTarget,
}

pub(super) enum ErofsPullResult {
    Completed(StreamingPullOutcome),
    FallbackExt4,
}

pub(super) async fn pull_and_convert_erofs_layers(
    client: &PullClient,
    parsed: &RegistryReference,
    plan: &ResolvedPullPlan,
    upstream: &PullEndpoint,
    image_dir: &Path,
    build_id: BuildId,
    options: &ErofsPullOptions,
) -> Result<ErofsPullResult, StreamingPullError> {
    let groups = plan_erofs_layer_groups(plan.layers.len(), MAX_EROFS_LAYER_DISKS);
    if groups.is_empty() {
        return Ok(ErofsPullResult::FallbackExt4);
    }

    let mut ordered_keys = Vec::with_capacity(groups.len());
    let mut total_uncompressed_bytes: u64 = 0;
    let mut cache_hits: usize = 0;
    let upstream_auth: AsyncMutex<Option<RegistryAuthHeader>> = AsyncMutex::new(None);
    let tmp_erofs_path = image_dir.join(TEMP_EROFS_FILENAME);
    let unpack_limits = client.limits.unpack_limits;

    for (group_idx, range) in groups.iter().enumerate() {
        let mut group_diff_ids = Vec::with_capacity(range.len());
        for layer_idx in range.clone() {
            group_diff_ids.push(sha256_value(&plan.diff_ids[layer_idx])?);
        }
        let group_key = erofs_layer_cache_key(&group_diff_ids).to_string();

        if options.cached_layers.contains(&group_key) {
            cache_hits += 1;
            ordered_keys.push(group_key);
            continue;
        }

        // Download all layers in this group (1 layer for individual base layers,
        // or the flattened upper layers on deep >8-layer images).
        let mut staged_layers = Vec::with_capacity(range.len());
        for layer_idx in range.clone() {
            let layer = &plan.layers[layer_idx];
            let encoding = layer_encoding(&layer.media_type)?;
            let compressed_sha = sha256_value(&layer.digest)?;
            let diff_sha = sha256_value(&plan.diff_ids[layer_idx])?;
            let bytes = client
                .download_layer_bytes_with_shared_fallback(
                    &plan.endpoint,
                    plan.auth_header.as_ref(),
                    upstream,
                    &upstream_auth,
                    layer,
                )
                .await?;
            staged_layers.push((bytes, layer.size, compressed_sha, diff_sha, encoding));
        }

        let build_path = tmp_erofs_path.clone();
        let preserve_lower_whiteouts = group_idx > 0;
        let build_outcome = tokio::task::spawn_blocking(move || {
            let mut builder = ErofsLayerBuilder::create(
                &build_path,
                preserve_lower_whiteouts,
                unpack_limits.max_layer_uncompressed_bytes,
                unpack_limits.max_image_uncompressed_bytes,
                unpack_limits.max_image_entries,
            )?;
            let mut group_uncompressed = 0_u64;
            for (bytes, expected_size, comp_sha, diff_sha, encoding) in staged_layers {
                let unpacked = builder.apply_verified_layer_reader(
                    Cursor::new(bytes),
                    expected_size,
                    comp_sha,
                    diff_sha,
                    encoding,
                )?;
                group_uncompressed = group_uncompressed.saturating_add(unpacked);
            }
            let erofs_size = builder.finish()?;
            Ok::<(u64, u64), ErofsBuildError>((group_uncompressed, erofs_size))
        })
        .await
        .map_err(|_| StreamingPullError::Io(io::Error::other("EROFS build task terminated")))?;

        let (group_uncompressed, _erofs_size) = match build_outcome {
            Ok(sizes) => sizes,
            Err(ErofsBuildError::CrossLayerHardlink) => {
                let _ = std::fs::remove_file(&tmp_erofs_path);
                return Ok(ErofsPullResult::FallbackExt4);
            }
            Err(err) => {
                let _ = std::fs::remove_file(&tmp_erofs_path);
                return Err(map_erofs_build_error(err));
            }
        };

        let upload_res = upload_layer_file(
            &options.target,
            &options.upload_key,
            &group_key,
            &tmp_erofs_path,
        )
        .await;
        let _ = std::fs::remove_file(&tmp_erofs_path);
        upload_res?;

        total_uncompressed_bytes = total_uncompressed_bytes.saturating_add(group_uncompressed);
        ordered_keys.push(group_key);
    }

    upload_manifest(&options.target, &options.upload_key, &ordered_keys).await?;

    let manifest_sha256 = sha256_value(&plan.manifest_digest)?;
    let setup_arch = match client.architecture {
        OciArchitecture::Amd64 => SetupArchitecture::Amd64,
        OciArchitecture::Arm64 => SetupArchitecture::Arm64,
    };
    let image_disk_id = publish_erofs_image_metadata(
        image_dir,
        &plan.config_bytes,
        manifest_sha256,
        setup_arch,
        build_id,
        ordered_keys.clone(),
    )?;

    eprintln!(
        "guest-oci-pull: erofs converted {} groups={} cache_hits={} (orig_layers={})",
        parsed.canonical(),
        ordered_keys.len(),
        cache_hits,
        plan.layers.len(),
    );

    Ok(ErofsPullResult::Completed(StreamingPullOutcome {
        canonical_reference: parsed.canonical(),
        manifest_sha256,
        image_disk_id,
        layer_count: plan.layers.len(),
        total_compressed_bytes: plan.total_compressed,
        total_uncompressed_bytes,
    }))
}

async fn upload_layer_file(
    target: &ErofsUploadTarget,
    key: &ErofsUploadKey,
    layer_key_hex: &str,
    path: &Path,
) -> Result<u64, StreamingPullError> {
    match target {
        ErofsUploadTarget::VsockPort(port) => {
            send_erofs_layer_vsock(*port, key, layer_key_hex, path)
                .await
                .map_err(StreamingPullError::Io)
        }
        ErofsUploadTarget::UnixSocket(sock_path) => {
            let mut stream = tokio::net::UnixStream::connect(sock_path).await?;
            codewire_vmm_guest_probe::erofs_layer::send_erofs_layer_stream(
                &mut stream,
                key,
                layer_key_hex,
                path,
            )
            .await
            .map_err(StreamingPullError::Io)
        }
    }
}

async fn upload_manifest(
    target: &ErofsUploadTarget,
    key: &ErofsUploadKey,
    layer_keys: &[String],
) -> Result<(), StreamingPullError> {
    match target {
        ErofsUploadTarget::VsockPort(port) => send_erofs_manifest_vsock(*port, key, layer_keys)
            .await
            .map_err(StreamingPullError::Io),
        ErofsUploadTarget::UnixSocket(sock_path) => {
            let mut stream = tokio::net::UnixStream::connect(sock_path).await?;
            codewire_vmm_guest_probe::erofs_layer::send_erofs_manifest_stream(
                &mut stream,
                key,
                layer_keys,
            )
            .await
            .map_err(StreamingPullError::Io)
        }
    }
}

fn map_erofs_build_error(err: ErofsBuildError) -> StreamingPullError {
    match err {
        ErofsBuildError::TruncatedLayer => {
            StreamingPullError::Unpack(OciUnpackError::TruncatedLayer)
        }
        ErofsBuildError::CompressedDigestMismatch => {
            StreamingPullError::Unpack(OciUnpackError::CompressedDigestMismatch)
        }
        ErofsBuildError::LayerDiffIdMismatch => {
            StreamingPullError::Unpack(OciUnpackError::LayerDiffIdMismatch)
        }
        ErofsBuildError::LayerExpansionLimit => {
            StreamingPullError::Unpack(OciUnpackError::LayerExpansionLimit)
        }
        ErofsBuildError::ImageExpansionLimit => {
            StreamingPullError::Unpack(OciUnpackError::ImageExpansionLimit)
        }
        ErofsBuildError::ImageEntryLimit => {
            StreamingPullError::Unpack(OciUnpackError::ImageEntryLimit)
        }
        ErofsBuildError::Archive(msg) => StreamingPullError::Unpack(OciUnpackError::Archive(msg)),
        ErofsBuildError::Io(io_err) => StreamingPullError::Io(io_err),
        other => StreamingPullError::Unpack(OciUnpackError::Apply(other.to_string())),
    }
}
