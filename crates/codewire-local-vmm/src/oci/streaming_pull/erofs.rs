//! In-KVM per-layer EROFS conversion + authenticated vsock upload for Phase-1
//! OCI pulls (`For #8109`, Wave 1B 3b / Track 3a).
//!
//! For each planned layer group (`<= 8` groups, flattening upper layers on deep
//! images):
//! - If the group's content key is already in `cached_layers` (advertised by
//!   the host), skip downloading and converting the group completely.
//! - Otherwise pipeline three concurrent stages strictly inside the Phase-1
//!   KVM Pull VM:
//!   1. Bounded-parallel layer download (`MAX_CONCURRENT_LAYER_DOWNLOADS = 4`,
//!      bounded by `MAX_INFLIGHT_MEM_MIB = 128`, streaming the first uncached
//!      layer and any layer > 128 MiB directly to avoid OOMing the Pull VM).
//!   2. Strictly ordered per-group verification (compressed SHA-256 +
//!      uncompressed diff-ID + confined tar safety) and uncompressed `.erofs`
//!      build into a temporary file on `image_dir`.
//!   3. Overlapped streaming of each finished opaque `.erofs` blob to the host
//!      over `GUEST_EROFS_UPLOAD_VSOCK_PORT` followed by immediate unlink.
//! - If an image cannot be represented as independent EROFS layers (e.g., 0
//!   layers or a cross-group hardlink), returns [`ErofsPullResult::FallbackExt4`]
//!   so the caller falls back cleanly to the existing ext4 unpack path.

use std::collections::BTreeSet;
use std::io;
use std::path::{Path, PathBuf};

use codewire_vmm_guest_probe::erofs_layer::{
    ErofsUploadKey, GUEST_EROFS_UPLOAD_VSOCK_PORT, MAX_EROFS_LAYER_DISKS, erofs_layer_cache_key,
    plan_erofs_layer_groups, send_erofs_layer_vsock, send_erofs_manifest_vsock,
};
use codewire_vmm_guest_probe::erofs_writer::{ErofsBuildError, ErofsLayerBuilder};
use codewire_vmm_guest_probe::image_disk::BuildId;
use codewire_vmm_guest_probe::oci_unpack::{OciUnpackError, publish_erofs_image_metadata};
use codewire_vmm_guest_probe::{LayerEncoding, SetupArchitecture, Sha256Value};
use tokio::sync::{mpsc, oneshot};

use super::pipeline::{StagedLayer, StagedReadError, download_selected_layers};
use super::{
    OciArchitecture, PullClient, PullEndpoint, RegistryReference, ResolvedPullPlan,
    StreamingPullError, StreamingPullOutcome, layer_encoding, sha256_value,
};

/// Bounded handoff depth between EROFS build and vsock upload so at most two
/// temporary `.erofs` files exist on `image_dir` at once while keeping build
/// and upload overlapped.
const UPLOAD_PIPELINE_DEPTH: usize = 1;

/// RAII temporary `.erofs` file on `image_dir`, unlinked automatically on drop
/// across normal completion, errors, `FallbackExt4`, and task cancellation.
struct TempErofsFile(PathBuf);

impl TempErofsFile {
    fn new(image_dir: &Path, group_idx: usize) -> Self {
        Self(image_dir.join(format!(".tmp-erofs-layer-{group_idx}.erofs")))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempErofsFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

enum ErofsStageError {
    FallbackExt4,
    Pull(StreamingPullError),
}

impl From<StreamingPullError> for ErofsStageError {
    fn from(err: StreamingPullError) -> Self {
        Self::Pull(err)
    }
}

struct PlannedLayerSpec {
    expected_size: u64,
    compressed_sha: Sha256Value,
    diff_sha: Sha256Value,
    encoding: LayerEncoding,
    rx: oneshot::Receiver<StagedLayer>,
}

struct PlannedErofsGroup {
    group_idx: usize,
    group_key: String,
    preserve_lower_whiteouts: bool,
    layers: Vec<PlannedLayerSpec>,
}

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
    let mut cache_hits: usize = 0;
    let mut download_indices = Vec::new();
    let mut download_senders = Vec::new();
    let mut uncached_groups = Vec::new();

    for (group_idx, range) in groups.iter().enumerate() {
        let mut group_diff_ids = Vec::with_capacity(range.len());
        for layer_idx in range.clone() {
            group_diff_ids.push(sha256_value(&plan.diff_ids[layer_idx])?);
        }
        let group_key = erofs_layer_cache_key(&group_diff_ids).to_string();
        ordered_keys.push(group_key.clone());

        if options.cached_layers.contains(&group_key) {
            cache_hits += 1;
            continue;
        }

        let mut layers = Vec::with_capacity(range.len());
        for (layer_idx, diff_sha) in range.clone().zip(group_diff_ids) {
            let layer = &plan.layers[layer_idx];
            let encoding = layer_encoding(&layer.media_type)?;
            let compressed_sha = sha256_value(&layer.digest)?;
            let (tx, rx) = oneshot::channel::<StagedLayer>();
            download_indices.push(layer_idx);
            download_senders.push(tx);
            layers.push(PlannedLayerSpec {
                expected_size: layer.size,
                compressed_sha,
                diff_sha,
                encoding,
                rx,
            });
        }
        uncached_groups.push(PlannedErofsGroup {
            group_idx,
            group_key,
            preserve_lower_whiteouts: group_idx > 0,
            layers,
        });
    }

    let total_uncompressed_bytes = if uncached_groups.is_empty() {
        0
    } else {
        match run_erofs_pipeline(
            client,
            plan,
            upstream,
            image_dir,
            options,
            &download_indices,
            download_senders,
            uncached_groups,
        )
        .await
        {
            Ok(bytes) => bytes,
            Err(ErofsStageError::FallbackExt4) => return Ok(ErofsPullResult::FallbackExt4),
            Err(ErofsStageError::Pull(err)) => return Err(err),
        }
    };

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

#[allow(clippy::too_many_arguments)]
async fn run_erofs_pipeline(
    client: &PullClient,
    plan: &ResolvedPullPlan,
    upstream: &PullEndpoint,
    image_dir: &Path,
    options: &ErofsPullOptions,
    download_indices: &[usize],
    download_senders: Vec<oneshot::Sender<StagedLayer>>,
    uncached_groups: Vec<PlannedErofsGroup>,
) -> Result<u64, ErofsStageError> {
    let unpack_limits = client.limits.unpack_limits;
    let (upload_tx, mut upload_rx) =
        mpsc::channel::<(String, TempErofsFile)>(UPLOAD_PIPELINE_DEPTH);

    let download_fut = async {
        download_selected_layers(client, plan, upstream, download_indices, download_senders)
            .await
            .map_err(ErofsStageError::Pull)
    };

    let build_fut = async move {
        let mut total_uncompressed: u64 = 0;
        for group in uncached_groups {
            let temp_file = TempErofsFile::new(image_dir, group.group_idx);
            let build_path = temp_file.path().to_owned();
            let preserve_lower_whiteouts = group.preserve_lower_whiteouts;
            let mut builder = tokio::task::spawn_blocking(move || {
                ErofsLayerBuilder::create(
                    &build_path,
                    preserve_lower_whiteouts,
                    unpack_limits.max_layer_uncompressed_bytes,
                    unpack_limits.max_image_uncompressed_bytes,
                    unpack_limits.max_image_entries,
                )
            })
            .await
            .map_err(|_| {
                ErofsStageError::Pull(StreamingPullError::Io(io::Error::other(
                    "EROFS create task terminated",
                )))
            })?
            .map_err(map_erofs_stage_error)?;

            for spec in group.layers {
                let staged = spec.rx.await.map_err(|_| {
                    ErofsStageError::Pull(StreamingPullError::Io(io::Error::other(
                        "layer download channel closed",
                    )))
                })?;
                let (returned_builder, unpacked) = tokio::task::spawn_blocking(move || {
                    let unpacked = staged
                        .read_with(|reader| {
                            builder.apply_verified_layer_reader(
                                reader,
                                spec.expected_size,
                                spec.compressed_sha,
                                spec.diff_sha,
                                spec.encoding,
                            )
                        })
                        .map_err(|err| match err {
                            StagedReadError::Stream(e) => ErofsStageError::Pull(e),
                            StagedReadError::Consumer(e) => map_erofs_stage_error(e),
                        })?;
                    Ok::<(ErofsLayerBuilder, u64), ErofsStageError>((builder, unpacked))
                })
                .await
                .map_err(|_| {
                    ErofsStageError::Pull(StreamingPullError::Io(io::Error::other(
                        "EROFS layer build task terminated",
                    )))
                })??;
                builder = returned_builder;
                total_uncompressed = total_uncompressed.saturating_add(unpacked);
            }

            tokio::task::spawn_blocking(move || builder.finish())
                .await
                .map_err(|_| {
                    ErofsStageError::Pull(StreamingPullError::Io(io::Error::other(
                        "EROFS finish task terminated",
                    )))
                })?
                .map_err(map_erofs_stage_error)?;

            upload_tx
                .send((group.group_key, temp_file))
                .await
                .map_err(|_| {
                    ErofsStageError::Pull(StreamingPullError::Io(io::Error::other(
                        "EROFS upload pipeline closed",
                    )))
                })?;
        }
        drop(upload_tx);
        Ok::<u64, ErofsStageError>(total_uncompressed)
    };

    let upload_fut = async move {
        while let Some((group_key, temp_file)) = upload_rx.recv().await {
            upload_layer_file(
                &options.target,
                &options.upload_key,
                &group_key,
                temp_file.path(),
            )
            .await
            .map_err(ErofsStageError::Pull)?;
            drop(temp_file);
        }
        Ok::<(), ErofsStageError>(())
    };

    let ((), total_uncompressed, ()) = tokio::try_join!(download_fut, build_fut, upload_fut)?;
    Ok(total_uncompressed)
}

fn map_erofs_stage_error(err: ErofsBuildError) -> ErofsStageError {
    match err {
        ErofsBuildError::CrossLayerHardlink => ErofsStageError::FallbackExt4,
        other => ErofsStageError::Pull(map_erofs_build_error(other)),
    }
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

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::fs;
    use std::io::Write as _;
    use std::time::Duration;

    use codewire_vmm_guest_probe::Sha256Value;
    use codewire_vmm_guest_probe::erofs_layer::{ErofsUploadKey, erofs_layer_cache_key};
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use serde_json::json;
    use url::Url;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;
    use crate::erofs_cache::{ErofsUploadReceiver, admit_erofs_layer_file};
    use crate::oci::streaming_pull::{
        OCI_LAYER_GZIP, OciArchitecture, PullClient, RegistryResolverError, StreamingPullError,
        StreamingPullLimits,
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

    fn tar_with_hardlink(link_path: &str, target_path: &str) -> Vec<u8> {
        let uid = u64::from(rustix::process::getuid().as_raw());
        let gid = u64::from(rustix::process::getgid().as_raw());
        let mut builder = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_ustar();
        header.set_path(link_path).unwrap();
        header.set_entry_type(tar::EntryType::Link);
        header.set_link_name(target_path).unwrap();
        header.set_mode(0o644);
        header.set_uid(uid);
        header.set_gid(gid);
        header.set_mtime(1);
        header.set_size(0);
        header.set_cksum();
        builder.append(&header, std::io::empty()).unwrap();
        builder.finish().unwrap();
        builder.into_inner().unwrap()
    }

    fn gzip(bytes: &[u8]) -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(bytes).unwrap();
        encoder.finish().unwrap()
    }

    fn assert_no_temp_erofs_files(image_dir: &Path) {
        for entry in fs::read_dir(image_dir).unwrap().flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            assert!(
                !name.starts_with(".tmp-erofs-layer-"),
                "leaked temporary EROFS file: {name}"
            );
        }
    }

    #[tokio::test]
    async fn pipelined_erofs_pull_preserves_order_under_delayed_downloads_and_cleans_temps() {
        let server = MockServer::start().await;
        let base = Url::parse(&server.uri()).unwrap();

        let mut layers_raw = Vec::new();
        for idx in 0..7 {
            let name = format!("etc/base-{idx}.txt");
            let body = format!("base-{idx}");
            layers_raw.push(tar_entries(&[(name.as_str(), body.as_bytes())]));
        }
        // Flattened upper group (layers 7, 8, 9) with overwrite + whiteout.
        layers_raw.push(tar_entries(&[
            ("app/config.txt", b"v7"),
            ("app/stale.txt", b"remove-me"),
        ]));
        layers_raw.push(tar_entries(&[
            ("app/config.txt", b"v8"),
            ("app/.wh.stale.txt", b""),
        ]));
        layers_raw.push(tar_entries(&[("app/config.txt", b"v9-final")]));

        let mut diff_ids = Vec::new();
        let mut diff_values = Vec::new();
        let mut layer_descs = Vec::new();
        for (idx, raw) in layers_raw.iter().enumerate() {
            let diff_val = Sha256Value::calculate(raw);
            diff_values.push(diff_val);
            diff_ids.push(format!("sha256:{diff_val}"));
            let gz = gzip(raw);
            let comp_sha = format!("sha256:{}", Sha256Value::calculate(&gz));
            // Reverse delays so later layers complete downloading before earlier ones.
            let delay_ms = u64::try_from((layers_raw.len() - idx) * 8).unwrap();
            Mock::given(method("GET"))
                .and(path(format!("/v2/library/erofs-ord/blobs/{comp_sha}")))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_delay(Duration::from_millis(delay_ms))
                        .insert_header("content-length", gz.len().to_string())
                        .set_body_bytes(gz.clone()),
                )
                .mount(&server)
                .await;
            layer_descs.push(json!({
                "mediaType": OCI_LAYER_GZIP,
                "digest": comp_sha,
                "size": gz.len(),
            }));
        }

        let config_bytes = serde_json::to_vec(&json!({
            "architecture": "amd64",
            "os": "linux",
            "rootfs": { "type": "layers", "diff_ids": diff_ids },
            "config": { "Cmd": ["/bin/sh"] },
        }))
        .unwrap();
        let config_sha = format!("sha256:{}", Sha256Value::calculate(&config_bytes));
        Mock::given(method("GET"))
            .and(path(format!("/v2/library/erofs-ord/blobs/{config_sha}")))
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
            .and(path("/v2/library/erofs-ord/manifests/latest"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", OCI_MANIFEST)
                    .insert_header("docker-content-digest", manifest_sha)
                    .set_body_bytes(manifest_bytes),
            )
            .mount(&server)
            .await;

        let work = tempfile::tempdir().unwrap();
        let sock = work.path().join("vsock.sock_7787");
        let staging = work.path().join("erofs-staging");
        let key = ErofsUploadKey::derive("pull-key-order-test", uuid::Uuid::new_v4(), 1).unwrap();
        let receiver = ErofsUploadReceiver::bind(
            sock.clone(),
            key.clone(),
            staging.clone(),
            BTreeSet::new(),
            64 * 1024 * 1024,
        )
        .unwrap();

        let image_dir = tempfile::tempdir().unwrap();
        let client = PullClient::for_test(
            base,
            OciArchitecture::Amd64,
            StreamingPullLimits::HOSTED_DEFAULT,
        )
        .unwrap();
        let opts = ErofsPullOptions {
            upload_key: key,
            cached_layers: BTreeSet::new(),
            target: ErofsUploadTarget::UnixSocket(sock),
        };
        let outcome = client
            .pull_and_unpack_with_erofs(
                "erofs-ord:latest",
                image_dir.path(),
                [0x12; 16],
                Some(&opts),
            )
            .await
            .unwrap();
        assert_eq!(outcome.layer_count, 10);
        assert!(image_dir.path().join("rootfs.complete").is_file());
        assert_no_temp_erofs_files(image_dir.path());

        let expected_keys: Vec<String> = (0..7)
            .map(|i| erofs_layer_cache_key(&[diff_values[i]]).to_string())
            .chain(std::iter::once(
                erofs_layer_cache_key(&diff_values[7..10]).to_string(),
            ))
            .collect();
        let manifest_keys = receiver.finish().await.unwrap().unwrap();
        assert_eq!(manifest_keys, expected_keys);
        for digest in &manifest_keys {
            let blob = staging.join(format!("{digest}.erofs"));
            assert!(admit_erofs_layer_file(&blob).is_ok());
        }
    }

    #[tokio::test]
    async fn pipelined_erofs_pull_cleans_temps_on_corrupt_layer_and_falls_back_on_cross_hardlink() {
        let server = MockServer::start().await;
        let base = Url::parse(&server.uri()).unwrap();

        // Case 1: corrupt second layer fails cleanly with zero leaked temp files.
        let l0 = tar_entries(&[("etc/a.txt", b"a")]);
        let l0_gz = gzip(&l0);
        let l1 = tar_entries(&[("etc/b.txt", b"b")]);
        let l1_gz = gzip(&l1);
        let mut l1_bad = l1_gz.clone();
        l1_bad[0] ^= 0xff;
        let l0_sha = format!("sha256:{}", Sha256Value::calculate(&l0_gz));
        let l1_sha = format!("sha256:{}", Sha256Value::calculate(&l1_gz));

        Mock::given(method("GET"))
            .and(path(format!("/v2/library/erofs-bad/blobs/{l0_sha}")))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-length", l0_gz.len().to_string())
                    .set_body_bytes(l0_gz.clone()),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/v2/library/erofs-bad/blobs/{l1_sha}")))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-length", l1_bad.len().to_string())
                    .set_body_bytes(l1_bad),
            )
            .mount(&server)
            .await;
        let cfg1 = serde_json::to_vec(&json!({
            "architecture": "amd64",
            "os": "linux",
            "rootfs": {
                "type": "layers",
                "diff_ids": [
                    format!("sha256:{}", Sha256Value::calculate(&l0)),
                    format!("sha256:{}", Sha256Value::calculate(&l1)),
                ]
            }
        }))
        .unwrap();
        let cfg1_sha = format!("sha256:{}", Sha256Value::calculate(&cfg1));
        Mock::given(method("GET"))
            .and(path(format!("/v2/library/erofs-bad/blobs/{cfg1_sha}")))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-length", cfg1.len().to_string())
                    .set_body_bytes(cfg1.clone()),
            )
            .mount(&server)
            .await;
        let mf1 = serde_json::to_vec(&json!({
            "schemaVersion": 2,
            "mediaType": OCI_MANIFEST,
            "config": { "mediaType": OCI_CONFIG, "digest": cfg1_sha, "size": cfg1.len() },
            "layers": [
                { "mediaType": OCI_LAYER_GZIP, "digest": l0_sha, "size": l0_gz.len() },
                { "mediaType": OCI_LAYER_GZIP, "digest": l1_sha, "size": l1_gz.len() },
            ],
        }))
        .unwrap();
        let mf1_sha = format!("sha256:{}", Sha256Value::calculate(&mf1));
        Mock::given(method("GET"))
            .and(path("/v2/library/erofs-bad/manifests/latest"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", OCI_MANIFEST)
                    .insert_header("docker-content-digest", mf1_sha)
                    .set_body_bytes(mf1),
            )
            .mount(&server)
            .await;

        let work = tempfile::tempdir().unwrap();
        let sock1 = work.path().join("vsock1.sock_7787");
        let staging1 = work.path().join("staging1");
        let key = ErofsUploadKey::derive("pull-key-err-test", uuid::Uuid::new_v4(), 1).unwrap();
        let _receiver1 = ErofsUploadReceiver::bind(
            sock1.clone(),
            key.clone(),
            staging1,
            BTreeSet::new(),
            64 * 1024 * 1024,
        )
        .unwrap();
        let image_dir1 = tempfile::tempdir().unwrap();
        let client = PullClient::for_test(
            base.clone(),
            OciArchitecture::Amd64,
            StreamingPullLimits::HOSTED_DEFAULT,
        )
        .unwrap();
        let opts1 = ErofsPullOptions {
            upload_key: key.clone(),
            cached_layers: BTreeSet::new(),
            target: ErofsUploadTarget::UnixSocket(sock1),
        };
        let err = client
            .pull_and_unpack_with_erofs(
                "erofs-bad:latest",
                image_dir1.path(),
                [0x34; 16],
                Some(&opts1),
            )
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            StreamingPullError::Registry(RegistryResolverError::DigestMismatch)
        ));
        assert!(!image_dir1.path().join("rootfs.complete").exists());
        assert_no_temp_erofs_files(image_dir1.path());

        // Case 2: cross-layer hardlink triggers clean FallbackExt4 and succeeds.
        let h0 = tar_entries(&[("usr/bin/orig", b"payload")]);
        let h0_gz = gzip(&h0);
        let h1 = tar_with_hardlink("usr/bin/alias", "usr/bin/orig");
        let h1_gz = gzip(&h1);
        let h0_sha = format!("sha256:{}", Sha256Value::calculate(&h0_gz));
        let h1_sha = format!("sha256:{}", Sha256Value::calculate(&h1_gz));

        Mock::given(method("GET"))
            .and(path(format!("/v2/library/erofs-hl/blobs/{h0_sha}")))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-length", h0_gz.len().to_string())
                    .set_body_bytes(h0_gz.clone()),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/v2/library/erofs-hl/blobs/{h1_sha}")))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-length", h1_gz.len().to_string())
                    .set_body_bytes(h1_gz.clone()),
            )
            .mount(&server)
            .await;
        let cfg2 = serde_json::to_vec(&json!({
            "architecture": "amd64",
            "os": "linux",
            "rootfs": {
                "type": "layers",
                "diff_ids": [
                    format!("sha256:{}", Sha256Value::calculate(&h0)),
                    format!("sha256:{}", Sha256Value::calculate(&h1)),
                ]
            }
        }))
        .unwrap();
        let cfg2_sha = format!("sha256:{}", Sha256Value::calculate(&cfg2));
        Mock::given(method("GET"))
            .and(path(format!("/v2/library/erofs-hl/blobs/{cfg2_sha}")))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-length", cfg2.len().to_string())
                    .set_body_bytes(cfg2.clone()),
            )
            .mount(&server)
            .await;
        let mf2 = serde_json::to_vec(&json!({
            "schemaVersion": 2,
            "mediaType": OCI_MANIFEST,
            "config": { "mediaType": OCI_CONFIG, "digest": cfg2_sha, "size": cfg2.len() },
            "layers": [
                { "mediaType": OCI_LAYER_GZIP, "digest": h0_sha, "size": h0_gz.len() },
                { "mediaType": OCI_LAYER_GZIP, "digest": h1_sha, "size": h1_gz.len() },
            ],
        }))
        .unwrap();
        let mf2_sha = format!("sha256:{}", Sha256Value::calculate(&mf2));
        Mock::given(method("GET"))
            .and(path("/v2/library/erofs-hl/manifests/latest"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", OCI_MANIFEST)
                    .insert_header("docker-content-digest", mf2_sha)
                    .set_body_bytes(mf2),
            )
            .mount(&server)
            .await;

        let sock2 = work.path().join("vsock2.sock_7787");
        let staging2 = work.path().join("staging2");
        let _receiver2 = ErofsUploadReceiver::bind(
            sock2.clone(),
            key.clone(),
            staging2,
            BTreeSet::new(),
            64 * 1024 * 1024,
        )
        .unwrap();
        let image_dir2 = tempfile::tempdir().unwrap();
        let opts2 = ErofsPullOptions {
            upload_key: key,
            cached_layers: BTreeSet::new(),
            target: ErofsUploadTarget::UnixSocket(sock2),
        };
        let outcome = client
            .pull_and_unpack_with_erofs(
                "erofs-hl:latest",
                image_dir2.path(),
                [0x56; 16],
                Some(&opts2),
            )
            .await
            .unwrap();
        assert_eq!(outcome.layer_count, 2);
        assert_eq!(
            fs::read_to_string(image_dir2.path().join("lower/usr/bin/alias")).unwrap(),
            "payload"
        );
        assert!(image_dir2.path().join("rootfs.complete").is_file());
        assert_no_temp_erofs_files(image_dir2.path());
    }
}
